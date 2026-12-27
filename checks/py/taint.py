"""Intraprocedural taint solver for the Python engine.

`analyze_function` walks one function body, tracks taint per local name, and
records a `SinkHit` at every call that matches a sink row. The walk is flow
sensitive for plain-name assignment (a straight-line `v = int(v)` replaces the
taint of `v`), merges branches by union, and iterates loops to a fixpoint, so a
sanitizer on only one branch never cleans the merge. Attribute/subscript stores
and nested-function parameters are weak (union) updates.

Design rules:
- A false "safe" is the worst outcome. A call that does not resolve returns the
  union of its argument taint, and it is still checked as a sink by qualified
  name. A sink whose arguments are not provably constant is reported with
  `constant=False` even when no label reaches it (the findings layer turns that
  into REVIEW).
- Sanitizers never erase taint outright (a branch that skips the sanitizer must
  still be reported). A kind sanitizer rewrites each label to
  `Label("sanitized:<kinds>", "<orig kind>:<orig origin>")`; a sink of kind K
  ignores labels sanitized for K and sees the rest (see `effective_labels`).
  Type sanitizers (`int`, `float`, ...) return `NO_TAINT`.
- Resolved callees are handed to `summary_of`. `None` means "no summary"
  (budget cut-off, recursion): conservative union plus a call-site sink check.
  A non-None summary is applied by `_Solver._apply_summary` (see summaries.py):
  argument taint maps to the return value, the callee's parameter sinks are
  reported at the callee's sink node with the caller's labels, and parameter
  mutations (`l.append(v)`, `self.x = p`) are replayed on the caller's arguments.
"""
from __future__ import annotations

import ast
import dataclasses
from dataclasses import dataclass, field
from typing import Callable, NamedTuple, Optional

from checks.py import taint_tables as T
from checks.py.aws_clients import service_of
from checks.py.callgraph import (
    _self_names, call_name, class_bases, enclosing_class, find_method, resolve_call,
)
from checks.py.project import PyProject, Symbol
from checks.py.taint_tables import SinkSpec
from checks.py.parse import quiet_parse


@dataclass(frozen=True)
class Label:
    kind: str    # "request" | "upstream" | "event" | "param" | "unknown" (could not be analyzed; unknown-only hits are REVIEW) | "sanitized:<kinds>"
    origin: str  # "param" labels: "p0", "p1", "kw:name", "self:attr"


Taint = frozenset
NO_TAINT: frozenset = frozenset()


@dataclass
class SinkHit:
    spec: SinkSpec
    node: ast.Call
    module: str
    func: str
    labels: frozenset
    constant: bool
    # Render hits only (spec.kind == "render"): template variable -> taint ("*" = every variable
    # the call may pass, e.g. a non-literal context) and the literal template names.
    ctx: Optional[dict] = None
    names: tuple = ()


@dataclass
class FunctionResult:
    hits: list = field(default_factory=list)
    returns: frozenset = NO_TAINT
    self_stores: dict = field(default_factory=dict)
    unresolved_calls: int = 0
    mutated: dict = field(default_factory=dict)  # name -> taint added in place (not by rebinding)
    ret_strs: list = field(default_factory=list)  # (expr, labels): a built string returned from the function


# --- sanitized labels --------------------------------------------------------

_SAN = "sanitized:"


def sanitized_kinds(label: Label) -> frozenset:
    return frozenset(label.kind[len(_SAN):].split(",")) if label.kind.startswith(_SAN) else frozenset()


def unsanitize(label: Label) -> Label:
    """The original label behind a sanitized one (identity for plain labels)."""
    if not label.kind.startswith(_SAN):
        return label
    kind, _, origin = label.origin.partition(":")
    return Label(kind, origin)


def mark_sanitized(taint: frozenset, kind: str) -> frozenset:
    out = set()
    for lab in taint:
        if lab.kind.startswith(_SAN):
            kinds = sanitized_kinds(lab) | {kind}
            out.add(Label(_SAN + ",".join(sorted(kinds)), lab.origin))
        else:
            out.add(Label(_SAN + kind, f"{lab.kind}:{lab.origin}"))
    return frozenset(out)


def effective_labels(taint: frozenset, kind: str) -> frozenset:
    """Labels a sink of `kind` still sees: labels sanitized for `kind` drop out,
    labels sanitized only for other kinds come back as their original label."""
    out = set()
    for lab in taint:
        if lab.kind.startswith(_SAN):
            if kind in sanitized_kinds(lab):
                continue
            out.add(unsanitize(lab))
        else:
            out.add(lab)
    return frozenset(out)


_SANITIZER_KINDS: dict = {}
for _k, _names in T.SANITIZERS.items():
    for _n in _names:
        _SANITIZER_KINDS.setdefault(_n, []).append(_k)

# Builtins whose result cannot carry attacker-controlled text.
_NON_PROPAGATING = frozenset({"len", "isinstance", "issubclass", "hasattr", "callable", "id"})
# Calls that propagate by definition; not counted as unresolved.
_PROPAGATING_METHODS = frozenset({
    "strip", "lstrip", "rstrip", "lower", "upper", "replace", "encode", "decode", "split", "rsplit",
    "splitlines", "join", "format", "get", "items", "values", "keys", "copy", "title", "capitalize",
    "partition", "rpartition", "append", "extend", "add", "update", "pop", "setdefault", "read",
    "getlist", "json", "startswith", "endswith", "casefold", "swapcase", "zfill", "ljust", "rjust",
})
_PROPAGATING_NAMES = frozenset({
    "str", "repr", "bytes", "bytearray", "list", "tuple", "dict", "set", "frozenset", "sorted",
    "reversed", "enumerate", "zip", "map", "filter", "iter", "next", "min", "max", "sum", "any", "all",
    "range", "print", "getattr", "format", "abs", "round", "type", "vars", "dir",
})


# --- parameter layout and instance types --------------------------------------

class Layout(NamedTuple):
    pos: list       # positional parameter names (self/cls of a method excluded)
    kwonly: list
    vararg: Optional[str]
    kwarg: Optional[str]


def _decorator_leaves(defn) -> set:
    out: set = set()
    for d in getattr(defn, "decorator_list", []):
        n = d.func if isinstance(d, ast.Call) else d
        name = _dotted(n)
        if name:
            out.add(name.rpartition(".")[2])
    return out


def is_static(sym: Symbol) -> bool:
    return "staticmethod" in _decorator_leaves(sym.node)


def is_plain_method(sym: Symbol) -> bool:
    """An instance method: not a static or class method."""
    return sym.kind == "method" and not (_decorator_leaves(sym.node) & {"staticmethod", "classmethod"})


def param_layout(sym: Symbol) -> Layout:
    node = sym.node
    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return Layout([], [], None, None)
    a = node.args
    pos = [p.arg for p in a.posonlyargs + a.args]
    if sym.kind == "method" and pos and not is_static(sym):
        pos = pos[1:]
    return Layout(pos, [p.arg for p in a.kwonlyargs],
                  a.vararg.arg if a.vararg else None, a.kwarg.arg if a.kwarg else None)


def layout_keys(lay: Layout) -> list:
    """(parameter name, summary key) for every parameter."""
    out = [(n, f"p{i}") for i, n in enumerate(lay.pos)]
    out += [(n, f"kw:{n}") for n in lay.kwonly]
    if lay.vararg:
        out.append((lay.vararg, "va"))
    if lay.kwarg:
        out.append((lay.kwarg, "kw:**"))
    return out


def _resolve_class(project: PyProject, module: str, node) -> Optional[Symbol]:
    d = _dotted(node) if node is not None else ""
    if not d:
        return None
    s = project.resolve(module, d)
    return s if s is not None and s.kind == "class" else None


def _ann_class(project: PyProject, module: str, ann, depth: int = 0) -> Optional[Symbol]:
    """The project class an annotation names (Optional/Union/Annotated unwrapped)."""
    if ann is None or depth > 4:
        return None
    if isinstance(ann, ast.Constant) and isinstance(ann.value, str):
        try:
            return _ann_class(project, module, quiet_parse(ann.value, mode="eval").body, depth + 1)
        except SyntaxError:
            return None
    if isinstance(ann, ast.Subscript):
        base = _dotted(ann.value).rpartition(".")[2]
        if base in ("Annotated", "Optional", "Union", "Type", "type"):
            elts = ann.slice.elts if isinstance(ann.slice, ast.Tuple) else [ann.slice]
            for e in (elts[:1] if base == "Annotated" else elts):
                c = _ann_class(project, module, e, depth + 1)
                if c is not None:
                    return c
        return None
    if isinstance(ann, ast.BinOp) and isinstance(ann.op, ast.BitOr):
        return _ann_class(project, module, ann.left, depth + 1) or _ann_class(project, module, ann.right, depth + 1)
    return _resolve_class(project, module, ann)


def _depends_class(project: PyProject, module: str, default, ann_cls) -> Optional[Symbol]:
    """`Depends(Svc)` / `Depends(get_svc)` (return annotation) / `Depends()` (the annotation)."""
    if not isinstance(default, ast.Call) or _dotted(default.func).rpartition(".")[2] not in ("Depends", "Security"):
        return None
    if not default.args:
        return ann_cls
    c = _resolve_class(project, module, default.args[0])
    if c is not None:
        return c
    d = _dotted(default.args[0])
    f = project.resolve(module, d) if d else None
    if f is not None and f.kind in ("function", "method"):
        return _ann_class(project, f.module, getattr(f.node, "returns", None))
    return None


def _local_types(project: PyProject, module: str, fn) -> dict:
    """name -> candidate project classes for names holding instances in `fn`
    (annotated or Depends() parameters, `x = Cls(...)`, `with Cls() as x`)."""
    out: dict = {}

    def add(name: str, cls: Optional[Symbol]) -> None:
        if cls is not None and cls not in out.setdefault(name, []):
            out[name].append(cls)

    if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return out
    a = fn.args
    pos = a.posonlyargs + a.args
    defaults = [None] * (len(pos) - len(a.defaults)) + list(a.defaults)
    for p, d in list(zip(pos, defaults)) + list(zip(a.kwonlyargs, a.kw_defaults)):
        ac = _ann_class(project, module, p.annotation)
        add(p.arg, _depends_class(project, module, d, ac) or ac)
    for n in ast.walk(fn):
        if isinstance(n, ast.Assign):
            c = _resolve_class(project, module, n.value.func) if isinstance(n.value, ast.Call) else None
            for t in n.targets:
                if isinstance(t, ast.Name):
                    add(t.id, c)
        elif isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name):
            c = _ann_class(project, module, n.annotation)
            if c is None and isinstance(n.value, ast.Call):
                c = _resolve_class(project, module, n.value.func)
            add(n.target.id, c)
        elif isinstance(n, (ast.With, ast.AsyncWith)):
            for it in n.items:
                if isinstance(it.optional_vars, ast.Name) and isinstance(it.context_expr, ast.Call):
                    add(it.optional_vars.id, _resolve_class(project, module, it.context_expr.func))
    return out


def class_methods(project: PyProject, cls: Symbol) -> list:
    pre = cls.qualname + "."
    return [s for q, s in project.symbols(cls.module).items()
            if s.kind == "method" and q.startswith(pre) and "." not in q[len(pre):]]


def _class_attr_types(project: PyProject, cls: Symbol) -> dict:
    """attr -> candidate classes for `self.attr` (assigned `Cls(...)`, an annotated
    parameter, or declared by a class-body annotation), over the class and its bases."""
    cache = project.__dict__.setdefault("_taint_attr_types", {})
    hit = cache.get(cls)
    if hit is not None:
        return hit
    out: dict = {}
    cache[cls] = out

    def add(attr: str, c: Optional[Symbol]) -> None:
        if c is not None and c not in out.setdefault(attr, []):
            out[attr].append(c)

    for c in [cls] + class_bases(project, cls):
        if isinstance(c.node, ast.ClassDef):
            for st in c.node.body:
                if isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name):
                    ac = _ann_class(project, c.module, st.annotation)
                    add(st.target.id, _depends_class(project, c.module, st.value, ac) or ac)
        for m in class_methods(project, c):
            fn = m.node
            args = fn.args.posonlyargs + fn.args.args
            if not args:
                continue
            me = args[0].arg
            types = _local_types(project, c.module, fn)
            for n in ast.walk(fn):
                tgt = val = ann = None
                if isinstance(n, ast.Assign) and len(n.targets) == 1:
                    tgt, val = n.targets[0], n.value
                elif isinstance(n, ast.AnnAssign):
                    tgt, val, ann = n.target, n.value, n.annotation
                if not (isinstance(tgt, ast.Attribute) and isinstance(tgt.value, ast.Name) and tgt.value.id == me):
                    continue
                found = _ann_class(project, c.module, ann) if ann is not None else None
                if found is None and isinstance(val, ast.Call):
                    found = _resolve_class(project, c.module, val.func)
                if found is not None:
                    add(tgt.attr, found)
                elif isinstance(val, ast.Name):
                    for k in types.get(val.id, []):
                        add(tgt.attr, k)
    return out


def _module_instance(project: PyProject, module: str, dotted: str) -> list:
    """`svc = Svc()` at module level, reached by name or `mod.svc`."""
    sym = project.resolve(module, dotted)
    if sym is None or sym.kind != "assign":
        return []
    n = sym.node
    value = n.value if isinstance(n, (ast.Assign, ast.AnnAssign)) else None
    c = None
    if isinstance(n, ast.AnnAssign):
        c = _ann_class(project, sym.module, n.annotation)
    if c is None and isinstance(value, ast.Call):
        c = _resolve_class(project, sym.module, value.func)
    return [c] if c is not None else []


# --- constants ---------------------------------------------------------------

def _module_const_table(project: PyProject, module: str) -> dict:
    """name -> list of assigned value nodes, or None when bound any other way."""
    cache = project.__dict__.setdefault("_taint_mod_consts", {})
    m = project.module(module)
    if m is None:
        return {}
    hit = cache.get(m.name)
    if hit is not None:
        return hit
    table: dict = {}

    def bad(name: str) -> None:
        table[name] = None

    def put(name: str, value) -> None:
        if _has_mutable(value):
            bad(name)
        elif table.get(name, []) is not None:
            table.setdefault(name, []).append(value)

    def visit(body: list) -> None:
        for st in body:
            if isinstance(st, ast.Assign) and all(isinstance(t, ast.Name) for t in st.targets):
                for t in st.targets:
                    put(t.id, st.value)
            elif isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name) and st.value is not None:
                put(st.target.id, st.value)
            elif isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                bad(st.name)
            elif isinstance(st, (ast.Import, ast.ImportFrom)):
                for a in st.names:
                    bad((a.asname or a.name).split(".")[0])
            elif isinstance(st, ast.If):
                visit(st.body)
                visit(st.orelse)
            elif isinstance(st, ast.Try):
                visit(st.body)
                for h in st.handlers:
                    visit(h.body)
                visit(st.orelse)
                visit(st.finalbody)
            else:
                for n in ast.walk(st):
                    if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)):
                        bad(n.id)

    visit(m.pf.tree.body)
    for n in ast.walk(m.pf.tree):  # `global X` anywhere: X can be rebound at run time
        if isinstance(n, ast.Global):
            for name in n.names:
                bad(name)
    cache[m.name] = table
    return table


def _module_name_const(project: PyProject, module: str, name: str, seen: frozenset) -> bool:
    key = (module, name)
    if key in seen:
        return False
    seen = seen | {key}
    values = _module_const_table(project, module).get(name)
    if not values:
        return False
    return all(_is_const(v, project, module, frozenset(), frozenset(), seen) for v in values)


def _shallow_walk(tree):
    """Statements and expressions of a module body without entering function or class bodies."""
    stack = list(getattr(tree, "body", [])) if isinstance(tree, ast.Module) else [tree]
    while stack:
        n = stack.pop()
        yield n
        for c in ast.iter_child_nodes(n):
            if not isinstance(c, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                stack.append(c)


_CONFIG_ROOTS = frozenset({"settings", "config", "conf", "cfg"})
_CONST_CALLS = frozenset({
    "sqlalchemy.text", "sqlalchemy.sql.text", "flask.url_for", "flask.helpers.url_for", "django.urls.reverse",
    "django.urls.reverse_lazy", "django.shortcuts.reverse", "os.path.join", "os.path.dirname",
    "os.path.abspath", "os.path.basename", "posixpath.join", "ntpath.join",
})
_ENV_CALLS = frozenset({"os.getenv", "os.environ.get"})
_CONST_DUNDERS = frozenset({"__file__", "__name__", "__package__"})


def _is_config_read(node, qualify, local_names: frozenset) -> bool:
    """`settings.X`, `app.config[...]`, `os.environ[...]`, `os.getenv(...)`: operator-controlled
    configuration, not request data (used only when no taint label reaches the sink)."""
    if isinstance(node, ast.Subscript):
        return _is_config_read(node.value, qualify, local_names) and isinstance(node.slice, ast.Constant)
    if isinstance(node, ast.Attribute) or isinstance(node, ast.Name):
        d = _dotted(node)
        if not d:
            return False
        root, _, rest = d.partition(".")
        if root in local_names:
            return False
        if qualify(d) == "os.environ":
            return True
        parts = d.split(".")
        if parts[0] in _CONFIG_ROOTS:
            return True
        return len(parts) > 1 and "config" in parts[1:]
    return False


_PATH_CTORS = frozenset({"Path", "PurePath", "PurePosixPath", "PureWindowsPath"})


def _is_const(node, project: PyProject, module: str, local_consts: frozenset,
              local_names: frozenset = frozenset(), seen: frozenset = frozenset()) -> bool:
    """Provably constant: literals, f-strings/concatenations/%-formats/tuples of
    constants, module-level constant names, locals only ever assigned constants."""
    def rec(n) -> bool:
        return _is_const(n, project, module, local_consts, local_names, seen)

    if node is None or isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.JoinedStr):
        return all(rec(v) for v in node.values)
    if isinstance(node, ast.FormattedValue):
        return rec(node.value) and rec(node.format_spec)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod, ast.Mult, ast.Div)):
        return rec(node.left) and rec(node.right)
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return all(rec(e) for e in node.elts)
    if isinstance(node, ast.Name):
        if node.id in local_consts:
            return True
        if node.id in local_names:
            return False
        if node.id in _CONST_DUNDERS:
            return True
        if _is_config_read(node, lambda d: project.qualify(module, d), local_names):
            return True
        sym = project.resolve(module, node.id)
        if sym is None:
            return _module_name_const(project, module, node.id, seen)
        if sym.kind == "assign":
            return _module_name_const(project, sym.module, sym.qualname, seen)
        return False
    if isinstance(node, (ast.Attribute, ast.Subscript)):
        return _is_config_read(node, lambda d: project.qualify(module, d), local_names)
    if isinstance(node, ast.Call):
        f = node.func
        fd = _dotted(f)
        if fd and fd.split(".")[0] not in local_names:
            fq = project.qualify(module, fd)
            if fq in _CONST_CALLS or fq in _ENV_CALLS:
                return all(rec(a) for a in node.args) and all(rec(k.value) for k in node.keywords)
        if (isinstance(f, ast.Attribute) and f.attr == "get" and node.args
                and _is_config_read(f.value, lambda d: project.qualify(module, d), local_names)):
            return all(rec(a) for a in node.args)
        leaf = f.attr if isinstance(f, ast.Attribute) else (f.id if isinstance(f, ast.Name) else "")
        if leaf in _PATH_CTORS or (isinstance(f, ast.Attribute) and f.attr == "joinpath"):
            recv_ok = rec(f.value) if isinstance(f, ast.Attribute) and f.attr == "joinpath" else True
            return recv_ok and all(rec(a) for a in node.args) and not node.keywords
        if isinstance(f, ast.Attribute) and f.attr in ("format", "join"):
            return rec(f.value) and all(rec(a) for a in node.args) and all(rec(k.value) for k in node.keywords)
        if isinstance(f, ast.Name) and f.id == "str" and len(node.args) == 1 and not node.keywords:
            return rec(node.args[0])
    return False


_MUTABLE = (ast.List, ast.Set, ast.Dict, ast.ListComp, ast.SetComp, ast.DictComp)


def _has_mutable(node) -> bool:
    """A name bound to a mutable container is never a constant: it can be filled
    later in place, by this function or by a callee it is passed to."""
    return any(isinstance(n, _MUTABLE) for n in ast.walk(node))


_MUTATORS = frozenset({"append", "extend", "insert", "add", "update", "setdefault", "__setitem__",
                       "appendleft", "extendleft", "write", "writelines"})


def _non_simple_bound(fn: ast.AST) -> set:
    """Names bound by anything other than a plain `name = value` assignment."""
    out: set = set()

    def names_in(t: ast.AST) -> None:
        for x in ast.walk(t):
            if isinstance(x, ast.Name):
                out.add(x.id)

    for n in ast.walk(fn):
        if isinstance(n, (ast.For, ast.AsyncFor, ast.comprehension, ast.AugAssign, ast.NamedExpr)):
            names_in(n.target)
        elif isinstance(n, (ast.With, ast.AsyncWith)):
            for it in n.items:
                if it.optional_vars is not None:
                    names_in(it.optional_vars)
        elif isinstance(n, ast.Assign):
            for t in n.targets:
                if not isinstance(t, ast.Name):
                    names_in(t)
        elif isinstance(n, ast.AnnAssign) and (not isinstance(n.target, ast.Name) or n.value is None):
            names_in(n.target)
        elif isinstance(n, ast.Delete):
            for t in n.targets:
                names_in(t)
        elif isinstance(n, (ast.MatchAs, ast.MatchStar)) and n.name:
            out.add(n.name)
        elif isinstance(n, ast.MatchMapping) and n.rest:
            out.add(n.rest)
        elif isinstance(n, ast.ExceptHandler) and n.name:
            out.add(n.name)
        elif isinstance(n, (ast.Global, ast.Nonlocal)):
            out.update(n.names)
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            for a in n.names:
                out.add((a.asname or a.name).split(".")[0])
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n is not fn:
            out.add(n.name)
        elif isinstance(n, ast.arg):
            out.add(n.arg)
    return out


def _local_consts(project: PyProject, module: str, fn: ast.AST) -> frozenset:
    """Names assigned only constants anywhere in the function and never bound otherwise."""
    values: dict = {}
    for n in ast.walk(fn):
        if isinstance(n, ast.Assign) and all(isinstance(t, ast.Name) for t in n.targets):
            for t in n.targets:
                values.setdefault(t.id, []).append(n.value)
        elif isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name) and n.value is not None:
            values.setdefault(n.target.id, []).append(n.value)
    other = _non_simple_bound(fn)
    cand = {k for k in values if k not in other and not any(_has_mutable(v) for v in values[k])}
    changed = True
    while changed:
        changed = False
        cur = frozenset(cand)
        for k in list(cand):
            if not all(_is_const(v, project, module, cur) for v in values[k]):
                cand.discard(k)
                changed = True
    return frozenset(cand)


def _module_imports(project: PyProject, module: str) -> frozenset:
    cache = project.__dict__.setdefault("_taint_mod_imports", {})
    m = project.module(module)
    if m is None:
        return frozenset()
    hit = cache.get(m.name)
    if hit is None:
        names: set = set()
        for n in ast.walk(m.pf.tree):
            if isinstance(n, ast.Import):
                names.update(a.name for a in n.names)
            elif isinstance(n, ast.ImportFrom):
                base = n.module or ""
                if base:
                    names.add(base)
                    names.update(f"{base}.{a.name}" for a in n.names)
        hit = cache[m.name] = frozenset(names)
    return hit


# --- the solver --------------------------------------------------------------

def _dotted(node: ast.AST) -> str:
    parts: list = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return ""


def _root_name(node: ast.AST) -> Optional[str]:
    while True:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, (ast.Attribute, ast.Subscript, ast.Starred)):
            node = node.value
        elif isinstance(node, ast.Call):
            node = node.func
        else:
            return None


_NARROW_LEAVES = frozenset({
    "int", "float", "bool", "UUID", "UUID1", "UUID3", "UUID4", "UUID5", "Decimal",
    "conint", "confloat", "condecimal", "PositiveInt", "NegativeInt", "NonNegativeInt", "NonPositiveInt",
    "PositiveFloat", "NegativeFloat", "NonNegativeFloat", "NonPositiveFloat", "StrictInt", "StrictFloat",
    "StrictBool",
})
_ENUM_BASES = frozenset({"Enum", "IntEnum", "StrEnum", "IntFlag", "Flag"})


def _is_enum_class(project: PyProject, cls: Symbol) -> bool:
    for c in [cls, *class_bases(project, cls)]:
        node = c.node
        if isinstance(node, ast.ClassDef) and any(
                _dotted(b).rpartition(".")[2] in _ENUM_BASES for b in node.bases):
            return True
    return False


def is_sanitizing_annotation(project: PyProject, module: str, ann, depth: int = 0) -> bool:
    """True when a value validated against this annotation cannot carry an injection payload:
    int/float/bool/UUID/Decimal/datetime types, Enum subclasses, Literal[...], conint/confloat,
    and Optional/Union/Annotated of those. Anything unrecognised is False (stays tainted)."""
    if ann is None or depth > 4:
        return False
    if isinstance(ann, ast.Constant):
        if ann.value is None:
            return True
        if isinstance(ann.value, str):
            try:
                return is_sanitizing_annotation(project, module, quiet_parse(ann.value, mode="eval").body, depth + 1)
            except SyntaxError:
                return False
        return False
    if isinstance(ann, ast.Subscript):
        base = _dotted(ann.value).rpartition(".")[2]
        elts = ann.slice.elts if isinstance(ann.slice, ast.Tuple) else [ann.slice]
        if base == "Literal":
            return True
        if base == "Annotated":
            return is_sanitizing_annotation(project, module, elts[0], depth + 1)
        if base in ("Optional", "Union"):
            return all(is_sanitizing_annotation(project, module, e, depth + 1) for e in elts)
        return False
    if isinstance(ann, ast.BinOp) and isinstance(ann.op, ast.BitOr):
        return (is_sanitizing_annotation(project, module, ann.left, depth + 1)
                and is_sanitizing_annotation(project, module, ann.right, depth + 1))
    if isinstance(ann, ast.Call):
        return _dotted(ann.func).rpartition(".")[2] in _NARROW_LEAVES
    d = _dotted(ann)
    if not d:
        return False
    sym = project.resolve(module, d)
    if sym is not None and sym.kind == "class":
        return _is_enum_class(project, sym)
    q = project.qualify(module, d)
    return T.is_type_sanitizer(q) or q.rpartition(".")[2] in _NARROW_LEAVES


def _model_field_sanitized(project: PyProject, cls: Symbol, attr: str) -> bool:
    """A declared field of a model class (or its project bases) whose annotation sanitizes."""
    for c in [cls, *class_bases(project, cls)]:
        node = c.node
        if not isinstance(node, ast.ClassDef):
            continue
        for st in node.body:
            if isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name) and st.target.id == attr:
                return is_sanitizing_annotation(project, c.module, st.annotation)
    return False


class _Solver:
    def __init__(self, project, sym, seeds, summary_of, self_taint, request_params):
        self.project = project
        self.sym = sym
        self.summary_of = summary_of
        self.self_taint = dict(self_taint or {})
        self.seed_env: dict = {k: frozenset(v) for k, v in seeds.items()}
        self.env: dict = dict(self.seed_env)
        self.param_taint: dict = {}
        self.seen_env: dict = {}  # union of every state reached so far (closures read it)
        self.try_accs: list = []
        self.self_stores: dict = {}
        self.returns: frozenset = NO_TAINT
        self.ret_stack: list = []
        self.nested_ret: dict = {}
        self.collecting = False
        self.probe: Optional[dict] = None  # id(expression) -> its taint, filled when a caller asks
        self.hit_map: dict = {}
        self.ret_strs: list = []
        self.unresolved_nodes: set = set()
        self.mut_taint: dict = {}
        self.self_names = _self_names(sym)
        self.module_imports = _module_imports(project, sym.module)
        node = sym.node
        self.fn = node if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) else None
        self.req_vars: set = set(request_params)
        self.local_names: set = set()
        self.local_defs: dict = {}
        for n in ast.walk(self.fn if self.fn is not None else node):
            if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)):
                self.local_names.add(n.id)
            elif isinstance(n, ast.arg):
                self.local_names.add(n.arg)
            elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n is not self.fn:
                self.local_names.add(n.name)
                self.local_defs.setdefault(n.name, []).append(n)
            elif isinstance(n, ast.Assign) and isinstance(n.value, ast.Lambda):
                for t in n.targets:
                    if isinstance(t, ast.Name):
                        self.local_defs.setdefault(t.id, []).append(n.value)
        self.local_consts = (_local_consts(project, sym.module, self.fn)
                             if self.fn is not None else frozenset())
        self.var_types = _local_types(project, sym.module, self.fn) if self.fn is not None else {}
        self.enclosing = enclosing_class(project, sym)
        self.nonconst_names = frozenset(self.local_names) - self.local_consts
        self.resolver_names = self._resolver_only_names(self.fn if self.fn is not None else node)
        self.http_clients = self._find_http_clients()
        self.mongo_colls = self._find_mongo_colls()
        self.asyncpg_recvs = self._find_asyncpg_recvs()

    def _qualify(self, name: str) -> str:
        return self.project.qualify(self.sym.module, name)

    def _scopes(self) -> list:
        """(node, descend, cacheable): the function, the module body (statements outside defs) and the
        enclosing class. Module and class scans are cached on the project; they are the same for every
        function in them."""
        out = []
        if self.fn is not None:
            out.append((self.fn, True, False))
        m = self.project.module(self.sym.module)
        if m is not None:
            out.append((m.pf.tree, False, True))
        enc = getattr(self.enclosing, "node", None) if self.enclosing is not None else None
        if enc is not None:
            out.append((enc, True, True))
        return out

    def _scan_scopes(self, kind: str, scan) -> frozenset:
        cache = self.project.__dict__.setdefault("_taint_scope_scans", {})
        out: set = set()
        for node, descend, cacheable in self._scopes():
            if not cacheable:
                out |= scan(node, descend)
                continue
            key = (kind, self.sym.module, id(node))
            hit = cache.get(key)
            if hit is None:
                hit = cache[key] = frozenset(scan(node, descend))
            out |= hit
        return frozenset(out)

    def _find_http_clients(self) -> frozenset:
        """Dotted names bound to an HTTP client constructor in this function, at module level, or
        (`self.x`) anywhere in the enclosing class: the only receivers whose calls return upstream data."""
        return self._scan_scopes("http", self._scan_http)

    def _scan_http(self, n, descend) -> set:
        out: set = set()

        def note(t, value) -> None:
            if value is not None and T.is_http_client_ctor(value, self._qualify):
                d = _dotted(t)
                if d:
                    out.add(d)

        if n is self.fn:  # parameters annotated as an HTTP client (never another method's parameters)
            a = n.args
            for p in a.posonlyargs + a.args + a.kwonlyargs:
                if p.annotation is not None and self._is_client_annotation(p.annotation):
                    out.add(p.arg)
        for c in ast.walk(n) if descend else _shallow_walk(n):
            if isinstance(c, ast.Assign):
                for t in c.targets:
                    note(t, c.value)
            elif isinstance(c, ast.AnnAssign):
                note(c.target, c.value)
            elif isinstance(c, (ast.With, ast.AsyncWith)):
                for it in c.items:
                    if it.optional_vars is not None:
                        note(it.optional_vars, it.context_expr)
        return out

    def _is_client_annotation(self, ann) -> bool:
        """`httpx.Client`, `Optional[requests.Session]`, `'aiohttp.ClientSession'`, `httpx.Client | None`."""
        if isinstance(ann, ast.Constant) and isinstance(ann.value, str):
            try:
                ann = quiet_parse(ann.value.strip(), mode="eval").body
            except SyntaxError:
                return False
        if isinstance(ann, ast.BinOp) and isinstance(ann.op, ast.BitOr):
            return self._is_client_annotation(ann.left) or self._is_client_annotation(ann.right)
        if isinstance(ann, ast.Subscript):
            base = _dotted(ann.value).rsplit(".", 1)[-1]
            if base not in ("Optional", "Union", "Annotated"):
                return False
            sl = ann.slice
            elts = sl.elts if isinstance(sl, ast.Tuple) else [sl]
            if base == "Annotated":
                elts = elts[:1]
            return any(self._is_client_annotation(e) for e in elts)
        d = _dotted(ann)
        return bool(d) and self._qualify(d) in T.HTTP_CLIENT_CTORS

    def _find_asyncpg_recvs(self) -> frozenset:
        """Dotted names bound to an asyncpg connection or pool (`asyncpg.connect`, `asyncpg.create_pool`,
        `<pool>.acquire()`), in this function, at module level, or (`self.x`) anywhere in the enclosing class."""
        return self._scan_scopes("asyncpg", self._scan_asyncpg)

    def _scan_asyncpg(self, n, descend) -> set:
        out: set = set()
        binds = []  # (target, value) pairs
        for c in ast.walk(n) if descend else _shallow_walk(n):
            if isinstance(c, ast.Assign):
                binds.extend((t, c.value) for t in c.targets)
            elif isinstance(c, ast.AnnAssign) and c.value is not None:
                binds.append((c.target, c.value))
            elif isinstance(c, (ast.With, ast.AsyncWith)):
                binds.extend((it.optional_vars, it.context_expr) for it in c.items
                             if it.optional_vars is not None)

        def is_asyncpg(value) -> bool:
            while isinstance(value, ast.Await):
                value = value.value
            if not isinstance(value, ast.Call):
                return False
            d = _dotted(value.func)
            if not d:
                return False
            q = self._qualify(d)
            if q.startswith("asyncpg.") and q.rsplit(".", 1)[-1] in ("connect", "create_pool"):
                return True
            return (isinstance(value.func, ast.Attribute) and value.func.attr == "acquire"
                    and _dotted(value.func.value) in out)

        changed = True
        while changed:  # `cx = p.acquire()` may precede `p = create_pool()` across methods
            changed = False
            for t, value in binds:
                d = _dotted(t)
                if d and d not in out and is_asyncpg(value):
                    out.add(d)
                    if d.startswith(("self.", "cls.")):
                        out.update(f"{r}.{d.split('.', 1)[1]}" for r in ("self", "cls"))
                    changed = True
        return out

    def _find_mongo_colls(self) -> frozenset:
        """Dotted names assigned from an attribute or subscript of a db/client object
        (`users = db.users`, `db['users']`, `client.app.users`): Mongo collections."""
        return self._scan_scopes("mongo", self._scan_mongo)

    def _scan_mongo(self, n, descend) -> set:
        """Mongo objects: pymongo/motor clients, and anything assigned from an attribute, subscript or
        `get_collection` of one (`self.db = MongoClient().app`, `self.users = self.db.users`). Dotted
        targets work too (`self.client`), so a class or module attribute is seen from every method."""
        out: set = set()
        mongo_ctor = ("pymongo.", "motor.")

        def is_ctor(e) -> bool:
            if not isinstance(e, ast.Call):
                return False
            d = _dotted(e.func)
            return bool(d) and self._qualify(d).startswith(mongo_ctor)

        def is_mongo(e) -> bool:
            while isinstance(e, ast.Await):
                e = e.value
            if is_ctor(e):
                return True
            d = _dotted(e)
            if d and d in out:
                return True
            if isinstance(e, ast.Name):
                return bool(T.MONGO_ROOT.search(e.id))
            if isinstance(e, (ast.Attribute, ast.Subscript)):
                return is_mongo(e.value)
            if isinstance(e, ast.Call) and isinstance(e.func, ast.Attribute) and e.func.attr in (
                    "get_collection", "get_database"):
                return is_mongo(e.func.value)
            return False

        assigns = []
        for c in ast.walk(n) if descend else _shallow_walk(n):
            if isinstance(c, ast.Assign):
                assigns.append((c.targets, c.value))
            elif isinstance(c, ast.AnnAssign) and c.value is not None:
                assigns.append(([c.target], c.value))
        changed = True
        while changed:  # an alias may be assigned in a method that precedes the client's
            changed = False
            for targets, value in assigns:
                if not isinstance(value, (ast.Attribute, ast.Subscript, ast.Call, ast.Await)) or not is_mongo(value):
                    continue
                for t in targets:
                    d = _dotted(t)
                    if d and d not in out:
                        out.add(d)
                        if d.startswith(("self.", "cls.")):
                            out.update(f"{r}.{d.split('.', 1)[1]}" for r in ("self", "cls"))
                        changed = True
        return out

    # -- environment ------------------------------------------------------

    def _note_mut(self, name: str, t: frozenset) -> None:
        if t:
            self.mut_taint[name] = self.mut_taint.get(name, NO_TAINT) | t

    def _add(self, name: str, t: frozenset) -> None:
        if t:
            self._note_mut(name, t)
            cur = self.env.get(name, NO_TAINT)
            if not t <= cur:
                self.env[name] = cur | t

    def _snapshot(self):
        return (dict(self.self_stores), self.returns, dict(self.nested_ret), dict(self.param_taint),
                dict(self.seen_env))

    @staticmethod
    def _merge(a: dict, b: dict) -> dict:
        out = dict(a)
        for k, v in b.items():
            out[k] = out.get(k, NO_TAINT) | v
        return out

    def bind(self, target: ast.AST, t: frozenset, weak: bool = False) -> None:
        if isinstance(target, ast.Name):
            if weak:
                self._add(target.id, t)
            else:
                self.env[target.id] = t
        elif isinstance(target, (ast.Tuple, ast.List)):
            for e in target.elts:
                self.bind(e, t, weak)
        elif isinstance(target, ast.Starred):
            self.bind(target.value, t, weak)
        elif isinstance(target, ast.Attribute):
            if isinstance(target.value, ast.Name) and target.value.id in self.self_names:
                cur = self.self_stores.get(target.attr, NO_TAINT)
                self.self_stores[target.attr] = cur | t
            else:
                root = _root_name(target)
                if root is not None:
                    self._add(root, t)
        elif isinstance(target, ast.Subscript):
            self.ev(target.slice)
            if isinstance(target.value, ast.Attribute):
                self.bind(target.value, t, True)  # self.cache[k] = v stores into the attribute
            else:
                root = _root_name(target)
                if root is not None:
                    self._add(root, t)

    # -- sources ----------------------------------------------------------

    def _global_source(self, node) -> Optional[Label]:
        name = _dotted(node)
        if not name:
            return None
        if name.split(".")[0] in self.local_names:
            return None
        q = self.project.qualify(self.sym.module, name)
        parts = q.split(".")
        for i in range(len(parts), 0, -1):
            kind = T.GLOBAL_SOURCES.get(".".join(parts[:i]))
            if kind is not None:
                return Label(kind, f"{q}:{node.lineno}")
        return None

    # -- expressions ------------------------------------------------------

    def ev(self, node) -> frozenset:
        if node is None:
            return NO_TAINT
        m = getattr(self, "_ev_" + type(node).__name__, None)
        out = (m(node) if m is not None
               else self._union(c for c in ast.iter_child_nodes(node) if isinstance(c, ast.expr)))
        if self.probe is not None and self.collecting:
            self.probe[id(node)] = self.probe.get(id(node), NO_TAINT) | out
        return out

    def _union(self, nodes) -> frozenset:
        out: set = set()
        for n in nodes:
            out |= self.ev(n)
        return frozenset(out)

    def _ev_Constant(self, n):
        return NO_TAINT

    def _ev_Name(self, n):
        t = self.env.get(n.id, NO_TAINT)
        src = self._global_source(n)
        return t | {src} if src else t

    def _ev_Attribute(self, n):
        src = self._global_source(n)
        if src is not None:
            return frozenset({src})
        v = n.value
        if isinstance(v, ast.Name):
            if v.id in self.self_names:
                return (self.self_taint.get(n.attr, NO_TAINT) | self.self_stores.get(n.attr, NO_TAINT)
                        | self.env.get(v.id, NO_TAINT))
            if v.id in self.seed_env and v.id not in self.self_names:
                cands = self.var_types.get(v.id, [])
                if (len(cands) == 1 and self.env.get(v.id, NO_TAINT) <= self.seed_env[v.id]
                        and _model_field_sanitized(self.project, cands[0], n.attr)):
                    return NO_TAINT  # declared field type validates the value (model parameter)
            if v.id in self.req_vars and v.id in self.local_names:
                t = self.env.get(v.id, NO_TAINT)
                if n.attr in T.REQUEST_OBJECT_ATTRS:
                    t = t | {Label("request", f"{v.id}.{n.attr}:{n.lineno}")}
                return t
        if (isinstance(v, ast.Attribute) and isinstance(v.value, ast.Name) and v.value.id in self.self_names
                and f"self.{v.attr}" in self.req_vars and n.attr in T.REQUEST_OBJECT_ATTRS):
            # class-based view: self.request.<attr> is a request object read
            return self.ev(v) | {Label("request", f"self.{v.attr}.{n.attr}:{n.lineno}")}
        if T.match_upstream(n, self._qualify, self.http_clients):
            return self.ev(v) | {Label("upstream", f"{_dotted(n) or n.attr}:{n.lineno}")}
        return self.ev(v)

    def _ev_Subscript(self, n):
        idx = self.ev(n.slice)  # visits calls in the index
        # A lookup key does not taint the result (ALLOWED[key]); a slice does derive from the value.
        return self.ev(n.value) | (idx if isinstance(n.slice, ast.Slice) else NO_TAINT)

    def _ev_Slice(self, n):
        return self._union([x for x in (n.lower, n.upper, n.step) if x is not None])

    def _ev_BinOp(self, n):
        return self.ev(n.left) | self.ev(n.right)

    def _ev_BoolOp(self, n):
        return self._union(n.values)

    def _ev_UnaryOp(self, n):
        return self.ev(n.operand)

    def _ev_Compare(self, n):
        self._union([n.left] + list(n.comparators))
        return NO_TAINT

    def _ev_IfExp(self, n):
        self.ev(n.test)
        return self.ev(n.body) | self.ev(n.orelse)

    def _ev_JoinedStr(self, n):
        return self._union(n.values)

    def _ev_FormattedValue(self, n):
        return self.ev(n.value) | self.ev(n.format_spec)

    def _ev_Dict(self, n):
        return self._union([k for k in n.keys if k is not None] + list(n.values))

    def _ev_Starred(self, n):
        return self.ev(n.value)

    def _ev_Await(self, n):
        return self.ev(n.value)

    def _ev_Yield(self, n):
        t = self.ev(n.value)
        self._ret(t)
        return t

    _ev_YieldFrom = _ev_Yield

    def _ev_NamedExpr(self, n):
        t = self.ev(n.value)
        self.bind(n.target, t, True)
        return t

    def _ev_Lambda(self, n):
        saved = self.env
        self.env = self._merge(saved, self.seen_env)
        for p in self._all_params(n):
            self._add(p, self.param_taint.get(p, NO_TAINT))
        try:
            return self.ev(n.body)
        finally:
            self.env = saved

    def _comp(self, n, elts):
        for g in n.generators:
            self.bind(g.target, self.ev(g.iter), True)
            self._union(g.ifs)
        return self._union(elts)

    def _ev_ListComp(self, n):
        return self._comp(n, [n.elt])

    _ev_SetComp = _ev_GeneratorExp = _ev_ListComp

    def _ev_DictComp(self, n):
        return self._comp(n, [n.key, n.value])

    # -- calls ------------------------------------------------------------

    @staticmethod
    def _params_of(defn):
        a = defn.args
        return a.posonlyargs + a.args

    @staticmethod
    def _all_params(defn) -> list:
        a = defn.args
        out = [p.arg for p in a.posonlyargs + a.args + a.kwonlyargs]
        out += [x.arg for x in (a.vararg, a.kwarg) if x is not None]
        return out

    def _set_param(self, name: str, t: frozenset) -> None:
        if t:
            self.param_taint[name] = self.param_taint.get(name, NO_TAINT) | t
            self._add(name, t)

    def _bind_callable(self, defn, pos, kws, spread: frozenset) -> None:
        """Give a nested def / lambda the taint of the arguments it is called with."""
        a = defn.args
        star = any(s for s, _ in pos) or any(k is None for k, _ in kws)
        for i, p in enumerate(self._params_of(defn)):
            t = spread if star else (pos[i][1] if i < len(pos) else NO_TAINT)
            for k, kt in kws:
                if k == p.arg:
                    t = t | kt
            self._set_param(p.arg, t)
        for p in a.kwonlyargs:
            t = spread if star else NO_TAINT
            for k, kt in kws:
                if k == p.arg:
                    t = t | kt
            self._set_param(p.arg, t)
        if a.vararg:
            self._set_param(a.vararg.arg, spread)
        if a.kwarg:
            self._set_param(a.kwarg.arg, spread)

    def _prop_taint(self, arg, t) -> frozenset:
        """Taint an argument contributes to a call's result. A bare request object
        passed on is request taint: an unresolved callee can read its body."""
        inner = arg.value if isinstance(arg, ast.Starred) else arg
        if isinstance(inner, ast.Name) and inner.id in self.req_vars and inner.id in self.local_names:
            return t | {Label("request", f"{inner.id}:{inner.lineno}")}
        if (isinstance(inner, ast.Attribute) and isinstance(inner.value, ast.Name)
                and inner.value.id in self.self_names and f"self.{inner.attr}" in self.req_vars):
            return t | {Label("request", f"self.{inner.attr}:{inner.lineno}")}
        return t

    def _ev_Call(self, node):
        func = node.func
        recv = self.ev(func)
        pos = [(isinstance(a, ast.Starred), self.ev(a)) for a in node.args]
        kws = [(k.arg, self.ev(k.value)) for k in node.keywords]
        prop_pos = [(s, self._prop_taint(a, t)) for (s, t), a in zip(pos, node.args)]
        prop_kws = [(k, self._prop_taint(kw.value, t)) for (k, t), kw in zip(kws, node.keywords)]
        spread = set(recv)
        for _, t in prop_pos + prop_kws:
            spread |= t
        spread = frozenset(spread)

        # Callables passed as arguments get the other arguments' taint (callbacks, threads).
        for a in list(node.args) + [k.value for k in node.keywords]:
            ds = (self.local_defs.get(a.id, []) if isinstance(a, ast.Name)
                  else ([a] if isinstance(a, ast.Lambda) else []))
            for d in ds:
                self._bind_callable(d, [(True, spread)], [(None, spread)], spread)
        if isinstance(func, ast.Lambda):
            self._bind_callable(func, prop_pos, prop_kws, spread)
            return self.ev(func.body) | spread

        q = call_name(self.project, self.sym, node)

        if isinstance(func, ast.Attribute) and func.attr in _MUTATORS:
            argt = frozenset().union(*[t for _, t in prop_pos + prop_kws]) if (prop_pos or prop_kws) else NO_TAINT
            if argt:
                self.bind(func.value, argt, True)  # the receiver now holds the argument

        if isinstance(func, ast.Name) and func.id in self.local_defs:
            ds = self.local_defs[func.id]
            for d in ds:
                self._bind_callable(d, prop_pos, prop_kws, spread)
            ret = self.nested_ret.get(func.id, NO_TAINT)
            return (ret | recv) if any(isinstance(d, ast.Lambda) for d in ds) else ret

        callee = resolve_call(self.project, self.sym, node)
        if callee is None:
            rspec = T.match_render(q, node)
            if rspec is not None:
                self._check_render(node, rspec)
                return mark_sanitized(spread, "html")  # the template engine escapes (|safe is checked on the template)
            if T.is_type_sanitizer(q):
                return NO_TAINT
            kinds = _SANITIZER_KINDS.get(q)
            if kinds:
                out = spread
                for k in kinds:
                    out = mark_sanitized(out, k)
                return out
            if q in _NON_PROPAGATING:
                return NO_TAINT

        if callee is not None:
            # A project symbol shadowing a library name must not hide the library sink.
            self._check_sinks(node, q, pos, kws, recv, exact=True)
        ctor = callee is not None and callee.kind == "class"
        if ctor:
            init = find_method(self.project, callee, "__init__")
            targets = [init] if init is not None else []
        elif callee is not None:
            targets = [callee]
        else:
            targets = self._instance_methods(func)
        applied: list = []
        missing = False
        for t in targets:
            summary = self.summary_of(t)
            if summary is None:
                missing = True
            else:
                applied.append(self._apply_summary(summary, t, node, recv, prop_pos, prop_kws, ctor))
        if ctor:
            if missing or not targets:
                self._check_sinks(node, q, pos, kws, recv)
            return spread  # the new object may hold any argument
        if applied and not missing:
            return frozenset().union(*applied)

        self._check_sinks(node, q, pos, kws, recv)
        if callee is None and self.collecting:
            self._count_unresolved(node, q)

        if T.is_upstream_response_call(node, self._qualify, self.http_clients) or T.match_upstream(
                node, self._qualify, self.http_clients):
            return frozenset({Label("upstream", f"{q or _dotted(func) or 'call'}:{node.lineno}")})
        return spread | frozenset().union(*applied) if applied else spread

    # -- summaries --------------------------------------------------------

    def _instance_classes(self, expr) -> list:
        """Candidate project classes of the object `expr` evaluates to."""
        project, module = self.project, self.sym.module
        if isinstance(expr, ast.Call):
            c = _resolve_class(project, module, expr.func)
            return [c] if c is not None else []
        if isinstance(expr, ast.Name):
            if expr.id in self.local_names:
                return list(self.var_types.get(expr.id, []))
            return _module_instance(project, module, expr.id)
        if isinstance(expr, ast.Attribute):
            if isinstance(expr.value, ast.Name) and expr.value.id in self.self_names:
                if self.enclosing is None:
                    return []
                return list(_class_attr_types(project, self.enclosing).get(expr.attr, []))
            d = _dotted(expr)
            if d and d.split(".")[0] not in self.local_names:
                return _module_instance(project, module, d)
        return []

    def _instance_methods(self, func) -> list:
        """Methods a call on an instance receiver may dispatch to (`svc.find(x)`)."""
        if not isinstance(func, ast.Attribute):
            return []
        out: list = []
        for c in self._instance_classes(func.value):
            m = find_method(self.project, c, func.attr)
            if m is not None and m not in out:
                out.append(m)
        return out

    def _is_class_ref(self, expr) -> bool:
        d = _dotted(expr)
        if not d or d.split(".")[0] in self.local_names:
            return False
        return _resolve_class(self.project, self.sym.module, expr) is not None

    def _taint_into(self, expr, t: frozenset) -> None:
        """`expr` (an argument or receiver expression) now also holds `t`."""
        if not t:
            return
        if isinstance(expr, ast.Starred):
            expr = expr.value
        if isinstance(expr, (ast.Name, ast.Attribute, ast.Subscript)):
            self.bind(expr, t, True)

    def _apply_summary(self, summary, callee, node, recv, pos, kws, ctor) -> frozenset:
        """Apply a callee `Summary` at call `node`: report its parameter sinks with
        the caller's labels, replay its parameter mutations, return the taint of
        its result. `pos` / `kws` carry the (request-promoted) argument taint."""
        func = node.func
        lay = param_layout(callee)
        args = list(node.args)
        kw_exprs = [k.value for k in node.keywords]
        pos = list(pos)
        recv_expr = func.value if isinstance(func, ast.Attribute) else None
        base_self = isinstance(func, ast.Attribute) and (
            (isinstance(func.value, ast.Name) and func.value.id in self.self_names)
            or (isinstance(func.value, ast.Call) and isinstance(func.value.func, ast.Name)
                and func.value.func.id == "super"))
        recv_t = NO_TAINT if ctor else recv
        if (is_plain_method(callee) and not ctor and isinstance(func, ast.Attribute)
                and not base_self and self._is_class_ref(func.value)):
            # Class.method(obj, ...): the first argument is the receiver
            if args:
                recv_expr, recv_t = args[0], pos[0][1]
                args, pos = args[1:], pos[1:]
            else:
                recv_expr, recv_t = None, NO_TAINT
        first_star = next((i for i, (st, _) in enumerate(pos) if st), None)
        names = set(lay.pos) | set(lay.kwonly)

        def self_attr(attr: str) -> frozenset:
            if base_self:
                t = self.self_taint.get(attr, NO_TAINT) | self.self_stores.get(attr, NO_TAINT)
                for n in self.self_names:
                    t = t | self.env.get(n, NO_TAINT)
                return t
            return recv_t

        def select(key: str):
            """(taint, expressions) the caller supplies for summary key `key`."""
            ts: list = []
            es: list = []

            def take_pos(i):
                ts.append(pos[i][1])
                es.append(args[i])

            if key.startswith("p") and key[1:].isdigit():
                i = int(key[1:])
                if first_star is not None and i >= first_star:
                    for j in range(first_star, len(pos)):
                        take_pos(j)
                elif i < len(pos):
                    take_pos(i)
                name = lay.pos[i] if i < len(lay.pos) else None
                for (k, t), e in zip(kws, kw_exprs):
                    if k is None or k == name:
                        ts.append(t)
                        es.append(e)
            elif key == "va":
                for j in range(len(pos)):
                    if j >= len(lay.pos) or pos[j][0]:
                        take_pos(j)
            elif key == "kw:**":
                for (k, t), e in zip(kws, kw_exprs):
                    if k is None or k not in names:
                        ts.append(t)
                        es.append(e)
            elif key.startswith("kw:"):
                name = key[3:]
                for (k, t), e in zip(kws, kw_exprs):
                    if k is None or k == name:
                        ts.append(t)
                        es.append(e)
            return frozenset().union(*ts) if ts else NO_TAINT, es

        def taint_for(key: str) -> frozenset:
            return self_attr(key[5:]) if key.startswith("self:") else select(key)[0]

        if self.collecting:
            for ps in summary.param_sinks:
                h = ps.hit
                eff = effective_labels(taint_for(ps.param), "html" if h.spec.kind == "render" else h.spec.kind)
                if not eff:
                    continue
                key = (id(node), id(h.node), h.spec)
                prev = self.hit_map.get(key)
                ctx = {v: eff for v in h.ctx} if h.ctx is not None else None
                if prev is None:
                    self.hit_map[key] = SinkHit(h.spec, h.node, h.module, h.func, eff, h.constant, ctx, h.names)
                else:
                    prev.labels = prev.labels | eff
                    prev.constant = prev.constant and h.constant
                    if ctx is not None and prev.ctx is not None:
                        for v, t in ctx.items():
                            prev.ctx[v] = prev.ctx.get(v, NO_TAINT) | t

        for src, dsts in summary.param_to_param.items():
            t = taint_for(src)
            if t:
                for dk in dsts:
                    for e in select(dk)[1]:
                        self._taint_into(e, t)
        if not ctor:
            for src, attrs in summary.param_to_self.items():
                t = taint_for(src)
                if not t:
                    continue
                if base_self:
                    for a in attrs:
                        self.self_stores[a] = self.self_stores.get(a, NO_TAINT) | t
                elif recv_expr is not None:
                    self._taint_into(recv_expr, t)

        out: set = set(summary.returns_sources)
        for key in summary.param_to_return:
            t = taint_for(key)
            for kind in sorted(summary.param_return_sanitized.get(key, ())):
                t = mark_sanitized(t, kind)
            out |= t
        return frozenset(out)

    def _count_unresolved(self, node, q) -> None:
        func = node.func
        if T.match_sinks(q, node, self.module_imports):
            return
        if isinstance(func, ast.Name) and func.id in _PROPAGATING_NAMES:
            return
        if isinstance(func, ast.Attribute) and func.attr in _PROPAGATING_METHODS:
            return
        self.unresolved_nodes.add(id(node))

    # -- sinks ------------------------------------------------------------

    @staticmethod
    def _triggers(node, spec, pos, kws, recv=NO_TAINT) -> list:
        """(expr, taint) pairs for the arguments this sink row watches."""
        out: list = []
        seen: set = set()

        def take(expr, t):
            if id(expr) not in seen:
                seen.add(id(expr))
                out.append((expr, t))

        args = node.args
        kwn = node.keywords
        first_star = next((i for i, (s, _) in enumerate(pos) if s), None)
        for sel in spec.args:
            if sel == "recv":  # pathlib-style methods: the receiver is the path
                if isinstance(node.func, ast.Attribute):
                    take(node.func.value, recv)
            elif sel == "*":
                for (_, t), e in zip(pos, args):
                    take(e, t)
                for (_, t), kn in zip(kws, kwn):
                    take(kn.value, t)
            elif isinstance(sel, int):
                if first_star is not None and sel >= first_star:
                    for (_, t), e in list(zip(pos, args))[first_star:]:
                        take(e, t)
                elif sel < len(pos):
                    take(args[sel], pos[sel][1])
                for (k, t), kn in zip(kws, kwn):
                    if k is None:  # **opts may carry it
                        take(kn.value, t)
            else:
                for (k, t), kn in zip(kws, kwn):
                    if k == sel or k is None:
                        take(kn.value, t)
        return out

    def _statement(self, node, spec) -> tuple:
        """(expr, taint) pairs of a boto3 statement argument, and whether they are exactly the
        statement text. A `**kwargs` or a list that cannot be read may also hold bound
        parameters: the whole value is watched, and the hit stays REVIEW."""
        name, _, key = spec.args[0].partition("[].")
        out: list = []
        exact = True
        for k in node.keywords:
            if k.arg not in (name, None):
                continue
            exprs = [k.value]
            if k.arg is None:
                exact = False
            elif key:
                items = k.value.elts if isinstance(k.value, (ast.List, ast.Tuple)) else []
                if items and all(isinstance(i, ast.Dict) and all(isinstance(x, ast.Constant) for x in i.keys)
                                 for i in items):
                    exprs = [v for i in items for x, v in zip(i.keys, i.values) if x.value == key]
                else:
                    exact = False
            out += [(e, self.ev(e)) for e in exprs]
        return out, exact

    def _ctx_into(self, expr, add) -> None:
        """Per-variable taint of a render context expression."""
        if isinstance(expr, ast.Dict):
            for k, v in zip(expr.keys, expr.values):
                if isinstance(k, ast.Constant) and isinstance(k.value, str):
                    add(k.value, self.ev(v))
                else:  # `**other` or a computed key
                    add("*", self.ev(v))
        elif isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name) and expr.func.id == "dict":
            for a in expr.args:
                self._ctx_into(a, add)
            for kw in expr.keywords:
                add(kw.arg or "*", self.ev(kw.value))
        elif (isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name)
              and expr.func.id in ("locals", "vars") and not expr.args):
            add("*", frozenset().union(*self.env.values()) if self.env else NO_TAINT)
        elif isinstance(expr, ast.Name) and self._dict_literal(expr.id) is not None:
            self._ctx_into(self._dict_literal(expr.id), add)
        else:
            add("*", self.ev(expr))

    def _dict_literal(self, name: str):
        """The dict literal a local name is bound to exactly once and never mutated, else None."""
        fn = self.fn
        if fn is None:
            return None
        if name in self._all_params(fn):
            return None
        value = None
        stores = 0
        for n in ast.walk(fn):
            if isinstance(n, ast.Name) and n.id == name and isinstance(n.ctx, (ast.Store, ast.Del)):
                stores += 1
            elif isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in n.targets):
                value = n.value
            elif isinstance(n, ast.Subscript) and isinstance(n.ctx, (ast.Store, ast.Del)) \
                    and isinstance(n.value, ast.Name) and n.value.id == name:
                return None
            elif (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in _MUTATORS
                  and isinstance(n.func.value, ast.Name) and n.func.value.id == name):
                return None
            elif isinstance(n, (ast.Global, ast.Nonlocal)) and name in n.names:
                return None
        if stores != 1:
            return None
        ok = isinstance(value, ast.Dict) or (isinstance(value, ast.Call) and isinstance(value.func, ast.Name)
                                             and value.func.id == "dict")
        return value if ok else None

    def _check_render(self, node, spec) -> None:
        """Record per-variable taint at a render call (literal template name only)."""
        if not self.collecting:
            return
        names = T.render_template_names(node, spec)
        if not names:
            return  # non-literal template name: the call is not linked to a template
        ctx: dict = {}

        def add(var: str, t: frozenset) -> None:
            t = effective_labels(t, "html")
            if t:
                ctx[var] = ctx.get(var, NO_TAINT) | t

        if spec.kw_vars:
            for kw in node.keywords:
                if kw.arg is None:
                    self._ctx_into(kw.value, add)
                elif kw.arg != spec.name_kw:
                    add(kw.arg, self.ev(kw.value))
        expr = T.render_context_expr(node, spec)
        if expr is not None:
            self._ctx_into(expr, add)
        if not ctx:
            return
        labels = frozenset().union(*ctx.values())
        key = (id(node), T.RENDER_SINK)
        prev = self.hit_map.get(key)
        if prev is None:
            self.hit_map[key] = SinkHit(T.RENDER_SINK, node, self.sym.module, self.sym.qualname, labels, False,
                                        ctx, names)
        else:
            prev.labels = prev.labels | labels
            for v, t in ctx.items():
                prev.ctx[v] = prev.ctx.get(v, NO_TAINT) | t

    def _check_sinks(self, node, q, pos, kws, recv=NO_TAINT, exact=False) -> None:
        if not self.collecting:
            return
        matcher = T.match_sinks_exact if exact else T.match_sinks
        for spec in (matcher(q, node, self.module_imports) if exact
                     else matcher(q, node, self.module_imports, self.mongo_colls, self.asyncpg_recvs)):
            if spec.service:
                trig, exact_statement = self._statement(node, spec)
                if exact_statement and service_of(self.project, self.sym, node.func.value) == spec.service:
                    spec = dataclasses.replace(spec, review_only=False)
            else:
                trig = self._triggers(node, spec, pos, kws, recv)
            raw = frozenset().union(*[t for _, t in trig]) if trig else NO_TAINT
            eff = effective_labels(raw, spec.kind)
            if raw and not eff:
                continue  # sanitized for this kind
            if spec.kind == "sql_order" and not eff:
                continue  # order-by fires only for a tainted string argument
            const = all(_is_const(e, self.project, self.sym.module, self.local_consts, self.nonconst_names)
                        for e, _ in trig)
            key = (id(node), spec)
            prev = self.hit_map.get(key)
            if prev is None:
                self.hit_map[key] = SinkHit(spec, node, self.sym.module, self.sym.qualname, eff, const)
            else:
                prev.labels = prev.labels | eff
                prev.constant = prev.constant and const

    # -- statements -------------------------------------------------------

    def _ret(self, t: frozenset) -> None:
        if self.ret_stack:
            self.ret_stack[-1] |= t
        else:
            self.returns = self.returns | t

    def run_body(self, body: list) -> None:
        for st in body:
            self.stmt(st)
            self._observe()

    def _observe(self) -> None:
        for k, v in self.env.items():
            if v:
                cur = self.seen_env.get(k)
                if cur is None or not v <= cur:
                    self.seen_env[k] = (cur or NO_TAINT) | v
        for acc in self.try_accs:
            for k, v in self.env.items():
                acc[k] = acc.get(k, NO_TAINT) | v

    def stmt(self, st) -> None:
        m = getattr(self, "_st_" + type(st).__name__, None)
        if m is not None:
            m(st)
            return
        # Unknown statement kind: visit every expression and body so no call is skipped.
        for child in ast.iter_child_nodes(st):
            if isinstance(child, ast.expr):
                self.ev(child)
            elif isinstance(child, ast.stmt):
                self.stmt(child)

    def _alias_req(self, target, value) -> None:
        if isinstance(value, ast.Name) and value.id in self.req_vars and isinstance(target, ast.Name):
            self.req_vars.add(target.id)
        elif (isinstance(value, ast.Attribute) and isinstance(value.value, ast.Name)
              and value.value.id in self.self_names and f"self.{value.attr}" in self.req_vars
              and isinstance(target, ast.Name)):
            self.req_vars.add(target.id)

    def _st_Assign(self, st):
        t = self.ev(st.value)
        for tg in st.targets:
            self.bind(tg, t)
            self._alias_req(tg, st.value)

    def _st_AugAssign(self, st):
        v = self.ev(st.value)
        if isinstance(st.target, ast.Name):
            self._note_mut(st.target.id, v)  # `l += [v]` extends the caller's list in place
        self.bind(st.target, v | self.ev(st.target))

    def _st_AnnAssign(self, st):
        if st.value is not None:
            self.bind(st.target, self.ev(st.value))
            self._alias_req(st.target, st.value)

    def _st_Expr(self, st):
        self.ev(st.value)

    def _st_Return(self, st):
        t = self.ev(st.value)
        self._ret(t)
        if self.collecting and st.value is not None and not self.ret_stack:
            expr = st.value.elts[0] if isinstance(st.value, ast.Tuple) and st.value.elts else st.value
            if self._html_return(expr):
                eff = effective_labels(self.ev(expr), "html")
                if eff:
                    self.ret_strs.append((expr, eff))

    _NON_HTML_CALLS = frozenset({"jsonify", "redirect", "send_file", "send_from_directory", "make_response",
                                 "Response", "HttpResponse", "render_template", "render_template_string",
                                 "abort", "stream_with_context"})

    def _html_return(self, expr) -> bool:
        """Could the returned value be rendered as HTML by a Flask view? Dicts, lists, numbers,
        jsonify, redirects, files, explicit responses and template results are not."""
        if isinstance(expr, (ast.Dict, ast.List, ast.Set, ast.ListComp, ast.DictComp, ast.SetComp, ast.Constant)):
            return False
        if isinstance(expr, ast.Call):
            last = (_dotted(expr.func) or "").rsplit(".", 1)[-1]
            if not last and isinstance(expr.func, ast.Attribute):
                last = expr.func.attr
            if last in self._NON_HTML_CALLS:
                return False
        return True

    def _st_Raise(self, st):
        self.ev(st.exc)
        self.ev(st.cause)

    def _st_Assert(self, st):
        self.ev(st.test)
        self.ev(st.msg)

    def _branches(self, runs) -> None:
        """Run each callable from the current env; the result is the union of their exits."""
        pre = self.env
        outs = []
        for run in runs:
            self.env = dict(pre)
            run()
            outs.append(self.env)
        merged: dict = {}
        for o in outs:
            merged = self._merge(merged, o)
        self.env = merged

    # -- guard-style sanitizers (narrow, see _guards) ----------------------------

    def _q(self, func) -> str:
        d = _dotted(func)
        return self.project.qualify(self.sym.module, d) if d else ""

    def _is_resolver(self, v) -> bool:
        if not isinstance(v, ast.Call):
            return False
        if self._q(v.func) in ("os.path.realpath", "os.path.abspath"):
            return True
        return isinstance(v.func, ast.Attribute) and v.func.attr == "resolve"

    def _resolver_only_names(self, root) -> frozenset:
        """Names whose every binding in the function is a realpath/abspath/resolve() assignment
        (flow-insensitive on purpose: any other binding of the name disqualifies it)."""
        ok_ids: set = set()
        names: set = set()
        for n in ast.walk(root):
            if isinstance(n, ast.Assign) and self._is_resolver(n.value):
                for tg in n.targets:
                    if isinstance(tg, ast.Name):
                        ok_ids.add(id(tg))
                        names.add(tg.id)
        bad: set = set()
        for n in ast.walk(root):
            if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)) and id(n) not in ok_ids:
                bad.add(n.id)
            elif isinstance(n, ast.arg):
                bad.add(n.arg)
            elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                bad.add(n.name)
            elif isinstance(n, (ast.Import, ast.ImportFrom)):
                bad.update((a.asname or a.name).split(".")[0] for a in n.names)
            elif isinstance(n, ast.ExceptHandler) and n.name:
                bad.add(n.name)
        return frozenset(names - bad)

    def _guard_call(self, e) -> set:
        """{(name, kind)} sanitized when expression `e` is true."""
        out: set = set()
        if isinstance(e, ast.Call):
            q = self._q(e.func)
            if q in T.SANITIZERS["redirect"]:
                arg = e.args[0] if e.args else next((k.value for k in e.keywords if k.arg == "url"), None)
                if isinstance(arg, ast.Name):
                    out.add((arg.id, "redirect"))
            elif (isinstance(e.func, ast.Attribute) and e.func.attr in ("startswith", "is_relative_to")
                  and isinstance(e.func.value, ast.Name) and len(e.args) == 1
                  and not self.ev(e.args[0])):  # the base must be untainted
                out |= self._path_guard(e.func.value.id)
        elif (isinstance(e, ast.Compare) and len(e.ops) == 1 and isinstance(e.ops[0], ast.Eq)
              and isinstance(e.left, ast.Call) and self._q(e.left.func) == "os.path.commonpath"
              and e.left.args and isinstance(e.left.args[0], (ast.List, ast.Tuple))
              and len(e.left.args[0].elts) == 2 and ast.dump(e.left.args[0].elts[0]) == ast.dump(e.comparators[0])
              and not self.ev(e.comparators[0])):
            v = e.left.args[0].elts[1]
            if isinstance(v, ast.Name):
                out |= self._path_guard(v.id)
        return out

    def _path_guard(self, v: str) -> set:
        return {(v, "path")} if v in self.resolver_names else set()

    def _guards(self, e) -> tuple:
        """(sanitized when `e` is true, sanitized when `e` is false)."""
        if isinstance(e, ast.UnaryOp) and isinstance(e.op, ast.Not):
            pos, neg = self._guards(e.operand)
            return neg, pos
        if isinstance(e, ast.BoolOp):
            parts = [self._guards(v) for v in e.values]
            if isinstance(e.op, ast.And):
                return set().union(*[p for p, _ in parts]), set()
            return set(), set().union(*[n for _, n in parts])
        return self._guard_call(e), set()

    @staticmethod
    def _exits(body: list) -> bool:
        if not body:
            return False
        last = body[-1]
        if isinstance(last, (ast.Return, ast.Raise, ast.Continue, ast.Break)):
            return True
        return (isinstance(last, ast.Expr) and isinstance(last.value, ast.Call)
                and _dotted(last.value.func).rsplit(".", 1)[-1] in ("abort", "exit"))

    def _sanitize(self, pairs: set) -> None:
        for name, kind in pairs:
            if name in self.env and self.env[name]:
                self.env[name] = mark_sanitized(self.env[name], kind)

    def _st_If(self, st):
        self.ev(st.test)
        pos, neg = self._guards(st.test)

        def run(body, san):
            def f():
                self._sanitize(san)
                self.run_body(body)
            return f

        if neg and not st.orelse and self._exits(st.body):
            pre = self.env
            self.env = dict(pre)
            run(st.body, pos)()
            self.env = pre  # the exiting path does not fall through
            self._sanitize(neg)
            return
        self._branches([run(st.body, pos), run(st.orelse, neg)])

    def _loop(self, st, header) -> None:
        cur = dict(self.env)
        for _ in range(20):  # taint sets only grow: the merge reaches a fixpoint
            self.env = dict(cur)
            header()
            self.run_body(st.body)
            new = self._merge(cur, self.env)
            if new == cur:
                break
            cur = new
        self.env = cur  # includes the zero-iteration path
        self.run_body(st.orelse)

    def _st_While(self, st):
        self._loop(st, lambda: self.ev(st.test))

    def _st_For(self, st):
        self._loop(st, lambda: self.bind(st.target, self.ev(st.iter)))

    _st_AsyncFor = _st_For

    def _st_With(self, st):
        for it in st.items:
            t = self.ev(it.context_expr)
            if it.optional_vars is not None:
                self.bind(it.optional_vars, t)
        self.run_body(st.body)

    _st_AsyncWith = _st_With

    def _st_Try(self, st):
        acc = dict(self.env)  # handlers see the state after every statement of the body
        self.try_accs.append(acc)
        try:
            self.run_body(st.body)
        finally:
            self.try_accs.pop()
        after_body = self.env
        outs = []
        for h in st.handlers:
            self.env = dict(acc)
            self.ev(h.type)
            self.run_body(h.body)
            outs.append(self.env)
        self.env = dict(after_body)
        self.run_body(st.orelse)
        outs.append(self.env)
        merged: dict = {}
        for o in outs:
            merged = self._merge(merged, o)
        self.env = merged
        self.run_body(st.finalbody)

    _st_TryStar = _st_Try

    def _scoped(self, run) -> None:
        """Run a nested scope on the shared env, merging weakly so its locals
        never erase an outer name's taint."""
        saved = dict(self.env)
        run()
        self.env = self._merge(saved, self.env)

    def _st_FunctionDef(self, st):
        for d in st.decorator_list:
            self.ev(d)
        for d in st.args.defaults + [x for x in st.args.kw_defaults if x is not None]:
            self.ev(d)

        def body():
            self.env = self._merge(self.env, self.seen_env)  # closure may run at any later point
            for p in self._all_params(st):
                self.env[p] = self.param_taint.get(p, NO_TAINT)
            self.ret_stack.append(NO_TAINT)
            try:
                self.run_body(st.body)
            finally:
                r = self.ret_stack.pop()
            if r:
                self.nested_ret[st.name] = self.nested_ret.get(st.name, NO_TAINT) | r

        self._scoped(body)

    _st_AsyncFunctionDef = _st_FunctionDef

    def _st_ClassDef(self, st):
        for d in st.decorator_list:
            self.ev(d)
        self._scoped(lambda: self.run_body(st.body))

    def _st_Match(self, st):
        t = self.ev(st.subject)

        def case_run(case):
            def run():
                for n in ast.walk(case.pattern):
                    if isinstance(n, (ast.MatchAs, ast.MatchStar)) and n.name:
                        self.env[n.name] = t
                    elif isinstance(n, ast.MatchMapping) and n.rest:
                        self.env[n.rest] = t
                self.ev(case.guard)
                self.run_body(case.body)
            return run

        self._branches([case_run(c) for c in st.cases] + [lambda: None])

    def _st_Pass(self, st):
        pass

    _st_Import = _st_ImportFrom = _st_Global = _st_Nonlocal = _st_Break = _st_Continue = _st_Delete = _st_Pass

    # -- driver -----------------------------------------------------------

    def run_once(self) -> None:
        node = self.sym.node
        if self.fn is not None:
            for d in self.fn.args.defaults + [x for x in self.fn.args.kw_defaults if x is not None]:
                self.ev(d)
            self.run_body(self.fn.body)
        elif isinstance(node, ast.ClassDef):
            self.run_body(node.body)

    def solve(self) -> FunctionResult:
        for _ in range(60):
            before = self._snapshot()
            self.env = dict(self.seed_env)
            self.run_once()
            if self._snapshot() == before:
                break
        self.collecting = True
        self.env = dict(self.seed_env)
        self.run_once()
        return FunctionResult(list(self.hit_map.values()), self.returns, dict(self.self_stores),
                              len(self.unresolved_nodes), dict(self.mut_taint), self.ret_strs)


def analyze_function(project: PyProject, sym: Symbol, seeds: dict,
                     summary_of: Callable[[Symbol], "Optional[object]"],
                     self_taint: Optional[dict] = None,
                     request_params: frozenset = frozenset(), probe: Optional[dict] = None) -> FunctionResult:
    solver = _Solver(project, sym, seeds, summary_of, self_taint, request_params)
    solver.probe = probe
    return solver.solve()


def calls_with_targets(project: PyProject, sym: Symbol) -> list:
    """(call, project functions/methods it may reach) for the calls inside `sym`, resolved the
    way the solver resolves them (constructors go to `__init__`, instance receivers to their
    class methods). Source order."""
    solver = _Solver(project, sym, {}, lambda s: None, None, frozenset())
    calls = [n for n in ast.walk(sym.node) if isinstance(n, ast.Call)]
    calls.sort(key=lambda n: (n.lineno, n.col_offset))
    out: list = []
    for c in calls:
        callee = resolve_call(project, sym, c)
        if callee is not None and callee.kind == "class":
            init = find_method(project, callee, "__init__")
            cand = [init] if init is not None else []
        elif callee is not None:
            cand = [callee]
        else:
            cand = solver._instance_methods(c.func)
        out.append((c, cand))
    return out


def call_targets(project: PyProject, sym: Symbol) -> list:
    """The project functions/methods `calls_with_targets` finds, in order, no duplicates."""
    out: list = []
    for _c, cand in calls_with_targets(project, sym):
        for t in cand:
            if t not in out:
                out.append(t)
    return out
