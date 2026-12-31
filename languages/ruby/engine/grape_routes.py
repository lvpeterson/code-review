"""Grape API classes on the IR: routes, mounts, filters, helpers and params.

Conventions the Grape auth resolver relies on:
  * `GrapeRoute.path` carries the Rails mount path, `prefix`, a path version,
    `namespace`/`resource`/`route_param` segments and any `mount ... => "/x"`
    path, in that order. A segment that cannot be evaluated is exactly
    "{unresolved}" (plus a project gap).
  * `filters` are the `before` / `before_validation` / `after_validation` blocks in scope when the
    route was declared, outermost first, inherited through `mount` and through
    project superclasses. `after` filters are not auth and are ignored. A
    filter without a literal block (`before(&:check!)`) becomes a Block whose
    body is one `Expr(kind="other", value="unresolved-filter")`, so a resolver
    sees an unknown construct rather than an empty (no-op) block.
  * `helpers` are the helper methods in scope in the same order (helpers
    blocks, `helpers Module`), inherited like filters.
  * Anything declared inside a non-literal conditional, a loop or an unknown
    block is kept and recorded as a project gap.
  * Grape authentication DSL (`http_basic`, `http_digest`, `auth`) is not
    modelled: it is recorded as a gap.
"""
from __future__ import annotations

import re
from types import SimpleNamespace
from dataclasses import dataclass, field, replace

from languages.ruby.engine.deny import expr_tree
from languages.ruby.engine.ir import Block, Expr, MethodIR, Stmt
from languages.ruby.engine.project import RubyProject

UNRESOLVED = "{unresolved}"
VERBS = ("get", "post", "put", "patch", "delete", "head", "options")
_API_BASES = ("Grape::API", "Grape::API::Instance")
_NAMESPACES = ("namespace", "resource", "resources", "group", "segment")
_FILTERS = ("before", "before_validation", "after_validation")
_AFTER_FILTERS = ("after",)
_AUTH_DSL = ("http_basic", "http_digest", "auth")
_WRAPPED_DSL = VERBS + _NAMESPACES + _FILTERS + ("route", "route_param", "prefix", "version", "mount", "helpers")
_CONST_KEY = re.compile(r"^<const:(.*?)>(#\d+)?$")


@dataclass
class GrapeRoute:
    verb: str
    path: str
    api: str
    file: str
    line: int
    end_line: int
    block: Block
    params: list = field(default_factory=list)
    filters: list = field(default_factory=list)
    helpers: list = field(default_factory=list)
    version: dict = field(default_factory=dict)
    foreign: bool = False         # written inside `X.class_eval` or the like: not a route of `api`
    afters: list = field(default_factory=list)


@dataclass(frozen=True)
class _Ctx:
    root: str = ""
    prefix: str = ""
    versions: tuple = ()          # ((value, using), ...); () means unversioned
    segs: tuple = ()
    filters: tuple = ()
    afters: tuple = ()
    helpers: tuple = ()
    route_params: tuple = ()
    param_sets: dict = field(default_factory=dict)
    dyn: str | None = None
    foreign: bool = False         # inside `X.class_eval` or the like: routes, filters and mounts here are X's


def _lit(e: Expr | None) -> str | None:
    return str(e.value) if e is not None and e.kind in ("str", "sym") else None


def _clean(seg: str) -> str:
    return seg.strip("/")


_PLAIN_TYPES = frozenset(("String Symbol Hash Array File JSON Array[String] Array[Symbol] Array[Hash] Set[String] "
                          "Array[JSON] Rack::Multipart::UploadedFile").split())
_CLEAN_TYPES = frozenset("Integer Float BigDecimal Date Time Grape::API::Boolean Boolean".split())
_CLEAN_LIST = re.compile(r"(Array|Set)\[(Integer|Float|BigDecimal|Date|Time)\]")


def clean_type(kind: str | None) -> bool:
    """Grape converts the value to a type that carries no text, or has refused all but a written list of values."""
    return kind == "Listed" or kind in _CLEAN_TYPES or bool(kind and _CLEAN_LIST.fullmatch(kind))


def _listed(project, v: Expr) -> bool:
    """`values:` can be read and is a fixed list: written, of a constant, or a range of numbers or letters."""
    from languages.ruby.engine.guards import _fixed
    if v.kind == "hash":        # `{ except: .. }` is a deny-list
        if "value" not in v.kwargs or set(v.kwargs) - {"value", "message"}:
            return False
        v = v.kwargs["value"]
    if v.kind == "range":       # a range of strings without an end lists nothing
        return all(a.kind == "int" for a in v.args) if not any(a.kind == "str" for a in v.args) else \
            len(v.args) == 2 and all(a.kind == "str" and len(str(a.value)) == 1 for a in v.args)
    return _fixed(SimpleNamespace(project=project), v)


def _validated(project, x: Expr, kind: str | None) -> str | None:
    """The type of a declared param, or what its validators leave it: "Listed", "Pattern" (an anchored pattern over a
    harmless class) or "Unread" (a validator or type of which it is not known what gets through)."""
    values, pattern = x.kwargs.get("values"), x.kwargs.get("regexp")
    if clean_type(kind):
        return kind
    if "coerce_with" in x.kwargs or kind is not None and kind not in _PLAIN_TYPES:
        return "Unread"
    if values is not None:
        return "Listed" if _listed(project, values) else "Unread"
    if pattern is not None:
        from languages.ruby.engine.guards import _pattern
        if pattern.kind == "hash" and "value" in pattern.kwargs:
            pattern = pattern.kwargs["value"]
        return "Pattern" if _pattern(SimpleNamespace(project=project), pattern) else "Unread"
    return kind


def _type_text(e: Expr | None) -> str | None:
    if e is None:
        return None
    if e.kind == "const":
        return str(e.value).lstrip(":")
    if e.kind in ("sym", "str"):
        return str(e.value)
    if e.kind == "array":
        return "[" + ", ".join(_type_text(a) or "?" for a in e.args) + "]"
    if e.kind == "call" and e.name == "[]" and e.receiver is not None:
        return f"{_type_text(e.receiver) or '?'}[{', '.join(_type_text(a) or '?' for a in e.args)}]"
    return None


def _unresolved_block(line: int) -> Block:
    return Block([], [Stmt("expr", line, expr=Expr("other", line, value="unresolved-filter"))], line, line)


def _is_call(s: Stmt) -> bool:
    e = s.expr
    return s.kind == "expr" and e is not None and e.kind == "call" and e.receiver is None


_EVALS = ("class_eval", "instance_eval", "class_exec", "instance_exec", "module_eval", "module_exec")


def _foreign_eval(e: Expr) -> bool:
    """`X.class_eval` / `instance_eval` / `*_exec` on an explicit receiver: its block's `self` is X, not the class the
    call is written in, so a `mount` in it mounts into X."""
    name = e.name
    if name in ("send", "__send__", "public_send") and e.args and e.args[0].kind in ("sym", "str"):
        name = str(e.args[0].value).lstrip(":")
    return e.kind == "call" and e.receiver is not None and e.receiver.kind != "self" and name in _EVALS


def _deep_stmts(stmts: list[Stmt]):
    """Every statement of a class body, nested ones and blocks included, except blocks that belong to another class."""
    for s in stmts:
        yield s
        yield from _deep_stmts(s.then)
        yield from _deep_stmts(s.orelse)
        yield from _deep_stmts(s.ensure)
        for r in s.rescues:
            yield from _deep_stmts(r.body)
        if s.expr is not None and s.expr.block is not None and not _foreign_eval(s.expr):
            yield from _deep_stmts(s.expr.block.body)


def _mount_pairs(e: Expr) -> list[tuple[str | None, Expr | None]]:
    """(target constant or None, path expression or None) for a `mount` call."""
    pairs: list[tuple[str | None, Expr | None]] = []
    for k, v in e.kwargs.items():
        m = _CONST_KEY.match(k)
        if m:
            pairs.append((m.group(1), v))
        elif k.startswith("<expr:"):
            pairs.append((None, v))
    for a in e.args:
        if a.kind == "const":
            pairs.append((str(a.value).lstrip(":"), None))
        else:
            pairs.append((None, None))
    return pairs


class _Walker:
    def __init__(self, project: RubyProject, routes: list[GrapeRoute]):
        self.p = project
        self.routes = routes
        self.visited: set[str] = set()
        self.file = ""
        self.nesting: list[str] = []
        self.pending: list[tuple[str, str | None, bool]] = []
        self.api = ""

    def gap(self, line: int, reason: str, file: str | None = None) -> None:
        self.p.gap(file or self.file, line, reason)

    def _dyn(self, ctx: _Ctx, line: int, what: str) -> None:
        if ctx.dyn:
            self.gap(line, f"grape: {what} {ctx.dyn}; may not apply")

    # ---- project structure ----
    def is_api(self, name: str) -> bool:
        info = self.p.classes.get(name)
        return info is not None and info.kind == "class" and any(a in _API_BASES for a in self.p.ancestors(name))

    def _located(self, name: str):
        """(owner, stmt, file, nesting) for every class-level statement of an
        API and its project ancestors, root first."""
        where: dict[int, tuple[str, list[str]]] = {}
        for a in self.p.ancestors(name):
            info = self.p.classes.get(a)
            if info is None:
                continue
            for d in info.defs:
                for s in d.body + d.concern_included:
                    where[id(s)] = (d.file, d.nesting + [d.name])
        out = []
        for owner, s in self.p.class_body(name):
            f, n = where.get(id(s), ("", []))
            if not f:
                info = self.p.classes.get(owner)
                f = info.defs[0].file if info and info.defs else ""
            out.append((owner, s, f, n))
        return out

    def mount_targets(self, name: str) -> set[str]:
        found: set[str] = set()
        for _o, s, _f, nest in self._located(name):
            for x in _deep_stmts([s]):
                e = x.expr
                if x.kind == "expr" and e is not None and e.kind == "call" and e.receiver is None and e.name == "mount":
                    for target, _ in _mount_pairs(e):
                        if target is not None:
                            full = self.p.resolve_const(target, nest)
                            if full is not None:
                                found.add(full)
        return found

    # ---- walking an API ----
    def walk_api(self, name: str, ctx: _Ctx, stack: tuple[str, ...]) -> None:
        saved = (self.file, self.nesting, self.pending, self.api)
        self.api = name
        self.pending = []
        self.visited.add(name)
        info = self.p.classes[name]
        partial = info.partial or any(
            (self.p.classes[a].partial for a in self.p.ancestors(name) if a in self.p.classes))
        if partial and info.defs:
            self.gap(info.defs[0].line, f"grape: api {name} partially parsed", info.defs[0].file)
        for _owner, s, f, nest in self._located(name):
            self.file, self.nesting = f, nest
            ctx = self.stmt(s, ctx, stack + (name,))
        self.file, self.nesting, self.pending, self.api = saved

    def body(self, stmts: list[Stmt], ctx: _Ctx, stack: tuple[str, ...]) -> _Ctx:
        for s in stmts:
            ctx = self.stmt(s, ctx, stack)
        return ctx

    def stmt(self, s: Stmt, ctx: _Ctx, stack: tuple[str, ...]) -> _Ctx:
        e = s.expr
        if _is_call(s):
            return self.call(e, ctx, stack)
        if s.kind in ("if", "case", "loop"):
            sub = replace(ctx, dyn=ctx.dyn or f"inside a non-literal {s.kind}")
            for b in (s.then, s.orelse):
                self.body(b, sub, stack)
        elif s.kind == "begin":
            for b in [s.then, s.orelse, s.ensure] + [r.body for r in s.rescues]:
                self.body(b, ctx, stack)
        elif s.kind == "expr" and e is not None and e.kind == "call" and e.block is not None:
            sub = replace(ctx, dyn=ctx.dyn or f"inside a {e.name} block", foreign=ctx.foreign or _foreign_eval(e))
            self.body(e.block.body, sub, stack)
        else:
            # A DSL call wrapped in an assignment / return / other expression is not evaluated.
            for root in (s.expr, s.cond, s.target):
                for x in expr_tree(root):
                    if x.kind == "call" and x.receiver is None and x.name in _WRAPPED_DSL:
                        self.gap(x.line, f"grape: {x.name} inside a {s.kind} expression not evaluated")
        return ctx

    def call(self, e: Expr, ctx: _Ctx, stack: tuple[str, ...]) -> _Ctx:
        n = e.name
        if n in VERBS:
            self.route(e, [n.upper()], ctx)
        elif n == "route":
            self.generic_route(e, ctx)
        elif n in _NAMESPACES:
            self.namespace(e, ctx, stack)
        elif n == "route_param":
            self.route_param(e, ctx, stack)
        elif n == "prefix":
            return self.prefix(e, ctx)
        elif n == "version":
            return self.version(e, ctx, stack)
        elif n in _FILTERS:
            return self.filter(e, ctx)
        elif n in _AFTER_FILTERS:     # runs after the endpoint: no part in auth, only in taint
            return replace(ctx, afters=ctx.afters + ((e.block,) if e.block is not None else ()))
        elif n == "helpers":
            return self.helpers(e, ctx)
        elif n == "params":
            self.params_stmt(e, ctx)
        elif n == "mount":
            self.mount(e, ctx, stack)
        elif n == "desc" and e.block is not None:
            self.body(e.block.body, ctx, stack)
        elif n in _AUTH_DSL:
            self.gap(e.line, f"grape: {n} authentication not modelled")
        elif e.block is not None and n not in ("desc", "rescue_from", "content_type", "format", "default_format",
                                               "formatter", "parser", "error_formatter", "http_basic"):
            sub = replace(ctx, dyn=ctx.dyn or f"inside a {n} block")
            self.body(e.block.body, sub, stack)
        return ctx

    # ---- path structure ----
    def _seg(self, e: Expr | None, line: int, what: str) -> str:
        t = _lit(e)
        if t is None:
            self.gap(line, f"grape: {what} not a literal")
            return UNRESOLVED
        return _clean(t)

    def _foreign_gap(self, ctx: _Ctx, line: int, what: str) -> None:
        if ctx.foreign:
            self.gap(line, f"grape: {what} inside another API's eval block")

    def namespace(self, e: Expr, ctx: _Ctx, stack: tuple[str, ...]) -> None:
        if e.block is None:
            return
        self._foreign_gap(ctx, e.line, e.name)
        segs = ctx.segs
        if e.args:
            segs = segs + (self._seg(e.args[0], e.line, f"{e.name} path"),)
        self.body(e.block.body, replace(ctx, segs=segs), stack)

    def route_param(self, e: Expr, ctx: _Ctx, stack: tuple[str, ...]) -> None:
        if e.block is None:
            return
        self._foreign_gap(ctx, e.line, "route_param")
        n = _lit(e.args[0]) if e.args else None
        if n is None:
            self.gap(e.line, "grape: route_param name not a literal")
            seg = UNRESOLVED
            params = ctx.route_params
        else:
            seg = ":" + n
            params = ctx.route_params + ((n, _type_text(e.kwargs.get("type")), True),)
        self.body(e.block.body, replace(ctx, segs=ctx.segs + (seg,), route_params=params), stack)

    def prefix(self, e: Expr, ctx: _Ctx) -> _Ctx:
        if not e.args:
            return ctx
        a = e.args[0]
        if a.kind == "nil":
            return replace(ctx, prefix="")
        self._dyn(ctx, e.line, "prefix")
        return replace(ctx, prefix=self._seg(a, e.line, "prefix"))

    def version(self, e: Expr, ctx: _Ctx, stack: tuple[str, ...]) -> _Ctx:
        values: list[str] = []
        for a in e.args:
            t = _lit(a)
            if t is None:
                self.gap(e.line, "grape: version not a literal")
                values.append(UNRESOLVED)
            else:
                values.append(t)
        if not values:
            return ctx
        using_e = e.kwargs.get("using")
        if using_e is None:
            using = "path"
        else:
            using = _lit(using_e)
            if using is None:
                self.gap(e.line, "grape: version using not a literal")
                using = UNRESOLVED
        self._dyn(ctx, e.line, "version")
        new = replace(ctx, versions=tuple((v, using) for v in values))
        if e.block is not None:
            self.body(e.block.body, new, stack)
            return ctx
        return new

    # ---- filters, helpers ----
    def filter(self, e: Expr, ctx: _Ctx) -> _Ctx:
        blk = e.block
        if blk is None:
            blk = _unresolved_block(e.line)
            self.gap(e.line, f"grape: {e.name} filter has no literal block")
        self._dyn(ctx, e.line, f"{e.name} filter")
        self._foreign_gap(ctx, e.line, f"{e.name} filter")
        return replace(ctx, filters=ctx.filters + (blk,))

    def helpers(self, e: Expr, ctx: _Ctx) -> _Ctx:
        self._dyn(ctx, e.line, "helpers")
        added: list[MethodIR] = []
        sets = dict(ctx.param_sets)
        for a in e.args:
            if a.kind == "const":
                self.module_helpers(str(a.value), e.line, added, sets)
            else:
                self.gap(e.line, "grape: helpers argument is not a constant")
        if e.block is not None:
            self.helpers_block(e.block.body, added, sets)
        elif not e.args:
            self.gap(e.line, "grape: helpers call without a module or block")
        return replace(ctx, helpers=ctx.helpers + tuple(added), param_sets=sets)

    def helpers_block(self, stmts: list[Stmt], added: list[MethodIR], sets: dict) -> None:
        for s in stmts:
            x = s.expr
            if x is None:
                continue
            if x.kind == "lambda" and x.value == "def" and x.block is not None:
                added.append(MethodIR(owner=self.api, name=x.name, singleton=False, params=list(x.block.params),
                                      body=x.block.body, file=self.file, line=x.line,
                                      end_line=x.block.end_line, visibility="public", partial=False,
                                      defaults=dict(x.block.defaults)))
            elif x.kind == "call" and x.receiver is None and x.name == "include":
                for a in x.args:
                    if a.kind == "const":
                        self.module_helpers(str(a.value), x.line, added, sets)
                    else:
                        self.gap(x.line, "grape: helpers include is not a constant")
            elif x.kind == "call" and x.receiver is None and x.name == "params" and x.block is not None and x.args:
                self.named_params(x, sets)

    def named_params(self, x: Expr, sets: dict) -> None:
        n = _lit(x.args[0])
        if n is None:
            self.gap(x.line, "grape: named params set not a literal")
        else:
            sets[n] = self.collect_params(x.block, "", None, sets)

    def module_helpers(self, raw: str, line: int, added: list[MethodIR], sets: dict) -> None:
        full = self.p.resolve_const(raw, self.nesting)
        if full is None:
            self.gap(line, f"grape: helpers {raw.lstrip(':')} not found")
            return
        seen = {m.name for m in added}
        for anc in reversed(self.p.ancestors(full)):
            info = self.p.classes.get(anc)
            if info is None:
                continue
            if info.partial:
                self.gap(line, f"grape: helpers {anc} partially parsed")
            for d in info.defs:
                for s in d.body:
                    x = s.expr
                    if (x is not None and x.kind == "call" and x.receiver is None and x.name == "params"
                            and x.block is not None and x.args):
                        self.named_params(x, sets)
        for anc in self.p.ancestors(full):
            info = self.p.classes.get(anc)
            if info is None:
                continue
            for m in info.methods.values():
                if m.name not in seen:
                    seen.add(m.name)
                    added.append(m)

    # ---- params ----
    def params_stmt(self, e: Expr, ctx: _Ctx) -> None:
        if e.block is None:
            if e.args:
                return  # `params :name` outside helpers without a block: nothing declared
            self.gap(e.line, "grape: params call without a literal block")
            return
        if e.args:
            sets = ctx.param_sets
            self.named_params(e, sets)  # named set declared outside `helpers`
            return
        self.pending.extend(self.collect_params(e.block, "", None, ctx.param_sets))

    def collect_params(self, blk: Block, prefix: str, default_type: str | None, sets: dict) -> list:
        out: list[tuple[str, str | None, bool]] = []
        for s in blk.body:
            if s.kind in ("if", "case", "loop"):
                self.gap(s.line, f"grape: params declared inside a non-literal {s.kind}")
                continue
            if not _is_call(s):
                continue
            x = s.expr
            n = x.name
            if n in ("requires", "optional", "group"):
                required = n != "optional"
                t = _type_text(x.kwargs.get("type")) or default_type
                for a in x.args:
                    nm = _lit(a)
                    if nm is None:
                        self.gap(x.line, f"grape: {n} param name not a literal")
                        continue
                    full = f"{prefix}[{nm}]" if prefix else nm
                    out.append((full, _validated(self.p, x, t), required))
                    if x.block is not None:
                        out.extend(self.collect_params(x.block, full, None, sets))
            elif n in ("use", "includes"):
                for a in x.args:
                    nm = _lit(a)
                    if nm is not None and nm in sets:
                        out.extend((f"{prefix}[{p}]" if prefix else p, t, r) for p, t, r in sets[nm])
                    else:
                        self.gap(x.line, f"grape: params set {nm or '<expression>'} not found")
            elif n == "with" and x.block is not None:
                out.extend(self.collect_params(x.block, prefix, _type_text(x.kwargs.get("type")) or default_type, sets))
            elif n == "given" and x.block is not None:
                out.extend(self.collect_params(x.block, prefix, default_type, sets))
        return out

    # ---- routes ----
    def generic_route(self, e: Expr, ctx: _Ctx) -> None:
        verbs: list[str] = []
        first = e.args[0] if e.args else None
        rest = Expr("call", e.line, name="route", args=e.args[1:], kwargs=e.kwargs, block=e.block, dyn_keys=e.dyn_keys)
        if first is None:
            self.gap(e.line, "grape: route without a verb")
            verbs = ["ANY"]
        elif first.kind == "array":
            for a in first.args:
                t = _lit(a)
                if t is None:
                    self.gap(e.line, "grape: route verb not a literal")
                    verbs.append("ANY")
                else:
                    verbs.append(t.upper())
        else:
            t = _lit(first)
            if t is None:
                self.gap(e.line, "grape: route verb not a literal")
                verbs = ["ANY"]
            else:
                verbs = [t.upper()]
        self.route(rest, verbs, ctx)

    def route(self, e: Expr, verbs: list[str], ctx: _Ctx) -> None:
        paths: list[str] = [""]
        if e.args:
            a = e.args[0]
            if a.kind == "array":
                paths = [self._seg(x, e.line, "route path") for x in a.args] or [""]
            else:
                paths = [self._seg(a, e.line, "route path")]
        label = "/".join(verbs)
        blk = e.block
        if blk is None:
            blk = Block([], [], e.line, e.line)
            self.gap(e.line, f"grape: {label} {paths[0] or '/'} has no literal block")
        params = list(ctx.route_params) + self.pending
        self.pending = []
        versions = ctx.versions or ((None, None),)
        for value, using in versions:
            for verb in verbs:
                for path in paths:
                    parts = [ctx.root, ctx.prefix]
                    ver: dict = {}
                    if value is not None:
                        ver = {"value": value, "using": using}
                        if using in ("path", UNRESOLVED):
                            parts.append(UNRESOLVED if using == UNRESOLVED else value)
                    parts += list(ctx.segs) + [path]
                    full = "/" + "/".join(x for x in (_clean(p) for p in parts) if x)
                    self._dyn(ctx, e.line, f"route {verb} {full}")
                    self._foreign_gap(ctx, e.line, f"route {verb} {full} defined")
                    self.routes.append(GrapeRoute(verb, full, self.api, self.file, e.line, blk.end_line, blk,
                                                  list(params), list(ctx.filters), list(ctx.helpers), dict(ver),
                                                  ctx.foreign, list(ctx.afters)))

    # ---- mount ----
    def mount(self, e: Expr, ctx: _Ctx, stack: tuple[str, ...]) -> None:
        if ctx.foreign:
            self.gap(e.line, "grape: mount inside another class's eval block not followed")
            return
        pairs = _mount_pairs(e)
        if not pairs:
            self.gap(e.line, "grape: mount target not a constant")
            return
        for target, path_e in pairs:
            if target is None:
                self.gap(e.line, "grape: mount target not a constant")
                continue
            self._dyn(ctx, e.line, f"mount {target}")
            full = self.p.resolve_const(target, self.nesting)
            if full is None:
                self.gap(e.line, f"grape: mount {target} not found")
                continue
            if not self.is_api(full):
                self.gap(e.line, f"grape: mount {target} is not a Grape API")
                continue
            if full in stack:
                self.gap(e.line, f"grape: mount cycle {stack[-1]} -> {full}")
                continue
            segs = ctx.segs
            if path_e is not None:
                segs = segs + (self._seg(path_e, e.line, "mount path"),)
            self.walk_api(full, replace(ctx, segs=segs), stack)


def grape_routes(project: RubyProject, mounts: dict[str, str | list[str]] | None = None) -> list[GrapeRoute]:
    """`mounts` maps a Rails-mounted API (any spelling of its constant) to one
    mount path or a list of them; an API mounted at several paths emits its
    routes once per path. Keys are resolved to the class first, so two
    spellings of one class merge."""
    routes: list[GrapeRoute] = []
    w = _Walker(project, routes)
    apis = sorted(n for n in project.classes if w.is_api(n))
    rails: dict[str, list[str]] = {}
    for key, paths in (mounts or {}).items():
        full = project.resolve_const(key.lstrip(":"), []) or key.lstrip(":")
        if full in project.classes and w.is_api(full):
            for path in ([paths] if isinstance(paths, str) else paths):
                if path not in rails.setdefault(full, []):
                    rails[full].append(path)
    mounted: set[str] = set()
    for n in apis:
        mounted |= w.mount_targets(n)
    roots = [n for n in apis if n not in mounted or n in rails]
    for n in roots:
        for path in rails.get(n) or [""]:
            w.walk_api(n, _Ctx(root=_clean(path)), ())
    # APIs that only mount each other form a cycle with no root: walk them so
    # the cycle is reported instead of silently dropping their routes.
    for n in apis:
        if n not in w.visited:
            w.walk_api(n, _Ctx(), ())
    return routes
