"""Sinatra apps on the IR: classic (top-level) and modular apps, routes,
filters, helpers, settings and middleware, plus config.ru `map` / `use` / `run`.

Conventions the auth resolver relies on:
  * `SinatraRoute.path` carries every prefix (config.ru `map`, `namespace`).
    A path that cannot be evaluated is exactly "{unresolved}"; a regex route is
    "regex:<source>".
  * Filter patterns are app-relative: the config.ru `map` prefix is NOT applied
    to them (Rack strips it before Sinatra sees the request), `namespace`
    prefixes are. A filter inside a namespace with no pattern of its own gets
    "<prefix>/*".
  * Anything registered inside a non-literal conditional, a loop, an unknown
    block or `configure :env` is kept and recorded as a project gap.
  * Modular apps include the routes/filters/middleware of their project
    superclasses (Sinatra copies them on inheritance).
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field, replace
from pathlib import Path

from core.fsutil import _SKIP_DIRS, read_text_safe
from languages.ruby.engine.deny import expr_tree, stmt_exprs, walk_stmts
from languages.ruby.engine.frontend import parse_source
from languages.ruby.engine.ir import Block, Expr, MethodIR, Stmt, default_stmts
from languages.ruby.engine.project import RubyProject

VERBS = ("get", "post", "put", "patch", "delete", "options", "head", "link", "unlink")
CLASSIC = "<classic>"
UNRESOLVED = "{unresolved}"
_BASES = ("Sinatra::Base", "Sinatra::Application")


@dataclass
class SinatraRoute:
    verb: str
    path: str
    app: str
    file: str
    line: int
    end_line: int
    block: Block
    conditions: dict = field(default_factory=dict)
    prefix: str = ""      # config.ru mount prefix the route was emitted under
    app_path: str = ""    # path without the mount prefix (namespace prefixes kept)


@dataclass
class SinatraApp:
    name: str
    file: str
    filters: list = field(default_factory=list)
    helpers: list = field(default_factory=list)
    middleware: list = field(default_factory=list)
    settings: dict = field(default_factory=dict)
    prefix: str = ""


@dataclass(frozen=True)
class _Ctx:
    prefix: str = ""
    conds: tuple = ()
    dyn: str | None = None


def _join(prefix: str, path: str) -> str:
    if not prefix or path == UNRESOLVED:
        return path
    if prefix == UNRESOLVED:
        return UNRESOLVED
    if path.startswith("regex:"):
        return "regex:" + prefix + path[6:]
    return prefix + path


def _lit(e: Expr | None) -> str | None:
    return str(e.value) if e is not None and e.kind in ("str", "sym") else None


def _pattern(e: Expr | None) -> tuple[str, str]:
    """(text, how) with how in str | regex | unresolved."""
    if e is None:
        return UNRESOLVED, "unresolved"
    if e.kind == "str":
        return str(e.value), "str"
    if e.kind == "regex":
        return "regex:" + str(e.value), "regex"
    if (e.kind == "call" and e.name == "new" and e.receiver is not None and e.receiver.kind == "const"
            and str(e.receiver.value).lstrip(":").split("::")[0] == "Mustermann"):
        if e.args and e.args[0].kind == "str":
            t = e.kwargs.get("type")
            if t is not None and _lit(t) == "regexp":
                return "regex:" + str(e.args[0].value), "regex"
            return str(e.args[0].value), "str"
    return UNRESOLVED, "unresolved"


def _use_entry(e: Expr, file: str, gap, conditional: bool = False) -> tuple[str, int, str, bool]:
    """(constant, line, file, conditional). `conditional` is True when the `use` sits in a context
    that may not run (a condition, loop, env-specific configure, expression operand, method body)."""
    a = e.args[0] if e.args else None
    if a is not None and a.kind == "const":
        name = str(a.value).lstrip(":")
    else:
        name = UNRESOLVED
        gap(file, e.line, "sinatra: use with a non-constant middleware")
    return (name, e.line, file, conditional)


class _Collector:
    def __init__(self, project: RubyProject, app: SinatraApp, routes: list[SinatraRoute], classic: bool = False):
        self.classic = classic
        self.p = project
        self.app = app
        self.routes = routes
        self.nesting: list[str] = []
        self.gaps: list[tuple[str, int, str]] = []

    def gap(self, file: str, line: int, reason: str) -> None:
        self.gaps.append((file, line, reason))

    def flush(self) -> None:
        for g in self.gaps:
            self.p.gap(*g)
        self.gaps = []

    def _dyn(self, ctx: _Ctx, file: str, line: int, what: str) -> None:
        if ctx.dyn:
            self.gap(file, line, f"sinatra: {what} {ctx.dyn}; may not apply")

    # ---- walking ----
    def _stray_uses(self, s: Stmt, file: str, ctx: _Ctx) -> None:
        """`use` calls nested in an expression (`ENV[..] && use(X)`, ternaries): conditional by construction."""
        for root in (s.expr, s.cond, s.target):
            for x in expr_tree(root):
                if x is s.expr and s.kind == "expr":
                    continue
                if x.kind == "call" and x.receiver is None and x.name == "use":
                    entry = _use_entry(x, file, self.gap, True)
                    self.gap(file, x.line, f"sinatra: middleware {entry[0]} inside an expression; may not apply")
                    self.app.middleware.append(entry)

    def method_uses(self, info) -> None:
        """`use` inside a method body of the app: it runs when (if ever) the method is called."""
        for m in list(info.methods.values()) + list(info.singleton_methods.values()):
            for st in walk_stmts(default_stmts(m) + m.body):
                for x in stmt_exprs(st):
                    for y in expr_tree(x):
                        if y.kind == "call" and y.receiver is None and y.name == "use":
                            entry = _use_entry(y, m.file, self.gap, True)
                            self.gap(m.file, y.line, f"sinatra: middleware {entry[0]} inside method {m.name}; may not apply")
                            self.app.middleware.append(entry)

    def walk(self, stmts: list[Stmt], file: str, ctx: _Ctx) -> None:
        for s in stmts:
            self._stray_uses(s, file, ctx)
            e = s.expr
            if s.kind in ("expr", "assign") and e is not None and self._is_sinatra_new(e):
                self.gap(file, e.line, "sinatra: Sinatra.new not evaluated")
            elif s.kind == "expr" and e is not None and e.kind == "call" and e.receiver is None:
                self._call(e, file, ctx)
            elif s.kind == "expr" and e is not None and e.kind == "call" and self._app_receiver(e):
                self.gap(file, e.line, f"sinatra: {str(e.receiver.value).lstrip(':')}.{e.name} not evaluated")
            elif s.kind == "expr" and e is not None and e.kind == "call" and e.block is not None:
                if not self.classic:
                    self.walk(e.block.body, file, replace(ctx, dyn=ctx.dyn or f"inside a {e.name} block"))
                else:
                    self._classic_block(e, file)
            if s.kind in ("if", "case", "loop", "begin"):
                sub = ctx if s.kind == "begin" else replace(ctx, dyn=ctx.dyn or f"inside a non-literal {s.kind}")
                bodies = [s.then, s.orelse, s.ensure] + [r.body for r in s.rescues]
                for b in bodies:
                    self.walk(b, file, sub)

    @staticmethod
    def _is_sinatra_new(e: Expr) -> bool:
        return (e.kind == "call" and e.name == "new" and e.receiver is not None and e.receiver.kind == "const"
                and str(e.receiver.value).lstrip(":") in ("Sinatra", "Sinatra::Base", "Sinatra::Application"))

    _DSL = VERBS + ("before", "after", "helpers", "set", "enable", "disable", "use", "register", "namespace")

    def _app_receiver(self, e: Expr) -> bool:
        r = e.receiver
        if e.name not in self._DSL or r is None or r.kind != "const":
            return False
        raw = str(r.value).lstrip(":")
        if raw == "Sinatra::Application":
            return True
        full = self.p.resolve_const(raw, self.nesting)
        return full is not None and any(a in _BASES for a in self.p.ancestors(full)[1:])

    def _classic_block(self, e: Expr, file: str) -> None:
        """Classic apps do not descend into arbitrary blocks (Rails `draw`,
        specs); a block that directly holds Sinatra DSL calls is a gap."""
        if e.name in ("draw", "describe", "context", "it", "feature", "scenario", "routes"):
            return
        for s in walk_stmts(e.block.body):
            for x in stmt_exprs(s):
                if x.kind == "call" and x.name in self._DSL and (x.receiver is None or self._app_receiver(x)):
                    self.gap(file, x.line, f"sinatra: {x.name} inside a {e.name} block not evaluated")
                    return

    def _call(self, e: Expr, file: str, ctx: _Ctx) -> None:
        n = e.name
        if n in VERBS:
            self._route(e, file, ctx)
        elif n in ("before", "after"):
            self._filter(e, file, ctx)
        elif n == "helpers":
            self._helpers(e, file, ctx)
        elif n == "namespace":
            self._namespace(e, file, ctx)
        elif n in ("set", "enable", "disable"):
            self._settings(e, file, ctx)
        elif n == "use":
            self._use(e, file, ctx)
        elif n == "register":
            for a in e.args:
                name = str(a.value).lstrip(":") if a.kind == "const" else None
                if name is None or not name.startswith("Sinatra::"):
                    self.gap(file, e.line, f"sinatra: register {name or '<expression>'} not evaluated")
        elif n == "configure" and e.block is not None:
            sub = ctx if not e.args else replace(ctx, dyn=ctx.dyn or "inside configure for specific environments")
            self.walk(e.block.body, file, sub)
        elif e.block is not None and self.classic:
            self._classic_block(e, file)
        elif e.block is not None and n not in ("error", "not_found", "template", "layout", "mime_type"):
            sub = replace(ctx, dyn=ctx.dyn or f"inside a {n} block")
            self.walk(e.block.body, file, sub)

    def _route(self, e: Expr, file: str, ctx: _Ctx) -> None:
        verb = e.name.upper()
        text, how = _pattern(e.args[0] if e.args else None)
        if how == "unresolved":
            self.gap(file, e.line, f"sinatra: {verb} route path not a literal")
        elif how == "regex" and ctx.prefix:
            self.gap(file, e.line, f"sinatra: regex route under prefix {ctx.prefix}")
        blk = e.block
        if blk is None:
            blk = Block([], [], e.line, e.line)
            self.gap(file, e.line, f"sinatra: {verb} {text} has no literal block")
        conds = dict(ctx.conds)
        conds.update(e.kwargs)
        path = _join(ctx.prefix, text)
        self._dyn(ctx, file, e.line, f"route {verb} {path}")
        self.routes.append(SinatraRoute(verb, path, self.app.name, file, e.line, blk.end_line, blk, conds,
                                        "", path))

    def _filter(self, e: Expr, file: str, ctx: _Ctx) -> None:
        text, how = (None, "none")
        if e.args:
            text, how = _pattern(e.args[0])
            if how == "unresolved":
                self.gap(file, e.line, f"sinatra: {e.name} filter pattern not a literal")
        pats: list[str | None] = [text]
        if text is not None:
            pats = [_join(ctx.prefix, text)]
            if how == "regex" and ctx.prefix:
                self.gap(file, e.line, f"sinatra: regex filter under namespace {ctx.prefix} not evaluated")
        elif ctx.prefix:
            pats = [UNRESOLVED] if ctx.prefix == UNRESOLVED else [ctx.prefix, ctx.prefix + "/*"]
        if e.kwargs or ctx.conds or len(e.args) > 1:
            self.gap(file, e.line, f"sinatra: {e.name} filter conditions not evaluated")
        blk = e.block
        if blk is None:
            blk = Block([], [], e.line, e.line)
            self.gap(file, e.line, f"sinatra: {e.name} filter has no literal block")
        self._dyn(ctx, file, e.line, f"{e.name} filter")
        for pat in pats:
            self.app.filters.append((e.name, pat, blk, e.line))

    def _helpers(self, e: Expr, file: str, ctx: _Ctx) -> None:
        self._dyn(ctx, file, e.line, "helpers")
        for a in e.args:
            if a.kind == "const":
                self._module_helpers(str(a.value), file, e.line)
            else:
                self.gap(file, e.line, "sinatra: helpers argument is not a constant")
        if e.block is not None:
            for s in e.block.body:
                x = s.expr
                if x is None:
                    continue
                if x.kind == "lambda" and x.value == "def" and x.block is not None:
                    self.app.helpers.append(MethodIR(
                        owner=self.app.name, name=x.name, singleton=False, params=list(x.block.params),
                        body=x.block.body, file=file, line=x.line, end_line=x.block.end_line,
                        visibility="public", partial=False,
                        defaults=dict(x.block.defaults)))
                elif x.kind == "call" and x.receiver is None and x.name == "include":
                    for a in x.args:
                        if a.kind == "const":
                            self._module_helpers(str(a.value), file, x.line)
                        else:
                            self.gap(file, x.line, "sinatra: helpers include is not a constant")
        elif not e.args:
            self.gap(file, e.line, "sinatra: helpers call without a module or block")

    def _module_helpers(self, raw: str, file: str, line: int) -> None:
        full = self.p.resolve_const(raw, self.nesting)
        if full is None:
            self.gap(file, line, f"sinatra: helpers {raw.lstrip(':')} not found")
            return
        seen = {m.name for m in self.app.helpers if m.owner == full}
        for anc in self.p.ancestors(full):
            info = self.p.classes.get(anc)
            if info is None:
                continue
            if info.partial:
                self.gap(file, line, f"sinatra: helpers {anc} partially parsed")
            for m in info.methods.values():
                if m.name not in seen:
                    seen.add(m.name)
                    self.app.helpers.append(m)

    def _namespace(self, e: Expr, file: str, ctx: _Ctx) -> None:
        text = ""
        if e.args:
            text, how = _pattern(e.args[0])
            if how != "str":
                self.gap(file, e.line, "sinatra: namespace path not a plain literal")
                text = UNRESOLVED
        if e.block is None:
            self.gap(file, e.line, "sinatra: namespace without a literal block")
            return
        conds = dict(ctx.conds)
        conds.update(e.kwargs)
        prefix = UNRESOLVED if UNRESOLVED in (ctx.prefix, text) else ctx.prefix + text
        self.walk(e.block.body, file, replace(ctx, prefix=prefix, conds=tuple(conds.items())))

    def _settings(self, e: Expr, file: str, ctx: _Ctx) -> None:
        items: list[tuple[str, Expr]] = []
        if e.name == "set":
            if e.args:
                k = _lit(e.args[0])
                if k is None:
                    self.gap(file, e.line, "sinatra: set key not a literal")
                elif len(e.args) > 1:
                    items.append((k, e.args[1]))
                elif e.block is not None:
                    items.append((k, Expr("other", e.line, value="block")))
                elif k == "erb" and e.kwargs:
                    return      # the options of the templates, read by `view_erb`
                else:
                    self.gap(file, e.line, f"sinatra: set {k} without a value")
            for k, v in e.kwargs.items():
                if k.startswith("<"):
                    self.gap(file, e.line, "sinatra: set key not a literal")
                else:
                    items.append((k, v))
            if not e.args and not e.kwargs:
                self.gap(file, e.line, "sinatra: set without arguments")
        else:
            kind = "true" if e.name == "enable" else "false"
            for a in e.args:
                k = _lit(a)
                if k is None:
                    self.gap(file, e.line, f"sinatra: {e.name} argument not a literal")
                else:
                    items.append((k, Expr(kind, e.line)))
        for k, v in items:
            self._dyn(ctx, file, e.line, f"setting {k}")
            self.app.settings[k] = v

    def _use(self, e: Expr, file: str, ctx: _Ctx) -> None:
        entry = _use_entry(e, file, self.gap, bool(ctx.dyn))
        self._dyn(ctx, file, e.line, f"middleware {entry[0]}")
        self.app.middleware.append(entry)


# ---- config.ru ----
@dataclass
class _Mount:
    prefix: str
    middleware: list[tuple[str, int, str, bool]]


def _find_rack_files(root) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        if "config.ru" in filenames:
            p = os.path.join(dirpath, "config.ru")
            found.append((os.path.relpath(p, root).replace(os.sep, "/"), p))
    found.sort()
    return found


class _Rack:
    def __init__(self, project: RubyProject, targets: set[str], mounts: dict[str, list[_Mount]]):
        self.p = project
        self.targets = targets
        self.mounts = mounts

    def run(self, rel: str, path: str) -> None:
        text = read_text_safe(Path(path))
        if not text:
            try:
                if os.path.getsize(path) > 0:
                    self.p.gap(rel, 1, "unreadable file: not analyzed")
            except OSError:
                self.p.gap(rel, 1, "unreadable file: not analyzed")
            return
        fir = parse_source(text, rel)
        if fir.errors:
            self.p.gap(rel, fir.errors[0], "parse error: config.ru partially analyzed, mounts may be missed")
        self._block(fir.top, rel, "", [], None)

    def _uses(self, stmts: list[Stmt], rel: str, dyn: str | None) -> list[tuple[str, int, str, bool]]:
        out: list[tuple[str, int, str, bool]] = []

        def add(e: Expr, d: str | None) -> None:
            entry = _use_entry(e, rel, self.p.gap, bool(d))
            if d:
                self.p.gap(rel, e.line, f"sinatra: middleware {entry[0]} {d}; may not apply")
            out.append(entry)

        def visit(ss: list[Stmt], d: str | None) -> None:
            for s in ss:
                e = s.expr
                if s.kind == "expr" and e is not None and e.kind == "call" and e.receiver is None and e.name == "use":
                    add(e, d)
                    continue
                if s.kind in ("if", "case", "loop"):
                    for b in (s.then, s.orelse):
                        visit(b, d or f"inside a non-literal {s.kind}")
                elif s.kind == "begin":
                    for b in [s.then, s.orelse] + [r.body for r in s.rescues]:
                        visit(b, d)
                # `use` operands of an expression and blocks of calls other than map / run
                for root in (s.expr, s.cond, s.target):
                    for x in expr_tree(root):
                        if x.kind != "call":
                            continue
                        if x.receiver is None and x.name == "use" and x is not s.expr:
                            add(x, d or "inside an expression")
                        if x.block is not None and not (x.receiver is None and x.name in ("map", "run")):
                            if x.receiver is None and x.name == "configure" and not x.args:
                                visit(x.block.body, d)
                            else:
                                visit(x.block.body, d or f"inside a {x.name} block")

        visit(stmts, dyn)
        return out

    def _block(self, stmts: list[Stmt], rel: str, prefix: str, inherited: list[tuple[str, int, str]],
               dyn: str | None) -> None:
        mw = inherited + self._uses(stmts, rel, dyn)
        self._items(stmts, rel, prefix, mw, dyn)

    def _items(self, stmts: list[Stmt], rel: str, prefix: str, mw: list[tuple[str, int, str]],
               dyn: str | None) -> None:
        for s in stmts:
            e = s.expr
            if s.kind == "expr" and e is not None and e.kind == "call" and e.receiver is None:
                if e.name == "map":
                    self._map(e, rel, prefix, mw, dyn)
                elif e.name == "run":
                    self._run(e, rel, prefix, mw, dyn)
            elif s.kind in ("if", "case", "loop"):
                for b in (s.then, s.orelse):
                    self._items(b, rel, prefix, mw, dyn or f"inside a non-literal {s.kind}")
            elif s.kind == "begin":
                for b in [s.then, s.orelse] + [r.body for r in s.rescues]:
                    self._items(b, rel, prefix, mw, dyn)

    def _map(self, e: Expr, rel: str, prefix: str, mw, dyn) -> None:
        a = e.args[0] if e.args else None
        if a is not None and a.kind == "str":
            sub = str(a.value).rstrip("/")
            new = _join(prefix, sub if sub.startswith("/") or not sub else "/" + sub)
        else:
            new = UNRESOLVED
            self.p.gap(rel, e.line, "sinatra: config.ru map path not a literal")
        if e.block is None:
            self.p.gap(rel, e.line, "sinatra: config.ru map without a literal block")
            return
        inner = mw + self._uses(e.block.body, rel, dyn)
        self._items(e.block.body, rel, new, inner, dyn)

    def _target(self, a: Expr | None) -> str | None:
        while a is not None and a.kind == "call" and a.name in ("new", "freeze", "app", "dup") and a.receiver is not None:
            a = a.receiver
        if a is None or a.kind != "const":
            return None
        raw = str(a.value)
        if raw.lstrip(":") == "Sinatra::Application":
            return CLASSIC
        full = self.p.resolve_const(raw, [])
        return full if full is not None else raw.lstrip(":")

    def _run(self, e: Expr, rel: str, prefix: str, mw, dyn) -> None:
        a = e.args[0] if e.args else None
        if (a is not None and a.kind == "call" and a.name == "new" and a.receiver is not None
                and a.receiver.kind == "const" and str(a.receiver.value).lstrip(":") == "Rack::URLMap"):
            for k, v in a.kwargs.items():
                if k.startswith("<"):
                    self.p.gap(rel, e.line, "sinatra: config.ru URLMap path not a literal")
                    continue
                t = self._target(v)
                if t in self.targets:
                    self._mount(t, _join(prefix, k.rstrip("/")), mw, rel, e.line, dyn)
            return
        t = self._target(a)
        if t is not None and t in self.targets:
            self._mount(t, prefix, mw, rel, e.line, dyn)

    def _mount(self, app: str, prefix: str, mw, rel: str, line: int, dyn) -> None:
        if dyn:
            self.p.gap(rel, line, f"sinatra: mount of {app} {dyn}; may not apply")
        self.mounts.setdefault(app, []).append(_Mount(prefix, list(mw)))


def _own_file(project: RubyProject, owner: str, line: int) -> tuple[str, list[str]]:
    info = project.classes[owner]
    for d in info.defs:
        if d.line <= line <= d.end_line:
            return d.file, d.nesting + [d.name]
    d = info.defs[0]
    return d.file, d.nesting + [d.name]


def _classic_enabled(project: RubyProject) -> bool:
    for name in ("Gemfile", "Gemfile.lock"):
        t = read_text_safe(project.root / name) if (project.root / name).is_file() else ""
        if re.search(r"\bsinatra\b", t, re.I):
            return True
    for fir in project.files.values():
        direct = {id(s): s for s in fir.top}        # the objects are kept: a temporary can never match by id
        roots = list(fir.top)
        for m in fir.top_methods:
            roots += default_stmts(m) + m.body
        for c in fir.classes:
            roots += c.body
            for m in c.methods + c.concern_class_methods:
                roots += default_stmts(m)
        for s in walk_stmts(roots):
            for e in stmt_exprs(s):
                if (e.kind == "call" and e.receiver is None and e.name == "require" and e.args
                        and e.args[0].kind == "str" and e.args[0].value == "sinatra"):
                    if not (direct.get(id(s)) is s and s.expr is e):
                        # Nested in a conditional / begin / method: still treated as enabling classic mode.
                        project.gap(fir.path, e.line, "sinatra: require 'sinatra' is nested in a conditional, "
                                    "block or method; the classic app is assumed to be loaded")
                    return True
    return False


def sinatra_apps(project: RubyProject) -> tuple[list[SinatraApp], list[SinatraRoute]]:
    routes: list[SinatraRoute] = []
    apps: list[SinatraApp] = []
    per_app: dict[str, list[SinatraRoute]] = {}

    # classic: Sinatra's classic app is global, so once the project uses Sinatra
    # every file's top-level DSL calls contribute to the single <classic> app.
    classic: SinatraApp | None = None
    classic_routes: list[SinatraRoute] = []
    if _classic_enabled(project):
        for rel in sorted(project.files):
            fir = project.files[rel]
            if not fir.top:
                continue
            probe = SinatraApp(CLASSIC, rel)
            got: list[SinatraRoute] = []
            c = _Collector(project, probe, got, classic=True)
            c.walk(fir.top, rel, _Ctx())
            c.flush()
            if not (got or probe.filters or probe.helpers or probe.middleware or probe.settings):
                continue
            if classic is None:
                classic = probe
            else:
                classic.filters += probe.filters
                classic.helpers += probe.helpers
                classic.middleware += probe.middleware
                classic.settings.update(probe.settings)
            classic_routes += got
            for r in got:
                r.app = CLASSIC
    if classic is not None:
        apps.append(classic)
        per_app[CLASSIC] = classic_routes

    # modular
    for name in sorted(project.classes):
        info = project.classes[name]
        if info.kind != "class" or not any(a in _BASES for a in project.ancestors(name)[1:]):
            continue
        d0 = info.defs[0]
        app = SinatraApp(name, d0.file)
        got: list[SinatraRoute] = []
        c = _Collector(project, app, got)
        for anc in project.ancestors(name):
            ai = project.classes.get(anc)
            if ai is not None and ai.partial:
                project.gap(ai.defs[0].file, ai.defs[0].line, f"sinatra: app {name} partially parsed")
        for owner, st in project.class_body(name):
            f, nest = _own_file(project, owner, st.line)
            c.nesting = nest
            c.walk([st], f, _Ctx())
        for anc in project.ancestors(name):
            ai = project.classes.get(anc)
            if ai is not None:
                c.method_uses(ai)
        c.flush()
        apps.append(app)
        per_app[name] = got

    # config.ru
    mounts: dict[str, list[_Mount]] = {}
    rack = _Rack(project, {a.name for a in apps}, mounts)
    for rel, path in _find_rack_files(project.root):
        rack.run(rel, path)

    for app in apps:
        own = per_app[app.name]
        ms = mounts.get(app.name, [])
        if not ms:
            routes += own
            continue
        uniq: list[_Mount] = []
        for m in ms:
            if all(m.prefix != u.prefix for u in uniq):
                uniq.append(m)
        first = ms[0]
        app.prefix = first.prefix
        stacks = [[x[0] for x in m.middleware] for m in ms]
        common = [x for x in first.middleware if all(x[0] in st for st in stacks[1:])]
        common = [x if x[3] or not any(y[3] for m in ms[1:] for y in m.middleware if y[0] == x[0])
                  else (x[0], x[1], x[2], True) for x in common]
        app.middleware += common
        if any(st != stacks[0] for st in stacks[1:]):
            project.gap(app.file, 1, f"sinatra: app {app.name} mounted with different middleware stacks")
        if any(m.prefix for m in ms):
            for f in app.filters:
                if f[1] is not None and f[1].startswith("regex:"):
                    project.gap(app.file, f[3], "sinatra: regex filter under a mount prefix not evaluated")
        for m in uniq:
            for r in own:
                routes.append(replace(r, path=_join(m.prefix, r.app_path), prefix=m.prefix))
    return apps, routes
