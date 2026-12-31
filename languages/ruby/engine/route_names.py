"""The `x_path` / `x_url` names the app's route table certainly defines. Only such a name may quiet a finding, so every
doubt leaves a name out: a conditional or unknown block, an engine's file, a noun whose singular or plural is not
plain. Names made by `direct` / `resolve` return what their block builds and never count."""
from __future__ import annotations

import re
from dataclasses import replace

from languages.ruby.engine.ir import Expr, Stmt
from languages.ruby.engine.rails_routes import _Walker, _all_bodies, _is_routes_call, rails_routes, singularize
from languages.ruby.engine.taint_expr import mentioned

_UNCOUNTABLE = frozenset("equipment information rice money species series fish sheep jeans police news".split())
_WORDS = re.compile(r"/?[A-Za-z_][\w\-]*(/[\w\-]+)*/?")
_CANONICAL = frozenset("index create new show update destroy".split())
_TOP = {"at": "", "res": None, "outer": None, "level": ""}


def _join(*parts: str) -> str:
    return "_".join(p for p in parts if p)


class _Names(_Walker):
    def __init__(self, project):
        super().__init__(project)
        self.defined: set = set()
        self.doubt = 0
        self.file = ""
        self.engines = tuple(p.relative_to(project.root).as_posix() + "/" for p in project._engine_roots())

    def _define(self, name: str) -> None:
        if not self.doubt and not (self.engines and self.file.startswith(self.engines)):
            self.defined.add(name)

    def _doubting(self, doubt: bool, run) -> None:
        self.doubt += doubt
        try:
            run()
        finally:
            self.doubt -= doubt

    def stmt(self, s: Stmt, scope, env, file) -> None:
        self.file = file
        e = s.expr
        unsure = s.kind in ("if", "case", "loop", "begin")
        if s.kind == "expr" and e is not None and e.kind == "call" and e.block is not None \
                and not (e.receiver is None and e.name in self.handlers) and not _is_routes_call(e):
            items = self.lit(e.receiver, env) if e.name == "each" else None
            unsure = not (items is not None and items.kind == "array"
                          and all(a.kind in ("str", "sym", "int", "array") for a in items.args))
        self._doubting(unsure, lambda: super(_Names, self).stmt(s, scope, env, file))

    # -- scopes -------------------------------------------------------------------------------------------------------
    def _named(self, c: Expr, scope, env, part: str | None):
        """The scope with `part` added to the names; None: under a resource, or unreadable."""
        hn = scope.ctx.get("hn", _TOP)
        if part is None or hn["res"] is not None:
            return None
        return replace(scope, ctx={**scope.ctx, "hn": {**hn, "at": _join(hn["at"], part)}})

    def _within(self, scoped, scope, run) -> None:
        self._doubting(scoped is None, lambda: run(scope if scoped is None else scoped))

    def namespace(self, c, scope, env, file) -> None:
        written = c.kwargs.get("as") or (c.args[0] if c.args else None)
        part = self.sval(written, env) if "shallow_prefix" not in c.kwargs else None
        kw = {k: v for k, v in c.kwargs.items() if k != "as"}
        bare = replace(c, kwargs=kw)
        self._within(self._named(c, scope, env, part), scope,
                     lambda sc: super(_Names, self).namespace(bare, sc, env, file))

    def scope_call(self, c, scope, env, file) -> None:
        parent = super(_Names, self).scope_call
        if "shallow_prefix" in c.kwargs or c.dyn_keys:
            self._doubting(True, lambda: parent(c, scope, env, file))
        elif "as" not in c.kwargs:
            parent(c, scope, env, file)
        else:
            bare = replace(c, kwargs={k: v for k, v in c.kwargs.items() if k != "as"})
            self._within(self._named(c, scope, env, self.sval(c.kwargs["as"], env)), scope,
                         lambda sc: parent(bare, sc, env, file))

    def member_collection(self, c, scope, env, file, which) -> None:
        hn = {**scope.ctx.get("hn", _TOP), "level": which}
        super().member_collection(c, replace(scope, ctx={**scope.ctx, "hn": hn}), env, file, which)

    def resources(self, c, scope, env, file, singular) -> None:
        kw = c.kwargs
        unsure = bool(c.dyn_keys) or "shallow_prefix" in kw \
            or any(k in kw and self.names(kw[k], env) is None for k in ("only", "except")) \
            or "as" in kw and self.sval(kw["as"], env) is None \
            or any(self.names(a, env) is None for a in c.args)
        hn = scope.ctx.get("hn", _TOP)
        parent = super(_Names, self).resources
        found = [n for a in c.args for n in self.names(a, env) or []]
        if not found:
            self._doubting(True, lambda: parent(c, scope, env, file, singular))
            return
        for name in found:
            many = (self.sval(kw["as"], env) if "as" in kw else None) or name
            one = many if singular else many[:-2] if many.endswith(("sses", "xes", "ches", "shes")) \
                else singularize(many)
            frame = {"at": _join(hn["at"], one), "res": (hn["at"], one, many), "level": "",
                     "outer": hn["at"] if hn["outer"] is None else hn["outer"]}
            one_call = replace(c, args=[Expr("sym", c.line, value=name)])
            inner = replace(scope, ctx={**scope.ctx, "hn": frame})
            self._doubting(unsure, lambda: parent(one_call, inner, env, file, singular))

    # -- routes -------------------------------------------------------------------------------------------------------
    def standard_routes(self, sc, ctl, coll, member, acts, singular, file, line) -> None:
        super().standard_routes(sc, ctl, coll, member, acts, singular, file, line)
        self.file = file
        hn = sc.ctx["hn"]
        base, one, many = hn["res"]
        if not singular and (not many.endswith("s") or many.endswith(("ss", "us", "is")) or many in _UNCOUNTABLE):
            return              # irregular or uncountable: Rails may name these otherwise
        shallow = member[:len(coll)] != coll
        at = hn["outer"] if shallow else base
        acts = set(acts)
        if acts & ({"create"} if singular else {"index", "create"}):
            self._define(_join(at if singular else base, many))
        if "new" in acts:
            self._define(_join("new", base, one))
        if "edit" in acts:
            self._define(_join("edit", at, one))
        if acts & {"show", "update", "destroy"}:
            self._define(_join(at, one))

    def emit_verb(self, c, scope, env, file, verbs, paths, target_expr, kw) -> None:
        super().emit_verb(c, scope, env, file, verbs, paths, target_expr, kw)
        self.file = file
        hn = scope.ctx.get("hn", _TOP)
        level = self.sval(kw["on"], env) if "on" in kw else hn["level"]
        for path in paths:
            if "as" in kw:
                word = self.sval(kw["as"], env)
            else:
                word = path.strip("/").replace("/", "_").replace("-", "_") if _WORDS.fullmatch(path) else None
            if not word or c.dyn_keys or level not in ("", "member", "collection", None):
                continue
            if hn["res"] is None:
                if not level:
                    self._define(_join(hn["at"], word))
                continue
            base, one, many = hn["res"]
            if not level:
                self._define(_join(base, one, word))
            elif "as" in kw or word not in _CANONICAL:
                self._define(_join(word, base, one if level == "member" else many))

    def root_call(self, c, scope, env, file) -> None:
        super().root_call(c, scope, env, file)
        self.file = file
        hn = scope.ctx.get("hn", _TOP)
        word = self.sval(c.kwargs["as"], env) if "as" in c.kwargs else "root"
        if word and hn["res"] is None:
            self._define(_join(hn["at"], word))


def _custom(project) -> tuple[set, bool, bool]:
    """(names given to `direct`, whether one could not be read, whether there is a `resolve`)."""
    direct, unread, resolve = set(), False, False
    for rel, fir in project.files.items():
        if "/config/" not in "/" + rel:
            continue
        for body in _all_bodies(fir):
            for x in mentioned(body):
                if x.kind != "call" or x.receiver is not None or x.block is None:
                    continue
                if x.name == "direct":
                    a = x.args[0] if x.args else None
                    if a is not None and a.kind in ("str", "sym") and isinstance(a.value, str):
                        direct.add(a.value.lstrip(":"))
                    else:
                        unread = True
                resolve = resolve or x.name == "resolve"
    return direct, unread, resolve


def _table(project) -> tuple:
    found = project.cache.get("rb_route_names")
    if found is None:
        walker = _Names(project)
        rails_routes(project, walker)
        found = project.cache["rb_route_names"] = (walker.defined, *_custom(project))
    return found


def _project_names(resolver) -> set:
    """Every method name the project's own code gives: `def`, `delegate`, `define_method`, `attr_reader` ..."""
    from languages.ruby.engine.records import _redeclared
    found = resolver.project.cache.get("rb_method_names")
    if found is None:
        found = set(_redeclared(resolver.project))
        for cls in resolver.project.classes:
            m = resolver.members(cls)
            found.update(m.inst, m.delegates, m.aliases, m.made, m.declared)
        for f in resolver.project.files.values():
            found.update(m.name for m in f.top_methods)
        resolver.project.cache["rb_method_names"] = found
    return found


def _stem(name: str) -> str | None:
    return name[:-5] if name.endswith("_path") else name[:-4] if name.endswith("_url") else None


def is_direct(project, name: str) -> bool:
    """The name may be one `direct` made."""
    _, direct, unread, _ = _table(project)
    return unread or _stem(name) in direct


def in_table(project, name: str) -> bool:
    return _stem(name) in _table(project)[0]


def is_route(resolver, name: str) -> bool:
    """A helper of the route table, and nothing else: no `direct`, no meaning in the project's code."""
    return in_table(resolver.project, name) and not is_direct(resolver.project, name) \
        and name not in _project_names(resolver)


def resolved_by_block(project, e: Expr) -> bool:
    """`url_for(record)` where the routes `resolve` a model: the block chooses the address."""
    return e.name in ("url_for", "polymorphic_url", "polymorphic_path") and any(a.kind != "hash" for a in e.args) \
        and _table(project)[3]
