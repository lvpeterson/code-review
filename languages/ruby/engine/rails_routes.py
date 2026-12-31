"""Rails routing DSL evaluator.

Walks every `<anything>.routes.draw do ... end` block of `config/routes.rb`
(the app's and in-repo engines') on the IR and produces `RailsRoute` records.
Later tasks resolve them to controller actions and auth.

Model: a recursive statement walker over an immutable `Scope` (path parts,
module parts, controller, name prefix, shallow flag, ctx). Nothing here ever
stops the walk: a construct that is not modelled records a project gap
("routes: <construct> not evaluated") and the walker moves on to the next
statement. Blocks of unknown calls are still walked in the current scope so
the routes inside stay visible.

Inflection is naive on purpose (no inflector tables): `singularize` strips a
trailing "s" ("ies" -> "y", "ss" is left alone), `pluralize` appends "s"
("y" -> "ies", "s"/"x"/"z"/"ch"/"sh" -> "es"). Irregular nouns
("people", "statuses") therefore give a wrong nested `:<name>_id` segment or
default controller name; an explicit `controller:` / `path:` always wins.
A nested resource's parent segment is `:<singular>_<param>` as in Rails
(`param: :slug` gives `:post_slug`).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field, replace

from core.paths import join_path_segments
from languages.ruby.engine.ir import Block, Expr, FileIR, Stmt, default_stmts
from languages.ruby.engine.project import RubyProject
from languages.ruby.engine.rails_actions import ResolvedAction, request_param_names, resolve_action  # noqa: F401  (re-export)

__all__ = ["RailsRoute", "ResolvedAction", "Scope", "rails_routes", "request_param_names", "resolve_action",
           "singularize", "pluralize"]

_VERBS = {"get": "GET", "post": "POST", "put": "PUT", "patch": "PATCH", "delete": "DELETE"}
_RESOURCES_ACTIONS = ("index", "create", "new", "edit", "show", "update", "destroy")
_RESOURCE_ACTIONS = ("create", "new", "edit", "show", "update", "destroy")
# Keys of a verb call that are options, not a `"path" => target` pair.
_OPTION_KEYS = {
    "to", "as", "via", "on", "controller", "action", "constraints", "defaults", "format", "path",
    "module", "anchor", "shallow", "subdomain", "host", "param", "only", "except", "concerns",
    "path_names", "protocol", "port", "domain", "id", "shallow_path", "shallow_prefix", "scope",
}
_DYNAMIC = "{unresolved}"


@dataclass
class RailsRoute:
    verb: str
    path: str
    controller: str | None
    action: str | None
    file: str
    line: int
    kind: str = "action"
    ctx: dict = field(default_factory=dict)


@dataclass(frozen=True)
class _Res:
    """The resource whose block is being walked."""
    collection: tuple[str, ...]
    member: tuple[str, ...]


@dataclass(frozen=True)
class Scope:
    path_parts: tuple[str, ...] = ()
    module_parts: tuple[str, ...] = ()
    controller: str | None = None
    name_prefix: str = ""
    shallow: bool = False
    shallow_base: tuple[str, ...] = ()
    res: _Res | None = None
    depth: int = 0                    # number of enclosing resources/resource blocks
    ctx: dict = field(default_factory=lambda: {"auth": [], "constraints": [], "defaults": {}, "mount": None})


def singularize(name: str) -> str:
    if name.endswith("ies") and len(name) > 3:
        return name[:-3] + "y"
    if name.endswith("s") and not name.endswith("ss"):
        return name[:-1]
    return name


def pluralize(name: str) -> str:
    if name.endswith("s") and not name.endswith("ss"):
        return name
    if name.endswith("y") and len(name) > 1 and name[-2] not in "aeiou":
        return name[:-1] + "ies"
    if name.endswith(("s", "x", "z", "ch", "sh")):
        return name + "es"
    return name + "s"


def _clean_path(p: str) -> str:
    """Drop optional segments `(.:format)` / `(/:x)` and surrounding slashes."""
    prev = None
    while prev != p:
        prev = p
        p = re.sub(r"\([^()]*\)", "", p)
    return p.strip("/")


def _push(ctx: dict, *, constraint=None, defaults=None) -> dict:
    out = {**ctx, "auth": list(ctx["auth"]), "constraints": list(ctx["constraints"]),
           "defaults": dict(ctx["defaults"])}
    if constraint is not None:
        out["constraints"].extend(constraint)
    if defaults:
        out["defaults"].update(defaults)
    return out


def _copy_ctx(ctx: dict) -> dict:
    return _push(ctx)


class _Walker:
    def __init__(self, project: RubyProject):
        self.project = project
        self.routes: list[RailsRoute] = []
        self.concerns: dict[str, tuple[Block, str]] = {}
        self.loading: list[str] = []
        self.handlers = {
            "resources": lambda c, s, e, f: self.resources(c, s, e, f, False),
            "resource": lambda c, s, e, f: self.resources(c, s, e, f, True),
            "namespace": self.namespace,
            "scope": self.scope_call,
            "controller": self.controller_call,
            "constraints": self.constraints_call,
            "defaults": self.defaults_call,
            "shallow": self.shallow_call,
            "member": lambda c, s, e, f: self.member_collection(c, s, e, f, "member"),
            "collection": lambda c, s, e, f: self.member_collection(c, s, e, f, "collection"),
            "concern": self.concern_call,
            "concerns": self.concerns_call,
            "root": self.root_call,
            "match": self.match_call,
            "draw": self.draw_call,
        }
        from languages.ruby.engine import rails_devise_mounts  # late: it imports this module
        rails_devise_mounts.register(self)

    # ---- value helpers ----
    def gap(self, file: str, line: int, what: str) -> None:
        self.project.gap(file, line, f"routes: {what} not evaluated")

    def lit(self, e: Expr | None, env: dict):
        while e is not None and e.kind == "lvar" and e.value in env:
            e = env[e.value]
        return e

    def sval(self, e: Expr | None, env: dict) -> str | None:
        e = self.lit(e, env)
        if e is None:
            return None
        if e.kind in ("str", "sym"):
            return str(e.value) if e.value is not None else None
        if e.kind == "int":
            return str(e.value)
        if e.kind == "interp":
            out = []
            for p in e.parts:
                s = self.sval(p, env)
                if s is None:
                    return None
                out.append(s)
            return "".join(out)
        return None

    def names(self, e: Expr | None, env: dict) -> list[str] | None:
        """A symbol/string or an array of them; None when anything is dynamic."""
        e = self.lit(e, env)
        if e is None:
            return None
        if e.kind == "array":
            out = []
            for a in e.args:
                s = self.sval(a, env)
                if s is None:
                    return None
                out.append(s)
            return out
        s = self.sval(e, env)
        return None if s is None else [s]

    def constraint_entries(self, e: Expr, env: dict, file: str) -> list[dict]:
        e = self.lit(e, env) or e
        if e.kind == "hash":
            return [{"kind": "hash", "values": {k: self.cvalue(v, env) for k, v in e.kwargs.items()}}]
        if e.kind == "lambda" or (e.kind == "call" and e.name in ("lambda", "proc") and e.receiver is None and e.block):
            return [{"kind": "lambda", "file": file, "line": e.line, "body": e.block}]
        entry = {"kind": "lambda", "file": file, "line": e.line, "body": None,
                 "ref": e.value if e.kind == "const" else (e.name or e.kind)}
        if e.kind == "const" and isinstance(e.value, str):
            entry["const"], entry["instance"] = e.value, False
        elif (e.kind == "call" and e.name == "new" and e.receiver is not None and e.receiver.kind == "const"
              and isinstance(e.receiver.value, str) and e.block is None):
            entry["const"], entry["instance"] = e.receiver.value, True
            entry["has_args"] = bool(e.args or e.kwargs or e.block_pass is not None)
        return [entry]

    def cvalue(self, e: Expr, env: dict):
        e = self.lit(e, env) or e
        if e.kind == "regex":
            return e.value if e.value is not None else "<dynamic>"
        s = self.sval(e, env)
        return s if s is not None else "<dynamic>"

    def dvalue(self, e: Expr, env: dict):
        e = self.lit(e, env) or e
        if e.kind in ("true", "false", "nil"):
            return {"true": True, "false": False, "nil": None}[e.kind]
        s = self.sval(e, env)
        return s if s is not None else "<dynamic>"

    def common_opts(self, scope: Scope, kw: dict[str, Expr], env: dict, file: str) -> Scope:
        """Options every scoping construct shares: module, constraints,
        defaults, shallow, as."""
        ctx = scope.ctx
        if "constraints" in kw:
            ctx = _push(ctx, constraint=self.constraint_entries(kw["constraints"], env, file))
        d = self.lit(kw.get("defaults"), env)
        if d is not None and d.kind == "hash":
            ctx = _push(ctx, defaults={k: self.dvalue(v, env) for k, v in d.kwargs.items()})
        elif d is not None:
            self.gap(file, d.line, "defaults")
        out = replace(scope, ctx=ctx)
        if "module" in kw:
            m = self.sval(kw["module"], env)
            if m is None:
                self.gap(file, kw["module"].line, "module option")
                m = _DYNAMIC
            out = replace(out, module_parts=out.module_parts + (m.replace("::", "/").strip("/"),))
        if "as" in kw:
            a = self.sval(kw["as"], env)
            if a:
                out = replace(out, name_prefix=(out.name_prefix + "_" if out.name_prefix else "") + a)
        if "shallow" in kw:
            sh = self.lit(kw["shallow"], env)
            out = replace(out, shallow=sh is not None and sh.kind == "true")
        return out

    def ref(self, scope: Scope, controller: str | None) -> str | None:
        if controller is None:
            return None
        c = controller.replace("::", "/")
        if c.startswith("/"):
            return c.strip("/")
        return "/".join(p for p in (*scope.module_parts, c) if p)

    def add(self, scope: Scope, verb: str, parts: tuple[str, ...], controller: str | None, action: str | None,
            file: str, line: int, kind: str = "action") -> RailsRoute:
        path = join_path_segments(*(_clean_path(p) for p in parts))
        route = RailsRoute(verb, path, controller, action, file, line, kind, _copy_ctx(scope.ctx))
        self.routes.append(route)
        return route

    # ---- statement walking ----
    def walk(self, stmts: list[Stmt], scope: Scope, env: dict, file: str) -> None:
        env = dict(env)
        for s in stmts:
            try:
                self.stmt(s, scope, env, file)
            except Exception as exc:  # never stop the walk
                self.project.gap(file, s.line, f"routes: statement not evaluated ({type(exc).__name__})")

    def stmt(self, s: Stmt, scope: Scope, env: dict, file: str) -> None:
        if s.kind == "assign":
            t, v = s.target, s.expr
            if t is not None and t.kind == "lvar" and v is not None and v.kind in ("str", "sym", "array", "int"):
                env[t.value] = v
            return
        if s.kind == "if":
            self.gap(file, s.line, "conditional")
            self.walk(s.then, scope, env, file)
            self.walk(s.orelse, scope, env, file)
            return
        if s.kind == "case":
            self.gap(file, s.line, "case")
            for clause in s.then:
                self.walk(clause.then, scope, env, file)
            self.walk(s.orelse, scope, env, file)
            return
        if s.kind == "loop":
            self.gap(file, s.line, "loop")
            self.walk(s.then, scope, env, file)
            return
        if s.kind == "begin":
            self.walk(s.then, scope, env, file)
            for r in s.rescues:
                self.walk(r.body, scope, env, file)
            self.walk(s.orelse, scope, env, file)
            self.walk(s.ensure, scope, env, file)
            return
        if s.kind != "expr" or s.expr is None:
            return
        e = s.expr
        if e.kind != "call":
            return
        if e.receiver is None and e.name in _VERBS:
            self.verb_call(e, scope, env, file, [_VERBS[e.name]])
        elif e.receiver is None and e.name in self.handlers:
            self.handlers[e.name](e, scope, env, file)
        elif _is_routes_call(e) and e.block is not None:
            # a draw(:name) file wrapping its content in its own draw block
            self.walk(e.block.body, scope, env, file)
        elif e.name == "each" and e.receiver is not None and e.block is not None:
            self.each_call(e, scope, env, file)
        elif e.block is not None and e.name in ("each_with_index", "each_pair", "times", "map", "each_with_object"):
            self.gap(file, e.line, f"loop ({e.name})")
            self.walk(e.block.body, scope, env, file)
        else:
            label = e.name if e.receiver is None else f"{self.recv_text(e.receiver)}.{e.name}"
            self.gap(file, e.line, label)
            if e.block is not None:
                self.walk(e.block.body, scope, env, file)

    @staticmethod
    def recv_text(r: Expr) -> str:
        parts = []
        while r is not None:
            parts.append(str(r.value) if r.kind in ("const", "lvar") and r.value else (r.name or r.kind))
            r = r.receiver
        return ".".join(reversed(parts))

    def each_call(self, e: Expr, scope: Scope, env: dict, file: str) -> None:
        recv = self.lit(e.receiver, env)
        blk = e.block
        if recv is not None and recv.kind == "array" and blk is not None and \
                all(a.kind in ("str", "sym", "int", "array") for a in recv.args):
            self.gap(file, e.line, "loop (expanded over literal values)")
            for item in recv.args:
                inner = dict(env)
                if len(blk.params) > 1 and item.kind == "array":
                    for name, v in zip(blk.params, item.args):
                        inner[name] = v
                elif blk.params:
                    inner[blk.params[0]] = item
                self.walk(blk.body, scope, inner, file)
            return
        self.gap(file, e.line, "loop")
        inner = {k: v for k, v in env.items() if k not in (blk.params if blk else [])}
        self.walk(blk.body if blk else [], scope, inner, file)

    def body(self, call: Expr, scope: Scope, env: dict, file: str) -> None:
        if call.block is not None:
            self.walk(call.block.body, scope, env, file)

    # ---- scoping constructs ----
    def namespace(self, c: Expr, scope: Scope, env: dict, file: str) -> None:
        name = self.sval(c.args[0], env) if c.args else None
        if name is None:
            self.gap(file, c.line, "namespace name")
            name = _DYNAMIC
        path = self.sval(c.kwargs["path"], env) if "path" in c.kwargs else name
        if path is None:
            self.gap(file, c.line, "namespace path")
            path = _DYNAMIC
        sc = self.common_opts(scope, {k: v for k, v in c.kwargs.items() if k != "module"}, env, file)
        mod = self.sval(c.kwargs["module"], env) if "module" in c.kwargs else name
        if mod is None:
            self.gap(file, c.line, "namespace module")
            mod = _DYNAMIC
        sc = replace(sc, path_parts=sc.path_parts + (path.strip("/"),),
                     module_parts=sc.module_parts + (mod.replace("::", "/").strip("/"),),
                     shallow_base=scope.shallow_base + (path.strip("/"),),
                     name_prefix=(sc.name_prefix + "_" if sc.name_prefix else "") + name)
        self.body(c, sc, env, file)

    def scope_call(self, c: Expr, scope: Scope, env: dict, file: str) -> None:
        kw = dict(c.kwargs)
        path = None
        if c.args:
            path = self.sval(c.args[0], env)
            if path is None:
                self.gap(file, c.line, "scope path")
                path = _DYNAMIC
        if "path" in kw:
            p2 = self.sval(kw["path"], env)
            if p2 is None:
                self.gap(file, c.line, "scope path")
                p2 = _DYNAMIC
            path = p2 if path is None else path + "/" + p2
        sc = self.common_opts(scope, kw, env, file)
        if path is not None:
            sc = replace(sc, path_parts=sc.path_parts + (path.strip("/"),))
        if "shallow_path" in kw:
            sp = self.sval(kw["shallow_path"], env) or _DYNAMIC
            sc = replace(sc, shallow_base=sc.shallow_base + (sp.strip("/"),))
        if "controller" in kw:
            ctl = self.sval(kw["controller"], env)
            sc = replace(sc, controller=ctl if ctl is not None else None)
            if ctl is None:
                self.gap(file, c.line, "scope controller")
        self.body(c, sc, env, file)

    def controller_call(self, c: Expr, scope: Scope, env: dict, file: str) -> None:
        name = self.sval(c.args[0], env) if c.args else None
        if name is None:
            self.gap(file, c.line, "controller name")
        self.body(c, replace(scope, controller=name), env, file)

    def constraints_call(self, c: Expr, scope: Scope, env: dict, file: str) -> None:
        entries: list[dict] = []
        for a in c.args:
            entries.extend(self.constraint_entries(a, env, file))
        if c.kwargs:
            hs = Expr("hash", c.line, kwargs=c.kwargs, dyn_keys=c.dyn_keys)
            entries.extend(self.constraint_entries(hs, env, file))
        self.body(c, replace(scope, ctx=_push(scope.ctx, constraint=entries)), env, file)

    def defaults_call(self, c: Expr, scope: Scope, env: dict, file: str) -> None:
        vals = {k: self.dvalue(v, env) for k, v in c.kwargs.items()}
        for a in c.args:
            a = self.lit(a, env)
            if a is not None and a.kind == "hash":
                vals.update({k: self.dvalue(v, env) for k, v in a.kwargs.items()})
        self.body(c, replace(scope, ctx=_push(scope.ctx, defaults=vals)), env, file)

    def shallow_call(self, c: Expr, scope: Scope, env: dict, file: str) -> None:
        self.body(c, replace(scope, shallow=True), env, file)

    def member_collection(self, c: Expr, scope: Scope, env: dict, file: str, which: str) -> None:
        if scope.res is None:
            self.gap(file, c.line, f"{which} outside resources")
            self.body(c, scope, env, file)
            return
        base = scope.res.member if which == "member" else scope.res.collection
        self.body(c, replace(scope, path_parts=base), env, file)

    # ---- concerns ----
    def concern_call(self, c: Expr, scope: Scope, env: dict, file: str) -> None:
        name = self.sval(c.args[0], env) if c.args else None
        if name is None or c.block is None:
            self.gap(file, c.line, "concern definition")
            return
        self.concerns[name] = (c.block, file)

    def apply_concerns(self, names: list[str], scope: Scope, env: dict, file: str, line: int) -> None:
        for n in names:
            found = self.concerns.get(n)
            if found is None:
                self.project.gap(file, line, f"routes: concern {n} not found, not evaluated")
                continue
            blk, cfile = found
            self.walk(blk.body, scope, env, cfile)

    def concerns_call(self, c: Expr, scope: Scope, env: dict, file: str) -> None:
        names: list[str] = []
        for a in c.args:
            ns = self.names(a, env)
            if ns is None:
                self.gap(file, c.line, "concerns")
            else:
                names.extend(ns)
        self.apply_concerns(names, scope, env, file, c.line)

    # ---- draw(:name) ----
    def draw_call(self, c: Expr, scope: Scope, env: dict, file: str) -> None:
        name = self.sval(c.args[0], env) if c.args else None
        if name is None:
            self.gap(file, c.line, "draw")
            return
        target = f"{_cfg_dir(file)}/routes/{name}.rb"
        fir = self.project.files.get(target)
        if fir is None:
            self.project.gap(file, c.line, f"routes: draw(:{name}) file {target} not found, not evaluated")
            return
        if target in self.loading:
            self.project.gap(file, c.line, f"routes: draw(:{name}) is recursive, not evaluated")
            return
        self.loading.append(target)
        try:
            self.check_partial(fir, target, 1, 10**9)
            self.walk(fir.top, scope, env, target)
        finally:
            self.loading.pop()

    def check_partial(self, fir: FileIR, file: str, lo: int, hi: int) -> None:
        for s, e in fir.partial_regions:
            if s <= hi and e >= lo:
                self.project.gap(file, max(s, lo), "routes: file partially parsed")
                return

    # ---- resources ----
    def resources(self, c: Expr, scope: Scope, env: dict, file: str, singular: bool) -> None:
        kw = c.kwargs
        names: list[str] = []
        for a in c.args:
            ns = self.names(a, env)
            if ns is None:
                self.gap(file, c.line, "resource name")
            else:
                names.extend(ns)
        if not names:
            if c.block is not None:
                self.walk(c.block.body, scope, env, file)
            return
        acts = list(_RESOURCE_ACTIONS if singular else _RESOURCES_ACTIONS)
        if "only" in kw:
            o = self.names(kw["only"], env)
            if o is None:
                self.gap(file, c.line, "only option")
            else:
                acts = [a for a in acts if a in o]
        if "except" in kw:
            x = self.names(kw["except"], env)
            if x is None:
                self.gap(file, c.line, "except option")
            else:
                acts = [a for a in acts if a not in x]
        concerns: list[str] = []
        if "concerns" in kw:
            cn = self.names(kw["concerns"], env)
            if cn is None:
                self.gap(file, c.line, "concerns option")
            else:
                concerns = cn
        param = (self.sval(kw["param"], env) if "param" in kw else None) or "id"
        opt_kw = {k: v for k, v in kw.items() if k in ("constraints", "defaults", "module", "shallow")}
        for name in names:
            sc = self.common_opts(scope, opt_kw, env, file)
            seg = (self.sval(kw["path"], env) if "path" in kw else None) or name
            seg = seg.strip("/")
            ctl = (self.sval(kw["controller"], env) if "controller" in kw else None) or \
                (pluralize(name) if singular else name)
            sname = name if singular else singularize(name)
            nested_shallow = sc.shallow and scope.depth > 0
            base = scope.shallow_base if nested_shallow else scope.path_parts
            coll = scope.path_parts + (seg,)
            if nested_shallow:
                member_root = base + (seg,)
            else:
                member_root = coll
            member = member_root if singular else member_root + (f":{param}",)
            nested = member if singular else member_root + (f":{sname}_{param}",)
            inner = replace(sc, controller=ctl,
                            res=_Res(coll, member), path_parts=nested, depth=scope.depth + 1)
            if c.block is not None:
                self.walk(c.block.body, inner, env, file)
            if concerns:
                self.apply_concerns(concerns, inner, env, file, c.line)
            self.standard_routes(sc, inner.controller, coll, member, acts, singular, file, c.line)

    def standard_routes(self, sc: Scope, ctl: str, coll: tuple, member: tuple, acts: list[str],
                        singular: bool, file: str, line: int) -> None:
        ref = self.ref(sc, ctl)

        def a(verbs: tuple[str, ...], parts: tuple, action: str) -> None:
            if action in acts:
                for v in verbs:
                    self.add(sc, v, parts, ref, action, file, line)
        if not singular:
            a(("GET",), coll, "index")
        a(("POST",), coll, "create")
        a(("GET",), coll + ("new",), "new")
        a(("GET",), member + ("edit",), "edit")
        a(("GET",), member, "show")
        a(("PATCH", "PUT"), member, "update")
        a(("DELETE",), member, "destroy")

    # ---- verbs ----
    def parse_target(self, e: Expr, env: dict) -> tuple[str, str | None, str | None] | None:
        """(kind, controller, action) for a target expression, None if dynamic."""
        e = self.lit(e, env) or e
        if e.kind == "call" and e.name == "redirect" and e.receiver is None:
            return ("redirect", None, None)
        if e.kind == "str" and isinstance(e.value, str):
            if "#" in e.value:
                ctl, act = e.value.split("#", 1)
                return ("action", ctl, act)
            return ("action", None, e.value)
        if e.kind == "sym":
            return ("action", None, str(e.value))
        return None

    @staticmethod
    def is_target_pair(key: str, v: Expr) -> bool:
        """The IR does not keep whether a hash key was a string or a symbol,
        so `get 'host' => 'c#a'` looks like the option `host:`. A target-shaped
        value ("c#a" or redirect(...)) on any key other than `to` marks it as a
        `"path" => target` pair. Symbol targets under an option-named string key
        stay ambiguous and end up as a visible gap."""
        if key == "to":
            return False
        return (v.kind == "str" and "#" in str(v.value)) or             (v.kind == "call" and v.name == "redirect" and v.receiver is None)

    def verb_call(self, c: Expr, scope: Scope, env: dict, file: str, verbs: list[str]) -> None:
        kw = dict(c.kwargs)
        paths: list[str] = []
        target_expr: Expr | None = kw.get("to")
        rocket = [k for k, v in kw.items() if k not in _OPTION_KEYS or self.is_target_pair(k, v)]
        for a in c.args:
            ns = self.names(a, env)
            if ns is None:
                self.gap(file, c.line, "route path")
                return
            paths.extend(ns)
        if rocket:
            for k in rocket:
                if k in _OPTION_KEYS:
                    self.project.gap(file, c.line, f"routes: ambiguous option '{k}'")
                self.emit_verb(c, scope, env, file, verbs, [k], kw[k], kw)
            if not paths:
                return
        if not paths:
            self.gap(file, c.line, "route without a path")
            return
        self.emit_verb(c, scope, env, file, verbs, paths, target_expr, kw)

    def emit_verb(self, c: Expr, scope: Scope, env: dict, file: str, verbs: list[str], paths: list[str],
                  target_expr: Expr | None, kw: dict) -> None:
        sc = scope
        ctx_kw = {k: kw[k] for k in ("constraints", "defaults") if k in kw}
        if ctx_kw:
            sc = self.common_opts(sc, ctx_kw, env, file)
        base = sc.path_parts
        if "on" in kw:
            on = self.sval(kw["on"], env)
            if sc.res is not None and on in ("member", "collection"):
                base = sc.res.member if on == "member" else sc.res.collection
            else:
                self.gap(file, c.line, "on: option")
        kind, ctl_raw, act = "action", None, None
        dynamic = False
        if target_expr is not None:
            t = self.parse_target(target_expr, env)
            if t is None:
                dynamic = True
                self.gap(file, c.line, "route target (rack endpoint or dynamic)")
            else:
                kind, ctl_raw, act = t
        if ctl_raw is None and "controller" in kw:
            ctl_raw = self.sval(kw["controller"], env)
        if act is None and "action" in kw:
            act = self.sval(kw["action"], env)
        for p in paths:
            ctl, action = ctl_raw, act
            if kind == "action" and target_expr is None and action is None:
                word = _clean_path(p)
                if re.fullmatch(r"[\w\-]+", word):
                    action = word
            if kind == "redirect":
                ctl = action = None
            else:
                ctl = ctl if ctl is not None else (None if dynamic else sc.controller)
                if (action is None or ctl is None) and not dynamic:
                    self.gap(file, c.line, "route without a controller/action target")
                ctl = self.ref(sc, ctl)
            for v in verbs:
                self.add(sc, v, base + (p,), ctl, action, file, c.line, kind)

    def match_call(self, c: Expr, scope: Scope, env: dict, file: str) -> None:
        via = c.kwargs.get("via")
        verbs = ["ANY"]
        if via is not None:
            vs = self.names(via, env)
            if vs is None:
                self.gap(file, c.line, "match via")
            elif "all" not in vs:
                verbs = [v.upper() for v in vs]
        self.verb_call(c, scope, env, file, verbs)

    def root_call(self, c: Expr, scope: Scope, env: dict, file: str) -> None:
        target = c.kwargs.get("to") or (c.args[0] if c.args else None)
        sc = scope
        ctx_kw = {k: c.kwargs[k] for k in ("constraints", "defaults") if k in c.kwargs}
        if ctx_kw:
            sc = self.common_opts(sc, ctx_kw, env, file)
        if target is None:
            self.gap(file, c.line, "root target")
            return
        t = self.parse_target(target, env)
        if t is None:
            self.gap(file, c.line, "root target")
            self.add(sc, "GET", sc.path_parts, None, None, file, c.line)
            return
        kind, ctl, act = t
        if kind == "redirect":
            self.add(sc, "GET", sc.path_parts, None, None, file, c.line, "redirect")
            return
        ctl = ctl or sc.controller
        if ctl is None or act is None:
            self.gap(file, c.line, "root target")
        self.add(sc, "GET", sc.path_parts, self.ref(sc, ctl), act, file, c.line)


def _is_routes_call(e: Expr) -> bool:
    return (e.kind == "call" and e.name in ("draw", "append", "prepend")
            and e.receiver is not None and e.receiver.kind == "call" and e.receiver.name == "routes")


def _all_bodies(fir: FileIR) -> list[list[Stmt]]:
    bodies = [fir.top] + [default_stmts(m) + m.body for m in fir.top_methods]
    for cls in fir.classes:
        bodies.append(cls.body)
        bodies.extend(default_stmts(m) + m.body for m in cls.methods)
    return bodies


def _visit_calls(stmts: list[Stmt], fn, descend_into_matches: bool = True, match=None) -> None:
    """Depth-first over statement calls, through blocks and branches."""
    for s in stmts:
        e = s.expr
        if e is not None and e.kind == "call":
            fn(e)
            if e.block is not None and (descend_into_matches or match is None or not match(e)):
                _visit_calls(e.block.body, fn, descend_into_matches, match)
        for sub in (s.then, s.orelse, s.ensure, *[r.body for r in s.rescues]):
            _visit_calls(sub, fn, descend_into_matches, match)


def _routes_calls(fir: FileIR) -> list[Expr]:
    out: list[Expr] = []
    for body in _all_bodies(fir):
        _visit_calls(body, lambda e: out.append(e) if _is_routes_call(e) else None, False, _is_routes_call)
    return out


def _cfg_dir(file: str) -> str:
    return file.rsplit("/config/", 1)[0] + "/config" if "/config/" in file else "config"


def _draw_targets(fir: FileIR, file: str, project: RubyProject | None = None) -> set[str]:
    """Files this file loads through `draw(:name)`. A `draw` / `routes` call that sits in a method default is
    reported as a gap (it runs when, if ever, the method is called)."""
    out: set[str] = set()
    if project is not None:
        defaults = [s for m in list(fir.top_methods) + [m for c in fir.classes for m in c.methods]
                    for s in default_stmts(m)]

        def note(e: Expr) -> None:
            if e.name == "draw" or _is_routes_call(e):
                project.gap(file, e.line, f"rails: {e.name} inside a method default; may not apply")
        _visit_calls(defaults, note)

    def fn(e: Expr) -> None:
        if e.name == "draw" and e.receiver is None and e.args and e.args[0].kind in ("sym", "str"):
            out.add(f"{_cfg_dir(file)}/routes/{e.args[0].value}.rb")
    for body in _all_bodies(fir):
        _visit_calls(body, fn)
    return out


def rails_routes(project: RubyProject, walker: "_Walker | None" = None) -> list[RailsRoute]:
    """Every route of every `<X>.routes.draw` block in a .rb file under the
    scan root's or an in-repo engine's `config/` (`config/routes.rb` always
    counts, wherever it sits). Files loaded through `draw(:name)` are walked
    only in their drawing scope. A routes.draw call outside any `config/`
    directory is a gap."""
    walker = walker or _Walker(project)
    cfg_prefixes = [""] + [p.relative_to(project.root).as_posix() + "/" for p in sorted(project._engine_roots())]

    def in_config(rel: str) -> bool:
        return any(rel.startswith(pre + "config/") for pre in cfg_prefixes)
    def in_engine(rel: str) -> bool:
        return any(pre and rel.startswith(pre + "config/") for pre in cfg_prefixes)
    loaded: set[str] = set()
    for rel, fir in project.files.items():
        if in_config(rel):
            loaded |= _draw_targets(fir, rel, project)
    # The app's own files first, then engines': a mounted engine's routes.rb is
    # drawn under its mount path and then skipped as a standalone file.
    for rel in sorted(project.files, key=lambda r: (in_engine(r), r)):
        fir = project.files[rel]
        if rel in walker.mounted:
            continue
        is_routes = rel == "config/routes.rb" or rel.endswith("/config/routes.rb")
        if not is_routes and not in_config(rel):
            for d in _routes_calls(fir):
                project.gap(rel, d.line, "routes: draw block outside config/ not evaluated")
            continue
        if not is_routes and rel in loaded:
            continue
        draws = _routes_calls(fir)
        if not draws:
            if is_routes:
                if fir.partial_regions:
                    walker.check_partial(fir, rel, 1, 10**9)
                else:
                    project.gap(rel, 1, "routes: no routes.draw block found, not evaluated")
            continue
        for d in draws:
            if d.block is None:
                project.gap(rel, d.line, "routes: draw without a block not evaluated")
                continue
            walker.concerns = {}
            walker.loading = [rel]
            walker.check_partial(fir, rel, d.block.line, d.block.end_line)
            walker.walk(d.block.body, Scope(), {}, rel)
    return walker.routes
