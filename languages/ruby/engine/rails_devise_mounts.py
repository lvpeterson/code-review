"""Devise and `mount` handlers of the Rails route walker.

`register(walker)` adds `devise_for`, `devise_scope`, `authenticate`,
`authenticated`, `unauthenticated` and `mount` to the walker's `handlers`
table (see `rails_routes._Walker`).

Devise:
  * `devise_for :users` expands from `tables.DEVISE_ROUTES`. Which modules
    apply is read from the model (`devise :database_authenticatable, ...` in
    the `User` class, or `class_name:`); when the model or its `devise` call
    cannot be found the defaults apply and a gap says so. Honoured options:
    `skip:` / `only:` (controller names or `:all`), `controllers:`, `path:`,
    `module:`, `path_names:` (sign_in, sign_out, sign_up, password,
    confirmation, unlock, cancel, new, edit), `class_name:`, `constraints:`
    and `defaults:`. Default controllers are `<module>/<kind>` where module is
    the `module:` option, else the enclosing scope's module, else `devise`;
    `controllers:` overrides are absolute. The enclosing scope's path prefix
    is kept. Every expanded route has `ctx["devise"] = True`.
  * `authenticate` / `authenticated` / `unauthenticated` push
    `{"kind": "devise", "scope", "mode", "file", "line"}` onto `ctx["auth"]`
    (`condition: True` when a lambda is given); `devise_scope` only sets
    `ctx["devise_scope"]`.

Mounts: see `mount`. An in-repo `Rails::Engine` is drawn under the mount path
from its own `config/routes.rb` (controller refs get the engine's
`isolate_namespace` module); a `Grape::API` becomes an `engine` placeholder
for the Grape resolver; anything else is one `mounted-app` route. Routes
inside a mounted engine carry `ctx["mount"]`.
"""
from __future__ import annotations

from dataclasses import replace

from languages.ruby.engine.ir import Expr
from languages.ruby.engine.rails_routes import (RailsRoute, Scope, _DYNAMIC, _push, _routes_calls, singularize)
from languages.ruby.engine.tables import DEFAULT_DEVISE_MODULES, DEVISE_ROUTES, KNOWN_MOUNTED_APPS

_CONTROLLERS = {c for rows in DEVISE_ROUTES.values() for _, _, c, _ in rows}
_HONOURED = {"skip", "only", "controllers", "path", "module", "path_names", "class_name", "constraints", "defaults",
             "sign_out_via"}
_PATH_NAME_KEYS = {"sign_in", "sign_out", "sign_up", "password", "confirmation", "unlock", "cancel", "new", "edit"}


def register(w) -> None:
    w.mounted = set()
    w.handlers.update({
        "devise_for": lambda c, s, e, f: devise_for(w, c, s, e, f),
        "devise_scope": lambda c, s, e, f: devise_scope(w, c, s, e, f),
        "authenticate": lambda c, s, e, f: auth_block(w, c, s, e, f, "authenticate"),
        "authenticated": lambda c, s, e, f: auth_block(w, c, s, e, f, "authenticated"),
        "unauthenticated": lambda c, s, e, f: auth_block(w, c, s, e, f, "unauthenticated"),
        "mount": lambda c, s, e, f: mount(w, c, s, e, f),
    })


# ---- auth scopes ----
def auth_block(w, c: Expr, scope: Scope, env: dict, file: str, mode: str) -> None:
    name = None
    condition = False
    for i, a in enumerate(c.args):
        lit = w.sval(a, env) if a.kind in ("sym", "str", "lvar") else None
        if i == 0 and lit is not None:
            name = lit
            continue
        condition = True
        lambdaish = a.kind == "lambda" or (a.kind == "call" and a.name in ("lambda", "proc") and a.receiver is None)
        if i == 0 and not lambdaish:
            w.gap(file, c.line, f"{mode} scope")
    entry = {"kind": "devise", "scope": name, "mode": mode, "file": file, "line": c.line}
    if condition:
        entry["condition"] = True
    if c.block is None:
        w.gap(file, c.line, f"{mode} without a block")
        return
    ctx = _push(scope.ctx)
    ctx["auth"].append(entry)
    w.body(c, replace(scope, ctx=ctx), env, file)


def devise_scope(w, c: Expr, scope: Scope, env: dict, file: str) -> None:
    name = w.sval(c.args[0], env) if c.args else None
    ctx = _push(scope.ctx)
    ctx["devise_scope"] = name
    w.body(c, replace(scope, ctx=ctx), env, file)


# ---- devise_for ----
def _camelize(name: str) -> str:
    return "::".join("".join(p[:1].upper() + p[1:] for p in seg.split("_") if p) for seg in name.split("/"))


def _modules(w, name: str, class_name: str | None, file: str, line: int) -> tuple[list[str], list[str] | None]:
    """(devise modules with routes, omniauth providers or None) for the model."""
    project = w.project
    cls = project.resolve_const(class_name or _camelize(singularize(name)), [])
    default = list(DEFAULT_DEVISE_MODULES)
    if cls is None:
        project.gap(file, line, f"routes: devise modules for :{name} not determined (model not found), defaults assumed")
        return default, None
    found: set[str] | None = None
    providers: list[str] | None = None
    nonliteral = False
    for _, s in project.class_body(cls):
        e = s.expr
        if e is None or e.kind != "call" or e.name != "devise" or e.receiver is not None:
            continue
        found = found if found is not None else set()
        for a in e.args:
            if a.kind in ("sym", "str"):
                if str(a.value) in DEVISE_ROUTES:
                    found.add(str(a.value))
            else:
                nonliteral = True
        op = e.kwargs.get("omniauth_providers")
        if op is not None and op.kind == "array" and all(x.kind in ("sym", "str") for x in op.args):
            providers = [str(x.value) for x in op.args]
        elif op is not None:
            project.gap(file, line, f"routes: devise omniauth_providers for :{name} not literal, providers not evaluated")
    if found is None:
        project.gap(file, line, f"routes: devise modules for :{name} not determined (no devise call in {cls}), defaults assumed")
        return default, providers
    if nonliteral:
        project.gap(file, line, f"routes: devise modules for :{name} not determined (non-literal devise arguments in {cls}), defaults added")
        found |= set(default)
    if project.classes[cls].partial:
        project.gap(file, line, f"routes: devise modules for :{name} not determined (model {cls} partially parsed), defaults added")
        found |= set(default)
    return [m for m in DEVISE_ROUTES if m in found], providers


def _selection(w, kw: dict, key: str, env: dict, file: str, line: int) -> set[str] | None:
    """Controller names named by `skip:` / `only:`; None when absent or dynamic."""
    if key not in kw:
        return None
    vals = w.names(kw[key], env)
    if vals is None:
        w.gap(file, line, f"devise_for {key} option")
        return None
    for v in vals:
        if v != "all" and v not in _CONTROLLERS:
            w.project.gap(file, line, f"routes: devise_for {key} value '{v}' not recognised")
    return set(vals)


def devise_for(w, c: Expr, scope: Scope, env: dict, file: str) -> None:
    kw = c.kwargs
    names: list[str] = []
    for a in c.args:
        ns = w.names(a, env)
        if ns is None:
            w.gap(file, c.line, "devise_for resource name or options")
        else:
            names.extend(ns)
    for k in kw:
        if k not in _HONOURED:
            w.gap(file, c.line, f"devise_for option '{k}'")
    sign_out = ["DELETE"]
    if "sign_out_via" in kw:
        via = w.names(kw["sign_out_via"], env)
        if via is None:
            w.gap(file, c.line, "devise_for sign_out_via option")
        else:
            sign_out = [v.upper() for v in via] or ["DELETE"]
    skip = _selection(w, kw, "skip", env, file, c.line)
    only = _selection(w, kw, "only", env, file, c.line)
    overrides: dict[str, str] = {}
    co = w.lit(kw.get("controllers"), env)
    if co is not None and co.kind == "hash":
        for k, v in co.kwargs.items():
            s = w.sval(v, env)
            if s is None:
                w.gap(file, c.line, f"devise_for controllers option '{k}'")
            else:
                overrides[k] = s.replace("::", "/").strip("/")
    elif co is not None:
        w.gap(file, c.line, "devise_for controllers option")
    seg_names: dict[str, str] = {}
    pn = w.lit(kw.get("path_names"), env)
    if pn is not None and pn.kind == "hash":
        for k, v in pn.kwargs.items():
            s = w.sval(v, env)
            if k in _PATH_NAME_KEYS and s is not None:
                seg_names[k] = s.strip("/")
            else:
                w.gap(file, c.line, f"devise_for path_names '{k}'")
    elif pn is not None:
        w.gap(file, c.line, "devise_for path_names")
    module = None
    if "module" in kw:
        module = w.sval(kw["module"], env)
        if module is None:
            w.gap(file, c.line, "devise_for module option")
            module = _DYNAMIC
    if module is None:
        module = "/".join(scope.module_parts) or "devise"
    module = module.replace("::", "/").strip("/")
    class_name = w.sval(kw["class_name"], env) if "class_name" in kw else None
    sc = w.common_opts(scope, {k: v for k, v in kw.items() if k in ("constraints", "defaults")}, env, file)
    for name in names:
        base = (w.sval(kw["path"], env) if "path" in kw else None)
        if "path" in kw and base is None:
            w.gap(file, c.line, "devise_for path option")
            base = _DYNAMIC
        base = (name if base is None else base).strip("/")
        mods, providers = _modules(w, name, class_name, file, c.line)
        written = class_name or _camelize(singularize(name))
        model = w.project.resolve_const(written, []) or written
        for mod in mods:
            for verb, suffix, ctl, action in DEVISE_ROUTES[mod]:
                if skip is not None and ("all" in skip or ctl in skip):
                    continue
                if only is not None and ctl not in only:
                    continue
                verbs = sign_out if (ctl, action) == ("sessions", "destroy") else [verb]
                variants = [(suffix, action)]
                if providers is not None and ":provider" in suffix + action:
                    variants = [(suffix.replace(":provider", p), p if action == ":provider" else action)
                                for p in providers]
                for sfx, act in variants:
                    segs = tuple(seg_names.get(s, s) for s in sfx.split("/") if s)
                    ref = overrides.get(ctl) or f"{module}/{ctl}"
                    for v in verbs:
                        r = w.add(sc, v, sc.path_parts + (base,) + segs, ref, act, file, c.line)
                        r.ctx["devise"] = True
                        r.ctx["devise_model"] = model
    if c.block is not None:
        w.body(c, sc, env, file)


# ---- mount ----
def _isolated_module(w, cls: str) -> str | None:
    for _, s in w.project.class_body(cls):
        e = s.expr
        if e is not None and e.kind == "call" and e.name == "isolate_namespace" and e.receiver is None \
                and e.args and e.args[0].kind == "const":
            n = str(e.args[0].value).lstrip(":")
            return "/".join("_".join(p.lower() for p in _split_camel(seg)) for seg in n.split("::"))
    return None


def _split_camel(s: str) -> list[str]:
    out: list[str] = []
    cur = ""
    for ch in s:
        if ch.isupper() and cur and not cur[-1].isupper():
            out.append(cur)
            cur = ch
        else:
            cur += ch
    return out + ([cur] if cur else [])


def _placeholder(w, scope: Scope, parts: tuple[str, ...], kind: str, target: str | None, file: str, line: int) -> None:
    r = w.add(scope, "ANY", parts, None, None, file, line, kind)
    r.ctx["mount"] = target
    if target in KNOWN_MOUNTED_APPS:
        r.ctx["mount_info"] = dict(KNOWN_MOUNTED_APPS[target])


def mount(w, c: Expr, scope: Scope, env: dict, file: str) -> None:
    kw = c.kwargs
    target: str | None = None
    path: str | None = None
    path_expr: Expr | None = None
    const_keys = [k for k in kw if k.startswith("<const:")]
    if const_keys:
        target = const_keys[0][len("<const:"):-1]
        path_expr = kw[const_keys[0]]
    elif c.args:
        a = c.args[0]
        if a.kind == "const":
            target = str(a.value).lstrip(":")
        path_expr = kw.get("at") or (c.args[1] if len(c.args) > 1 else None)
    if path_expr is None:
        pairs = [v for k, v in kw.items() if k.startswith("<expr:")]
        path_expr = pairs[0] if pairs else None
    if target is None:
        w.gap(file, c.line, "mount target")
    if path_expr is not None:
        path = w.sval(path_expr, env)
    if path is None:
        w.gap(file, c.line, "mount path")
        path = _DYNAMIC
    parts = scope.path_parts + (path.strip("/"),)
    project = w.project
    cls = project.resolve_const(target, []) if target is not None else None
    anc = project.ancestors(cls) if cls is not None else []
    if cls is not None and "Rails::Engine" in anc:
        _mount_engine(w, c, scope, parts, cls, target, env, file)
    elif cls is not None and any(a in ("Grape::API", "Grape::API::Instance") for a in anc):
        _placeholder(w, scope, parts, "engine", target, file, c.line)
    else:
        _placeholder(w, scope, parts, "mounted-app", target, file, c.line)


def _mount_engine(w, c: Expr, scope: Scope, parts: tuple[str, ...], cls: str, target: str, env: dict, file: str) -> None:
    project = w.project
    first = project.classes[cls].defs[0].file
    rel = "/" + first
    root = rel.rsplit("/lib/", 1)[0].lstrip("/") if "/lib/" in rel else ""
    routes_file = (root + "/" if root else "") + "config/routes.rb"
    fir = project.files.get(routes_file)
    draws = [d for d in _routes_calls(fir) if d.block is not None] if fir is not None else []
    if fir is None or routes_file in w.loading or not draws:
        project.gap(file, c.line, f"routes: mounted engine {target} routes file {routes_file} not found or not evaluable, "
                                  "mounted as an opaque app")
        _placeholder(w, scope, parts, "mounted-app", target, file, c.line)
        return
    mod = _isolated_module(w, cls)
    ctx = _push(scope.ctx)
    ctx["mount"] = target
    sc = Scope(path_parts=parts, module_parts=(mod,) if mod else (), ctx=ctx)
    w.mounted.add(routes_file)
    saved_concerns, saved_loading = w.concerns, w.loading
    w.loading = saved_loading + [routes_file]
    try:
        for d in draws:
            w.concerns = {}
            w.check_partial(fir, routes_file, d.block.line, d.block.end_line)
            w.walk(d.block.body, sc, {}, routes_file)
    finally:
        w.concerns, w.loading = saved_concerns, saved_loading
