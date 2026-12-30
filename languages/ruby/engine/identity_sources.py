"""Where earlier code comes from besides callbacks and filters: project middleware (it runs before routing, so it
precedes every check, route-level ones included) and project Warden hooks and strategies (they run inside Warden,
before any check that relies on warden or Devise). Read with the same handle rule as `identity`.

In middleware the handles are the `env` argument (whatever its name) and any request built from it; `@app.call(env)`
is safe and code after it does not run before the check.
"""
from __future__ import annotations

from core.fsutil import read_text_safe
from languages.ruby.engine.deny import expr_tree, stmt_exprs, walk_stmts
from languages.ruby.engine.frontend import parse_source
from languages.ruby.engine.identity import (EMPTY, Running, _Unit, engine, owner_summary, slots_of, stmts_summary)
from languages.ruby.engine.ir import Expr, MethodIR, Stmt, default_stmts
from languages.ruby.engine.project import RubyProject

_MW_CALLS = {"use", "insert_before", "insert_after", "insert", "swap", "unshift"}
_CALL_FAMILY = {"call", "_call", "call!", "process", "dup"}
_HOOKS = {"on_request", "after_set_user", "after_authentication", "after_fetch", "before_failure", "before_logout",
          "prepend_after_authentication", "prepend_after_set_user", "prepend_before_failure", "prepend_before_logout",
          "prepend_on_request", "prepend_after_fetch", "serialize_into_session", "serialize_from_session"}


# Which block parameters of a Warden hook are handles (the proxy / env); an unknown hook: every parameter.
_HOOK_HANDLES = {n: (1,) for n in ("after_set_user", "after_authentication", "after_fetch", "before_logout",
                                   "prepend_after_set_user", "prepend_after_authentication", "prepend_after_fetch",
                                   "prepend_before_logout")}
_HOOK_HANDLES.update({"before_failure": (0,), "prepend_before_failure": (0,), "on_request": (0,),
                      "prepend_on_request": (0,), "serialize_into_session": (), "serialize_from_session": ()})


def _file_stmts(fir) -> list[Stmt]:
    stmts = list(fir.top)
    for c in fir.classes:
        stmts += c.body + c.concern_included
        for m in c.methods + c.concern_class_methods:
            stmts += default_stmts(m) + m.body
    for m in fir.top_methods:
        stmts += default_stmts(m) + m.body
    return stmts


def _irs(project: RubyProject) -> list:
    key = "identity_sources_irs"
    hit = project.cache.get(key)
    if hit is None:
        hit = list(project.files.values())
        for rel in ("config.ru",):
            p = project.root / rel
            try:
                if p.is_file():
                    hit.append(parse_source(read_text_safe(p), rel))
            except OSError:
                pass
        project.cache[key] = hit
    return hit


def rails_middleware_names(project: RubyProject) -> list[str]:
    """Constants given to `config.middleware.use / insert_before / insert_after / swap` in any file (config files,
    initializers), and to a receiver-less `use` in config.ru (also for a Rails app)."""
    key = "rails_middleware_names"
    hit = project.cache.get(key)
    if hit is not None:
        return hit
    out: list[str] = []
    for fir in _irs(project):
        is_ru = fir.path.endswith(".ru")
        for st in walk_stmts(_file_stmts(fir)):
            for e in stmt_exprs(st):
                for x in expr_tree(e):
                    if x.kind != "call" or x.name not in _MW_CALLS:
                        continue
                    if (x.receiver is not None and x.receiver.kind == "call" and x.receiver.name == "middleware") or \
                            (is_ru and x.receiver is None and x.name == "use"):
                        out += [str(a.value).lstrip(":") for a in x.args if a.kind == "const"]
    project.cache[key] = out
    return out


def grape_middleware_names(project: RubyProject, api: str, mounted_by: dict[str, list[str]]) -> list[str]:
    """Constants given to a receiver-less `use` in the API class, its project ancestors and EVERY API that mounts it,
    directly or through other mounts."""
    if api not in project.classes:
        return []
    seen, todo, out = [], [api], []
    while todo:
        c = todo.pop()
        if c in seen:
            continue
        seen.append(c)
        todo += mounted_by.get(c, [])
    for cls in seen:
        for _owner, st in project.class_body(cls):
            for x in walk_stmts([st]):
                for e in stmt_exprs(x):
                    if e.kind == "call" and e.receiver is None and e.name == "use":
                        out += [str(a.value).lstrip(":") for a in e.args if a.kind == "const"]
    return out


def middleware_running(project: RubyProject, names: list[str]) -> Running:
    """What the project middleware among `names` may do to the identity (a `Running` to which callbacks add)."""
    run = Running(project)
    eng = engine(project)
    for raw in dict.fromkeys(names):
        full = project.resolve_const(raw.lstrip(":"), []) or (raw.lstrip(":") if raw.lstrip(":") in project.classes
                                                              else None)
        if full is None or full not in project.classes:
            continue
        for a in project.ancestors(full):
            info = project.classes.get(a)
            if info is None:
                continue
            for m in list(info.methods.values()) + list(info.singleton_methods.values()):
                if m.name not in _CALL_FAMILY:
                    continue
                pk = tuple(frozenset("E") if i == 0 else EMPTY for i, _ in enumerate(m.params))
                eng.keep.append(m)
                s = eng.summary(eng.method_unit(m, a, None, pk, False, label=f"project middleware {a}#{m.name}", mw=True))
                run.add(s, "")
    return run


def middleware_taint(project: RubyProject, names: list[str]) -> str | None:
    run = middleware_running(project, names)
    return run.why(slots_of(project))


def hook_taint(project: RubyProject) -> str | None:
    """Why a project Warden hook or strategy may change who the caller is (None when it provably does not)."""
    key = "identity_hook_taint"
    if key in project.cache:
        return project.cache[key]
    eng = engine(project)
    run = Running(project)
    for fir in _irs(project):
        for st in walk_stmts(_file_stmts(fir)):
            for e in stmt_exprs(st):
                for x in expr_tree(e):
                    if x.kind != "call" or x.block is None:
                        continue
                    if x.name in _HOOKS:
                        pk = tuple(frozenset("W") if i in _HOOK_HANDLES.get(x.name, range(99)) else EMPTY
                                   for i, _ in enumerate(x.block.params))
                        eng.keep.append(x.block)
                        s = eng.summary(eng.block_unit(x.block, None, None, pk, False, f"warden hook {x.name}"))
                        run.add(s, "")
                    elif x.name == "add" and x.receiver is not None and "Strategies" in str(
                            getattr(x.receiver, "value", "")):
                        s = stmts_summary(project, None, x.block.body, None, "warden strategy")
                        run.add(s, "")
    for cname in sorted(project.classes):
        if any(a.lstrip(":").startswith("Warden::Strategies") for a in project.ancestors(cname)):
            for m in project.classes[cname].methods.values():
                run.add(owner_summary(project, cname, m, None, f"warden strategy {cname}#{m.name}"), "")
    why = run.why(slots_of(project))
    project.cache[key] = why
    return why
