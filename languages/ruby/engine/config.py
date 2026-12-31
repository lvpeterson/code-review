"""Settings of a Rails or Sinatra app, in the order Rails applies them:
config/application.rb, config/environments/production.rb,
config/initializers/**/*.rb by name, then `after_initialize` / `on_load`
blocks. A later write wins. Nothing is executed.

A write is `certain` only when it runs on every production start: no
condition the environment does not decide, no loop, rescue, `&&`, unknown
block or method around it."""
from __future__ import annotations

from dataclasses import dataclass, field

from core.fsutil import read_text_safe
from languages.ruby.engine.config_values import evaluate, is_rails_env, truth
from languages.ruby.engine.frontend import parse_source
from languages.ruby.engine.ir import Expr, FileIR, Stmt
from languages.ruby.engine.project import RubyProject
from languages.ruby.engine.versions import version_at_least

_CONST_PATHS = {
    "ActionController::Base": "config.action_controller",
    "ActionController::API": "config.action_controller",
    "ActionController::Parameters": "config.action_controller",
    "ActiveSupport": "config.active_support",
    "ActiveSupport::JSON::Encoding": "config.active_support",
    "ActiveRecord": "config.active_record",
    "ActiveRecord::Base": "config.active_record",
    "Devise": "devise",
}
_LIST_OPS = {"<<": "<<", "push": "<<", "append": "<<", "unshift": "<<", "concat": "+=", "delete": "delete",
             "clear": "clear", "merge!": "merge", "update": "merge", "store": "[]=", "except!": "delete"}
_LATE = ("after_initialize", "to_prepare")
_JUMPS = ("return", "next", "break")


@dataclass
class Setting:
    path: str                     # "config.force_ssl", "devise.stretches"
    value: Expr                   # the value written (the whole call for op "call")
    file: str
    line: int
    scope: str                    # "all" | "production"
    certain: bool
    op: str = "="                 # "=", "<<", "+=", "[]=", "delete", "clear", "merge", "call"
    key: Expr | None = None       # the key of "[]="
    via_config: bool = True       # written through `config`, not on the class itself


@dataclass
class Settings:
    all: list[Setting] = field(default_factory=list)

    def history(self, path: str) -> list[Setting]:
        return [s for s in self.all if s.path == path]

    def get(self, path: str) -> list[Setting]:
        """The writes whose value can hold in production: the last certain one first, then the later uncertain ones."""
        hits = [s for s in self.history(path) if s.op in ("=", "call")]
        for i in range(len(hits) - 1, -1, -1):
            if hits[i].certain:
                return hits[i:]
        return hits


class _Walker:
    def __init__(self, project: RubyProject, out: Settings, rel: str, scope: str, late: list):
        self.project, self.out, self.rel, self.scope, self.late = project, out, rel, scope, late

    # -- names ------------------------------------------------------------
    def path(self, e: Expr | None, names: dict) -> str | None:
        if e is None:
            return None
        if e.kind == "lvar":
            return names.get(str(e.value))
        if e.kind == "const":
            return _CONST_PATHS.get(str(e.value))
        if e.kind == "self":
            return names.get("self")
        if e.kind != "call" or e.args or e.kwargs or e.block is not None:
            return None
        if e.receiver is None:
            return names.get(e.name) or ("config" if e.name == "config" else None)
        r = e.receiver
        if e.name in ("config", "configuration") and self._is_app(r):
            return "config"
        base = self.path(r, names)
        return f"{base}.{e.name}" if base else None

    @staticmethod
    def _is_app(e: Expr) -> bool:
        if e.kind == "const":
            return str(e.value) == "Rails" or str(e.value).endswith("Application")
        return (e.kind == "call" and e.name == "application" and e.receiver is not None
                and e.receiver.kind == "const" and str(e.receiver.value) == "Rails")

    def add(self, path: str, value: Expr, line: int, certain: bool, names: dict, op: str = "=",
            key: Expr | None = None, target: Expr | None = None) -> None:
        root = target
        while root is not None and root.kind == "call":
            root = root.receiver
        via = not (root is not None and root.kind == "const" and str(root.value) in _CONST_PATHS)
        scope = self.scope if self.scope != "all" else names.get("scope", "all")
        self.out.all.append(Setting(path, value, self.rel, line, scope, certain, op, key, via))

    # -- statements -------------------------------------------------------
    def walk(self, stmts: list[Stmt], certain: bool, names: dict) -> None:
        for s in stmts:
            if s.kind == "assign":
                self.assign(s.target, s.expr, s.line, certain, names, "=")
            elif s.kind == "opassign":
                if s.op == "||=":
                    self.assign(s.target, s.expr, s.line, False, names, "=")
                else:
                    self.assign(s.target, s.expr, s.line, certain, names, "delete" if s.op == "-=" else "+=")
            elif s.kind == "expr":
                self.expr(s.expr, certain, names)
            elif s.kind == "if":
                got = truth(self.project, s.cond)
                if got is None:
                    self.walk(s.then, False, names)
                    self.walk(s.orelse, False, names)
                    if any(x.kind in _JUMPS for x in s.then + s.orelse):
                        certain = False
                    continue
                inner = dict(names, scope="production") if _reads_env(s.cond) else names
                body = s.then if got != s.negated else s.orelse
                self.walk(body, certain, inner)
                if body and body[-1].kind in _JUMPS:
                    return
            elif s.kind == "case":
                self.case(s, certain, names)
            elif s.kind == "begin":
                self.walk(s.then, certain and not s.rescues, names)
                for r in s.rescues:
                    self.walk(r.body, False, names)
                self.walk(s.orelse, False, names)
                self.walk(s.ensure, certain, names)
            elif s.kind == "loop":
                self.walk(s.then, False, names)
            elif s.kind in _JUMPS:
                return

    def case(self, s: Stmt, certain: bool, names: dict) -> None:
        if is_rails_env(s.expr):
            chosen = s.orelse
            for clause in s.then:
                vals = [evaluate(self.project, p) for p in clause.cond.args]
                if not all(v.known for v in vals):
                    break
                if any(v.value == "production" for v in vals):
                    chosen = clause.then
                    self.walk(chosen, certain, dict(names, scope="production"))
                    return
            else:
                self.walk(chosen, certain, dict(names, scope="production"))
                return
        for clause in s.then:
            self.walk(clause.then, False, names)
        self.walk(s.orelse, False, names)

    def assign(self, target: Expr | None, value: Expr, line: int, certain: bool, names: dict, op: str) -> None:
        if target is None or target.kind != "call" or value is None or target.receiver is None:
            return
        base = self.path(target.receiver, names)
        if not base:
            return
        if target.name == "[]":
            if target.args:
                self.add(base, value, line, certain, names, "[]=", target.args[0], target.receiver)
            return
        self.add(f"{base}.{target.name}", value, line, certain, names, op, target=target.receiver)

    def expr(self, e: Expr | None, certain: bool, names: dict) -> None:
        if e is None:
            return
        if e.kind == "other":
            if e.value in ("assignment", "operator_assignment") and len(e.args) == 2:
                self.assign(e.args[0], e.args[1], e.line, False, names, "=")
            return
        if e.kind != "call":
            return
        name, recv, blk = e.name, e.receiver, e.block
        if name in ("&&", "and", "||", "or") and e.args:
            got = truth(self.project, recv)
            if got is None:
                self.expr(e.args[0], False, names)
            elif got != (name in ("||", "or")):
                self.expr(e.args[0], certain, names)
            return
        if blk is not None:
            if name == "configure" and recv is not None and self._is_app(recv):
                self.walk(blk.body, certain, names)
                return
            if name == "setup" and self.path(recv, names) == "devise" and blk.params:
                self.walk(blk.body, certain, dict(names, **{blk.params[0]: "devise"}))
                return
            if name in _LATE:
                self.late.append((self, blk.body, certain, names))
                return
            if name == "on_load" and e.args:
                got = evaluate(self.project, e.args[0])
                if got.known:
                    self.late.append((self, blk.body, certain, dict(names, self=f"config.{got.value}")))
                return
        base = self.path(recv, names) if recv is not None else None
        if base:
            op = _LIST_OPS.get(name)
            if op == "clear":
                self.add(base, e, e.line, certain, names, op, target=recv)
                return
            if op and e.args:
                if op == "[]=":
                    self.add(base, e.args[-1], e.line, certain, names, op, e.args[0], recv)
                else:
                    for v in (e.args if op in ("<<", "delete") else e.args[:1]):
                        self.add(base, v, e.line, certain, names, op, target=recv)
                return
            self.add(f"{base}.{name}", e, e.line, certain, names, "call", target=recv)
        elif recv is None and names.get("self") and (e.args or e.kwargs):
            self.add(f"{names['self']}.{name}", e, e.line, certain, names, "call")
        elif recv is not None:
            self.expr(recv, certain, names)
        if blk is not None:
            self.walk(blk.body, False, names)


def _reads_env(e: Expr | None) -> bool:
    if e is None:
        return False
    return is_rails_env(e) or _reads_env(e.receiver) or any(_reads_env(a) for a in e.args)


def file_stmts(fir: FileIR) -> tuple[list[Stmt], list[Stmt]]:
    """(statements run at load, in source order; statements inside methods)."""
    top = list(fir.top)
    for c in fir.classes:
        top += c.body
    top.sort(key=lambda s: s.line)
    inner = [s for m in fir.top_methods for s in m.body]
    inner += [s for c in fir.classes for m in c.methods for s in m.body]
    return top, inner


_APP_FILES = ("config/application.rb", "config/environments/production.rb")
_NOT_APPS = {"spec", "test", "tests", "dummy", "examples", "fixtures", "templates"}


def app_roots(project: RubyProject) -> list[str]:
    """Folder prefixes ("" or "api/") of the Rails apps under the scan root."""
    roots = set()
    for rel in project.files:
        for tail in _APP_FILES:
            if rel == tail or rel.endswith("/" + tail):
                prefix = rel[:-len(tail)]
                if not _NOT_APPS & set(prefix.split("/")):
                    roots.add(prefix)
    return sorted(roots)


def config_files(project: RubyProject, root: str) -> list[str]:
    head = root + "config/initializers/"
    return [r for r in (root + _APP_FILES[0], root + _APP_FILES[1]) if r in project.files] + \
        sorted(r for r in project.files if r.startswith(head))


def rails_settings(project: RubyProject, root: str = "") -> Settings:
    key = ("rb_settings", root)
    hit = project.cache.get(key)
    if hit is not None:
        return hit
    out = Settings()
    late: list = []
    for rel in config_files(project, root):
        scope = "production" if rel.endswith("environments/production.rb") else "all"
        w = _Walker(project, out, rel, scope, late)
        top, inner = file_stmts(project.files[rel])
        w.walk(top, True, {})
        w.walk(inner, False, {})
    done = 0
    while done < len(late):
        w, body, certain, names = late[done]
        w.walk(body, certain, names)
        done += 1
    project.cache[key] = out
    return out


def default(path: str, versions) -> object | None:
    """The framework's own value of an unset setting; None when the versions do not tell. Only where Rails really
    follows `load_defaults` does this."""
    if path in ("config.force_ssl", "config.consider_all_requests_local",
                "config.action_controller.permit_all_parameters", "config.active_record.use_yaml_unsafe_load"):
        return False
    if path == "config.hosts":
        return []                                             # empty in production on every version
    if path == "config.active_support.escape_html_entities_in_json":
        return True
    if path == "config.action_dispatch.cookies_serializer":
        new = version_at_least(versions.load_defaults, "7.0")
        if new:
            return "json"
        if versions.load_defaults is None and versions.rails is None:
            return None
        return "marshal"                                      # no load_defaults 7.0: the old value stays
    return None


# -- Sinatra -------------------------------------------------------------------
@dataclass
class SinatraSetting:
    app: str
    name: str                     # "set:show_exceptions", "use:Rack::Session::Cookie"
    value: Expr | None
    call: Expr
    file: str
    line: int
    certain: bool


def rackup_files(project: RubyProject) -> dict[str, FileIR]:
    """config.ru of the scan root and of each app: Ruby that `project.files` does not hold."""
    hit = project.cache.get("rb_rackup")
    if hit is None:
        hit = project.cache["rb_rackup"] = {}
        for root in sorted({""} | set(app_roots(project))):
            rel = root + "config.ru"
            if (project.root / rel).is_file():
                hit[rel] = parse_source(read_text_safe(project.root / rel), rel)
                for line in hit[rel].errors[:1]:
                    project.gap(rel, line, "config.ru could not be parsed completely")
    return hit


def _sinatra_walk(project: RubyProject, stmts: list[Stmt], certain: bool, app: str, rel: str,
                  out: list[SinatraSetting], rackup: bool = False) -> None:
    def add(name, value, e, sure):
        out.append(SinatraSetting(owner, name, value, e, rel, e.line, sure))

    def go(body, sure):
        _sinatra_walk(project, body, sure, app, rel, out, rackup)

    for s in stmts:
        if s.kind == "if":
            got = truth(project, s.cond)
            if got is None:
                go(s.then, False)
                go(s.orelse, False)
            else:
                go(s.then if got != s.negated else s.orelse, certain)
            continue
        if s.kind != "expr":
            go(s.then + s.orelse, False)
            continue
        e = s.expr
        if e is None or e.kind != "call":
            continue
        owner = app
        if e.receiver is not None:
            if not (rackup and e.receiver.kind == "const" and e.name in ("set", "enable", "disable", "configure", "use")):
                if rackup and e.block is not None:
                    go(e.block.body, False)
                continue
            owner = str(e.receiver.value)
        elif rackup and e.block is not None and e.name != "configure":
            go(e.block.body, certain and e.name == "map")
        if e.name == "configure" and e.block is not None:
            envs = [evaluate(project, a) for a in e.args]
            if not envs or any(v.known and v.value == "production" for v in envs):
                go(e.block.body, certain)
            elif not all(v.known for v in envs):
                go(e.block.body, False)
        elif e.name in ("enable", "disable"):
            for a in e.args:
                v = evaluate(project, a)
                if v.known:
                    add(f"set:{v.value}", Expr("true" if e.name == "enable" else "false", e.line), e, certain)
        elif e.name == "set":
            if e.args:
                k = evaluate(project, e.args[0])
                if k.known:
                    value = e.args[1] if len(e.args) > 1 else Expr("hash", e.line, kwargs=e.kwargs)
                    add(f"set:{k.value}", value, e, certain)
            else:
                for k, v in e.kwargs.items():
                    add(f"set:{k.rstrip(':')}", v, e, certain)
        elif e.name == "use" and e.args and e.args[0].kind == "const":
            add(f"use:{e.args[0].value}", None, e, certain)


def _requires_sinatra(s: Stmt) -> bool:
    e = s.expr
    return (s.kind == "expr" and e is not None and e.kind == "call" and e.name == "require" and len(e.args) == 1
            and e.args[0].kind == "str" and e.args[0].value == "sinatra")


def sinatra_settings(project: RubyProject) -> list[SinatraSetting]:
    out: list[SinatraSetting] = []
    for rel in sorted(project.files):
        fir = project.files[rel]
        for c in fir.classes:
            if any(a in ("Sinatra::Base", "Sinatra::Application") for a in project.ancestors(c.name)):
                _sinatra_walk(project, c.body, True, c.name, rel, out)
        if any(_requires_sinatra(s) for s in fir.top):
            _sinatra_walk(project, fir.top, True, "(classic)", rel, out)
    for rel, fir in rackup_files(project).items():        # last: it runs after the app is loaded
        _sinatra_walk(project, fir.top, True, "(rackup)", rel, out, True)
    return out
