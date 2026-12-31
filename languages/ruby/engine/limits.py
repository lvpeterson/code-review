"""What limits requests in a Ruby app, read from the code: Rails 8 `rate_limit`, Rack::Attack, throttling middleware
and Devise `lockable` (captchas are in `limit_evidence`, the Rack::Attack block forms in `throttle_forms`).

Only short, fully read forms count. Anything else that looks like a limit is a reason in a REVIEW finding.
"""
from __future__ import annotations

import re

from languages.ruby.engine import deps, environments as envs, throttle_forms
from languages.ruby.engine.deny import default_stmts, expr_tree, stmt_exprs, walk_stmts
from languages.ruby.engine.frontend import parse_source
from languages.ruby.engine.ir import Expr, Stmt
from languages.ruby.engine.project import RubyProject

_LIMITER_GEMS = ("rack-throttle", "rack-defense", "rack-ratelimit", "grape-attack", "grape-throttle", "grape_limiter")
_LIMITER_NAME = re.compile(r"(?i)throttl|rate_?limit|Rack::Defense")
_KNOWN_LIMITER = re.compile(r"^Rack::(Throttle::\w+|Ratelimit)$")
_HOMEGROWN = re.compile(r"(?i)throttl|rate_?limit|attempts|lock_access|lockout|too_many")
_OUTSIDE = "it is set up only outside production"
_CONDITION = "it is registered under a condition"


def const_name(e: Expr | None) -> str:
    return str(e.value).lstrip(":") if e is not None and e.kind == "const" else ""


def project_stmts(project: RubyProject):
    """(file, enclosing class name, statements) for every top level and class body, `config.ru` included."""
    files = dict(project.files)
    ru = deps.read_text(project.root, "config.ru")
    if ru and "config.ru" not in files:
        files["config.ru"] = parse_source(ru, "config.ru")
    for rel, fir in sorted(files.items()):
        yield rel, "", fir.top
        for c in fir.classes:
            yield rel, c.name, c.body


def _file_outside(rel: str) -> str | None:
    env = envs.env_file(rel)
    return f"it is set up only in the {env} environment" if env else None


def _branches(s: Stmt, outside: str | None, doubt: str | None) -> list[tuple] | None:
    """(body, outside production, doubt) for each way through an `if` or a `case Rails.env`."""
    if s.kind == "if":
        prod = envs.environment(s.cond)
        if prod is None:
            why = doubt or _CONDITION
            return [(s.then, outside, why), (s.orelse, outside, why)]
        if s.negated:
            prod = not prod
        return [(s.then, outside if prod else _OUTSIDE, doubt), (s.orelse, _OUTSIDE if prod else outside, doubt)]
    cases = envs.case_branches(s) if s.kind == "case" else None
    if cases is None:
        return None
    return [(body, outside if prod else (_OUTSIDE if prod is False else outside or
             (f"it is set up only in the {only} environment" if only else None)),
             doubt if prod is not None or only else doubt or _CONDITION) for body, prod, only in cases]


def _past(s: Stmt, outside: str | None, doubt: str | None) -> tuple[str | None, str | None]:
    """What holds for the statements after `s`, which may be a guard clause."""
    reaches = envs.after_guard(s)
    if reaches is False:
        return _OUTSIDE, doubt
    return outside, doubt if reaches else doubt or _CONDITION


def _dev_configure(e: Expr) -> bool:
    return e.name == "configure" and bool(e.args) and all(str(a.value) in envs.DEV_ENVS for a in e.args)


def placed(stmts, outside: str | None, doubt: str | None):
    """(statement, why production does not run it, why it may not) for every statement, blocks included."""
    for s in stmts:
        branches = _branches(s, outside, doubt)
        yield s, outside, doubt
        for root in (s.target, s.expr, s.cond):
            for e in expr_tree(root):
                if e.block is not None:
                    yield from placed(default_stmts(e.block) + e.block.body,
                                      _OUTSIDE if _dev_configure(e) else outside, doubt)
        if branches is None:
            branches = [(sub, outside, doubt) for sub in [s.then, s.orelse, s.ensure] + [r.body for r in s.rescues]]
        for body, out, why in branches:
            yield from placed(body, out, why)
        outside, doubt = _past(s, outside, doubt)


class Registration:
    def __init__(self, kind: str, file: str, line: int, block, env: dict, doubt: str | None, local: dict, owner: str):
        self.kind, self.file, self.line, self.block, self.env, self.doubt = kind, file, line, block, env, doubt
        self.local, self.owner = local, owner      # locals in sight of the block, the class it is written in


class Limits:
    def __init__(self, project: RubyProject, has_rails: bool):
        self.project = project
        self.has_rails = has_rails
        self.consts: dict[str, Expr] = {}
        self.attack: list[Registration] = []
        self.attack_off: str | None = None
        self.attack_used = False             # `use Rack::Attack`
        self.attack_seen = False             # the constant appears at all
        self.middleware: list[tuple[str, tuple | None, str]] = []  # (limiter class, what it is in front of, why not)
        self._changes: dict = {}
        self.api_throttle = False            # a `throttle` call of a Grape API (grape-attack)
        for rel, owner, stmts in project_stmts(project):
            self._collect_consts(stmts)
        for rel, owner, stmts in project_stmts(project):
            self._scan(rel, owner, stmts, {}, None, _file_outside(rel), {})
            self._scan_uses(rel, owner, stmts, _file_outside(rel), None)
        self.gems, self.gemfile_read = self._gems()
        self.has_rate_limit = self._any_rate_limit()

    # -- collection ----------------------------------------------------------------------------------------------------
    def _collect_consts(self, stmts) -> None:
        for s in walk_stmts(stmts):
            if s.kind == "assign" and s.target is not None and s.target.kind == "const" and s.expr is not None:
                self.consts[str(s.target.value).split("::")[-1]] = s.expr

    def _scan(self, rel: str, owner: str, stmts: list[Stmt], env: dict, doubt: str | None, outside: str | None,
              local: dict) -> None:
        local = dict(local)
        for s in stmts:
            branches = _branches(s, outside, doubt)
            if branches is not None:
                for body, out, why in branches:
                    self._scan(rel, owner, body, env, why, out, local)
                outside, doubt = _past(s, outside, doubt)
                continue
            if s.kind in ("case", "loop", "begin"):
                self._scan(rel, owner, s.then + s.orelse + s.ensure, env, doubt, outside, local)
                continue
            e = s.expr
            if s.kind == "assign" and s.target is not None and e is not None:
                if s.target.kind == "lvar":
                    local[str(s.target.value)] = e
                elif s.target.kind == "call" and s.target.name == "enabled" and outside is None:
                    self._enabled(owner, s.target, e, doubt)
            if s.kind != "expr" or e is None or e.kind != "call":
                continue
            self._call(rel, owner, e, env, doubt, outside, local)

    def _enabled(self, owner: str, target: Expr, value: Expr, doubt: str | None) -> None:
        r = target.receiver
        if const_name(r) != "Rack::Attack" and not (owner == "Rack::Attack" and r is not None and r.kind == "self"):
            return
        if value.kind == "true" or envs.environment(value) is True:
            return
        if value.kind == "false" and doubt is None:
            self.attack_off = "Rack::Attack is switched off (`Rack::Attack.enabled = false`)"
        else:
            self.attack_off = self.attack_off or "`Rack::Attack.enabled` is set to a value that is not certainly true"

    def _call(self, rel: str, owner: str, e: Expr, env: dict, doubt: str | None, outside: str | None,
              local: dict) -> None:
        recv = const_name(e.receiver)
        in_attack = owner == "Rack::Attack" and (e.receiver is None or (e.receiver.kind == "self"))
        if e.name in ("throttle", "blocklist", "track", "blacklist") and (recv == "Rack::Attack" or in_attack):
            self.attack_seen = True
            if e.block is not None:
                kind = "blocklist" if e.name == "blacklist" else e.name
                self.attack.append(Registration(kind, rel, e.line, e.block, env, outside or doubt, local, owner))
            return
        if e.name == "throttle" and e.receiver is None and owner and self._grape(owner):
            self.api_throttle = True
        if e.block is None:
            return
        if _dev_configure(e):
            outside = _OUTSIDE
        if e.name == "each" and e.receiver is not None:
            items = self.literal_list(e.receiver, env)
            if items is not None and len(e.block.params) == 1:
                for item in items:
                    self._scan(rel, owner, e.block.body, {**env, e.block.params[0]: item}, doubt, outside, local)
                return
        inner = "Rack::Attack" if recv == "Rack::Attack" and e.name in ("class_eval", "instance_eval") else owner
        self._scan(rel, inner, e.block.body, env, doubt, outside, local)

    def _grape(self, owner: str) -> bool:
        return any(a.startswith("Grape::API") for a in self.project.ancestors(owner))

    def _scan_uses(self, rel: str, owner: str, stmts, outside: str | None, doubt: str | None) -> None:
        for s in stmts:
            branches = _branches(s, outside, doubt)
            if branches is None:
                inner = (doubt or _CONDITION) if s.kind in ("case", "loop") else doubt
                branches = [(sub, outside, inner) for sub in [s.then, s.orelse, s.ensure] + [r.body for r in s.rescues]]
            for body, out, why in branches:
                self._scan_uses(rel, owner, body, out, why)
            for e in [x for root in (s.target, s.expr, s.cond) for x in expr_tree(root)]:
                if e.kind == "const" and const_name(e).startswith("Rack::Attack"):
                    self.attack_seen = True
                if e.kind == "call" and e.name in ("use", "insert_before", "insert_after", "unshift") and e.args:
                    self._use(rel, owner, e, outside, doubt)
                if e.block is not None:
                    self._scan_uses(rel, owner, default_stmts(e.block) + e.block.body,
                                    _OUTSIDE if _dev_configure(e) else outside, doubt or _block_doubt(e))
            outside, doubt = _past(s, outside, doubt)

    def _use(self, rel: str, owner: str, e: Expr, outside: str | None, doubt: str | None) -> None:
        r = e.receiver
        if e.name != "use" and not (r is not None and r.name == "middleware"):
            return
        names = [const_name(a) or (str(a.value) if a.kind == "str" else "") for a in e.args]
        target = names[-1] if e.name.startswith("insert") and len(names) > 1 else names[0]
        if target == "Rack::Attack":
            self.attack_used = self.attack_used or outside is None
            return
        if not _LIMITER_NAME.search(target):
            return
        why = outside or doubt
        why = f"may not be in force: {why}" if why else ""
        target = f"{target} at {rel}:{e.line}"
        if r is None:
            scope = ("app", "") if rel == "config.ru" else ("class", owner) if owner else ("file", rel)
        else:
            scope = ("app", "") if is_app_middleware(r) else None
        if not why and (scope is None or e.block is not None or not _KNOWN_LIMITER.match(target.split(" ")[0])):
            why = "may limit requests, what it covers is not read"
        self.middleware.append((target, scope, why))

    def _gems(self) -> tuple[set[str], bool]:
        names: set[str] = set()
        read = False
        for app in deps.applications(self.project.root):
            if app.gemfile:
                gf = deps.read_gemfile(self.project, app.gemfile)
                read = read or not gf.unread
                names |= {g.name for g in gf.gems}
            if app.lockfile:
                lock = deps.read_lock(self.project.root, app.lockfile)
                if lock is not None:
                    names |= set(lock.specs) | set(lock.dependencies)
        return names, read

    def _any_rate_limit(self) -> bool:
        return any(e.kind == "call" and e.name == "rate_limit" and e.receiver is None
                   and not {"if", "unless"} & set(e.kwargs)
                   for rel, _, stmts in project_stmts(self.project)
                   for s, outside, doubt in placed(stmts, _file_outside(rel), None) if not outside and not doubt
                   for e in stmt_exprs(s))

    def literal_list(self, e: Expr | None, env: dict, depth: int = 0) -> list | None:
        """Strings / regexes of a literal array, a constant holding one, or `X.freeze`."""
        if e is None or depth > 4:
            return None
        if e.kind == "call" and e.name in ("freeze", "to_set", "dup") and e.receiver is not None:
            return self.literal_list(e.receiver, env, depth + 1)
        if e.kind == "call" and e.name == "new" and const_name(e.receiver) == "Set" and e.args:
            return self.literal_list(e.args[0], env, depth + 1)
        if e.kind == "const":
            return self.literal_list(self.consts.get(str(e.value).split("::")[-1]), env, depth + 1)
        if e.kind == "lvar":
            v = env.get(str(e.value))
            return v if isinstance(v, list) else None
        if e.kind != "array":
            return None
        out = [self._value(a, env, depth + 1) for a in e.args]
        return out if all(isinstance(x, (str, re.Pattern)) for x in out) else None

    def _value(self, e: Expr, env: dict, depth: int):
        if e.kind in ("str", "sym"):
            return str(e.value)
        if e.kind == "lvar":
            return env.get(str(e.value))
        if e.kind == "const" and depth <= 4:
            got = self.consts.get(str(e.value).split("::")[-1])
            return None if got is None else self._value(got, {}, depth + 1)
        return None

    def changes(self, file: str | None) -> tuple[dict, set]:
        """What is assigned and changed, in one file (locals) or in the whole project (constants)."""
        if file not in self._changes:
            seen = []
            for rel, _, stmts in project_stmts(self.project):
                if file is None or rel == file:
                    seen += [(s, list(stmt_exprs(s))) for s, _, _ in placed(stmts, None, None)]
            for rel, fir in self.project.files.items():
                if file is None:
                    for m in [*fir.top_methods, *(m for c in fir.classes for m in c.methods)]:
                        seen += [(s, list(stmt_exprs(s))) for s, _, _ in placed(m.body, None, None)]
            self._changes[file] = throttle_forms.changed_names(seen)
        return self._changes[file]

    # -- Rack::Attack for one request ----------------------------------------------------------------------------------
    def rack_attack(self, req: throttle_forms.Request, rails: bool) -> tuple[bool, list[str], list[str]]:
        """(covered, reasons, places of the rules that could not be read for this request, each with why)."""
        reasons: list[str] = []
        unread: list[str] = []
        covered = False
        for reg in self.attack:
            where = f"the Rack::Attack {reg.kind} at {reg.file}:{reg.line}"
            if reg.kind == "blocklist":       # an IP list or a scanner trap is no limit
                if any(const_name(e).endswith(("Allow2Ban", "Fail2Ban")) for e in walk_exprs(reg.block.body)):
                    reasons.append(f"{where} bans after too many tries, which is not read")
                continue
            outcome, why = throttle_forms.read(self, reg, req)
            if outcome in ("other", "skip"):
                continue
            if reg.kind == "track":
                reasons.append(f"only {where} matches, and `track` records requests but does not block them")
            elif reg.doubt:
                reasons.append(f"{where} may not apply: {reg.doubt}")
            elif outcome == "doubt":
                unread.append(f"{reg.file}:{reg.line} ({why})")
            else:
                covered = True
        if covered or reasons or unread:
            problem = self.attack_problem(rails)
            if problem:
                return False, reasons + [problem], unread
        return covered, reasons, unread

    def attack_problem(self, rails: bool) -> str | None:
        """Why the registrations may not be in force at all."""
        if self.attack_off:
            return self.attack_off
        if not (rails or self.has_rails or self.attack_used):
            return "Rack::Attack is configured but no `use Rack::Attack` was found"
        if self.gemfile_read and self.gems and not (self.gems & {"rack-attack"}):
            return "Rack::Attack is configured but the rack-attack gem is not listed"
        return None

    def global_limiter(self, cls: str = "", file: str = "") -> tuple[bool, list[str]]:
        """Throttling middleware in front of the whole app, of the route's own class or of its file's classic app."""
        reasons = []
        for name, scope, why in self.middleware:
            mine = scope is not None and (scope[0] == "app" or (scope[0] == "class" and bool(cls)
                                          and scope[1] in self.project.ancestors(cls))
                                          or (not cls and scope == ("file", file)))
            if mine and not why:
                return True, []
            reasons.append(f"the middleware {name} {why}" if why else
                           f"the middleware {name} is used for `{scope[1]}` only")
        return False, reasons


def _block_doubt(e: Expr) -> str | None:
    """Why a `use` inside this block may not be in front of the app."""
    if e.name in ("after_initialize", "to_prepare") or _dev_configure(e) \
            or (e.name == "configure" and (not e.args or any(str(a.value) == "production" for a in e.args))):
        return None
    if e.name == "map" and e.args:
        return f'it is inside `map "{e.args[0].value}"`'
    return f"it is inside a `{e.name}` block"


def is_app_middleware(r: Expr) -> bool:
    """`config.middleware` of the application, not of an engine."""
    if r.name != "middleware" or r.receiver is None:
        return False
    c = r.receiver
    if c.name == "config":
        c = c.receiver
    elif c.name != "application":
        return c.kind == "lvar" and c.value == "config"
    return c is None or c.kind == "lvar" or (c.name == "application" and const_name(c.receiver) == "Rails") \
        or const_name(c) == "Rails"


# -- controller side ---------------------------------------------------------------------------------------------------
def _symbols(e: Expr | None) -> list[str] | None:
    if e is None:
        return []
    items = e.args if e.kind == "array" else [e]
    return [str(a.value) for a in items] if all(a.kind in ("sym", "str") for a in items) else None


def _rate_limits(stmts, outside: str | None, doubt: str | None):
    """(call, why production may not apply it) for every `rate_limit` in a class body."""
    for s in stmts:
        branches = _branches(s, outside, doubt)
        if branches is not None:
            for body, out, why in branches:
                yield from _rate_limits(body, out, why)
            outside, doubt = _past(s, outside, doubt)
            continue
        e = s.expr
        if s.kind == "expr" and e is not None and e.kind == "call" and e.name == "rate_limit" and e.receiver is None:
            yield e, outside or doubt
            continue
        for x, _, _ in placed([s], None, None):
            for c in stmt_exprs(x):
                if c.kind == "call" and c.name == "rate_limit":
                    yield c, "it is inside a block"


def rails_rate_limit(project: RubyProject, cls: str, action: str) -> tuple[bool, list[str]]:
    """Counted only as written out: literal `only:` / `except:`, no `if:` / `unless:`, under no condition."""
    reasons: list[str] = []
    for owner, s in project.class_body(cls):
        for e, why in _rate_limits([s], None, None):
            only, skipped = _symbols(e.kwargs.get("only")), _symbols(e.kwargs.get("except"))
            if only is None or skipped is None:
                reasons.append(f"the actions of `rate_limit` in {owner} could not be read")
                continue
            if ("only" in e.kwargs and action not in only) or action in skipped:
                continue
            if "if" in e.kwargs or "unless" in e.kwargs:
                why = why or "it has an `if:` / `unless:` condition"
            if project.find_method(cls, "rate_limiting") is not None:
                why = why or "the controller redefines `rate_limiting`"
            if why:
                reasons.append(f"`rate_limit` in {owner} may not apply: {why}")
                continue
            return True, []
    return False, reasons


def method_exprs(project: RubyProject, cls: str | None, methods: list) -> list[Expr]:
    """Every expression of `methods` and, one level down, of the own-class methods they call."""
    out: list[Expr] = []
    todo = [(m, 0) for m in methods if m is not None]
    seen = [m for m, _ in todo]
    while todo:
        m, depth = todo.pop()
        for s in walk_stmts(m.body):
            for e in stmt_exprs(s):
                out.append(e)
                if e.kind == "call" and e.receiver is None and cls and depth == 0:
                    got = project.find_method(cls, e.name)
                    if got is not None and got not in seen:
                        seen.append(got)
                        todo.append((got, 1))
    return out


def method_calls(project: RubyProject, cls: str | None, methods: list) -> set[str]:
    return {e.name for e in method_exprs(project, cls, methods) if e.kind == "call"}


def homegrown(names: set[str]) -> list[str]:
    hit = sorted(n for n in names if _HOMEGROWN.search(n))
    if not hit:
        return []
    return [f"the code seems to count or limit attempts itself (`{hit[0]}`), which was not checked"]


def devise_models(project: RubyProject) -> dict[str, set[str]]:
    """Model -> Devise modules, for the models that sign in with a password."""
    out: dict[str, set[str]] = {}
    for name, info in project.classes.items():
        if info.kind != "class":
            continue
        for _, s in project.class_body(name):
            e = s.expr
            if e is not None and e.kind == "call" and e.name == "devise" and e.receiver is None:
                mods = out.setdefault(name, set())
                mods |= {str(a.value) for a in e.args if a.kind in ("sym", "str")}
                strategy = e.kwargs.get("lock_strategy")
                if strategy is not None and strategy.kind in ("sym", "str") and str(strategy.value) == "none":
                    mods.add("<no lock>")
    return {k: v for k, v in out.items() if "database_authenticatable" in v}


def unread_devise(project: RubyProject) -> set[str]:
    """Models whose `devise` modules are not all written out."""
    out: set[str] = set()
    for name, info in project.classes.items():
        if info.kind != "class":
            continue
        for _, s in project.class_body(name):
            e = s.expr
            if e is not None and e.kind == "call" and e.name == "devise" and e.receiver is None \
                    and any(a.kind not in ("sym", "str") for a in e.args):
                out.add(name)
    return out


def devise_lock_off(project: RubyProject) -> bool:
    """`config.lock_strategy = :none` in the Devise setup."""
    for rel, _, stmts in project_stmts(project):
        for s in walk_stmts(stmts):
            if s.kind == "assign" and s.target is not None and s.target.name == "lock_strategy" \
                    and s.expr is not None and s.expr.kind in ("sym", "str") and str(s.expr.value) == "none":
                return True
    return False


def walk_exprs(stmts):
    for s in walk_stmts(stmts):
        for root in (s.target, s.expr, s.cond):
            yield from expr_tree(root)
