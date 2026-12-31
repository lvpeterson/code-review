"""RB-INV-001 (a development tool that may be reachable outside development) and RB-INV-002 (an older API version that
needs no login where the newer one does).

RB-INV-001 is always REVIEW: it states what was found (the gem's groups, the line that mounts or switches it on, its
condition, a login in front) and what the tool does by itself. It is quiet when the code surely limits the tool to
development and test. The auth verdict in `Route.meta["auth"]` is read, never changed.
"""
from __future__ import annotations

import re

from core.models import Finding, Route
from languages.ruby.engine import deps, environments as envs
from languages.ruby.engine.findings import rb_finding
from languages.ruby.engine.frontend import parse_source
from languages.ruby.engine.ir import Expr, Stmt
from languages.ruby.engine.limits import const_name, is_app_middleware
from languages.ruby.engine.project import RubyProject

_DEV_GROUPS = envs.DEV_ENVS
_TOOL = {
    "web-console": "By itself web-console serves only local addresses unless `config.web_console.permissions` (or "
                   "`allowed_ips` / `whitelisted_ips`) widens them, and outside development it needs "
                   "`config.web_console.development_only = false`",
    "better_errors": "By itself better_errors answers only local addresses unless `BetterErrors::Middleware.allow_ip!` "
                     "opens it to others",
    "binding_of_caller": "By itself binding_of_caller serves nothing; it lets the error page tools run code in a frame",
    "letter_opener_web": "letter_opener_web has no login of its own and no address limit: whoever reaches its path "
                         "reads the mails it keeps",
}
# gem -> what switches it on
DEV_GEMS = {"web-console": "web_console", "better_errors": "BetterErrors::Middleware",
            "binding_of_caller": None, "letter_opener_web": "LetterOpenerWeb::Engine"}
API_CONSOLES = {"GraphiQL::Rails::Engine": "GraphiQL", "Rswag::Ui::Engine": "Swagger UI",
                "SwaggerUiEngine::Engine": "Swagger UI", "GrapeSwaggerRails::Engine": "Swagger UI"}
_BASIC_AUTH_SETTINGS = {"Rswag::Ui": "Rswag::Ui::Engine"}
_VERSION = re.compile(r"^v(\d+(?:\.\d+)*)$", re.I)
_SKIP_KINDS = ("redirect", "mounted-app", "engine")


class _Site:
    """A place that mounts or switches on a tool. `state`: open | cond | env:<name> | login | dev."""

    def __init__(self, target: str, file: str, line: int, state: str, path: str = ""):
        self.target, self.file, self.line, self.state, self.path = target, file, line, state, path


class _Scanner:
    def __init__(self, project: RubyProject, routes: list[Route]):
        self.project = project
        self.mounted = {(r.file, r.line, str(r.meta.get("mount"))): r
                        for r in routes if r.meta.get("kind") == "mounted-app"}
        self.sites: list[_Site] = []
        self.guarded: set[str] = set()          # mounted apps with their own basic auth
        self.wrapped = ""                       # a basic auth middleware used for the whole app
        self.notes: list[tuple[str, str]] = []  # (mounted app or '', a login that was not shown to cover it)
        self.draws: dict[str, list[str]] = {}   # drawn routes file -> the states of the `draw` calls
        files = dict(project.files)
        ru = deps.read_text(project.root, "config.ru")
        if ru:
            files["config.ru"] = parse_source(ru, "config.ru")
        pending = []
        for rel in sorted(files):
            if "config/routes/" in rel:
                pending.append(rel)
                continue
            env = envs.env_file(rel)
            self.file(rel, files[rel], "dev" if env in _DEV_GROUPS else (f"env:{env}" if env else ""))
        while pending:                          # a drawn file gets the state of its most open `draw`
            ready = [rel for rel in pending if rel in self.draws] or pending
            for rel in ready:
                self.file(rel, files[rel], min(self.draws.get(rel, [""]), key=_rank))
            pending = [rel for rel in pending if rel not in ready]

    def file(self, rel: str, fir, state: str) -> None:
        self.walk(rel, fir.top, state)
        for c in fir.classes:
            app = c.name.split("::")[-1] == "Application"
            self.walk(rel, c.body, state, "" if app else f"inside `{c.name}`")

    def walk(self, rel: str, stmts: list[Stmt], state: str, inside: str = "") -> None:
        for s in stmts:
            if s.kind == "if":
                prod = envs.environment(s.cond)
                if prod is not None and s.negated:
                    prod = not prod
                if prod is None:
                    then = other = state or "cond"
                else:
                    then, other = (state, "dev") if prod else ("dev", state)
                self.walk(rel, s.then, then, inside)
                self.walk(rel, s.orelse, other, inside)
                reaches = envs.after_guard(s)
                if not reaches:
                    state = "dev" if reaches is False else state or "cond"
                continue
            cases = envs.case_branches(s) if s.kind == "case" else None
            if cases is not None:
                for body, prod, only in cases:
                    self.walk(rel, body, state if prod else
                              "dev" if prod is False else state or (f"env:{only}" if only else "cond"), inside)
                continue
            if s.kind in ("case", "loop", "begin"):
                self.walk(rel, s.then + s.orelse + s.ensure, state or ("" if s.kind == "begin" else "cond"), inside)
                continue
            e = s.expr
            if s.kind == "assign" and s.target is not None and e is not None:
                self.setting(rel, s, state, inside)
            if e is None or e.kind == "nil":
                continue
            if s.kind == "expr" and e.kind == "lambda" and e.block is not None:
                self.walk(rel, e.block.body, state or "cond", inside)
                continue
            if e.kind == "call":
                self.call(rel, e, state, inside)

    def setting(self, rel: str, s: Stmt, state: str, inside: str) -> None:
        target, value = s.target, s.expr
        if target.kind != "call":
            return
        if target.name == "development_only" and value.kind == "false" and target.receiver is not None \
                and target.receiver.name == "web_console":
            self.sites.append(_Site("web_console", rel, s.line, state or "open"))
        if target.name == "basic_auth_enabled" and value.kind == "true" and state != "dev":
            if state or inside:
                self.note("Rswag::Ui::Engine", "`basic_auth_enabled = true`", rel, s.line, state, inside)
            else:
                self.guarded.add("Rswag::Ui::Engine")

    def note(self, target: str, what: str, rel: str, line: int, state: str, inside: str) -> None:
        where = f"only in {state[4:]}" if state.startswith("env:") else "under a condition" if state else inside
        self.notes.append((target, f"{what} at {rel}:{line} is {where}, and was not shown to cover the mount"))

    def auth(self, rel: str, e: Expr, name: str, state: str, inside: str) -> None:
        """`use Rack::Auth::...`: it counts only when it is unconditional and what it covers is known."""
        r = e.receiver
        app = rel == "config.ru" if r is None else is_app_middleware(r)
        if r is not None and r.name == "middleware":
            r = r.receiver
        target = "" if const_name(r) in ("", "Rails") else const_name(r)     # an engine's own middleware
        if not app and not target:
            inside = inside or ("used for the Sinatra app of that file only" if r is None else
                                "used on a middleware stack that is not the app's")
        if state or inside:
            self.note(target, f"`{name}`", rel, e.line, state, inside)
        elif app:
            self.wrapped = f"`{name}` at {rel}:{e.line} is used for the whole app"
        else:
            self.guarded.add(target)

    def call(self, rel: str, e: Expr, state: str, inside: str) -> None:
        if e.name == "mount" and e.receiver is None:
            self.mount(rel, e, state)
        elif e.name == "draw" and e.receiver is None and e.args and e.args[0].kind in ("sym", "str") \
                and "config/routes" in rel:
            drawn = f"{rel.split('config/routes')[0]}config/routes/{e.args[0].value}.rb"
            self.draws.setdefault(drawn, []).append(state)
        elif e.name in ("use", "insert_before", "insert_after", "unshift") and e.args:
            names = [const_name(a) for a in e.args]
            name = names[-1] if e.name.startswith("insert") else names[0]
            if name == "BetterErrors::Middleware":
                self.sites.append(_Site(name, rel, e.line, state or "open"))
            elif name.startswith("Rack::Auth::") and state != "dev":
                self.auth(rel, e, name, state, inside)
        if e.block is None:
            return
        inner = state
        if e.name == "configure" and e.args:
            named = {str(a.value) for a in e.args}
            inner = "dev" if named <= _DEV_GROUPS else state
        elif e.name == "constraints" or "constraints" in e.kwargs:
            inner = state or "cond"
        elif e.name in ("authenticate", "authenticated") and e.receiver is None:
            inner = state or "login"
        if e.name == "map" and e.args:
            inside = f'inside `map "{e.args[0].value}"`'
        elif e.name not in ("configure", "after_initialize", "to_prepare", "draw"):
            inside = inside or f"inside a `{e.name}` block"
        self.walk(rel, e.block.body, inner, inside)

    def logins(self, target: str | None) -> list[str]:
        """What was found of a login that does not settle whether `target` is behind one."""
        return ([self.wrapped] if self.wrapped else []) + [text for t, text in self.notes if t in ("", target)]

    def mount(self, rel: str, e: Expr, state: str) -> None:
        keys = [k[len("<const:"):-1] for k in e.kwargs if k.startswith("<const:")]
        target = keys[0] if keys else (const_name(e.args[0]) if e.args else "")
        if target not in API_CONSOLES and target != "LetterOpenerWeb::Engine":
            return
        path = e.kwargs.get(f"<const:{target}>") if keys else e.kwargs.get("at")
        route = self.mounted.get((rel, e.line, target))
        auth = (route.meta.get("auth") or {}).get("state") if route is not None else None
        # A mounted app without a login wrapper is `unknown` to the auth engine; these ones bring no login of their own.
        if not state:
            state = "cond" if "constraints" in e.kwargs else ("login" if auth == "protected" else "open")
        where = route.path if route is not None else (str(path.value) if path is not None and path.kind == "str" else "")
        self.sites.append(_Site(target, rel, e.line, state, where))


def _rank(state: str) -> int:
    """Most open first."""
    return 2 if state.startswith("env:") else {"": 0, "open": 0, "cond": 1, "login": 3, "dev": 4}[state]


def _dev_gems(project: RubyProject) -> list[tuple[str, deps.Gem, bool]]:
    """(name, gem line, ships outside development) for each listed development tool."""
    apps = [a for a in deps.applications(project.root) if a.gemfile]
    found: dict[str, tuple] = {}
    for app in apps:
        for gem in deps.read_gemfile(project, app.gemfile).gems:
            if gem.name not in DEV_GEMS:
                continue
            ships = not gem.groups or not gem.groups <= _DEV_GROUPS
            if gem.name not in found or ships:
                found[gem.name] = (gem.name, gem, ships)
    return list(found.values())


def _where(sites: list[_Site]) -> str:
    return sites[0].state[4:] if sites and sites[0].state.startswith("env:") else "production"


def _condition(site: _Site) -> str:
    if site.state.startswith("env:"):
        return f"only in {site.state[4:]}"
    return "with no condition seen on it" if site.state == "open" else "under a condition that was not evaluated"


def _inv001(project: RubyProject, routes: list[Route]) -> list[Finding]:
    scanner = _Scanner(project, routes)
    out: list[Finding] = []
    for name, gem, ships in _dev_gems(project):
        target = DEV_GEMS[name]
        sites = [s for s in scanner.sites if s.target == target]
        live = sorted((s for s in sites if s.state not in ("dev", "login") and s.target not in scanner.guarded),
                      key=lambda s: _rank(s.state))
        if ships and sites and not live:
            continue                      # only mounted for development, or behind a login
        if not ships and (not live or live[0].state == "cond"):
            continue
        groups = f"in the group(s) {', '.join(sorted(gem.groups))}" if gem.groups else "outside any group"
        facts = [f"The Gemfile lists `{name}` {groups}" + (", under a condition" if gem.conditional else "")]
        if live:
            facts.append(f"{live[0].file}:{live[0].line} mounts or switches it on {_condition(live[0])}")
        else:
            facts.append("Nothing that mounts it or switches it on outside development was found")
        facts += scanner.logins(target)
        where = _where(live)
        file, line = (gem.file, gem.line) if ships else (live[0].file, live[0].line)
        out.append(rb_finding(
            "RB-INV-001", "medium", f"Development tool may be reachable in {where}: {name}",
            ". ".join(facts + [_TOOL[name]]) + f". REVIEW: check what {where} loads and who can reach it; checks added "
            "around it (routing constraints, middleware, initializers) are not all read.", file, line,
            confidence="REVIEW"))
    seen: set[str] = set()
    for s in sorted(scanner.sites, key=lambda s: _rank(s.state)):
        if s.target not in API_CONSOLES or s.state in ("dev", "login") or s.target in scanner.guarded \
                or s.target in seen:
            continue
        seen.add(s.target)
        what = API_CONSOLES[s.target]
        found = scanner.logins(s.target)
        why = "with no condition and no login" if s.state == "open" and not found else \
            "with no condition seen on it" if s.state == "open" else \
            _condition(s) if s.state.startswith("env:") else "under a condition or a check that was not evaluated"
        out.append(rb_finding(
            "RB-INV-001", "low", f"{what} may be public in {_where([s])}",
            ". ".join([f"{s.target} is mounted at {s.path or '(path not read)'} {why}", *found])
            + f". REVIEW: {what} describes the API to anyone who can open it.", s.file, s.line, confidence="REVIEW"))
    return out


def _versioned(route: Route):
    """(version, key without it) for a route under /vN/, else None."""
    if route.meta.get("kind") in _SKIP_KINDS or "{" in route.path:
        return None
    segs = [s for s in re.sub(r"\([^()]*\)", "", route.path).split("/") if s]
    for i, seg in enumerate(segs):
        m = _VERSION.match(seg)
        if m:
            tail = tuple(":" if s.startswith((":", "*")) else s for s in segs[i + 1:])
            if not tail:
                return None
            return tuple(int(x) for x in m.group(1).split(".")), (tuple(segs[:i]), tail)
    return None


def _inv002(routes: list[Route]) -> list[Finding]:
    groups: dict[tuple, list] = {}
    for r in routes:
        v = _versioned(r)
        if v is None:
            continue
        for verb in r.methods:
            groups.setdefault((str(verb).upper(), v[1]), []).append((v[0], r))
    found: dict[tuple, list] = {}
    for (verb, _), items in groups.items():
        for version, old in items:
            state = (old.meta.get("auth") or {}).get("state")
            if state not in ("unprotected", "anonymous"):
                continue
            newer = [r for v, r in items if v > version and (r.meta.get("auth") or {}).get("state") == "protected"]
            if newer:
                key = (old.meta.get("framework"), version, old.meta.get("controller") or old.file)
                found.setdefault(key, []).append((f"{verb} {old.path} (newer: {newer[0].path})", old))
    out = []
    for hits in found.values():
        labels = list(dict.fromkeys(label for label, _ in hits))
        more = f", and {len(labels) - 10} more" if len(labels) > 10 else ""
        r = hits[0][1]
        out.append(rb_finding(
            "RB-INV-002", "medium", "Older API version without the login the newer one requires",
            f"These older routes need no login while the same path in a newer version does: {', '.join(labels[:10])}{more}."
            " REVIEW: check whether the old version should still be served.",
            r.source_file or r.file, (r.source_start_line if r.source_file else None) or r.line, route=r,
            confidence="REVIEW"))
    return out


def inventory_findings(project: RubyProject, routes: list[Route]) -> list[Finding]:
    out: list[Finding] = []
    for rule, make in (("RB-INV-001", lambda: _inv001(project, routes)), ("RB-INV-002", lambda: _inv002(routes))):
        try:
            out += make()
        except Exception as e:  # noqa: BLE001 -- one failed rule must not lose the others
            project.gap(".", 1, f"ruby rule {rule} failed: {type(e).__name__}: {e}")
    return out
