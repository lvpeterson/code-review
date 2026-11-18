"""Auth rules: RB-AUTHN-001/002, RB-AUTHZ-001..004 (`auth_findings`) and
RB-CSRF-001 (`csrf_findings`). They turn the per-route verdict in
`Route.meta["auth"]` (see auth.py) into findings. A route without a verdict is
treated as unknown, never skipped."""
from __future__ import annotations

import re

from core.fsutil import read_text_safe
from core.models import Finding, Route
from languages.ruby.engine.findings import rb_finding
from languages.ruby.engine.ir import Expr, Stmt
from languages.ruby.engine.project import RubyProject
from languages.ruby.engine.tables import KNOWN_MOUNTED_APPS
from languages.ruby.engine.versions import version_at_least

_MUTATING = {"POST", "PUT", "PATCH", "DELETE", "ANY"}
_WRITE_VERBS = {"POST", "PUT", "PATCH", "DELETE"}
_ANON_BY_DESIGN = re.compile(
    r"^(login|signin|register|signup|logout|signout|token|refresh|callback|forgot|reset|confirm)", re.I)
_SENSITIVE = re.compile(r"(?i)admin|manage|role|permission|setting|config")
_SENSITIVE_ACTION = re.compile(r"(?i)^(delete|remove|purge|approve|grant|revoke|reset|impersonate)")
_STATE_ACTION = {"create", "update", "destroy"}
_GET_MUTATING = re.compile(r"(?i)^(create|update|destroy|delete|remove)")
_SESSION_AUTH = re.compile(r"(?i)authenticate_(?!or_request)\w*!|devise|authenticate\b|current_user|session|warden")
_ROUTES_FILE = "config/routes.rb"
_NOT_CONTROLLER_KINDS = ("redirect", "mounted-app", "engine")


def _meta(r: Route) -> dict:
    return r.meta if isinstance(r.meta, dict) else {}


def _verbs(r: Route) -> set[str]:
    v = {str(m).upper() for m in r.methods}
    return v or {"ANY"}


def _is_devise(r: Route) -> bool:
    m = _meta(r)
    return bool(m.get("devise") or (m.get("ctx") or {}).get("devise"))


def _auth(r: Route) -> dict:
    a = _meta(r).get("auth")
    if isinstance(a, dict) and a.get("state"):
        return a
    return {"state": "unknown", "source": "none", "reasons": ["auth state was not resolved for this route"],
            "notes": [], "authorization": []}


def _last_segment(path: str) -> str:
    segs = [s for s in path.split("/") if s and not re.search(r"[:{}*()<>]", s)]
    return segs[-1] if segs else ""


def _action(r: Route) -> str:
    return str(_meta(r).get("action") or "")


def _by_design(r: Route) -> bool:
    return any(x and _ANON_BY_DESIGN.match(x) for x in (_action(r), _last_segment(r.path)))


def _controller(r: Route) -> str:
    return str(_meta(r).get("controller") or "")


def _sensitive(r: Route) -> bool:
    return bool(_SENSITIVE.search(_controller(r)) or _SENSITIVE.search(r.path))


def _ctrl_class(project: RubyProject, ref: str) -> str:
    if not ref:
        return ""
    if "/" not in ref and ref[:1].isupper():
        return ref
    return project.controller_for(ref)


def _where(r: Route) -> str:
    return f"{'/'.join(r.methods) or 'ANY'} {r.path}"


# -- RB-AUTHN / RB-AUTHZ ------------------------------------------------------
def _routes_file_finding(project: RubyProject) -> Finding | None:
    path = project.root / "config" / "routes.rb"
    if not path.is_file() or not read_text_safe(path).strip():
        return None
    from languages.ruby.engine.rails_routes import rails_routes
    try:
        got = rails_routes(project)
        why = "yielded no routes"
    except Exception as e:  # noqa: BLE001 -- unresolved routes are a review item, never clean
        got = []
        why = f"could not be evaluated ({type(e).__name__}: {e})"
    if got:
        return None
    return rb_finding("RB-AUTHN-002", "medium", "Rails routes could not be resolved",
                      f"config/routes.rb exists but {why}; no route was checked for authentication.",
                      _ROUTES_FILE, 1, confidence="REVIEW")


def auth_findings(project: RubyProject, routes: list[Route]) -> list[Finding]:
    out: list[Finding] = []
    f = _routes_file_finding(project)
    if f is not None:
        out.append(f)
    for r in routes:
        a = _auth(r)
        state = a["state"]
        meta = _meta(r)
        kind = meta.get("kind")
        verbs = _verbs(r)
        by_design = _by_design(r)
        const = meta.get("mount")
        admin_mount = (kind == "mounted-app" and const in KNOWN_MOUNTED_APPS
                       and KNOWN_MOUNTED_APPS[const].get("admin") is True)

        if admin_mount and state != "protected":
            if state == "unknown":
                out.append(rb_finding("RB-AUTHZ-004", "medium", "Admin tool mounted with unknown authentication",
                                      f"{const} is mounted at {r.path} and its authentication could not be "
                                      "determined: " + "; ".join(a.get("reasons") or ["unresolved"]),
                                      r.file, r.line, route=r, confidence="REVIEW"))
            else:
                out.append(rb_finding("RB-AUTHZ-004", "high", "Admin tool mounted without authentication",
                                      f"{const} is mounted at {r.path} with no authentication constraint "
                                      f"(state: {state}).", r.file, r.line, route=r))

        if state == "unprotected":
            if not (by_design or _is_devise(r) or kind == "redirect" or admin_mount):
                sev = "high" if verbs & _MUTATING else "medium"
                out.append(rb_finding("RB-AUTHN-001", sev, "Route without authentication",
                                      f"{_where(r)} has no authenticator applying to it.", r.file, r.line, route=r))
        elif state == "unknown":
            out.append(rb_finding("RB-AUTHN-002", "medium", "Route authentication could not be determined",
                                  f"{_where(r)}: " + "; ".join(a.get("reasons") or ["unresolved"]),
                                  r.file, r.line, route=r, confidence="REVIEW"))
        elif state == "anonymous":
            state_changing = bool(verbs & _WRITE_VERBS) or _action(r) in _STATE_ACTION
            if (state_changing or _sensitive(r)) and not by_design:
                out.append(rb_finding("RB-AUTHZ-001", "medium", "Anonymous access to a sensitive or state-changing route",
                                      f"{_where(r)} is reachable without authentication "
                                      "(authenticator skipped or open by design).", r.file, r.line, route=r))
        elif state == "protected":
            if (_sensitive(r) or _SENSITIVE_ACTION.search(_action(r))) and not a.get("authorization"):
                out.append(rb_finding("RB-AUTHZ-002", "medium", "Sensitive route authenticated but not authorized",
                                      f"{_where(r)} requires a login but no authorization check "
                                      "(policy, ability or role check) was found.",
                                      r.file, r.line, route=r, confidence="REVIEW"))
    out.extend(_authz_coverage(project, routes))
    return out


# -- class-level statement scan -------------------------------------------------
def _flat(stmts: list[Stmt], nested: bool = False):
    for s in stmts:
        if s.expr is not None and s.expr.kind == "call" and s.expr.receiver is None:
            yield s.expr, nested
        if s.then or s.orelse:
            yield from _flat(s.then, True)
            yield from _flat(s.orelse, True)


def _calls(project: RubyProject, cls: str):
    return [(c, n) for _, s in project.class_body(cls) for c, n in _flat([s])]


def _names(e: Expr) -> list[str]:
    return [a.value.lstrip(":") for a in e.args if a.kind in ("sym", "str") and isinstance(a.value, str)]


def _routed_classes(project: RubyProject, routes: list[Route]) -> dict[str, list[Route]]:
    out: dict[str, list[Route]] = {}
    for r in routes:
        m = _meta(r)
        if m.get("framework") != "rails" or _is_devise(r) or m.get("kind") in _NOT_CONTROLLER_KINDS:
            continue
        cls = _ctrl_class(project, _controller(r))
        if cls and cls in project.classes and project.classes[cls].kind == "class":
            out.setdefault(cls, []).append(r)
    return out


def _gem_present(project: RubyProject, gem: str) -> bool:
    g = read_text_safe(project.root / "Gemfile")
    lock = read_text_safe(project.root / "Gemfile.lock")
    return bool(re.search(rf"""^\s*gem\s+["']{re.escape(gem)}["']""", g, re.M)
                or re.search(rf"^    {re.escape(gem)} \(", lock, re.M))


_FRAMEWORK_PREFIXES = ("ActionController::", "Pundit", "CanCan", "Devise::", "ActiveSupport::")


def _uncertain_class(project: RubyProject, cls: str) -> bool:
    """A negative ("X is not declared") is only a review item when a partial
    class or an opaque non-framework ancestor could hide the declaration."""
    for a in project.ancestors(cls):
        info = project.classes.get(a)
        if info is None:
            if not a.startswith(_FRAMEWORK_PREFIXES):
                return True
        elif info.partial:
            return True
    return False


def _class_site(project: RubyProject, cls: str) -> tuple[str, int]:
    d = project.classes[cls].defs[0]
    return d.file, d.line


_VERIFY = ("verify_authorized", "verify_policy_scoped")


def _authz_coverage(project: RubyProject, routes: list[Route]) -> list[Finding]:
    out: list[Finding] = []
    classes = _routed_classes(project, routes)
    if not classes:
        return out
    pundit_gem, cancan_gem = _gem_present(project, "pundit"), _gem_present(project, "cancancan")
    for cls in sorted(classes):
        anc = project.ancestors(cls)
        calls = _calls(project, cls)
        file, line = _class_site(project, cls)
        conf = "REVIEW" if _uncertain_class(project, cls) else None
        if pundit_gem or "Pundit" in anc or "Pundit::Authorization" in anc:
            verify: set[str] = set()
            skipped: set[str] = set()
            for c, _nested in calls:
                if re.match(r"^(?:(?:prepend|append)_)?after_(?:action|filter)$", c.name):
                    verify |= {n for n in _names(c) if n in _VERIFY}
                elif re.match(r"^skip_after_(?:action|filter)$", c.name):
                    skipped |= {n for n in _names(c) if n in _VERIFY}
            if not verify or skipped:
                why = ("verify_authorized / verify_policy_scoped is skipped" if skipped
                       else "no after_action verify_authorized or verify_policy_scoped")
                out.append(rb_finding("RB-AUTHZ-003", "low", "Pundit authorization not enforced for the controller",
                                      f"{cls} uses Pundit but has {why}, so an action can forget to authorize.",
                                      file, line, confidence=conf))
        if cancan_gem:
            check = any(c.name == "check_authorization" for c, _ in calls)
            skip = any(c.name == "skip_authorization_check" for c, _ in calls)
            if not check or skip:
                why = "skip_authorization_check is used" if skip else "check_authorization is not declared"
                out.append(rb_finding("RB-AUTHZ-003", "low", "CanCanCan authorization not enforced for the controller",
                                      f"{cls} uses CanCanCan but {why}, so an action can forget to authorize.",
                                      file, line, confidence=conf))
    return out


# -- RB-CSRF-001 ------------------------------------------------------------------
def _opt(e: Expr, key: str) -> Expr | None:
    if key in e.kwargs:
        return e.kwargs[key]
    for a in e.args:
        if a.kind == "hash" and key in a.kwargs:
            return a.kwargs[key]
    return None


def _symlist(e: Expr | None):
    """None when absent, False when not a literal list, else a set of names."""
    if e is None:
        return None
    if e.kind in ("sym", "str") and isinstance(e.value, str):
        return {e.value.lstrip(":")}
    if e.kind == "array":
        out = set()
        for a in e.args:
            if a.kind not in ("sym", "str") or not isinstance(a.value, str):
                return False
            out.add(a.value.lstrip(":"))
        return out
    return False


def _skip_scope(c: Expr, write_actions: set[str]) -> tuple[bool, bool]:
    """-> (applies to a non-GET action, certain)."""
    only, exc = _symlist(_opt(c, "only")), _symlist(_opt(c, "except"))
    cond = _opt(c, "if") is not None or _opt(c, "unless") is not None
    if only is False or exc is False:
        return bool(write_actions), False
    hit = set(write_actions)
    if only is not None:
        hit &= only
    if exc is not None:
        hit -= exc
    return bool(hit), not cond


def _rails_csrf(project: RubyProject, routes: list[Route]) -> list[Finding]:
    out: list[Finding] = []
    v = project.versions
    version = v.load_defaults or v.rails
    for cls, rs in sorted(_routed_classes(project, routes).items()):
        anc = project.ancestors(cls)
        if "ActionController::API" in anc and "ActionController::RequestForgeryProtection" not in anc:
            continue
        file, line = _class_site(project, cls)
        calls = _calls(project, cls)
        write_actions = {_action(r) for r in rs if not _verbs(r) <= {"GET", "HEAD", "OPTIONS"}}
        uncertain_cls = _uncertain_class(project, cls)
        pfg = [(c, n) for c, n in calls if c.name == "protect_from_forgery"]
        reasons: list[tuple[str, str, str, str | None]] = []
        for c, nested in calls:
            skip = c.name == "skip_forgery_protection" or (
                re.match(r"^skip_before_(?:action|filter)$", c.name) and "verify_authenticity_token" in _names(c))
            if not skip:
                continue
            hit, certain = _skip_scope(c, write_actions)
            if hit:
                reasons.append(("medium", "CSRF protection disabled for a state-changing action",
                                f"{cls} disables forgery protection (line {c.line}) for an action reached by a "
                                "non-GET route.", None if certain and not nested else "REVIEW"))
        for c, _n in pfg:
            w = _opt(c, "with")
            if w is not None and isinstance(w.value, str) and w.value.lstrip(":") == "null_session":
                if any(_auth(r)["state"] == "protected" and _SESSION_AUTH.search(str(_auth(r).get("source")))
                       for r in rs):
                    reasons.append(("medium", "null_session CSRF strategy on a session-authenticated controller",
                                    f"{cls} uses protect_from_forgery with: :null_session (line {c.line}) but its "
                                    "routes are authenticated by a session, so a forged request is processed as an "
                                    "unauthenticated one instead of being rejected; confirm this is intended.", None))
                break
        if not pfg:
            lv = version_at_least(version, "5.2")
            if lv is False:
                reasons.append(("medium", "No CSRF protection configured",
                                f"{cls} has no protect_from_forgery in its ancestry and Rails {version} does not "
                                "enable it by default.", "REVIEW" if uncertain_cls else None))
            elif lv is None:
                reasons.append(("low", "CSRF protection could not be confirmed",
                                f"{cls} has no protect_from_forgery in its ancestry and the Rails version is "
                                "unknown.", "REVIEW"))
        for sev, title, desc, conf in reasons:
            out.append(rb_finding("RB-CSRF-001", sev, title, desc, file, line, confidence=conf))
    return out


def _expr_words(e: Expr | None) -> set[str]:
    out: set[str] = set()

    def walk(x: Expr) -> None:
        if isinstance(x.value, str):
            out.add(x.value.lstrip(":"))
        for a in x.args:
            walk(a)
        for k, a in x.kwargs.items():
            out.add(k.lstrip(":"))
            walk(a)
    if e is not None:
        walk(e)
    return out


def _sinatra_csrf(project: RubyProject) -> list[Finding]:
    from languages.ruby.engine.sinatra_routes import sinatra_apps
    out: list[Finding] = []
    apps, sroutes = sinatra_apps(project)
    by_app: dict[str, list] = {}
    for sr in sroutes:
        by_app.setdefault(sr.app, []).append(sr)
    for app in apps:
        own = by_app.get(app.name)
        if not own:
            continue
        s = app.settings.get("sessions")
        sessions = s is not None and s.kind not in ("false", "nil")
        mw = app.middleware
        sess_mw = any(m[0].startswith("Rack::Session") for m in mw)
        guard = any(m[0] in ("Rack::Protection::AuthenticityToken", "Rack::Csrf") and not m[3] for m in mw)
        prot = app.settings.get("protection")
        if prot is not None and prot.kind != "false" and "authenticity_token" in _expr_words(prot):
            guard = True
        if (sessions or sess_mw) and not guard:
            file, line = _class_site(project, app.name) if app.name in project.classes else (own[0].file, own[0].line)
            out.append(rb_finding("RB-CSRF-001", "low", "Sinatra session app without token-based CSRF protection",
                                  f"{app.name} uses sessions but neither Rack::Protection::AuthenticityToken nor "
                                  "Rack::Csrf is enabled; Sinatra's default protection keeps only the Origin "
                                  "and remote-token checks, so this is a partial gap.",
                                  file, line, confidence="REVIEW"))
    return out


def csrf_findings(project: RubyProject, routes: list[Route]) -> list[Finding]:
    out = _rails_csrf(project, routes)
    out += _sinatra_csrf(project)
    for r in routes:
        if _is_devise(r) or _meta(r).get("kind") in _NOT_CONTROLLER_KINDS or "GET" not in _verbs(r):
            continue
        name = _action(r) or (_last_segment(r.path) if _meta(r).get("framework") != "rails" else "")
        if name and _GET_MUTATING.match(name):
            out.append(rb_finding("RB-CSRF-001", "low", "State-changing action reachable by GET",
                                  f"{_where(r)} ({name}) looks state-changing but is reachable with GET, which "
                                  "CSRF protection does not cover.", r.file, r.line, route=r))
    return out
