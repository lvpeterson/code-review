"""Auth rules: RB-AUTHN-001/002, RB-AUTHZ-001..004 (`auth_findings`) and
RB-CSRF-001 (`csrf_findings`). They turn the per-route verdict in
`Route.meta["auth"]` (see auth.py) into findings. A route without a verdict is
treated as unknown, never skipped. RB-AUTHZ-001, RB-AUTHZ-003 and RB-CSRF-001
are always REVIEW: on real apps most of them were checks the rules do not follow
(an API key checked in the action, public pages, webhooks)."""
from __future__ import annotations

import re

from core.fsutil import read_text_safe
from core.models import Finding, Route
from core.unknown_auth import route_text
from languages.ruby.engine.auth import is_skip_callback_after
from languages.ruby.engine.explain import why_unknown
from languages.ruby.engine.findings import rb_finding
from languages.ruby.engine.ir import Expr, Stmt
from languages.ruby.engine.project import RubyProject
from languages.ruby.engine.tables import KNOWN_MOUNTED_APPS
from languages.ruby.engine.versions import version_at_least

_MUTATING = {"POST", "PUT", "PATCH", "DELETE", "ANY"}
_WRITE_VERBS = {"POST", "PUT", "PATCH", "DELETE", "ANY"}
# Ruling P: whole-name match (a bare prefix silenced `confirm_payment`, `reset_all`, `tokenize_card`).
_ANON_BY_DESIGN = re.compile(
    r"^(login|log_in|signin|sign_in|register|signup|sign_up|logout|log_out|signout|sign_out|token|tokens|refresh"
    r"|refresh_token|callback|callbacks|omniauth_callback|forgot_password|reset_password|password_reset"
    r"|confirm_email|confirmation|confirmations|passwords|sessions|registrations|unlock|unlocks)$", re.I)
_STATES = ("protected", "anonymous", "unprotected", "unknown")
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
    # Only stock Devise controllers (no project class); a project controller
    # reached through devise_for controllers: is treated like any other.
    return bool(m.get("devise_stock"))


def _auth(r: Route) -> dict:
    a = _meta(r).get("auth")
    if isinstance(a, dict) and a.get("state") in _STATES:
        return a
    if isinstance(a, dict) and a.get("state"):
        return {"state": "unknown", "source": "none", "reasons": [f"unrecognised auth state {a['state']}"],
                "notes": [], "authorization": []}
    return {"state": "unknown", "source": "none", "reasons": ["auth state was not resolved for this route"],
            "notes": [], "authorization": []}


def _last_segment(path: str) -> str:
    segs = [s for s in path.split("/") if s and not re.search(r"[:{}*()<>]", s)]
    return segs[-1] if segs else ""


def _action(r: Route) -> str:
    return str(_meta(r).get("action") or "")


def _by_design(r: Route) -> bool:
    return any(x and _ANON_BY_DESIGN.match(x.replace("-", "_")) for x in (_action(r), _last_segment(r.path)))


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
        # Same cache key as languages.ruby._base.cached_rails_routes: the routes are evaluated once per scan.
        got = project.cache.get("rb_rails_routes")
        if got is None:
            got = project.cache["rb_rails_routes"] = rails_routes(project)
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
                desc = f"{_where(r)} has no authenticator applying to it."
                assumed = [str(x) for x in (a.get("assumed") or [])]
                if assumed:
                    desc += (f" This assumes {'; '.join(assumed[:3])}"
                             f"{' and others' if len(assumed) > 3 else ''} (unresolved, nothing auth-like) do not "
                             "enforce login; check the route by hand if one of them does.")
                out.append(rb_finding("RB-AUTHN-001", sev, "Route without authentication",
                                      desc, r.file, r.line, route=r))
        elif state == "unknown":
            out.append(rb_finding("RB-AUTHN-002", "medium", "Route authentication could not be determined",
                                  f"{_where(r)}: " + route_text(a.get("why_unknown") or why_unknown(a.get("reasons") or [])),
                                  r.file, r.line, route=r, confidence="REVIEW"))
        elif state == "anonymous":
            state_changing = bool(verbs & _WRITE_VERBS) or _action(r) in _STATE_ACTION
            if (state_changing or _sensitive(r)) and not by_design and not _is_devise(r):
                out.append(rb_finding("RB-AUTHZ-001", "medium", "Anonymous access to a sensitive or state-changing route",
                                      f"{_where(r)} is reachable without authentication "
                                      "(authenticator skipped or open by design). Check by hand whether the action "
                                      "checks a key, token or signature itself.",
                                      r.file, r.line, route=r, confidence="REVIEW"))
        elif state == "protected":
            if (_sensitive(r) or admin_mount or _SENSITIVE_ACTION.search(_action(r))) and not a.get("authorization"):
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


def _scoped(e: Expr) -> bool:
    """if: / unless: / only: / except: present (the call may not apply to every action)."""
    return any(_opt(e, k) is not None for k in ("if", "unless", "only", "except"))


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


def _class_site(project: RubyProject, cls: str) -> tuple[str, int]:
    d = project.classes[cls].defs[0]
    return d.file, d.line


_VERIFY = ("verify_authorized", "verify_policy_scoped")
_PUNDIT = ("Pundit", "Pundit::Authorization")


def _pundit_finding(project: RubyProject, by_reason: dict[str, list[str]]) -> Finding:
    """One finding for the app, naming every controller, at the closest project
    class that all of them share and that has Pundit; else at the first one."""
    classes = sorted(c for group in by_reason.values() for c in group)
    lines = [project.ancestors(c) for c in classes]
    site = next((a for a in lines[0] if a in project.classes and project.classes[a].kind == "class"
                 and all(a in other for other in lines) and set(_PUNDIT) & set(project.ancestors(a))), classes[0])
    file, line = _class_site(project, site)
    count = "1 controller uses" if len(classes) == 1 else f"{len(classes)} controllers use"
    return rb_finding("RB-AUTHZ-003", "low", "Pundit authorization not enforced for every action",
                      f"{count} Pundit without a check that every action authorizes, so an action can forget it. Look "
                      "first at actions that read or change records; public pages may need no check. "
                      + "; ".join(f"{why}: {', '.join(group)}" for why, group in by_reason.items()) + ".",
                      file, line, confidence="REVIEW")


def _authz_coverage(project: RubyProject, routes: list[Route]) -> list[Finding]:
    out: list[Finding] = []
    classes = _routed_classes(project, routes)
    if not classes:
        return out
    cancan_gem = _gem_present(project, "cancancan")
    pundit: dict[str, list[str]] = {}
    for cls in sorted(classes):
        anc = project.ancestors(cls)
        calls = _calls(project, cls)
        file, line = _class_site(project, cls)
        if set(_PUNDIT) & set(anc):
            verify: set[str] = set()
            cond_verify = False
            odd_skip = False
            skipped: set[str] = set()
            for c, nested in calls:
                if re.match(r"^(?:(?:prepend|append)_)?after_(?:action|filter)$", c.name):
                    names = {n for n in _names(c) if n in _VERIFY}
                    if names and (nested or _scoped(c)):
                        cond_verify = True
                    else:
                        verify |= names
                elif re.match(r"^skip_after_(?:action|filter)$", c.name) or is_skip_callback_after(c):
                    args = c.args[2:] if c.name == "skip_callback" else c.args
                    skipped |= {a.value.lstrip(":") for a in args
                                if a.kind in ("sym", "str") and isinstance(a.value, str)
                                and a.value.lstrip(":") in _VERIFY}
                    if any(a.kind not in ("sym", "str", "hash") for a in args):
                        odd_skip = True
            if not verify or skipped or odd_skip:
                if skipped:
                    why = "verify_authorized / verify_policy_scoped is skipped"
                elif cond_verify:
                    why = "verify_authorized / verify_policy_scoped only conditionally or nested"
                elif odd_skip:
                    why = "a skip_after_action with a non-literal callback that may skip verify_authorized"
                else:
                    why = "no after_action verify_authorized or verify_policy_scoped"
                pundit.setdefault(why, []).append(cls)
        cancan_user = "CanCan::ControllerAdditions" in anc or any(
            c.name in ("check_authorization", "skip_authorization_check", "load_and_authorize_resource",
                       "authorize_resource") for c, _ in calls)
        if cancan_gem and cancan_user:
            check = any(c.name == "check_authorization" for c, _ in calls)
            skip = any(c.name == "skip_authorization_check" for c, _ in calls)
            if not check or skip:
                why = "skip_authorization_check is used" if skip else "check_authorization is not declared"
                out.append(rb_finding("RB-AUTHZ-003", "low", "CanCanCan authorization not enforced for the controller",
                                      f"{cls} uses CanCanCan but {why}, so an action can forget to authorize.",
                                      file, line, confidence="REVIEW"))
    if pundit:
        out.append(_pundit_finding(project, pundit))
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


def _skip_hits_write(c: Expr, write_actions: set[str]) -> bool:
    """The skip applies, or may apply, to an action reached by a non-GET route."""
    only, exc = _symlist(_opt(c, "only")), _symlist(_opt(c, "except"))
    if only is False or exc is False:
        return bool(write_actions)
    hit = set(write_actions)
    if only is not None:
        hit &= only
    if exc is not None:
        hit -= exc
    return bool(hit)


def _unresolved_controllers(project: RubyProject, routes: list[Route]) -> list[Finding]:
    """A routed, non-Devise Rails controller whose class is not a plain project class: CSRF is not verified."""
    out: list[Finding] = []
    seen: set[str] = set()
    for r in routes:
        m = _meta(r)
        if m.get("framework") != "rails" or _is_devise(r) or m.get("kind") in _NOT_CONTROLLER_KINDS:
            continue
        ref = _controller(r)
        if not ref or ref in seen:
            continue
        cls = _ctrl_class(project, ref)
        info = project.classes.get(cls) if cls else None
        if info is not None and info.kind == "class":
            continue
        seen.add(ref)
        project.gap(r.file, r.line, f"controller {cls or ref} not resolved to a project class: CSRF not verified")
        out.append(rb_finding("RB-CSRF-001", "low", "Controller not resolved; CSRF protection not verified",
                              f"Route {_where(r)} targets controller {ref!r} ({cls or 'unnamed'}), which is not a "
                              "class in the project, so its CSRF protection could not be checked.",
                              r.file, r.line, route=r, confidence="REVIEW"))
    return out


_DEFAULT_FORGERY_RE = re.compile(r"default_protect_from_forgery\s*=\s*(true|false)")


def _default_forgery_setting(project: RubyProject) -> tuple[bool, str, int] | None:
    """The last `default_protect_from_forgery = true|false` under config/: (value, file, line), or None."""
    key = "csrf_default_forgery"
    if key in project.cache:
        return project.cache[key]
    found: tuple[bool, str, int] | None = None
    cfg = project.root / "config"
    if cfg.is_dir():
        for path in sorted(cfg.rglob("*.rb")):
            for i, ln in enumerate(read_text_safe(path).splitlines(), 1):
                m = _DEFAULT_FORGERY_RE.search(ln.split("#", 1)[0])
                if m:
                    found = (m.group(1) == "true", path.relative_to(project.root).as_posix(), i)
    project.cache[key] = found
    return found


def _rails_csrf(project: RubyProject, routes: list[Route]) -> list[Finding]:
    out: list[Finding] = _unresolved_controllers(project, routes)
    v = project.versions
    version = v.load_defaults or v.rails
    dflt = _default_forgery_setting(project)
    for cls, rs in sorted(_routed_classes(project, routes).items()):
        anc = project.ancestors(cls)
        is_api = "ActionController::API" in anc
        forgery_module = "ActionController::RequestForgeryProtection" in anc
        if is_api and not forgery_module:
            continue
        file, line = _class_site(project, cls)
        calls = _calls(project, cls)
        write_actions = {_action(r) for r in rs if not _verbs(r) <= {"GET", "HEAD", "OPTIONS"}}
        pfg = [(c, n) for c, n in calls if c.name == "protect_from_forgery"]
        reasons: list[tuple[str, str, str]] = []
        for c, _ in calls:
            skip = c.name == "skip_forgery_protection" or (
                re.match(r"^skip_before_(?:action|filter)$", c.name) and "verify_authenticity_token" in _names(c))
            if not skip:
                continue
            if _skip_hits_write(c, write_actions):
                reasons.append(("medium", "CSRF protection disabled for a state-changing action",
                                f"{cls} disables forgery protection (line {c.line}) for an action reached by a "
                                "non-GET route."))
        if pfg:
            c = pfg[-1][0]   # the effective declaration: last in root-first order
            w = _opt(c, "with")
            if w is not None and isinstance(w.value, str) and w.value.lstrip(":") == "null_session":
                if any(_auth(r)["state"] == "protected" and _SESSION_AUTH.search(str(_auth(r).get("source")))
                       for r in rs):
                    reasons.append(("medium", "null_session CSRF strategy on a session-authenticated controller",
                                    f"{cls} uses protect_from_forgery with: :null_session (line {c.line}) but its "
                                    "routes are authenticated by a session, so a forged request is processed as an "
                                    "unauthenticated one instead of being rejected; confirm this is intended."))
        confirmed = any(not n and not _scoped(c) for c, n in pfg)
        lv = False if is_api else version_at_least(version, "5.2")   # API default protection does not apply
        # The default only applies with config.load_defaults >= 5.2 (or an explicit
        # default_protect_from_forgery = true): the installed Rails version alone does not say.
        defaults_unconfirmed = False
        if not is_api and dflt is not None:
            lv = dflt[0]
        elif not is_api and lv is True and v.load_defaults is None:
            lv, defaults_unconfirmed = None, True
        base_default = lv is True and "ActionController::Base" in anc
        if not confirmed:
            if pfg:
                if not base_default:
                    reasons.append(("medium", "protect_from_forgery is conditional or scoped",
                                    f"{cls} declares protect_from_forgery only conditionally, for some actions or "
                                    "nested in a block, and no default protection is known to apply."))
            elif lv is False:
                if not is_api and dflt is not None:
                    why = (f"default_protect_from_forgery is set to false ({dflt[1]}:{dflt[2]}), which disables "
                           "the default protection.")
                elif is_api:
                    why = "ActionController::API does not enable it by default."
                else:
                    why = f"Rails {version} does not enable it by default."
                reasons.append(("medium", "No CSRF protection configured",
                                f"{cls} has no protect_from_forgery in its ancestry and " + why))
            elif defaults_unconfirmed:
                reasons.append(("low", "CSRF default protection not confirmed",
                                f"{cls} has no protect_from_forgery in its ancestry and config.load_defaults is not "
                                f"set, so Rails {v.rails}'s default protection (default_protect_from_forgery) is not "
                                "confirmed."))
            elif lv is None:
                reasons.append(("low", "CSRF protection could not be confirmed",
                                f"{cls} has no protect_from_forgery in its ancestry and the Rails version is "
                                "unknown."))
        seen: set[str] = set()
        for sev, title, desc in reasons:
            if title in seen:
                continue
            seen.add(title)
            out.append(rb_finding("RB-CSRF-001", sev, title, desc, file, line, confidence="REVIEW"))
    return out


def _expr_words(e: Expr | None) -> set[str]:
    out: set[str] = set()

    def walk(x: Expr) -> None:
        if isinstance(x.value, str):
            out.add(x.value.lstrip(":"))
        for a in x.args:
            walk(a)
        out.update(k.lstrip(":") for k in x.kwargs)
        for a in x.kwargs.values():       # not the dynamic keys: a word found here switches a protection on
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
        if _is_devise(r) or _meta(r).get("kind") in _NOT_CONTROLLER_KINDS or not (_verbs(r) & {"GET", "ANY"}):
            continue
        name = _action(r) or (_last_segment(r.path) if _meta(r).get("framework") != "rails" else "")
        if name and _GET_MUTATING.match(name):
            out.append(rb_finding("RB-CSRF-001", "low", "State-changing action reachable by GET",
                                  f"{_where(r)} ({name}) looks state-changing but is reachable with GET, which "
                                  "CSRF protection does not cover.", r.file, r.line, route=r, confidence="REVIEW"))
    return out
