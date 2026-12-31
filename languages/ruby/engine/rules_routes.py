"""RB-AUTH-003, RB-RES-003 and RB-DES-001: limits on the route list.

All three are hints and always REVIEW. Route names are matched as whole words of the controller, action or a path
segment. One finding per cause (a controller's logins, the project's API, a kind of business flow), never one per
route. The auth verdict in `Route.meta["auth"]` is read, never changed.
"""
from __future__ import annotations

import re
from types import SimpleNamespace

from core.models import Finding, Route
from languages.ruby.engine import limit_evidence, limits as lim, throttle_forms
from languages.ruby.engine.auth import class_events, replay
from languages.ruby.engine.deny import expr_tree, walk_stmts
from languages.ruby.engine.findings import rb_finding
from languages.ruby.engine.project import RubyProject

_SKIP_KINDS = ("redirect", "mounted-app", "engine")
_WRITE = {"POST", "PUT", "PATCH", "ANY"}
_PARAM_CHARS = re.compile(r"[:{}*<>]")

_LOGIN = {"login", "log_in", "signin", "sign_in", "authenticate"}
_LOGIN_CONTROLLERS = {"session", "sessions", "login", "logins", "signin", "sign_in"}
_TOKEN = {"token", "tokens"}
_SECOND_FACTOR = {"otp", "totp", "mfa", "2fa", "two_factor", "second_factor", "one_time_password"}
_NOT_A_GUESS = {"new", "show", "edit", "index", "destroy", "delete", "enable", "disable", "setup", "settings",
                "backup_codes", "recovery_codes", "regenerate", "send", "resend", "deliver"}
_NOT_A_LOGIN = {"callback", "callbacks", "omniauth", "omniauth_callbacks", "passthru", "saml", "acs", "webhook",
                "webhooks", "refresh", "revoke", "introspect", "logout", "log_out", "signout", "sign_out"}
_NOT_A_FLOW = {"admin", "webhook", "webhooks", "callback", "callbacks", "notify", "notification", "notifications",
               "omniauth", "omniauth_callbacks", "saml", "setting", "settings"}
_SIGNUP = {"signup", "sign_up", "register"}
_REGISTRATIONS = {"registration", "registrations", "signup", "signups", "sign_up"}
_RESET = {"password_reset", "password_resets", "reset_password", "forgot_password", "forgotten_password"}
_INVITE = {"invitation", "invitations", "invite", "invites"}
_VOUCHER = {"voucher", "vouchers", "coupon", "coupons", "promo", "promo_code", "redeem", "redemption", "redemptions",
            "gift_card", "gift_cards"}
_CHECKOUT = {"checkout", "checkouts", "payment", "payments", "purchase", "purchases"}
_CODE = _SECOND_FACTOR | {"verify_code", "verification_code", "confirm_code", "check_code", "validate_code", "sms_code",
                          "verification", "verifications"}
_PARAM_READS = {"[]", "fetch", "require", "permit", "expect", "dig"}
_PASSWORD_CHECKS = {"valid_password?", "authenticate_by"}
_ACCOUNT = re.compile(r"(User|Account|Admin|Member)$")
_FLOWS = ("sign-up", "password reset", "invitation", "voucher redemption", "checkout or payment", "code verification")


def _terms(text: str) -> set[str]:
    """The whole words of a name, and each pair of neighbours joined by `_` (`sign-in` -> sign, in, sign_in)."""
    words = [w for w in re.split(r"[^a-z0-9]+", re.sub(r"(?<=[a-z])(?=[A-Z])", " ", text).lower()) if w]
    return set(words) | {f"{a}_{b}" for a, b in zip(words, words[1:])}


class _Site:
    """One route with its names split up."""

    def __init__(self, route: Route):
        m = route.meta
        self.route = route
        self.framework = m.get("framework")
        self.verbs = {str(v).upper() for v in route.methods} or {"ANY"}
        self.controller = str(m.get("controller") or "")
        rails = self.framework == "rails"
        parts = [p for p in re.split(r"/|::", self.controller) if p] if rails else []
        self.base = parts[-1].lower() if parts else ""
        self.action = str(m.get("action") or "").lower()
        path = re.sub(r"\([^()]*\)", "", route.path)
        segs = [s for s in path.split("/") if s]
        self.static = [s.lower().replace("-", "_") for s in segs if not _PARAM_CHARS.search(s)]
        self.has_param = any(_PARAM_CHARS.search(s) for s in segs)
        self.provider = ":provider" in segs
        self.last = _terms(self.static[-1]) if self.static else set()
        self.all_terms = _terms(self.base) | _terms(self.action)
        for s in self.static + [p.lower() for p in parts]:
            self.all_terms |= _terms(s)
        self.named = _terms(self.base) | _terms(self.action) | self.last
        self.all_terms |= _terms("_".join(self.static[-2:])) & _RESET      # /password/reset
        self.eval_path = re.sub(r":\w+", "1", path)
        self.prefix = _PARAM_CHARS.split(path)[0] if self.has_param else None
        self.state = (m.get("auth") or {}).get("state")

    def label(self) -> str:
        return f"{'/'.join(sorted(self.verbs))} {self.route.path}"


def _login_kind(s: _Site) -> str | None:
    """'login' | 'token' | 'second factor' for a route where a password or code can be guessed."""
    if not s.verbs & {"POST", "ANY"} or s.provider or s.all_terms & _NOT_A_LOGIN:
        return None
    if s.named & _SECOND_FACTOR:             # behind a login too: the password is known, the code is guessed
        return None if s.action in _NOT_A_GUESS or s.last & _NOT_A_GUESS else "second factor"
    if s.state == "protected" or s.action in ("new", "destroy", "delete"):
        return None
    if _terms(s.action) & _LOGIN or s.last & _LOGIN:
        return "login"
    last = s.static[-1] if s.static else ""
    if s.action == "token" or last in _TOKEN or (s.base in _TOKEN and s.action == "create"):
        return "token"
    if not s.has_param:
        if s.framework == "rails":
            if s.base in _LOGIN_CONTROLLERS and s.action == "create":
                return "login"
        elif last in ("session", "sessions"):
            return "login"
    return None


def _flow_kind(s: _Site, managed: set[str]) -> str | None:
    if not s.verbs & _WRITE or s.all_terms & _NOT_A_FLOW or s.provider or s.action in ("destroy", "delete"):
        return None
    post = bool(s.verbs & {"POST", "ANY"})
    anonymous = s.state != "protected"
    if anonymous and post:
        if _terms(s.action) & _SIGNUP or s.last & _SIGNUP \
                or ((s.base in _REGISTRATIONS or (s.static and s.static[-1] in _REGISTRATIONS))
                    and s.action in ("create", "")) \
                or (s.base == "users" and s.action == "create" and not s.has_param):
            return "sign-up"
        if s.base == "passwords" and s.action == "create":
            return "password reset"
    if anonymous and s.all_terms & _RESET:
        return "password reset"
    if s.all_terms & _INVITE and not s.all_terms & {"accept", "decline", "reject", "revoke"} and s.action != "update":
        return "invitation"
    if s.all_terms & _VOUCHER and not (s.action in ("create", "update") and s.controller in managed):
        return "voucher redemption"
    if s.all_terms & _CHECKOUT:
        return "checkout or payment"
    if s.all_terms & _CODE and s.action not in _NOT_A_GUESS:
        return "code verification"
    return None


def _from_params(e, holders: set[str]) -> bool:
    """Whether `e` reads the request parameters: `params...`, a `..._params` helper or a name that holds them."""
    while e is not None and e.receiver is not None:
        e = e.receiver
    if e is None:
        return False
    name = str(e.name or e.value)
    return name.endswith("params") or name in holders


def _holders(methods: list) -> set[str]:
    """The local variables that hold request parameters, and the helpers that return them."""
    out: set[str] = set()
    for m in methods:
        body = getattr(m, "body", [])
        for s in walk_stmts(body):
            if s.kind == "assign" and s.target is not None and s.target.kind == "lvar" and _from_params(s.expr, out):
                out.add(str(s.target.value))
        if body and getattr(m, "name", "") and _from_params(body[-1].expr, out):
            out.add(m.name)
    return out


def _reads_password(exprs: list, holders: set[str]) -> bool:
    """Whether a password is read from the request parameters (`params[:password]`, `expect(password)`)."""
    for e in exprs:
        if e.kind == "call" and e.name in _PARAM_READS and _from_params(e, holders) \
                and any(x.kind in ("sym", "str") and "password" in str(x.value)
                        for a in [*e.args, *e.kwargs.values()] for x in expr_tree(a)):
            return True
    return False


class _Checker:
    def __init__(self, project: RubyProject, routes: list[Route]):
        self.project = project
        self.limits = lim.Limits(project, any(r.meta.get("framework") == "rails" for r in routes))
        self.models = lim.devise_models(project)
        self.lock_off = lim.devise_lock_off(project)
        self.unread = lim.unread_devise(project)

    def cls(self, s: _Site) -> str | None:
        if not s.controller:
            return None
        if s.framework == "rails":
            return self.project.resolve_const(self.project.controller_for(s.controller), [])
        return s.controller if s.controller in self.project.classes else None

    def _block(self, s: _Site):
        """The handler block of a Sinatra or Grape route."""
        fir = self.project.files.get(s.route.file)
        if fir is None:
            return None
        for stmts in [fir.top] + [c.body for c in fir.classes]:
            for e in lim.walk_exprs(stmts):
                if e.kind == "call" and e.line == s.route.line and e.block is not None \
                        and e.name in ("get", "post", "put", "patch", "delete", "route"):
                    return SimpleNamespace(body=e.block.body)
        return None

    def code(self, s: _Site, cls: str | None):
        """(action method or block, call names of it and its callbacks, (name, doubt) of the callbacks)."""
        if s.framework != "rails":
            method = self._block(s)
            return method, lim.method_calls(self.project, cls, [method]), []
        if cls is None:
            return None, set(), []
        method = self.project.find_method(cls, s.action) if s.action else None
        methods = [method]
        try:
            active = replay(class_events(self.project, cls)[0], s.action)[0]
        except Exception as e:  # noqa: BLE001 -- the callbacks only add evidence of a limit
            self.project.gap(s.route.file, s.route.line, f"callbacks not read for limits: {type(e).__name__}: {e}")
            active = []
        callbacks = [(cb.name, cb.uncertain) for cb in active if cb.name]
        methods += [self.project.find_method(cls, name) for name, _ in callbacks]
        names = {name for name, _ in callbacks}
        return method, names | lim.method_calls(self.project, cls, methods), callbacks

    def checks_password(self, s: _Site) -> bool:
        """A POST action that reads a password and checks it, whatever the route is called."""
        if not s.verbs & {"POST", "ANY"} or s.provider or s.state == "protected":
            return False
        cls = self.cls(s)
        if s.framework == "rails":
            method = self.project.find_method(cls, s.action) if cls and s.action else None
        else:
            method = self._block(s)
        exprs = lim.method_exprs(self.project, cls, [method])
        calls = [e for e in exprs if e.kind == "call"]
        helpers = [self.project.find_method(cls, e.name) for e in calls if cls and e.receiver is None]
        if not _reads_password(exprs, _holders([m for m in helpers if m is not None] + [method])):
            return False
        if any(e.name in _PASSWORD_CHECKS or (e.name == "authenticate" and e.args) for e in calls):
            return True
        # `sign_in` alone also ends a sign-up or a reset
        saves = any(e.name in ("save", "save!", "update", "update!")
                    or (e.name in ("new", "create", "create!") and _ACCOUNT.search(lim.const_name(e.receiver)))
                    for e in calls)
        return not saves and any(e.name == "sign_in" for e in calls) \
            and _flow_kind(s, set()) not in ("sign-up", "password reset", "invitation")

    def lockable(self, s: _Site, method, names: set[str]) -> tuple[bool, list[str]]:
        meta = s.route.meta
        calls = list(lim.walk_exprs(method.body)) if method is not None else []
        backed = bool(meta.get("devise_stock")) \
            or (bool(meta.get("devise")) and s.action == "create"
                and (method is None or any(e.name in ("super", "zsuper") or e.value == "super" for e in calls))) \
            or "valid_for_authentication?" in names \
            or any(e.name in ("authenticate", "authenticate!") and e.receiver is not None
                   and "warden" in (e.receiver.name, str(e.receiver.value)) for e in calls)
        locking = {m for m, mods in self.models.items()
                   if "lockable" in mods and "<no lock>" not in mods and not self.lock_off}
        if not backed:
            if locking and names & {"valid_password?", "authenticate"}:
                return False, ["Devise lockable does not apply to a password check written in the action"]
            return False, []
        mapped = meta.get("devise_model")
        if mapped:
            chosen = {mapped}
        else:
            scope = s.static[-2] if len(s.static) > 1 else ""
            model = "".join(p[:1].upper() + p[1:] for p in scope.removesuffix("s").split("_"))
            chosen = {model} if model in self.models else set(self.models)
        if chosen and chosen <= locking:
            return True, []
        if mapped in self.unread:
            return False, [f"the Devise modules of {mapped} could not be read"]
        if mapped and locking:
            return False, [f"Devise lockable is on {', '.join(sorted(locking))}, not on {mapped}, "
                           "which this route signs in"]
        if chosen & locking:
            return False, ["not every Devise model that signs in with a password is lockable"]
        return False, []

    def coverage(self, s: _Site, login: str | None) -> tuple[bool, list[str], list[str]]:
        """(a limit is found, why something that looks like one was not counted, rules that could not be read)."""
        cls = self.cls(s)
        method, names, callbacks = self.code(s, cls)
        reasons: list[str] = []
        unread: list[str] = []
        checks = []
        if s.framework == "rails" and cls is not None:
            checks.append(lim.rails_rate_limit(self.project, cls, s.action))
        rails = s.framework == "rails"
        covered, why, unread = self.limits.rack_attack(self.request(s), rails)
        checks.append((covered, why))
        checks.append(self.limits.global_limiter("" if rails else cls or "", s.route.file if not rails else ""))
        invisible = (False, [])
        if rails and cls is not None:
            invisible = limit_evidence.invisible_captcha(self.project, cls, s.action, lim._symbols)
        checks.append(invisible)
        if limit_evidence.captcha(self.project, cls, method, callbacks):
            checks.append((True, []))
        else:
            checks.append((False, [f"`{n}` is not the condition that stops the request"
                                   for n in sorted(names) if limit_evidence.is_captcha_name(n)]))
        if login == "login":
            checks.append(self.lockable(s, method, names))
        for covered, why in checks:
            if covered:
                return True, [], []
            reasons += why
        if s.framework == "grape" and self.limits.api_throttle:
            reasons.append("a Grape `throttle` is used, which routes it covers is not read")
        return False, reasons + lim.homegrown(names), unread

    def request(self, s: _Site) -> throttle_forms.Request:
        verb = "POST" if "POST" in s.verbs or "ANY" in s.verbs else sorted(s.verbs)[0]
        pair = (s.controller.strip("/"), s.action) if s.framework == "rails" and s.controller else None
        return throttle_forms.Request(s.eval_path, verb, s.prefix, pair)

    def maybe_absent(self, sites: list[_Site]) -> str:
        models = sorted({s.route.meta.get("devise_model") for s in sites if s.route.meta.get("devise")} & self.unread)
        if not models:
            return ""
        return (f" The Devise modules of {', '.join(models)} could not be read, so a Devise route listed here may "
                "not exist.")


def _listed(sites: list[_Site]) -> str:
    labels = list(dict.fromkeys(s.label() for s in sites))
    more = f", and {len(labels) - 10} more" if len(labels) > 10 else ""
    return ", ".join(labels[:10]) + more


def _why(reasons: list[str], nothing: str, unread: list[str] = ()) -> str:
    reasons = list(dict.fromkeys(reasons))
    places = list(dict.fromkeys(unread))
    if places:
        more = f" and {len(places) - 5} more" if len(places) > 5 else ""
        reasons.insert(0, f"the Rack::Attack rules at {', '.join(places[:5])}{more} could not be read as a limit "
                          "for these paths")
    if not reasons:
        return f"REVIEW: {nothing}"
    return "REVIEW: no limit could be confirmed. " + "; ".join(reasons[:5]) + "."


def _finding(rule: str, severity: str, title: str, text: str, sites: list[_Site], file=None, line=None) -> Finding:
    first = sites[0].route
    f = rb_finding(rule, severity, title, text, file or first.file, line or first.line, route=first,
                   confidence="REVIEW")
    if any(s.route.meta.get("api_surface") for s in sites):
        f.api_surface = True
    return f


def _logins(check: _Checker, sites: list[_Site]) -> tuple[list[Finding], set[int]]:
    groups: dict[tuple, list] = {}
    seen: set[int] = set()
    for s in sites:
        kind = _login_kind(s) or ("login" if check.checks_password(s) else None)
        if kind is None:
            continue
        seen.add(id(s))
        covered, reasons, unread = check.coverage(s, kind)
        if not covered:
            # rules that cannot be read are one cause for the whole project
            key = ("",) if unread else (s.framework, s.controller or s.route.file)
            groups.setdefault(key, []).append((s, kind, reasons, unread))
    out = []
    for key, hits in groups.items():
        affected = [s for s, _, _, _ in hits]
        kinds = " and ".join(dict.fromkeys(k for _, k, _, _ in hits))
        r = affected[0].route
        unread = [p for _, _, _, places in hits for p in places]
        name = f" ({key[1]})" if len(key) > 1 else ""
        limited = "no limit on repeated attempts could be confirmed" if unread else "repeated attempts are not limited"
        text = (f"{_listed(affected)}{name} takes a password or code, and {limited}. "
                + _why([w for _, _, why, _ in hits for w in why], "no limit, lockout or captcha was found.", unread)
                + " A limit in a proxy or firewall in front of the app is not visible here.")
        out.append(_finding("RB-AUTH-003", "medium", f"No attempt limit found on {kinds}", text, affected,
                            r.source_file, r.source_start_line if r.source_file else None))
    return out, seen


def _flows(check: _Checker, sites: list[_Site], logins: set[int]) -> list[Finding]:
    managed = {s.controller for s in sites if s.base and s.action in ("edit", "update", "destroy")}
    groups: dict[str, list] = {}
    pooled: list = []
    for s in sites:
        kind = None if id(s) in logins else _flow_kind(s, managed)
        if kind is None:
            continue
        covered, reasons, unread = check.coverage(s, None)
        if covered:
            continue
        if unread:
            pooled.append((s, reasons, unread, kind))
        else:
            groups.setdefault(kind, []).append((s, reasons, unread, kind))
    out = []
    for hits in [groups[k] for k in _FLOWS if k in groups] + ([pooled] if pooled else []):
        affected = [s for s, _, _, _ in hits]
        found = {k for _, _, _, k in hits}
        kinds = ", ".join(k for k in _FLOWS if k in found)
        unread = [p for _, _, places, _ in hits for p in places]
        flow = "these flows" if len(found) > 1 else "this flow"
        text = (f"{_listed(affected)}: {flow} can be driven by a script as often as the client likes. "
                + _why([w for _, why, _, _ in hits for w in why], "no rate limit or captcha was found.", unread))
        if found & {"sign-up", "password reset"}:
            text += check.maybe_absent(affected)
        out.append(_finding("RB-DES-001", "low", f"Business flow without a limit: {kinds}", text, affected))
    return out


def _api_limit(check: _Checker, sites: list[_Site]) -> list[Finding]:
    api = [s for s in sites if s.route.meta.get("api_surface") is True]
    lm = check.limits
    if not api or lm.has_rate_limit:
        return []
    front = [lm.global_limiter("" if s.framework == "rails" else check.cls(s) or "",
                               "" if s.framework == "rails" else s.route.file) for s in api]
    if any(ok for ok, _ in front):
        return []
    reasons = [why for _, found in front for why in found]
    throttles = [r for r in lm.attack if r.kind == "throttle"]
    live = []
    for r in throttles:
        got = [throttle_forms.read(lm, r, check.request(s)) for s in api[:20]]
        if r.doubt:
            reasons.append(f"the Rack::Attack throttle at {r.file}:{r.line} may not apply: {r.doubt}")
        elif any(outcome in ("covered", "other") for outcome, _ in got):
            live.append(r)
        else:
            why = next((w for _, w in got if w), "it is not for these paths")
            reasons.append(f"the Rack::Attack throttle at {r.file}:{r.line} is not confirmed as a limit: {why}")
    if live:
        problem = lm.attack_problem(any(s.framework == "rails" for s in api))
        if problem is None:
            return []
        reasons.append(problem)
    elif not throttles and (lm.attack_seen or "rack-attack" in lm.gems):
        reasons.append("the rack-attack gem or Rack::Attack is there, but no throttle was found")
    if lm.api_throttle:
        if lm.gems & {"grape-attack", "grape-throttle", "grape_limiter"}:
            return []
        reasons.append("a Grape `throttle` is used, but no gem that provides it is listed")
    listed = sorted(lm.gems & set(lim._LIMITER_GEMS))
    if listed:
        reasons.append(f"the gem {listed[0]} is listed, but no use of it was found")
    text = (f"The project serves API routes ({_listed(api)}) and limits requests nowhere in its code. "
            + _why(reasons, "no `rate_limit`, Rack::Attack throttle or throttling middleware was found.")
            + " A limit in a gateway or proxy is not visible here.")
    return [_finding("RB-RES-003", "low", "API without rate limiting", text, api)]


def route_rule_findings(project: RubyProject, routes: list[Route]) -> list[Finding]:
    sites = [_Site(r) for r in routes if r.meta.get("kind") not in _SKIP_KINDS]
    if not sites:
        return []
    check = _Checker(project, routes)
    out: list[Finding] = []
    logins: set[int] = set()

    def run(rule: str, make) -> None:
        try:
            out.extend(make())
        except Exception as e:  # noqa: BLE001 -- one failed rule must not lose the others
            project.gap(".", 1, f"ruby rule {rule} failed: {type(e).__name__}: {e}")

    def login_findings() -> list[Finding]:
        found, seen = _logins(check, sites)
        logins.update(seen)
        return found

    run("RB-AUTH-003", login_findings)
    run("RB-DES-001", lambda: _flows(check, sites, logins))
    run("RB-RES-003", lambda: _api_limit(check, sites))
    return out
