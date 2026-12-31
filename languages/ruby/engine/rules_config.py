"""Rules that read settings: RB-CFG-001..005, RB-CRY-004, RB-LOG-001/005,
RB-SESS-001, RB-AUTH-001, RB-XSS-004, RB-DESER-001 (`config_findings`).

A finding without REVIEW needs a literal value, on a line that runs on every
production start, that nothing later sets again, and that is a weakness by
itself. Everything else is REVIEW."""
from __future__ import annotations

import re

from core.fsutil import read_text_safe
from core.models import Finding
from languages.ruby.engine.config import Setting, Settings, app_roots, default, rails_settings
from languages.ruby.engine.config_values import Regex, evaluate, truth, truthy
from languages.ruby.engine.findings import rb_finding
from languages.ruby.engine.ir import Expr
from languages.ruby.engine.iteration import iter_calls
from languages.ruby.engine.options import cookie_options, literal_of
from languages.ruby.engine.project import RubyProject
from languages.ruby.engine.rules_rack import (_can_leave, cookie_flags, cors_findings, secure_headers,
                                                sinatra_findings)
from languages.ruby.engine.versions import read_versions, version_at_least


def _gem_present(text: str, name: str) -> bool:
    return bool(re.search(rf"""^\s*gem\s*\(?\s*["']{name}["']|^ {{4}}{name} \(""", text, re.M))

_CSP_HEADER = re.compile(r"""["']content-security-policy["']""", re.I)


class _Rails:
    def __init__(self, project: RubyProject, root: str, out: list[Finding]):
        self.project, self.root, self.out = project, root, out
        self.settings: Settings = rails_settings(project, root)
        self.versions = read_versions(project.root / root) if root else project.versions
        base = project.root / root
        self.gems = read_text_safe(base / "Gemfile") + "\n" + read_text_safe(base / "Gemfile.lock")
        prod = root + "config/environments/production.rb"
        self.anchor = prod if prod in project.files else root + "config/application.rb"
        self.api_only = any(self.val(s).can_be(lambda v: v is True) for s in self.settings.get("config.api_only"))

    def val(self, s: Setting):
        return evaluate(self.project, s.value)

    def report(self, rule: str, severity: str, title: str, text: str, at, certain: bool) -> None:
        file, line = (at.file, at.line) if at is not None else (self.anchor, 1)
        self.out.append(rb_finding(rule, severity, title, text, file, line,
                                   confidence=None if certain else "REVIEW"))

    def judge(self, path: str, bad) -> tuple[Setting, bool] | None:
        """(write, certain) when a value of `path` that can hold in production is bad."""
        sets = self.settings.get(path)
        values = [self.val(s) for s in sets]
        for i, (s, v) in enumerate(zip(sets, values)):
            if v.can_be(bad):
                certain = i == 0 and s.certain and all(x.known and bad(x.value) for x in values)
                return s, certain
        return None

    def surely(self, path: str, good) -> bool:
        sets = self.settings.get(path)
        values = [self.val(s) for s in sets]
        return bool(sets) and sets[0].certain and all(x.known and good(x.value) for x in values)

    def ssl_stack(self) -> tuple[list[Setting], Setting | None]:
        """(the lines that put an SSL middleware into the stack, the line that takes it out again). A first argument
        of `insert_before` / `insert_after` is only a position; `swap` and `delete` remove it."""
        added, removed = [], None

        def ssl(a) -> bool:
            return a.kind == "const" and str(a.value) in ("ActionDispatch::SSL", "Rack::SSL", "Rack::SslEnforcer")

        for s in self.settings.all:
            if not s.path.startswith("config.middleware"):
                continue
            name = s.path[len("config.middleware"):]
            args = s.value.args if s.op == "call" else [s.value]
            if s.op == "delete" and not name and ssl(s.value):
                added, removed = [], s
                continue
            at = {".use": 0, "": 0 if s.op == "<<" else None, ".insert": 1, ".insert_before": 1,
                  ".insert_after": 1, ".swap": 1}.get(name)
            if at is not None and len(args) > at and ssl(args[at]):
                if s.certain:
                    added.append(s)
                    removed = None
            elif name == ".swap" and args and ssl(args[0]):
                added, removed = [], s
        return added, removed

    def ssl_middleware(self) -> bool:
        return bool(self.ssl_stack()[0])

    def controller_force_ssl(self) -> bool:
        head = self.root + "app/controllers/"
        return any(s.expr is not None and s.expr.kind == "call" and s.expr.name == "force_ssl" and s.expr.receiver is None
                   for rel, f in self.project.files.items() if rel.startswith(head)
                   for c in f.classes for s in c.body)

    def forces_ssl(self) -> bool:
        added, removed = self.ssl_stack()
        return bool(added) or (removed is None and self.surely("config.force_ssl", truthy))

    def tls_unread(self) -> bool:
        """force_ssl is set, but under a condition or to a value only the run time knows."""
        sets = self.settings.get("config.force_ssl")
        return bool(sets) and not self.ssl_middleware() and (
            not sets[0].certain or not all(v.known or (v.maybe and all(map(truthy, v.maybe)))
                                           for v in map(self.val, sets)))

    def redirect_off(self, s: Setting, value: Expr) -> bool:
        """May `redirect:` of ssl_options switch the redirect off for every request? ActionDispatch::SSL then does
        not mark cookies Secure either."""
        fir = self.project.files.get(s.file)
        value = literal_of(fir, value)
        if value.kind != "hash" or any(k.startswith("<") for k in value.kwargs):
            return True                                     # false, nil, or a value that cannot be read
        exclude = next((x for k, x in value.kwargs.items() if k.strip("\"':") == "exclude"), None)
        if exclude is None:
            return False
        exclude = literal_of(fir, exclude)
        blk = exclude.block
        if blk is not None and (exclude.kind == "lambda" or exclude.name in ("proc", "lambda", "new")):
            last = blk.body[-1] if blk.body else None
            return (last is not None and last.kind in ("expr", "return")
                    and truth(self.project, last.expr) is True and not _can_leave(blk.body[:-1]))
        v = evaluate(self.project, exclude)
        if not (v.known and not truthy(v.value)):
            self.project.gap(s.file, s.line, "ruby ssl_options redirect exclude could not be read")
        return False

    def drops_secure(self, s: Setting, pairs: dict) -> bool:
        for name, item in pairs.items():
            name = name.strip("\"':")
            if name.startswith("<"):                        # a splat or a computed key
                return True
            if name == "secure_cookies":
                v = evaluate(self.project, item)
                if not (v.known and truthy(v.value)):
                    return True
            elif name == "redirect" and self.redirect_off(s, item):
                return True
        return False

    def secure_cookies(self) -> tuple[bool, Setting | None]:
        """(cookies surely keep the Secure flag under force_ssl, the write that may not). `secure_cookies: false`
        turns it off, and so does a redirect that is switched off; `hsts` does not."""
        for s in self.settings.history("config.ssl_options"):
            if s.op == "[]=":
                key = evaluate(self.project, s.key)
                if key.known:
                    if self.drops_secure(s, {str(key.value): s.value}):
                        return False, s
                    continue
                return False, s
            value = literal_of(self.project.files.get(s.file), s.value)
            if s.op not in ("=", "merge") or value.kind != "hash" or self.drops_secure(s, value.kwargs):
                return False, s
        for s in self.ssl_stack()[0]:
            if s.op == "call" and self.drops_secure(s, s.value.kwargs):
                return False, s
        return True, None

    # -- switches -----------------------------------------------------------
    def switches(self) -> None:
        got = self.judge("config.consider_all_requests_local", lambda v: v is True)
        if got:
            self.report("RB-CFG-001", "medium", "Detailed error pages in production",
                        "consider_all_requests_local shows exceptions, source and request data to every client.", *got)
        for path in ("config.action_controller.permit_all_parameters",):
            got = self.judge(path, lambda v: v is True)
            if got:
                self.report("RB-CFG-005", "medium", "Strong parameters disabled",
                            "permit_all_parameters lets every request attribute be mass assigned.", *got)
        got = self.judge("config.active_support.escape_html_entities_in_json", lambda v: v is False)
        if got:
            s, certain = got
            certain = certain and not (s.via_config and "config/initializers/" in s.file)
            self.report("RB-XSS-004", "medium", "HTML escaping in JSON disabled",
                        "escape_html_entities_in_json = false lets JSON output close a script block.", s, certain)
        got = self.judge("config.log_level", lambda v: str(v).lower() == "debug")
        if got:
            self.report("RB-LOG-005", "low", "Debug log level in production",
                        "The debug level writes SQL statements and parameter values to the log.", got[0], False)
        got = self.judge("config.logger.level", lambda v: str(v).lower() in ("debug", "0"))
        if got:
            self.report("RB-LOG-005", "low", "Debug log level in production",
                        "The debug level writes SQL statements and parameter values to the log.", got[0], False)
        got = self.judge("config.active_record.use_yaml_unsafe_load", lambda v: v is True)
        if got:
            self.report("RB-DESER-001", "medium", "Unsafe YAML loading of database columns",
                        "use_yaml_unsafe_load builds any object found in a serialized column.", got[0], False)

    def cookies_serializer(self) -> None:
        path = "config.action_dispatch.cookies_serializer"
        sets = self.settings.get(path)
        text = "Marshal cookies run code when the secret key leaks; use :json."
        unset = not sets or not sets[0].certain              # the version default can apply
        if sets:
            got = self.judge(path, lambda v: str(v) == "marshal")
            if got:
                self.report("RB-DESER-001", "high", "Cookies serialized with Marshal", text, *got)
                return
        got = self.judge(path, lambda v: str(v) == "hybrid") if sets else None
        if got:
            self.report("RB-DESER-001", "medium", "Cookies still read with Marshal (:hybrid)", text, got[0], False)
        elif unset and not self.api_only and default(path, self.versions) != "json":
            self.report("RB-DESER-001", "medium", "Cookie serializer not set",
                        "cookies_serializer is not set on every start and this version may default to Marshal. " + text,
                        None, False)

    def tls(self) -> None:
        text = "Without force_ssl cookies and credentials can travel over plain HTTP."
        sets = self.settings.get("config.force_ssl")
        added, removed = self.ssl_stack()
        if added:
            return
        if removed is not None and sets and not self.judge("config.force_ssl", lambda v: not truthy(v)):
            self.report("RB-CRY-004", "medium", "TLS not enforced by the app",
                        "The SSL middleware is taken out of the stack again. " + text, removed, False)
            return
        if not sets:
            self.report("RB-CRY-004", "medium", "TLS not enforced by the app",
                        text + " It is not set; a proxy may enforce TLS instead.", None, False)
            return
        got = self.judge("config.force_ssl", lambda v: not truthy(v))
        if not got and self.tls_unread():
            self.report("RB-CRY-004", "medium", "TLS not enforced by the app",
                        text + " It is only set under a condition or read at run time.", sets[0], False)
        if got:
            s, certain = got
            certain = (certain and not self.settings.history("config.ssl_options") and not self.controller_force_ssl()
                       and not self.surely("config.assume_ssl", truthy))
            self.report("RB-CRY-004", "medium", "TLS not enforced in production", text, s, certain)

    # -- hosts ---------------------------------------------------------------
    def hosts(self) -> None:
        added: list[Setting] = []
        off: tuple[Setting, bool] | None = None
        for s in self.settings.history("config.hosts"):
            v = self.val(s)
            items = [x.value for x in v.value] if v.known and isinstance(v.value, list) else None
            clears = s.op == "clear" or (s.op == "=" and v.known and (v.value is None or items == []))
            every = v.known and isinstance(v.value, Regex) and v.value.pattern in _ANY_HOST
            if clears or (s.op in ("<<", "+=") and every):
                if added:
                    off = s, s.certain and any(a.certain for a in added)
            elif s.op in ("=", "<<", "+="):
                added.append(s)
                if off and s.certain:
                    off = None
                elif off:
                    off = off[0], False
        if off:
            self.report("RB-CFG-002", "medium", "Host authorization disabled",
                        "The allowed hosts are removed again, so any Host header is accepted.", *off)

    # -- headers and CSP ------------------------------------------------------
    def csp_blocks(self) -> list[Setting]:
        return [s for s in self.settings.history("config.content_security_policy")
                if s.op == "call" and s.value.block is not None]

    def directives(self) -> dict[str, list[tuple[list, Setting, bool]]]:
        """directive -> writes of it in the CSP block that holds (values, block, certain)."""
        out: dict[str, list] = {}
        blocks = self.settings.get("config.content_security_policy")
        for b in blocks:
            blk = b.value.block
            if blk is None or not blk.params:
                continue
            for call, sure in iter_calls(self.project, blk.body):
                r = call.receiver
                if r is None or r.kind != "lvar" or r.value != blk.params[0]:
                    continue
                values = []
                for a in call.args:
                    v = evaluate(self.project, a)
                    items = v.value if v.known and isinstance(v.value, list) else [v]
                    values += [str(x) for i in items for x in i.options()]
                got = out.setdefault(call.name, [])
                if sure and b.certain:
                    got.clear()                             # a later write replaces the directive
                got.append((values, Setting(call.name, call, b.file, call.line, b.scope, sure), sure and b.certain))
        return out

    def headers(self) -> None:
        path = "config.action_dispatch.default_headers"
        removed: tuple[Setting, bool] | None = None
        ancestors = "frame_ancestors" in self.directives()
        for s in self.settings.history(path):
            v = self.val(s)
            key = evaluate(self.project, s.key) if s.key is not None else None
            gone = None
            if s.op == "clear":
                gone = True
            elif s.op == "delete":
                gone = True if v.known and str(v.value).lower() == "x-frame-options" else None
            elif s.op == "[]=" and key is not None and key.known:
                name = str(key.value).lower()
                if name == "x-frame-options":
                    gone = v.known and (v.value is None or str(v.value).upper() == "ALLOWALL")
                elif name == "content-security-policy" and "frame-ancestors" in str(v.value):
                    ancestors = True
            elif s.op in ("=", "merge", "+=") and v.known and isinstance(v.value, dict):
                lower = {k.strip("\"':").lower(): x for k, x in v.value.items()}
                frame = lower.get("x-frame-options")
                if "frame-ancestors" in str(getattr(lower.get("content-security-policy"), "value", "")):
                    ancestors = True
                if frame is not None:
                    gone = frame.known and str(frame.value).upper() == "ALLOWALL"
                elif s.op == "=":
                    gone = True
            if gone is True:
                # a new hash assigned in an initializer may come after Rails has taken the old one
                removed = s, s.certain and not (s.op == "=" and "config/initializers/" in s.file)
            elif gone is False and removed:
                removed = None if s.certain else (removed[0], False)
        if removed and not ancestors:
            s, certain = removed
            self.report("RB-CFG-003", "medium", "Frame protection header removed",
                        "X-Frame-Options is gone and no CSP frame-ancestors replaces it (clickjacking).",
                        s, certain and not _gem_present(self.gems, "secure_headers"))

    def csp(self) -> None:
        if _gem_present(self.gems, "secure_headers"):
            secure_headers(self.project, self.root, self.out)
            return
        blocks = self.csp_blocks()
        if not blocks:
            if not self.api_only and not self._csp_elsewhere():
                own = self._csp_header()
                if own:
                    self.report("RB-CFG-003", "low", "Content Security Policy set by own code",
                                f"{own} writes the header itself; what it holds, and for which responses, was not read.",
                                None, False)
                else:
                    self.report("RB-CFG-003", "low", "No Content Security Policy",
                                "No CSP is configured in the app; a proxy may add one.", None, False)
            return
        for s in self.settings.get("config.content_security_policy_report_only"):
            v = self.val(s)
            if not (v.known and not truthy(v.value)):
                self.report("RB-CFG-003", "low", "CSP policy only reports",
                            "content_security_policy_report_only is on, so the browser blocks nothing.", s, False)
                return
        found = self.directives()
        name = "script_src" if "script_src" in found else "default_src"
        bad = [w for w in found.get(name, []) if any(v.strip("'").replace("-", "_") == "unsafe_inline" for v in w[0])]
        if not bad:
            return
        values, at, certain = bad[-1]
        generator = self.settings.get("config.content_security_policy_nonce_generator")
        if any(self.val(s).can_be(lambda v: v is not None) or s.value.kind == "lambda" for s in generator):
            wanted = self.settings.get("config.content_security_policy_nonce_directives")
            if not wanted or any("script-src" in [str(x.value) for x in self.val(s).value or []]
                                 for s in wanted if self.val(s).known):
                return
            certain = False
        if (any(re.match(r"'(nonce|sha\d+)-", v) for v in values) or "script_src_elem" in found
                or len(self.settings.get("config.content_security_policy")) > 1 or len(found[name]) > 1):
            certain = False
        self.report("RB-CFG-003", "medium", "CSP allows inline scripts",
                    "The script policy holds unsafe-inline and no nonce, so injected scripts run.", at, certain)

    def _csp_elsewhere(self) -> bool:
        if any("Content-Security-Policy" in read_text_safe(self.project.root / s.file)
               for s in self.settings.history("config.action_dispatch.default_headers")):
            return True
        head = self.root + "app/controllers/"
        return any(call.name == "content_security_policy" and call.block is not None
                   for rel, f in self.project.files.items() if rel.startswith(head)
                   for c in f.classes for call, _ in iter_calls(self.project, c.body))

    def _csp_header(self) -> str | None:
        """The first file whose code names the header, as `lib/middleware.rb:12`."""
        for rel in sorted(self.project.files):
            if rel.startswith(self.root) and not {"test", "tests", "spec", "vendor"} & set(rel.split("/")[:-1]):
                for n, line in enumerate(read_text_safe(self.project.root / rel).splitlines(), 1):
                    if _CSP_HEADER.search(line) and not line.lstrip().startswith("#"):
                        return f"{rel}:{n}"
        return None

    # -- parameter filter ------------------------------------------------------
    def filters(self) -> None:
        history = self.settings.history("config.filter_parameters")
        title, text = "Passwords not filtered from logs", "filter_parameters does not cover `password`."
        if not history:
            self.report("RB-LOG-001", "medium", "No parameter filter list",
                        "No filter_parameters setting was found, so request parameters are logged as sent.",
                        None, False)
            return
        covered: list = []          # entries that cover `password`, from certain writes
        maybe = doubt = False
        for s in history:
            if s.op == "clear" or (s.op == "=" and s.certain):
                covered, maybe = [], False
            if s.op == "clear":
                doubt = doubt or not s.certain
                continue
            v = self.val(s)
            items = v.value if v.known and isinstance(v.value, list) else [v]
            if s.op == "delete":
                covered = [c for c in covered if not (v.known and c == v.value)]
                continue
            for item in items:
                got = _covers(item.value) if item.known else None
                if got is None:
                    doubt = True
                elif got and s.certain:
                    covered.append(item.value)
                elif got:
                    maybe = True
        if covered:
            return
        certain = not (maybe or doubt) and all(s.certain for s in history)
        self.report("RB-LOG-001", "medium", title, text, history[-1], certain)

    # -- session cookie ------------------------------------------------------
    def session(self) -> None:
        kept, weakening = self.secure_cookies()
        forced = self.forces_ssl() and kept
        before = len(self.out)
        sets = self.settings.get("config.session_store")
        stores = [(s, s.value.args[1:], i == 0 and len(sets) == 1) for i, s in enumerate(sets)]
        stores += [(s, s.value.args[at + 1:], True) for s in self.settings.all
                   if s.op == "call" and s.path.startswith("config.middleware.")
                   for at, a in enumerate(s.value.args) if a.kind == "const" and str(a.value).endswith("CookieStore")]
        for s, args, only in stores:
            options, read = cookie_options(self.project.files.get(s.file), args, s.value.kwargs)
            if not read:
                self.project.gap(s.file, s.line, "ruby cookie options could not be read")
            weak, unsure = cookie_flags(self.project, options, forced, need_secure=True)
            if self.tls_unread():                       # the TLS rule reports that cause
                unsure = [x for x in unsure if not x.startswith("secure is not set")]
            if weak or unsure:
                certain = bool(weak) and only and s.certain
                self.report("RB-SESS-001", "medium", "Weak session cookie flags",
                            f"Session cookie: {', '.join(weak or unsure)}.", s, certain)
                break
        got = self.judge("config.action_dispatch.cookies_same_site_protection", lambda v: str(v).lower() == "none")
        if got and not forced:
            self.report("RB-SESS-001", "medium", "Weak cookie flags",
                        "Cookies default to SameSite=None.", got[0], False)
        if weakening is not None and self.forces_ssl() and len(self.out) == before:
            self.report("RB-SESS-001", "medium", "Cookies may not be marked Secure",
                        "ssl_options switches off secure_cookies or the redirect (which also drops the "
                        "Secure flag), or its value cannot be read.", weakening, False)

    # -- Devise ----------------------------------------------------------------
    def devise(self) -> None:
        models = []             # keyword arguments and modules of every `devise` call
        for info in self.project.classes.values():
            for d in info.defs:
                if not d.file.startswith(self.root):
                    continue
                for s in d.body:
                    e = s.expr
                    if e is not None and e.kind == "call" and e.name == "devise" and e.receiver is None:
                        names = {str(a.value) for a in e.args if a.kind == "sym"}
                        models.append((d.file, e, names))
        validatable = any("validatable" in names for _, _, names in models)
        overridden = any("password_length" in e.kwargs for _, e, _ in models)

        def note(text, at, certain=False):
            self.report("RB-AUTH-001", "medium", "Weak Devise configuration", text, at, certain)

        def short(v):
            n = v.start if isinstance(v, range) else v
            return isinstance(n, int) and n < 8

        got = self.judge("devise.password_length", short)
        if got:
            s, certain = got
            values = [self.val(x).value for x in self.settings.get("devise.password_length")]
            lows = [v.start if isinstance(v, range) else v for v in values]
            # 6 is what `rails g devise:install` writes itself, so it is never stated as certain.
            certain = certain and validatable and not overridden and all(isinstance(n, int) and n < 6 for n in lows)
            note("Passwords shorter than 8 characters are accepted.", s, certain)
        elif (validatable and not self.settings.get("devise.password_length")
              and any(s.path.startswith("devise.") for s in self.settings.all)):
            note("password_length is not set; Devise accepts 6 characters by default.", None)
        got = self.judge("devise.stretches", lambda v: isinstance(v, int) and v < 10)
        if got:
            note("A low bcrypt cost (stretches) makes stolen hashes cheap to crack.", *got)
        for path, bad, text in (
                ("devise.paranoid", lambda v: v is False, "paranoid = false lets responses reveal which accounts exist."),
                ("devise.lock_strategy", lambda v: str(v) == "none", "lock_strategy :none never locks an account."),
                ("devise.reset_password_within", lambda v: isinstance(v, int) and v > 86400,
                 "Password reset links stay valid for more than a day."),
                ("devise.expire_all_remember_me_on_sign_out", lambda v: v is False,
                 "Signing out keeps remember-me cookies on other devices valid.")):
            got = self.judge(path, bad)
            if got:
                note(text, got[0])
        for file, e, _ in models:
            length, cost = e.kwargs.get("password_length"), e.kwargs.get("stretches")
            if (length is not None and evaluate(self.project, length).can_be(short)) or \
                    (cost is not None and evaluate(self.project, cost).can_be(lambda v: isinstance(v, int) and v < 10)):
                note("This model overrides password_length or stretches with a weak value.",
                     Setting("devise", e, file, e.line, "all", True))

    def run(self) -> None:
        for rule in (self.switches, self.cookies_serializer, self.tls, self.hosts, self.headers, self.csp,
                     self.filters, self.session, self.devise):
            try:
                rule()
            except Exception as e:  # noqa: BLE001 -- a failed rule is a gap, never a clean result
                self.project.gap(self.anchor, 1, f"ruby {rule.__name__} rule failed: {type(e).__name__}: {e}")


_ANY_HOST = {".*", ".+", "^.*$", r"\A.*\z", r"\A.*\Z"}


def _covers(entry) -> bool | None:
    """Does one filter_parameters entry hide the `password` key? None: cannot be told."""
    if isinstance(entry, Regex):
        try:
            return bool(re.search(entry.pattern.replace(r"\z", r"\Z"), "password", re.I))
        except re.error:
            return None
    if isinstance(entry, str):
        low = entry.lower()
        if low.endswith(".password"):
            return None                      # only the nested key
        return bool(low) and low in "password"
    return False


def config_findings(project: RubyProject) -> list[Finding]:
    out: list[Finding] = []
    for root in app_roots(project):
        _Rails(project, root, out).run()
    for rule in (sinatra_findings, cors_findings):
        try:
            rule(project, out)
        except Exception as e:  # noqa: BLE001
            project.gap(".", 1, f"ruby {rule.__name__} rule failed: {type(e).__name__}: {e}")
    return list({(f.check_id, f.file, f.line, f.title): f for f in out}.values())
