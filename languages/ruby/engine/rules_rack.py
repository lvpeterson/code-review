"""Rules on the middleware of the app: CORS (RB-CFG-004), the settings of a Sinatra app (classic, modular and
config.ru), the secure_headers gem and the flags of a session cookie."""
from __future__ import annotations

import re

from core.fsutil import read_text_safe
from core.models import Finding
from languages.ruby.engine.config import file_stmts, rackup_files, sinatra_settings
from languages.ruby.engine.config_values import Regex, evaluate, truthy
from languages.ruby.engine.findings import rb_finding
from languages.ruby.engine.ir import Block, Expr, Stmt
from languages.ruby.engine.iteration import iter_calls
from languages.ruby.engine.options import cookie_options, literal_of
from languages.ruby.engine.project import RubyProject

_ANY_HOST = {".*", ".+", "^.*$", r"\A.*\z", r"\A.*\Z"}
_ANY_ORIGIN = _ANY_HOST | {"^.*", r"\A.*", "https?://.*", "^https?://.*$", r"\Ahttps?://.*\z"}
_PUBLIC_PATH = re.compile(r"^/?(public|assets|packs|fonts|images|favicon|\.well-known|health|up)\b", re.I)


def cookie_flags(project: RubyProject, options: dict, forced: bool, need_secure: bool) -> tuple[list[str], list[str]]:
    """(weak, unsure) flags of one cookie's options. `forced`: the app marks every cookie Secure itself."""
    vals = {k.rstrip(":"): evaluate(project, v) for k, v in options.items()}
    weak, unsure = [], []
    http = vals.get("httponly")
    if http is not None and http.can_be(lambda v: v is False):
        (weak if http.known else unsure).append("httponly is off")
    secure, site = vals.get("secure"), vals.get("same_site")
    if forced:
        return weak, unsure
    off = secure is not None and secure.can_be(lambda v: not truthy(v))
    none = site is not None and site.can_be(lambda v: str(v).lower() == "none")
    if none and secure is not None and secure.known and off and site.known:
        weak.append("same_site :none without secure")
    elif none:
        unsure.append("same_site :none and secure not certain")
    elif off or (need_secure and secure is None):
        unsure.append("secure is not set and TLS is not forced")
    return weak, unsure


# -- CORS ----------------------------------------------------------------------
_COMPARISONS = {"==", "===", "=~", "include?", "member?", "key?", "in?", "match?", "match", "end_with?",
                "start_with?"}
_JUMPS = ("return", "next", "break")


def _can_leave(stmts: list[Stmt]) -> bool:
    """Is there a jump or a raise anywhere in `stmts`?"""
    def calls(e: Expr | None) -> bool:
        if e is None:
            return False
        if e.kind == "call" and e.receiver is None and e.name in ("raise", "fail", "throw"):
            return True
        if e.block is not None and _can_leave(e.block.body):
            return True
        return any(calls(x) for x in [e.receiver, *e.args, *e.kwargs.values()])

    return any(s.kind in _JUMPS or calls(s.expr) or calls(s.cond) or _can_leave(s.then + s.orelse + s.ensure)
               or any(_can_leave(r.body) for r in s.rescues) for s in stmts)


def _mentions(e: Expr | None, name: str) -> bool:
    if e is None:
        return False
    if e.kind == "lvar" and e.value == name:
        return True
    return any(_mentions(x, name) for x in [e.receiver, *e.args, *e.kwargs.values(), *e.parts])


def _fixed(project: RubyProject, e: Expr | None, param: str) -> bool:
    """Does `e` only let through what compares with something fixed?"""
    if e is None:
        return False
    if e.kind in ("false", "nil"):
        return True
    if e.kind != "call" or e.receiver is None:
        return False
    if e.name in ("||", "or", "&&", "and") and e.args:
        return _fixed(project, e.receiver, param) and _fixed(project, e.args[0], param)
    if e.name not in _COMPARISONS or not e.args:
        return False
    subject, other = e.receiver, e.args
    if not _mentions(subject, param):
        subject, other = e.args[0], [e.receiver]
    if not _mentions(subject, param) or any(_mentions(x, param) for x in other):
        return False
    values = [evaluate(project, x) for x in other]
    if any(v.known and isinstance(v.value, Regex) and v.value.pattern in _ANY_ORIGIN for v in values):
        return False
    # `start_with?("http")` or `include?("https")` holds for every origin
    partial = e.name in ("start_with?", "end_with?") or (e.name == "include?" and subject is e.receiver)
    return not (partial and any(v.known and isinstance(v.value, str) and "." not in v.value for v in values))


def _block_verdict(project: RubyProject, b: Block) -> str | None:
    """"always" (true for every origin), "maybe" or None (refuses, or compares with fixed hosts)."""
    body = b.body
    last = body[-1] if body else None
    if last is not None and last.kind in ("expr", "return") and last.expr is not None and last.expr.kind == "true":
        return "maybe" if _can_leave(body[:-1]) else "always"
    param = b.params[0] if b.params else ""
    if len(body) == 1 and body[0].kind in ("expr", "return") and _fixed(project, body[0].expr, param):
        return None
    return "maybe"


def _all_known(v) -> bool:
    if not v.known:
        return False
    return not isinstance(v.value, list) or all(_all_known(x) for x in v.value)


def _flat(v):
    if v.known and isinstance(v.value, list):
        for x in v.value:
            yield from _flat(x)
    else:
        yield v


def _origin(project: RubyProject, fir, call: Expr) -> tuple[str | None, bool]:
    """("reflect" (every origin is echoed back), "star" or None; is that certain) for one `origins` call."""
    for b in [call.block] + [a.block for a in call.args if a.kind == "lambda"]:
        if b is not None:
            verdict = _block_verdict(project, b)
            return ("reflect" if verdict else None), verdict == "always"
    got, known = None, True
    for a in call.args:
        if a.kind == "other" and a.value == "splat" and a.args:
            a = a.args[0]
        v = evaluate(project, literal_of(fir, a))
        known = known and _all_known(v)
        for item in _flat(v):
            for x in item.options():
                if isinstance(x, Regex) and x.pattern in _ANY_ORIGIN:
                    return "reflect", known
                if x == "*":
                    got = "star"
    return got, known


def cors_findings(project: RubyProject, out: list[Finding]) -> None:
    files = {rel: f for rel, f in project.files.items()
             if "config/environments/" not in rel or rel.endswith("production.rb")}
    files.update(rackup_files(project))
    for rel in sorted(files):
        if "Rack::Cors" not in read_text_safe(project.root / rel):
            continue
        top, inner = file_stmts(files[rel])
        for stmts, start in ((top, True), (inner, False)):
            for allow, sure in iter_calls(project, stmts, start):
                if allow.name == "allow" and allow.block is not None:
                    _cors_allow(project, out, rel, files[rel], allow, sure)


def _cors_allow(project: RubyProject, out: list[Finding], rel: str, fir, allow: Expr, sure: bool) -> None:
    kind, at, origin_sure, read, resources = None, allow.line, False, False, []
    for call, certain in iter_calls(project, allow.block.body, sure):
        if call.name == "origins" and call.receiver is None:
            got, known = _origin(project, fir, call)
            if got and (kind != "reflect"):
                kind, at, origin_sure, read = got, call.line, certain and known, known
        elif call.name == "resource" and call.receiver is None and call.args:
            path = evaluate(project, call.args[0])
            cred = call.kwargs.get("credentials")
            cred = evaluate(project, cred) if cred is not None else None
            resources.append((str(path.value) if path.known else "", cred, certain, call.line))
    if kind is None:
        return
    with_cred = [r for r in resources if r[1] is not None and r[1].can_be(truthy)]
    if with_cred:
        _, cred, certain, _ = with_cred[0]
        sure_reflect = kind == "reflect" and origin_sure and certain and cred.known
        text = ("Every origin may read responses with the user's cookies." if kind == "reflect" else
                "origins '*' with credentials: newer rack-cors refuses it at start, older versions echo the origin.")
        title = "CORS allows any origin with credentials"
        if kind == "reflect" and not read:
            title = "CORS with credentials: allowed origins not read"
            text = "Code that was not read decides which origins may read responses with the user's cookies."
        out.append(rb_finding("RB-CFG-004", "high", title, text, rel, at,
                              confidence=None if sure_reflect else "REVIEW"))
    elif any(not _PUBLIC_PATH.match(r[0]) for r in resources):
        out.append(rb_finding("RB-CFG-004", "low", "CORS allows any origin",
                              "Any site may read these responses; check that nothing behind them is private.",
                              rel, at, confidence="REVIEW"))


# -- secure_headers ------------------------------------------------------------
_CONFIGURATION = "SecureHeaders::Configuration"
_UNREAD = "secure_headers configuration could not be read"


def secure_headers(project: RubyProject, root: str, out: list[Finding]) -> None:
    """The literal `csp`, `csp_report_only` and `x_frame_options` of `Configuration.default`; a gap for what is set
    in another way. Every finding is REVIEW."""
    for rel, fir in sorted(project.files.items()):
        if not rel.startswith(root + "config/"):
            continue
        top, inner = file_stmts(fir)
        for call, _ in iter_calls(project, top + inner):
            r = call.receiver
            if r is None or r.kind != "const" or str(r.value) != _CONFIGURATION or call.block is None:
                continue
            if call.name == "default" and call.block.params:
                _gem_default(project, out, rel, call.block)
            else:
                project.gap(rel, call.line, "secure_headers overrides are not read")


def _gem_default(project: RubyProject, out: list[Finding], rel: str, block: Block) -> None:
    got: dict[str, tuple[Expr, int]] = {}

    def walk(stmts: list[Stmt]) -> None:
        for s in stmts:
            t = s.target
            if t is not None and t.kind == "call" and t.receiver is not None:
                if t.receiver.kind == "lvar" and t.receiver.value == block.params[0]:
                    got[t.name] = (s.expr, s.line)
                elif _mentions(t.receiver, block.params[0]):
                    project.gap(rel, s.line, _UNREAD)
            walk(s.then + s.orelse)

    walk(block.body)

    def report(rule, severity, title, text, line):
        out.append(rb_finding(rule, severity, title, text, rel, line, confidence="REVIEW"))

    def opted_out(e: Expr) -> bool:
        return e.kind == "const" and str(e.value).endswith("OPT_OUT")

    framed = False
    if "csp" in got:
        value, line = got["csp"]
        if opted_out(value):
            if "csp_report_only" in got:
                report("RB-CFG-003", "low", "CSP policy only reports",
                       "secure_headers only sends the report-only policy, so the browser blocks nothing.", line)
            else:
                report("RB-CFG-003", "low", "No Content Security Policy",
                       "secure_headers is told to send no CSP; a proxy may add one.", line)
        elif value.kind != "hash":
            project.gap(rel, line, _UNREAD)
        else:
            framed = "frame_ancestors" in value.kwargs
            name = "script_src" if "script_src" in value.kwargs else "default_src"
            if name in value.kwargs:
                v = evaluate(project, value.kwargs[name])
                if not (_all_known(v) and isinstance(v.value, list)):
                    project.gap(rel, line, _UNREAD)
                sources = [str(x.value).strip("'") for x in _flat(v) if x.known]
                if "unsafe-inline" in sources and not any(re.match(r"(nonce|sha\d+)-", x) for x in sources):
                    report("RB-CFG-003", "medium", "CSP allows inline scripts",
                           "The script policy holds unsafe-inline and no nonce, so injected scripts run.", line)
    if "x_frame_options" in got:
        value, line = got["x_frame_options"]
        v = evaluate(project, value)
        if opted_out(value) or (v.known and str(v.value).upper() == "ALLOWALL"):
            if not framed:
                report("RB-CFG-003", "medium", "Frame protection header removed",
                       "X-Frame-Options is off and no CSP frame-ancestors replaces it (clickjacking).", line)
        elif not v.known:
            project.gap(rel, line, _UNREAD)


# -- Sinatra ---------------------------------------------------------------------
def sinatra_findings(project: RubyProject, out: list[Finding]) -> None:
    groups: dict[tuple[str, str], list] = {}
    for s in sinatra_settings(project):
        got = groups.setdefault((s.app, s.name), [])
        if s.certain and not s.name.startswith("use:"):
            got.clear()
        got.append(s)

    def report(rule, severity, title, text, s, certain):
        out.append(rb_finding(rule, severity, title, text, s.file, s.line, confidence=None if certain else "REVIEW"))

    for (_, name), sets in groups.items():
        for i, s in enumerate(sets):
            sure = s.certain and i == 0 and len(sets) == 1
            v = evaluate(project, s.value) if s.value is not None else None
            if name == "set:show_exceptions" and v.can_be(lambda x: truthy(x)):
                report("RB-CFG-001", "medium", "Sinatra error pages shown in production",
                       "show_exceptions sends the backtrace and request data to every client.", s,
                       sure and v.known and v.value is True)
            elif name == "set:environment" and v.can_be(lambda x: str(x) == "development"):
                report("RB-CFG-001", "medium", "Sinatra environment fixed to development",
                       "In development Sinatra shows error pages to every client.", s, False)
            elif name == "set:protection":
                if v.can_be(lambda x: x is False):
                    report("RB-CFG-002", "medium", "Sinatra protection disabled",
                           "Rack::Protection (host, path traversal, frame and CSRF-style checks) is off.", s,
                           sure and v.known)
                elif s.value.kind == "hash" and "except" in s.value.kwargs:
                    ex = evaluate(project, s.value.kwargs["except"])
                    skipped = {str(x) for i_ in (ex.value if isinstance(ex.value, list) else [ex]) for x in i_.options()}
                    if "frame_options" in skipped:
                        report("RB-CFG-003", "low", "Frame protection header removed",
                               "frame_options protection is skipped (clickjacking).", s, False)
                    if "host_authorization" in skipped:
                        report("RB-CFG-002", "low", "Host authorization disabled",
                               "host_authorization protection is skipped.", s, False)
            elif name in ("set:sessions", "use:Rack::Session::Cookie"):
                fir = rackup_files(project).get(s.file) or project.files.get(s.file)
                if name.startswith("use:"):
                    options, read = cookie_options(fir, s.call.args[1:], s.call.kwargs)
                else:
                    value = literal_of(fir, s.value)
                    options, read = cookie_options(fir, [] if value.kind in ("true", "false") else [value], {})
                if not read:
                    project.gap(s.file, s.line, "ruby cookie options could not be read")
                weak, unsure = cookie_flags(project, options, False, need_secure=False)
                if weak or unsure:
                    report("RB-SESS-001", "medium", "Weak session cookie flags",
                           f"Session cookie: {', '.join(weak or unsure)}.", s, bool(weak) and s.certain)
