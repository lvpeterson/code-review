"""RB-ERR-001..004, RB-LOG-002 and RB-LOG-004: what happens to exceptions and
what is written to the log."""
from __future__ import annotations

import re

from languages.ruby.engine.code_walk import (ROUTE_VERBS, callback_names, const, ident, is_web_class, key_name,
                                             statements, subtree, units, walk)
from languages.ruby.engine.config_values import evaluate
from languages.ruby.engine.ir import Expr, Rescue, Stmt
from languages.ruby.engine.versions import version_at_least

_DENY = re.compile(r"^(?:raise|fail|throw|render\w*|redirect\w*|head|halt|error!|deny\w*|unauthorized\w*|"
                   r"forbid\w*|not_found\w*|request_http\w*)$")
_AUTH_NAME = re.compile(r"^(?:authenticate|authori[sz]e|require_|verify_|ensure_|check_|restrict_)|"
                        r"(?:authori[sz]ed|allowed|permitted)\?$|^can_\w+\?$|^admin\?$")
_STRONG_NAME = re.compile(r"^(?:authenticate|authori[sz]e|require_|verify_)|(?:authori[sz]ed|allowed|permitted)\?$")
# a rescue that ends in one of these refuses, wherever it is defined
_DENY_NAME = re.compile(r"(?i)deny|denied|unauthor|not_?authori[sz]ed|forbid|reject|fail|^authenticate\w*!$")
_TELLS = re.compile(r"(?i)log|report|notify|capture|track|record|increment|instrument")
_DENY_STATUS = ("bad_request", "unauthorized", "forbidden", "not_found", "not_acceptable", "unprocessable_entity",
                "too_many_requests", "internal_server_error", "service_unavailable")
_VALIDATION_NAME = re.compile(r"^valid")
_PARSE = re.compile(r"^(?:parse\w*|strptime|iso8601|Integer|Float|to_date|to_time|to_datetime|delete|unlink|close|"
                    r"rm|rm_f|rm_rf|remove|remove_entry|disconnect|quit|finish|mkdir|load_file)$")
_CHECKING = re.compile(r"authori[sz]|authenticat|verif|^check|^validate|^valid[!?]$|^require_|^ensure_")
# for these, nil or false is the refusal
_LOOKUP_NAME = re.compile(r"^(?:find|current_|authenticate|load_|fetch|lookup)")
_BROAD = ("", "Exception", "StandardError", "RuntimeError")


def _calls(project, stmts):
    return [e for e, _ in walk(project, stmts) if e.kind == "call"]


def _denies(project, stmts: list[Stmt]) -> bool:
    return (any(_DENY.match(e.name) and not _is_log(e) for e in _calls(project, stmts))
            or any(s.kind == "raise" for s in statements(project, stmts)))


def _refusing_status(project, e: Expr | None) -> bool:
    v = evaluate(project, e)
    if not v.known or isinstance(v.value, bool):
        return False
    return v.value >= 400 if isinstance(v.value, int) else str(v.value) in _DENY_STATUS


def _refusal(project, cls, e: Expr, depth: int = 0) -> bool:
    """A call that refuses by its name, its status, or what the method it names does."""
    if e.name == "status=" and e.args:
        return _refusing_status(project, e.args[0])
    if _is_log(e):
        return False
    if _DENY_NAME.search(e.name) and not _TELLS.search(e.name):
        return True
    if any(x.kind in ("sym", "int") and str(x.value) in (*_DENY_STATUS, "401", "403")
           for x in (*e.args, *e.kwargs.values())):
        return True
    m = project.find_method(cls, e.name) if cls and depth < 2 and e.receiver is None else None
    return m is not None and _rescue_denies(project, cls, m.body, depth + 1)


def _rescue_denies(project, cls, body: list[Stmt], depth: int = 0) -> bool:
    """Does it render, redirect or raise, or end in something else that refuses?"""
    if _denies(project, body):
        return True
    last = list(body)
    while last and last[-1].kind in ("expr", "return") and (
            last[-1].expr is None or last[-1].expr.kind in ("nil", "false")):
        last.pop()
    return any(_refusal(project, cls, e, depth) for e in _calls(project, last[-1:]))


def _broad(classes: list[str]) -> bool:
    return not classes or any(c.lstrip(":") in _BROAD for c in classes)


def _request_unit(project, u) -> bool:
    """An action, a callback or an auth helper."""
    if u.method is None:
        return False
    if _AUTH_NAME.search(u.name) or u.name in callback_names(project):
        return True
    return is_web_class(project, u.cls) and u.method.visibility == "public"


def _route_blocks(project, u):
    """The blocks of Sinatra / Grape routes and filters written outside a method."""
    for e, _ in walk(project, u.stmts):
        if e.kind == "call" and e.receiver is None and e.block is not None and e.name in (*ROUTE_VERBS, "before"):
            yield e.block.body


# -- RB-ERR-001 ------------------------------------------------------------------
def _only_cleanup(stmts: list[Stmt]) -> bool:
    """Is all of it parsing or cleanup?"""
    exprs = [s.expr for s in stmts]
    return bool(exprs) and all(x is not None and x.kind == "call" and _PARSE.match(x.name) for x in exprs)


def _empty(body: list[Stmt]) -> bool:
    return all(s.expr is not None and s.expr.kind == "nil" for s in body)


def _refuses(u, body: list[Stmt], callback: bool) -> bool:
    """Does a finder or authenticate method answer the error with nil or false? A callback's answer is not read."""
    if callback or not _LOOKUP_NAME.match(u.name):
        return False
    return not body or body[-1].expr is None or body[-1].expr.kind in ("nil", "false")


def swallowed(project, routes, out) -> None:
    """Reported only where a check is inside: swallowing it lets the request go on past the check."""
    def add(u, line, text):
        out.add("RB-ERR-001", "low", "Exception swallowed", text, u.file, line, False)

    def checks(stmts) -> bool:
        return any(_CHECKING.search(e.name) for e in _calls(project, stmts))

    callbacks = callback_names(project)

    for u in units(project):
        if _request_unit(project, u):
            bodies = [u.stmts]
        elif u.method is None:
            bodies = list(_route_blocks(project, u))
        else:
            continue
        for body in bodies:
            for s in statements(project, body):
                modifier = s.kind == "begin" and len(s.rescues) == 1 and s.rescues[0].line == s.line
                for r in s.rescues:
                    everything = any(c.lstrip(":") == "Exception" for c in r.classes)
                    dropped = _empty(r.body) or everything and not _denies(project, r.body) \
                        and not any(x.kind == "return" for x in r.body)
                    if u.name in callbacks:              # nil or false does not stop a request
                        dropped = dropped or all(x.expr is not None and x.expr.kind in ("nil", "false")
                                                 for x in r.body)
                    if modifier:
                        dropped = dropped or all(x.expr is not None and x.expr.kind == "true" for x in r.body)
                    if dropped and checks(s.then) and not _only_cleanup(s.then) \
                            and not _refuses(u, r.body, u.name in callbacks):
                        add(u, r.line, "An error from a check is caught and dropped, so the request goes on.")
            for e, _ in walk(project, body):
                if e.kind == "other" and e.value == "rescue_modifier" and len(e.args) == 2:
                    call, value = e.args
                    if (value.kind in ("nil", "true") and call.kind == "call" and _CHECKING.search(call.name)
                            and not (value.kind == "nil" and u.name not in callbacks and _LOOKUP_NAME.match(u.name))):
                        add(u, e.line, "`rescue` on the same line drops the error of a check.")


# -- RB-ERR-002 ------------------------------------------------------------------
_DETAIL = ("message", "backtrace", "inspect", "full_message", "detailed_message", "to_s", "backtrace_locations")
_SAFE_ERROR = re.compile(r"(?:Invalid|Validation|NotFound|Argument|Parameter|Unauthorized|Forbidden|NotAuthorized|"
                         r"AccessDenied|Unknown|Missing|Taken|NotUnique)\w*$")


def _detail(e: Expr, names: set[str]) -> int | None:
    """The line, if the node `e` holds the text of one of the exceptions in `names`."""
    if e.kind == "call" and e.name in _DETAIL and e.receiver is not None and _is_error(e.receiver, names):
        return e.line
    if e.kind == "interp":
        for p in e.parts:
            if _is_error(p, names):
                return p.line
    return e.line if _is_error(e, names) else None


def _is_error(e: Expr, names: set[str]) -> bool:
    if e.kind == "call" and e.name == "[]" and e.receiver is not None and ident(e.receiver) == "env":
        return ident(e) == "sinatra.error" and "sinatra.error" in names
    return e.kind in ("lvar", "call") and e.receiver is None and not e.args and ident(e) in names


def _sent(project, value: Expr, names: set[str], copies: set[str]):
    """The lines of each piece of the exception that `value` sends in production."""
    taken: set = set()
    for x, _ in walk(project, [Stmt("expr", value.line, expr=value)]):
        if id(x) in taken:
            continue
        line = _detail(x, names)
        if line is None and x.kind in ("lvar", "ivar") and ident(x) in copies:
            line = x.line
        if line is not None:
            if x.receiver is not None:
                taken.add(id(x.receiver))
            yield line


def _handlers(project, u):
    """(classes, exception name, body) of the `rescue_from` handlers that a class body declares."""
    for e, _ in walk(project, u.stmts):
        if not (e.kind == "call" and e.name == "rescue_from" and e.receiver is None):
            continue
        classes = [const(a) or str(a.value) for a in e.args if a.kind in ("const", "str", "sym")]
        if e.block is not None:
            yield e, classes, (e.block.params[0] if e.block.params else ""), e.block.body, e.block.line
            continue
        with_ = e.kwargs.get("with")
        m = project.find_method(u.cls, str(with_.value)) if with_ is not None and u.cls else None
        if m is not None:
            yield e, classes, (m.params[0] if m.params else ""), m.body, m.line


def _narrow_level(project, classes: list[str]) -> str:
    """"broad", "review" or "" (the text is meant for the client)."""
    if _broad(classes) or "all" in classes:
        return "broad"
    if all(_SAFE_ERROR.search(c) or project.resolve_const(c, []) for c in classes):
        return ""
    return "review"


def _renders(project, cls, name: str) -> bool:
    m = project.find_method(cls, name) if cls else None
    return m is not None and any(e.name in ("render", "error!", "halt") for e in _calls(project, m.body))


def detail_sent(project, routes, out) -> None:
    def add(u, line):
        out.add("RB-ERR-002", "medium", "Exception detail sent to the client",
                "The text of an exception is returned, which can show queries, paths or internals. Log it "
                "and answer with a fixed message.", u.file, line, False)

    def sinks(u, body, name, level, last_is_response=False):
        if not name or not level:
            return
        copies = {s.target.value for s in statements(project, body)
                  if s.kind == "assign" and s.target is not None and s.target.kind == "lvar" and s.expr is not None
                  and any(_detail(x, {name}) for x in subtree(s.expr))}
        for e, _ in walk(project, body):
            if e.kind != "call":
                continue
            if not (e.name in ("render", "error!", "halt", "redirect_to") and e.receiver is None
                    or e.name == "[]=" and e.receiver is not None and ident(e.receiver) in ("flash", "now")
                    or e.receiver is None and _renders(project, u.cls, e.name)):      # through a helper
                continue
            for a in (*e.args, *e.kwargs.values()):
                for line in _sent(project, a, {name}, copies):
                    add(u, line)
        if last_is_response and body and body[-1].expr is not None and body[-1].kind == "expr":
            for line in _sent(project, body[-1].expr, {name}, copies):
                add(u, line)

    for u in units(project):
        for s in statements(project, u.stmts):
            for r in s.rescues:
                sinks(u, r.body, r.var, _narrow_level(project, r.classes))
        for _, classes, name, body, _line in _handlers(project, u):
            sinks(u, body, name, _narrow_level(project, classes))
        for e, _ in walk(project, u.stmts):
            if e.kind == "call" and e.name == "error" and e.receiver is None and e.block is not None and u.method is None:
                sinks(u, e.block.body, "sinatra.error", "broad", True)


# -- RB-ERR-003 ------------------------------------------------------------------
def _is_log(e: Expr) -> bool:
    head = e.receiver
    return head is not None and (ident(head).lstrip("@") == "logger" or const(head) in ("Logger", "Rails.logger"))


def fail_open(project, routes, out) -> None:
    callbacks = callback_names(project)
    old_rails = project.versions.rails is not None and not version_at_least(project.versions.rails, "5.0")

    def add(u, line):
        out.add("RB-ERR-003", "high", "Check passes when it raises",
                "An exception skips the refusal, so the request goes on as if the check had passed.",
                u.file, line, False)

    for u in units(project):
        if u.method is None:
            continue
        callback = u.name in callbacks
        if not (callback or _AUTH_NAME.search(u.name) or _VALIDATION_NAME.match(u.name)):
            continue
        for s in statements(project, u.stmts):
            if any(x.kind == "return" and x.expr is not None and x.expr.kind == "true" for x in s.ensure):
                add(u, s.ensure[0].line)
            if not s.rescues:
                continue
            guards = _denies(project, s.then) or any(
                _refusal(project, u.cls, e) for e in _calls(project, s.then))
            for r in s.rescues:
                if _open_rescue(project, u, r, callback, guards, old_rails):
                    add(u, r.line)


def _open_rescue(project, u, r: Rescue, callback: bool, guards: bool, old_rails: bool) -> bool:
    """Can the request go on after this rescue?"""
    if _rescue_denies(project, u.cls, r.body):
        return False
    last = r.body[-1] if r.body else None
    value = last.expr if last is not None and last.kind in ("expr", "return") else None
    if value is not None and (value.kind == "true" or value.kind in ("sym", "str", "int") and not callback):
        return True
    if not callback or not (guards or _STRONG_NAME.search(u.name)):
        return False                          # a predicate that answers nil or false refuses
    return not (old_rails and value is not None and value.kind == "false")


# -- RB-ERR-004 ------------------------------------------------------------------
_OK = ("ok", "created", "accepted", "no_content")


def _status(project, e: Expr | None, absent: str) -> str:
    """"ok", "error" or "unknown"."""
    if e is None:
        return absent
    v = evaluate(project, e)
    if not v.known:
        return "unknown"
    if isinstance(v.value, int):
        return "ok" if 200 <= v.value < 300 else "error"
    return "ok" if str(v.value) in _OK else "error"


def _responses(project, cls, body, depth=0):
    """(status, under a condition) of every response a handler sends; None when it raises."""
    found: list = []
    for e, ctx in walk(project, body):
        if e.kind != "call" or e.receiver is not None:
            continue
        if e.name in ("raise", "fail"):
            return None
        if e.name == "render":
            found.append((_status(project, e.kwargs.get("status"), "ok"), ctx.guarded))
        elif e.name == "head":
            found.append((_status(project, e.args[0] if e.args else None, "unknown"), ctx.guarded))
        elif e.name in ("redirect_to", "redirect"):
            found.append(("error", ctx.guarded))
        elif e.name == "error!":
            found.append((_status(project, e.args[1] if len(e.args) > 1 else None, "error"), ctx.guarded))
        elif depth < 2 and cls:
            m = project.find_method(cls, e.name)
            if m is not None:
                inner = _responses(project, cls, m.body, depth + 1)
                if inner is None:
                    return None
                found += [(s, g or ctx.guarded) for s, g in inner]
    return found


def success_status(project, routes, out) -> None:
    for u in units(project):
        for e, classes, _name, body, _line in _handlers(project, u):
            if not any(c.lstrip(":") in ("Exception", "StandardError") for c in classes):
                continue
            got = _responses(project, u.cls, body)
            if got is None or any(s.kind == "raise" for s in statements(project, body)):
                continue
            statuses = {s for s, _ in got}
            if statuses == {"error"}:
                continue
            out.add("RB-ERR-004", "medium", "Errors answered with a success status",
                    "A handler for every error sends a success status (or nothing, which is a success), so "
                    "callers and monitoring see no failure.", u.file, e.line, False)


# -- RB-LOG-002 ------------------------------------------------------------------
_LEVELS = ("debug", "info", "warn", "error", "fatal", "unknown", "add")
_SENSITIVE = re.compile(r"(?i)(?:^|[_-])(?:password|passwd|secret|token|api_?key|access_key|private_key|"
                        r"authorization|cookie|otp|cvv|ssn|credential)s?$")
_WHOLE = ("inspect", "to_s", "to_h", "to_hash", "to_unsafe_h", "to_unsafe_hash", "to_json", "as_json",
          "pretty_inspect", "dup")


def _is_params(e: Expr) -> bool:
    return e.kind == "call" and e.name == "params" and e.receiver is None and not e.args


def _is_request(e: Expr) -> bool:
    return (e.kind == "call" and e.name in ("headers", "env") and e.receiver is not None
            and ident(e.receiver) == "request")


def _holds_secrets(e: Expr) -> bool:
    """The parameters, the headers, the environment or a secret-sounding value."""
    if _is_params(e) or _is_request(e) or _SENSITIVE.search(ident(e)):
        return True
    if e.kind == "interp":
        return any(map(_holds_secrets, e.parts))
    if e.kind in ("array", "hash"):
        return any(map(_holds_secrets, [*e.args, *e.kwargs.values()]))
    if e.kind != "call" or e.receiver is None:
        return False
    if e.name in _WHOLE and not e.args:
        return _holds_secrets(e.receiver)
    if e.name in ("except", "slice"):
        return _is_params(e.receiver)
    return e.name == "+" and any(map(_holds_secrets, [e.receiver, *e.args]))


def logged(project, routes, out) -> None:
    for u in units(project):
        for e, _ in walk(project, u.stmts):
            if not (e.kind == "call" and e.name in _LEVELS and _is_log(e)):
                continue
            values = list(e.args)
            if e.block is not None and e.block.body and e.block.body[-1].expr is not None:
                values.append(e.block.body[-1].expr)
            if any(map(_holds_secrets, values)):
                out.add("RB-LOG-002", "medium", "Sensitive data written to the log",
                        "Request parameters, headers or a secret-sounding value are logged unfiltered.",
                        u.file, e.line, False)


# -- RB-LOG-004 ------------------------------------------------------------------
_AUTH_ERROR = re.compile(r"NotAuthori[sz]ed|AccessDenied|Unauthori[sz]ed|Forbidden|Authenticat|JWT::|"
                         r"NotAuthenticated|PermissionDenied")
_REPORTS = re.compile(r"(?i)log|report|notify|capture|audit|track|instrument|increment|^(?:warn|info|fatal|debug)$")


def _logs(project, cls, body, depth=0) -> bool:
    for e in _calls(project, body):
        if _is_log(e) or _REPORTS.search(e.name):
            return True
        if depth < 2 and cls and e.receiver is None:
            m = project.find_method(cls, e.name)
            if m is not None and _logs(project, cls, m.body, depth + 1):
                return True
    return False


def silent_denials(project, routes, out) -> None:
    places = []
    for u in units(project):
        for e, classes, _name, body, _line in _handlers(project, u):
            if any(_AUTH_ERROR.search(key_name(c)) for c in classes) and not _logs(project, u.cls, body):
                places.append((u.file, e.line))
    if places:
        places.sort()
        out.add("RB-LOG-004", "low", "Authorization failures are not logged",
                "These handlers answer a failed authentication or authorization without logging it: "
                + ", ".join(f"{f}:{n}" for f, n in places) + ".", places[0][0], places[0][1], False)


RULES = (swallowed, detail_sent, fail_open, success_status, logged, silent_denials)
