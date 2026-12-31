"""RB-AUTH-002, RB-AUTH-005 and RB-INT-003: hand-written credential checks,
logins and webhooks."""
from __future__ import annotations

import re

from languages.ruby.engine.code_walk import (ROUTE_VERBS, applies, const, ident, is_web_class, key_name,
                                             root_of, statements, subtree, units, walk)
from languages.ruby.engine.config_values import evaluate
from languages.ruby.engine.ir import Expr

# what a stored or configured secret is called; a `key`, `code`, `value` or `sig` alone is not one
_SECRET = re.compile(r"(?i)secret|token|password|passwd|api_?key|access_?key|otp(?![a-z])|digest|signature|hmac")
_DESCRIBES = re.compile(r"(?i)(?:type|name|kind|field|format|mode|action|param|id|url|length|size|count)$")
_PUBLIC = re.compile(r"(?i)public|publishable|site_?key|cookie")
# a constant or setting is a secret only when its name ends in one: `TOKEN_STEP` and `TOKEN_TYPE` are not
_SECRET_END = re.compile(r"(?i)(?:secret(?:_?key)?|token|password|passwd|api_?key|access_?key|signature|hmac|otp)"
                         r"(?:_v?\d+)?$")
# what a request value is called when a long literal beside it is a hardcoded secret
_SECRET_WIRE = re.compile(r"(?i)token|secret|password|passwd|api[_-]?key|signature|authorization")
_COMPARES = ("==", "!=", "eql?", "casecmp?")


def _secretish(name: str) -> bool:
    return bool(name and _SECRET.search(name) and not _DESCRIBES.search(name) and not _PUBLIC.search(name))


def _from_request(e: Expr) -> bool:
    head = root_of(e)
    if head is None or head.kind != "call":
        return False
    if head.name in ("params", "cookies") and not head.args:
        return True
    return head.name == "request" and e.kind == "call" and any(
        x.kind == "call" and x.name in ("headers", "env", "params", "cookies") for x in subtree(e))


def _stored_secret(e: Expr) -> bool:
    """A secret by name: a constant, a setting, ENV or credentials, or an attribute or variable that says
    so, also inside an interpolated string or `+`."""
    if e.kind == "interp":
        return any(map(_stored_secret, e.parts))
    if e.kind == "call" and e.name == "+" and e.receiver is not None:
        return any(map(_stored_secret, [e.receiver, *e.args]))
    if e.kind == "const":
        return bool(_SECRET_END.search(const(e).split("::")[-1])) and not _PUBLIC.search(const(e))
    head = root_of(e)
    if head is None:
        return False
    calls = [x for x in subtree(e) if x.kind == "call"]
    if head.kind == "const" and const(head) == "ENV":
        return any(a.kind == "str" and _secretish(str(a.value)) for x in calls for a in x.args[:1])
    if head.kind == "const" and const(head) == "Rails":
        names = {x.name for x in calls}
        if {"credentials", "secrets"} & names:
            return any(_secretish(ident(x)) for x in calls if x.name not in ("credentials", "secrets"))
        return bool({"config", "configuration"} & names and _SECRET_END.search(ident(e)) and _secretish(ident(e)))
    if head.kind == "const":
        return e.kind == "call" and _secretish(ident(e))           # `Setting.api_token`
    return _secretish(ident(e))


def _values(project, u) -> tuple[set, set]:
    """(locals that hold a request value, locals a message verifier vouched for)."""
    asked, verified = set(), set()
    for s in statements(project, u.stmts):
        if s.kind == "assign" and s.target is not None and s.target.kind == "lvar" and s.expr is not None:
            names = {x.name for x in subtree(s.expr) if x.kind == "call"}
            if {"message_verifier", "verified", "verify"} & names:
                verified.add(s.target.value)
            elif _from_request(s.expr):
                asked.add(s.target.value)
    return asked, verified


def _compares_secret(e: Expr, asked: set, params: set, verified: set) -> bool:
    """Is one side from the request or the caller, and the other a secret the server holds?"""
    a, b = e.receiver, e.args[0]
    for x in (a, b):
        head = root_of(x)
        # `BCrypt::Password.new(digest) == value` is the check itself
        if x.kind in ("nil", "true", "false", "int", "sym") or const(head).startswith("BCrypt"):
            return False
        if ident(x) in verified or _PUBLIC.search(ident(x)) or re.search(r"(?i)(?:^|_)id$", ident(x)):
            return False
    wire = [_from_request(x) or x.kind == "lvar" and x.value in asked for x in (a, b)]
    if all(wire):
        return False
    given = [w or x.kind == "lvar" and x.value in params for w, x in zip(wire, (a, b))]
    for mine, other, sent, theirs in ((a, b, wire[0], given[0]), (b, a, wire[1], given[1])):
        if not theirs or _DESCRIBES.search(ident(mine)):
            continue
        if other.kind == "str":                       # a secret written into the code
            if sent and len(str(other.value)) >= 8 and _SECRET_WIRE.search(ident(mine)):
                return True
        elif _stored_secret(other):
            return True
    return False


def secret_compare(project, routes, out) -> None:
    for u in units(project):
        asked, verified = _values(project, u)
        params = {p.lstrip("*&").rstrip(":") for p in u.method.params} if u.method is not None else set()
        for e, _ in walk(project, u.stmts):
            if e.kind != "call" or e.name not in _COMPARES or e.receiver is None or not e.args:
                continue
            if _compares_secret(e, asked, params, verified):
                out.add("RB-AUTH-002", "medium", "Secret compared with ==",
                        "A secret or password is compared directly: the time it takes tells how much matched, "
                        "and a stored password is in plain text. Use secure_compare, and has_secure_password "
                        "for passwords.", u.file, e.line, False)


_HANDLED = ("has_secure_password", "devise", "authenticates_with_sorcery!", "acts_as_authentic", "encrypts",
            "attr_encrypted", "before_save", "before_validation")


def plain_password_column(project, routes, out) -> None:
    for rel, fir in sorted(project.files.items()):
        if not rel.endswith("db/schema.rb"):
            continue
        for e, _ in walk(project, fir.top):
            if not (e.kind == "call" and e.name == "create_table" and e.args and e.block is not None):
                continue
            table = str(e.args[0].value)
            model = "".join(p.capitalize() for p in re.sub(r"ies$", "y", re.sub(r"s$", "", table)).split("_"))
            info = project.classes.get(model)
            handled = info is not None and (
                any("password=" in project.classes[a].methods for a in project.ancestors(model)
                    if a in project.classes)
                or any(s.expr is not None and s.expr.kind == "call" and s.expr.name in _HANDLED
                       for _, s in project.class_body(model)))
            if handled:
                continue
            for col, _ in walk(project, e.block.body):
                if col.kind == "call" and col.name in ("string", "text") and col.args \
                        and str(col.args[0].value) == "password":
                    out.add("RB-AUTH-002", "high", "Password column in plain text",
                            f"`{table}` has a `password` column and nothing in the model hashes it.",
                            rel, col.line, False)


# -- RB-AUTH-005 -----------------------------------------------------------------
_USER_KEY = re.compile(r"(?i)^(?:(?:current_)?(?:user|admin|account|member|customer|person)(?:_?id)?|uid|user_uid)$")
_BEFORE = re.compile(r"^(?:prepend_)?before_(?:action|filter)$")
# these libraries renew the session themselves
_RENEWS = ("reset_session", "sign_in", "sign_in_and_redirect", "bypass_sign_in", "auto_login", "set_user",
           "start_new_session_for")


def _is_session(e: Expr | None) -> bool:
    return e is not None and e.kind == "call" and e.name == "session" and not e.args


def _renews(e: Expr) -> bool:
    if e.kind != "call":
        return False
    if e.name in _RENEWS or e.name == "login" and len(e.args) >= 2:
        return True
    if e.name == "destroy" and _is_session(e.receiver):
        return True
    return e.name == "[]=" and bool(e.args) and str(e.args[0].value) == "renew" and e.receiver is not None \
        and (ident(e.receiver) in ("session_options", "options", "rack.session.options"))


def _renewing(project, cls, stmts, depth=0) -> bool:
    for e, _ in walk(project, stmts):
        if _renews(e):
            return True
        if depth < 1 and cls and e.kind == "call" and e.receiver is None:
            m = project.find_method(cls, e.name)
            if m is not None and _renewing(project, cls, m.body, depth + 1):
                return True
    return False


def _callers(project, name: str):
    hit = project.cache.get("rb_callers")
    if hit is None:
        hit = project.cache["rb_callers"] = {}
        for u in units(project):
            for e, _ in walk(project, u.stmts):
                if e.kind == "call" and e.receiver is None:
                    hit.setdefault(e.name, []).append(u)
    return hit.get(name, [])


def _logins(project, u):
    """(name of the login, statements) of one unit: a method, or each route block outside a method."""
    if u.method is not None:
        yield u.name, u.stmts, False
        return
    for e, _ in walk(project, u.stmts):
        if e.kind == "call" and e.receiver is None and e.name in ROUTE_VERBS and e.block is not None:
            yield "", e.block.body, True


def _callback_renews(project, cls, action: str) -> bool:
    """Does a before callback of this action reset the session, whatever the request holds?"""
    if cls is None:
        return False
    for _, s in project.class_body(cls):
        e = s.expr
        if e is None or e.kind != "call" or not _BEFORE.match(e.name) or not applies(e, action):
            continue
        for a in e.args:
            m = project.find_method(cls, str(a.value)) if a.kind == "sym" else None
            if a.kind == "sym" and (str(a.value) == "reset_session"
                                    or m is not None and _renewing(project, cls, m.body)):
                return not {"if", "unless"} & {key_name(k) for k in e.kwargs}
    return False


def fixation(project, routes, out) -> None:
    for u in units(project):
        for name, body, block in _logins(project, u):
            writes = []
            for e, _ in walk(project, body):
                if e.kind != "call" or e.name != "[]=" or not _is_session(e.receiver) or len(e.args) < 2:
                    continue
                key, value = e.args[0], e.args[-1]
                if key.kind in ("str", "sym") and _USER_KEY.match(str(key.value)) \
                        and value.kind not in ("nil", "false") and not _is_session(root_of(value)):
                    writes.append(e)
            if not writes or _renewing(project, u.cls, body):
                continue
            callers = [] if block or name in ("create", "new") else _callers(project, name)
            if callers and all(_renewing(project, c.cls, c.stmts) for c in callers):
                continue
            if _callback_renews(project, u.cls, name):
                continue
            for e in writes:
                out.add("RB-AUTH-005", "medium", "Session not renewed at login",
                        "The user id is written into the session that existed before the login, so a session "
                        "planted by an attacker becomes signed in. Call reset_session first.",
                        u.file, e.line, False)


# -- RB-INT-003 ------------------------------------------------------------------
_HOOK = re.compile(r"(?i)web_?hooks?|callbacks?\b|/hooks?\b|^hooks?#")
_NOT_HOOK = re.compile(r"(?i)omniauth|oauth|/auth/|\bauth#|devise|sessions?\b|saml|openid")
# names that say a call compares the signature it was given
_VERIFIES = re.compile(r"(?i)secure_compare|construct_event|authenticate_(?:or_request_)?with_http_|"
                       r"http_basic_authenticate_with")
# a library's own check, when the method is not one the project can read
_LIBRARY_CHECK = re.compile(r"(?i)^verify|valid\w*(?:signature|request|webhook)|^authentic[_?]")
# the login callbacks of the usual libraries
_LOGIN = re.compile(r"^(?:authenticate!?|authenticate_user!|require_login|require_authentication|"
                    r"doorkeeper_authorize!)$")
# worth naming when its body cannot be read
_CHECKISH = re.compile(r"(?i)verif|valid|check|token|secret|signature|authenticat|authori[sz]|hmac")
_PROVIDER = re.compile(r"(?i)^(?:HTTP_)?X[-_](?:GITHUB[-_]EVENT|SLACK[-_]|SHOPIFY[-_]|TWILIO[-_]|HUB[-_])")
_CREDENTIAL = re.compile(r"(?i)secret|token|signature|hmac|digest|authorization|api[_-]?key|password|(?:^|_)key$")


_RUNS_BEFORE = re.compile(r"^(?:prepend_|append_)?(?:before|around)_(?:action|filter)$")


def _request_value(e: Expr) -> bool:
    return any(_from_request(x) for x in subtree(e))


def _login_callback(project, cls, name: str) -> bool:
    """A library's login check, which no project method replaces."""
    scope = re.match(r"authenticate_(\w+)!$", name)
    model = "".join(p.capitalize() for p in scope.group(1).split("_")) if scope else ""
    return bool(_LOGIN.match(name) or model in project.classes) and not project.find_method(cls, name)


def _compares_credential(e: Expr) -> bool:
    sides = (e.receiver, e.args[0])
    if any(x.kind in ("nil", "true", "false", "int") for x in sides):
        return False
    return any(_CREDENTIAL.search(ident(x)) for side in sides for x in subtree(side))


def _verifies(project, cls, e: Expr) -> bool:
    """Does `e` compare or verify what the sender gave? A name alone does not."""
    if e.kind != "call":
        return False
    if _VERIFIES.search(e.name):
        return True
    owner = const(e.receiver)
    if owner == "OpenSSL::HMAC" or owner == "JWT" and e.name == "decode" and len(e.args) > 1:
        return True
    if e.name in ("==", "!=", "eql?", "casecmp?") and e.receiver is not None and e.args:
        return _compares_credential(e)
    if e.name in ("find_by", "find_by!", "where", "exists?"):
        return any(_CREDENTIAL.search(key_name(k)) and _request_value(v) for k, v in e.kwargs.items())
    # asking the provider for the event by its id proves it exists
    if e.name == "retrieve":
        return owner.endswith("Event")
    if e.receiver is None or e.receiver.kind == "self" or project.resolve_const(owner, []):
        return False                                    # the project's own method is read, not believed
    if e.name == "validate":
        return any("validator" in (const(x) or ident(x)).lower() for x in subtree(e.receiver))
    return bool(_LIBRARY_CHECK.search(e.name))


_DENIES = re.compile(r"(?i)unauthori[sz]ed|forbidden|denied|^deny")


def _looks_up_sender(project, body: list) -> bool:
    """A record found by the credential of the request, and a refusal in the same body."""
    given: set = set()

    def sent(e: Expr) -> bool:
        return _request_value(e) or any(x.kind == "lvar" and x.value in given for x in subtree(e))

    for s in statements(project, body):
        if s.kind == "assign" and s.target is not None and s.target.kind == "lvar" and s.expr is not None \
                and sent(s.expr):
            given.add(s.target.value)
    found = denied = False
    for e, _ in walk(project, body):
        denied |= e.kind == "call" and (bool(_DENIES.search(e.name)) or e.name in ("head", "render") and any(
            _DENIES.search(str(x.value)) or x.value in (401, 403) for v in [*e.args, *e.kwargs.values()]
            for x in subtree(v) if x.kind in ("sym", "int")))
        if e.kind == "call" and e.name.startswith("find_by_"):
            found |= bool(_CREDENTIAL.search(e.name[8:].rstrip("!"))) and any(map(sent, e.args))
        elif e.kind == "call" and e.name in ("find_by", "find_by!"):
            found |= any(_CREDENTIAL.search(key_name(k)) and sent(v) for k, v in e.kwargs.items())
    return found and denied


def _code_of(project, cls, start: list, action: str) -> list:
    """The handler, the class's own statements (callbacks included) and every project method they call."""
    bodies, seen, todo = [], set(), [(b, 0) for b in start]
    while todo:
        body, depth = todo.pop()
        bodies.append(body)
        for e, _ in walk(project, body):
            if e.kind != "call" or depth > 2:
                continue
            owner = cls if e.receiver is None or e.receiver.kind == "self" else const(e.receiver)
            owner = project.resolve_const(owner, []) if owner else None
            names = [e.name]
            if e.receiver is None and e.name.endswith(("_action", "_filter")):
                names = [str(a.value) for a in e.args if a.kind == "sym"] if applies(e, action) else []
            if owner is None and e.receiver is not None and e.receiver.kind == "call" and e.receiver.name == "new":
                owner = project.resolve_const(const(e.receiver.receiver), [])
            for name in names:
                m = project.find_method(owner, name) or project.find_method(owner, name, True) if owner else None
                if m is not None and (m.owner, m.name) not in seen:
                    seen.add((m.owner, m.name))
                    todo.append((m.body, depth + 1))
    return bodies


def _handler(project, route):
    """(statements of the action, a function giving everything that runs with it), or None."""
    meta = route.meta
    if meta.get("framework") == "rails":
        ref, action = meta.get("controller"), meta.get("action")
        if not ref or not action or meta.get("kind") != "action":
            return None
        cls = project.resolve_const(project.controller_for(ref), [])
        m = project.find_method(cls, action) if cls else None
        if m is None:
            return None
        own = [s for _, s in project.class_body(cls)]
        return m.body, lambda: _code_of(project, cls, [m.body, own], action), cls
    for u in units(project):
        if u.file != route.source_file:
            continue
        for e, _ in walk(project, u.stmts):
            if e.line == route.line and e.kind == "call" and e.block is not None and e.receiver is None:
                def code(u=u, body=e.block.body):
                    around = [x.stmts for x in units(project) if x.file == u.file and x.cls == u.cls]
                    return _code_of(project, u.cls, [body, *around], "")
                return e.block.body, code, u.cls
    return None


def _unread_checks(project, cls, bodies, action: str) -> list[str]:
    """Names that sound like a check and whose body the project does not hold."""
    found = set()
    for body in bodies:
        for e, _ in walk(project, body):
            if e.kind != "call" or e.receiver is not None:
                continue
            names = [e.name]
            if _RUNS_BEFORE.match(e.name):
                names = [str(a.value) for a in e.args if a.kind == "sym"] if applies(e, action) else []
            elif e.name.endswith(("_action", "_filter")):
                names = []
            found |= {n for n in names if _CHECKISH.search(n) and n != "verify_authenticity_token"
                      and not (cls and project.find_method(cls, n))}
    return sorted(found)


def webhooks(project, routes, out) -> None:
    for r in routes:
        meta = r.meta
        if not ({str(m).upper() for m in r.methods} & {"POST", "PUT", "PATCH", "ANY"}):
            continue
        if meta.get("devise_stock") or (meta.get("auth") or {}).get("state") == "protected":
            continue
        where = f"{r.path} {r.handler_name}"
        if _NOT_HOOK.search(where):
            continue
        got = _handler(project, r)
        if got is None:
            continue
        action, code, cls = got
        named = bool(_HOOK.search(where))
        provider = any(e.kind == "str" and _PROVIDER.match(str(e.value)) for e, _ in walk(project, action))
        if not (named or provider):
            continue
        bodies = code()
        verb = str(meta.get("action") or "")
        nodes = [e for body in bodies for e, _ in walk(project, body) if e.kind == "call"]
        if any(_verifies(project, cls, e) for e in nodes) or any(
                _looks_up_sender(project, b) for b in bodies) or any(
                _RUNS_BEFORE.match(e.name) and applies(e, verb) and any(
                    a.kind == "sym" and _login_callback(project, cls, str(a.value)) for a in e.args)
                for e in nodes):
            continue
        line = action[0].line if action else r.line
        file = r.source_file or r.file
        unread = _unread_checks(project, cls, bodies, verb)
        note = (f" {', '.join(f'`{n}`' for n in unread)} could not be read; check that it verifies the sender."
                if unread else "")
        out.add("RB-INT-003", "medium", "Webhook without a signature check",
                f"{r.handler_name} accepts posted events and no signature or shared secret check was found, so "
                "anyone who knows the address can send them." + note, file,
                r.source_start_line or line, False, route=r)


RULES = (secret_compare, plain_password_column, fixation, webhooks)
