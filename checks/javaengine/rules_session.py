"""Sessions, tokens and login code: JAVA-SESS-001 (cookie flags), JAVA-SESS-002 (session settings),
JAVA-SESS-003 (JWT read without verification), JAVA-SESS-004 (authentication code) and JAVA-CRY-001
(password storage).

Certain only where the code or the production configuration shows the flaw; anything that rests on a
name, an unread value or what another method may do is REVIEW. No secret value is ever printed."""
from __future__ import annotations

import re
from types import SimpleNamespace

from checks.javaengine import webxml
from checks.javaengine.config import _PROFILE_TOKEN
from checks.javaengine.findings import java_finding
from checks.javaengine.ir import iter_types
from checks.javaengine.sites import (annotation, bodies, is_type, literal, news, simple, sites, strings,
                                     walk)


def check(model, routes) -> list:
    r = _Report(model)
    for step in (_cookies, _cookie_settings, _web_xml, _fixation, _remember_me, _session_length, _jwt,
                 _jwt_decoders, _providers, _empty_checks, _password_compare, _ldap, _password_storage,
                 _custom_encoders):
        step(model, r)
    return sorted(r.found.values(), key=lambda f: (f.file, f.line, f.check_id))


class _Report:
    def __init__(self, model) -> None:
        self.model = model
        self.found: dict = {}

    def add(self, rule, severity, title, text, file, line, review=False, key=None) -> None:
        key = (rule, key) if key else (rule, file, line)
        old = self.found.get(key)
        if old is None or (old.confidence and not review):
            self.found[key] = java_finding(rule, severity, title, text, file, line,
                                           confidence="REVIEW" if review else None)

    def at(self, body, rule, severity, title, text, line, review=False, key=None) -> None:
        """A finding in code; a class or method kept to a development or test profile is only REVIEW."""
        profile = _other_profile(self.model, body)
        if profile:
            review, text = True, f"{text} It is under @Profile(\"{profile}\"): check that production never uses it."
        self.add(rule, severity, title, text, body.f.path, line, review, key)


_DEV_PROFILES = {"dev", "develop", "development", "local", "test", "testing"}


def _development_only(expr: str) -> bool:
    """The profile expression can only hold in development or test: it needs such a profile, or rules
    production out. Any other name may be what production runs, and so may an unreadable expression."""
    tokens = _PROFILE_TOKEN.findall(expr)
    pos = 0

    def take() -> str | None:
        nonlocal pos
        pos += 1
        return tokens[pos - 1] if pos <= len(tokens) else None

    def peek() -> str | None:
        return tokens[pos] if pos < len(tokens) else None

    # each step returns (only development, names production: so "not this" rules production out)
    def either() -> tuple[bool, bool]:
        dev, prod = both()
        while peek() in (",", "|"):
            take()
            d, p = both()
            dev, prod = dev and d, prod or p
        return dev, prod

    def both() -> tuple[bool, bool]:
        dev, prod = unary()
        while peek() == "&":
            take()
            d, p = unary()
            dev, prod = dev or d, prod and p
        return dev, prod

    def unary() -> tuple[bool, bool]:
        tok = take()
        if tok == "!":
            return unary()[1], False
        if tok == "(":
            value = either()
            if take() != ")":
                raise ValueError("unbalanced")
            return value
        if tok is None or tok in ",|&)":
            raise ValueError("unexpected token")
        return tok.lower() in _DEV_PROFILES, tok.lower() in ("prod", "production")

    if len(tokens) > 100:
        return False
    try:
        dev, _ = either()
    except ValueError:
        return False
    return dev and pos == len(tokens)


def _makers(model) -> dict:
    """The body that creates each anonymous class."""
    cached = model.cache.get("session_makers")
    if cached is None:
        cached = model.cache["session_makers"] = {
            site.node["anon"]: body for body in bodies(model) for site in body.calls
            if site.node["k"] == "new" and site.node.get("anon")}
    return cached


def _other_profile(model, body) -> str | None:
    """A development or test @Profile on the method or its class, and for an anonymous class on the code
    that creates it."""
    for _ in range(10):
        for anns, method in ((body.m.annotations, body.m), (body.t.annotations, None)):
            a = annotation(anns, "Profile")
            if a is None or "value" not in a.args:
                continue
            values = model.index.string_values(a.args["value"], body.f, body.t, method)
            if values and all(_development_only(v) for v in values):
                return ", ".join(values)
        body = _makers(model).get(body.t.qualified)
        if body is None:
            break
    return None


def _parents(body) -> dict:
    """id(node) -> the dict that holds it."""
    cached = getattr(body, "_parents", None)
    if cached is None:
        cached = body._parents = {}
        for node in walk(body.m.body or []):
            for value in node.values():
                stack = [value]
                while stack:
                    v = stack.pop()
                    if isinstance(v, dict):
                        cached[id(v)] = node
                    elif isinstance(v, list):
                        stack.extend(v)
    return cached


def _by_method(model) -> dict:
    cached = model.cache.get("session_by_method")
    if cached is None:
        cached = model.cache["session_by_method"] = {id(b.m): b for b in bodies(model)}
    return cached


def _targets(model, body, call) -> list:
    """(body, method) of the project methods a call may run."""
    found = model.index.resolve_call(body.f, body.t, body.m, call)
    index = _by_method(model)
    return [(index[id(m)], m) for _, m in found or [] if id(m) in index]


def _names(node) -> set[str]:
    return {n["id"] for n in walk(node) if n.get("k") == "name"}


def _int(model, body, expr, depth: int = 0) -> int | None:
    """An integer written as a literal, a constant of this class, or arithmetic on them."""
    if not isinstance(expr, dict) or depth > 20:
        return None
    k = expr.get("k")
    if k == "lit":
        v = expr.get("v")
        return v if expr.get("t") == "int" and isinstance(v, int) else None
    if k == "unary" and expr.get("op") == "-":
        v = _int(model, body, expr.get("e"), depth + 1)
        return None if v is None else -v
    if k == "bin" and expr.get("op") in ("*", "+", "-"):
        a, b = _int(model, body, expr["l"], depth + 1), _int(model, body, expr["r"], depth + 1)
        if a is None or b is None:
            return None
        v = a * b if expr["op"] == "*" else a + b if expr["op"] == "+" else a - b
        return v if abs(v) < 10 ** 12 else None
    const = _constant(body, expr)
    return _int(model, body, const, depth + 1) if const is not None else None


def _constant(body, expr) -> dict | None:
    """The initialiser of a `static final` field of this class that the name refers to."""
    if expr.get("k") != "name":
        return None
    local = any(p.name == expr["id"] for p in body.m.params) or any(
        n.get("k") == "local" and n.get("name") == expr["id"] for n in walk(body.m.body or []))
    if local:
        return None
    return next((x.init for x in body.t.fields
                 if x.name == expr["id"] and {"static", "final"} <= x.modifiers and x.init is not None), None)


# -- cookies (SESS-001) ------------------------------------------------------

_COOKIE = "jakarta.servlet.http.Cookie"
_RESPONSE_COOKIE = "org.springframework.http.ResponseCookie"
_NEW_COOKIE = "jakarta.ws.rs.core.NewCookie"
_SETTERS = {"setSecure": "secure", "secure": "secure", "setHttpOnly": "httponly", "httpOnly": "httponly",
            "setMaxAge": "age", "maxAge": "age", "sameSite": "samesite", "setAttribute": "attribute"}
_CHAIN = set(_SETTERS) | {"path", "domain", "value", "comment", "version", "expiry", "partitioned", "build", "mutate"}
_PLAIN_NAMES = {"locale", "lang", "language", "theme", "timezone", "tz", "darkmode", "consent", "sidebar"}
_RESPONSES = {"HttpServletResponse", "HttpServletResponseWrapper"}


class _Cookie:
    def __init__(self) -> None:
        self.flags = {"secure": set(), "httponly": set()}
        self.ages: set = set()
        self.samesite_none = False
        self.added = False          # sent with the response
        self.away = False           # leaves the code that was read
        self.built = False          # an immutable cookie: nothing can change its flags later

    def state(self, flag: str) -> str:
        seen = self.flags[flag]
        return "on" if True in seen else "unknown" if None in seen else "off" if False in seen else "absent"


def _flag_value(model, body, expr) -> bool | None:
    if not isinstance(expr, dict):
        return None
    if expr.get("k") == "lit" and expr.get("t") == "bool":
        return expr["v"]
    if expr.get("k") == "call" and expr.get("name") == "isSecure" \
            and "Request" in simple(body.type_of(expr.get("obj"))):
        return True                 # secure exactly when the request is
    const = _constant(body, expr)
    return literal(const) if const is not None and isinstance(literal(const), bool) else None


def _setter(model, body, call, state: _Cookie) -> None:
    kind = _SETTERS.get(call["name"])
    args = call.get("args") or []
    if kind is None or not args:
        return
    if kind in ("secure", "httponly"):
        state.flags[kind].add(_flag_value(model, body, args[0]))
    elif kind == "age":
        zero = simple(_dotted(args[0])) == "ZERO"
        state.ages.add(0 if zero else _int(model, body, args[0]))
    elif kind == "samesite":
        values = strings(body, args[0], model)
        if (values and all(v.lower() == "none" for v in values)) or (_dotted(args[0]) or "").endswith("SameSite.NONE"):
            state.samesite_none = True
    elif kind == "attribute" and len(args) == 2:
        key, value = strings(body, args[0], model), strings(body, args[1], model)
        if key and value and key[0].lower() == "samesite" and value[0].lower() == "none":
            state.samesite_none = True


def _dotted(e) -> str | None:
    if not isinstance(e, dict):
        return None
    if e.get("k") == "name":
        return e["id"]
    if e.get("k") == "field":
        base = _dotted(e.get("obj"))
        return f"{base}.{e['name']}" if base else None
    return None


def _follow(model, body, node, state: _Cookie, seen: set, depth: int) -> None:
    """Where the cookie (or cookie builder) `node` goes."""
    parents = _parents(body)
    while True:
        p = parents.get(id(node))
        if p is None:
            return
        k = p.get("k")
        if k == "call" and p.get("obj") is node:
            if p["name"] not in _CHAIN:
                return              # a getter or toString: the cookie itself goes no further
            _setter(model, body, p, state)
            state.built |= p["name"] == "build"
            if p["name"].startswith("set"):
                return              # returns nothing
            node = p
            continue
        if k == "cast" or k == "cond":
            node = p
            continue
        break
    if k == "call":
        _consume(model, body, p, node, state, depth)
    elif k == "local" and "name" in p:
        _variable(model, body, p["name"], state, seen, depth, p.get("line") or 0)
    elif k == "assign" and p.get("value") is node:
        target = p.get("target") or {}
        if target.get("k") == "name" and any(
                n.get("k") == "local" and n.get("name") == target["id"] for n in walk(body.m.body or [])):
            _variable(model, body, target["id"], state, seen, depth, p.get("line") or 0)
        else:
            state.away = True
    elif k in ("return", "yield", "array", "newarray", "new") or ("k" not in p):
        state.away = True


def _variable(model, body, name: str, state: _Cookie, seen: set, depth: int, start: int = 0) -> None:
    """Follow every use of the variable, up to where a later declaration reuses its name."""
    if (id(body), name, start) in seen:
        return
    if len(seen) > 100:             # a long chain of copies: not read to the end
        state.away = True
        return
    seen.add((id(body), name, start))
    nodes = list(walk(body.m.body or []))
    end = min((n["line"] for n in nodes if n.get("k") == "local" and n.get("name") == name
               and n.get("line", 0) > start), default=None) if start else None
    for node in nodes:
        # the variable gets another cookie: what follows is about that one, once this one was sent
        if node.get("k") == "assign" and (node.get("target") or {}).get("id") == name \
                and node.get("line", 0) > start and name not in _names(node.get("value")) \
                and (state.added or state.away):
            break
        if node.get("k") == "name" and node.get("id") == name \
                and (not start or node.get("line", 0) >= start and (end is None or node["line"] < end)):
            _follow(model, body, node, state, seen, depth)


def _consume(model, body, call, arg, state: _Cookie, depth: int) -> None:
    name = call.get("name")
    owner = simple(body.type_of(call.get("obj")))
    targets = _targets(model, body, call)
    if not targets and (name == "addCookie" and (not owner or owner in _RESPONSES) or name == "cookie"):
        state.added = True
        return
    index = next((i for i, a in enumerate(call.get("args") or []) if a is arg), None)
    if not targets or index is None or depth >= 3:
        state.away = True
        return
    for helper, method in targets:
        if index >= len(method.params):
            state.away = True
        else:
            _variable(model, helper, method.params[index].name, state, set(), depth + 1)


def _constructed(model, site, state: _Cookie) -> None:
    """The flags a JAX-RS `new NewCookie(...)` sets."""
    args = site.args
    state.built = True
    if len(args) < 2 or simple(site.body.type_of(args[0])) == "Cookie":     # copies another cookie
        state.flags["secure"].add(None)
        state.flags["httponly"].add(None)
        return
    age_at = 6 if len(args) > 6 and _int(model, site.body, args[4]) is not None else 5
    if age_at < len(args):
        state.ages.add(_int(model, site.body, args[age_at]))
    trailing = []
    for arg in reversed(args[2:]):
        if arg.get("k") == "lit" and arg.get("t") == "bool" or site.body.type_of(arg) == "boolean":
            trailing.insert(0, arg)
        else:
            if site.body.type_of(arg) is None and arg.get("k") != "lit" and len(args) > 6:
                state.flags["secure"].add(None)
                state.flags["httponly"].add(None)
            break
    for flag, arg in zip(("secure", "httponly"), trailing):
        state.flags[flag].add(_flag_value(model, site.body, arg))


def _cookie_name(model, site) -> str:
    if not site.args:
        return ""
    values = strings(site, site.args[0], model)
    return values[0] if values and len(values) == 1 else ""


def _words(name: str) -> set[str]:
    spaced = re.sub(r"([a-z])([A-Z])", r"\1 \2", name)
    return {w for w in re.split(r"[^a-z]+", spaced.lower()) if w}


def _cookie_sites(model):
    for s in news(model, "Cookie"):
        if s.on(_COOKIE):
            yield s, "new Cookie(...)"
    for s in news(model, "NewCookie"):
        if s.on(_NEW_COOKIE):
            yield s, "new NewCookie(...)"
    for s in news(model, "Builder"):
        if s.on(_NEW_COOKIE + ".Builder"):
            yield s, "new NewCookie.Builder(...)"
    for s in sites(model, "from"):
        if s.on(_RESPONSE_COOKIE):
            yield s, "ResponseCookie.from(...)"


def _cookies(model, r: _Report) -> None:
    for site, api in _cookie_sites(model):
        state = _Cookie()
        if api == "new NewCookie(...)":
            _constructed(model, site, state)
        _follow(model, site.body, site.node, state, set(), 0)
        _judge(model, r, site, api, state)


def _judge(model, r: _Report, site, api: str, state: _Cookie) -> None:
    if state.ages and all(a == 0 for a in state.ages):
        return                      # deletes the cookie
    name = _cookie_name(model, site)
    csrf = "csrf" in name.lower() or "xsrf" in name.lower()
    wanted = {"secure": "Secure", "httponly": "HttpOnly"}
    if csrf:
        del wanted["httponly"]      # the page's script has to read it
    states = {flag: state.state(flag) for flag in wanted}
    missing = [wanted[f] for f, s in states.items() if s in ("off", "absent")]
    unknown = [wanted[f] for f, s in states.items() if s == "unknown"]
    if not missing and not unknown:
        return
    open_end = state.away and not state.built
    certain = [wanted[f] for f, s in states.items()
               if s == "off" or s == "absent" and not open_end and (state.added or state.built)]
    review = not certain
    listed = certain or missing or unknown
    plain = bool(_words(name) & _PLAIN_NAMES)
    severity = "low" if plain or review else "medium"
    title = f"Cookie may be missing {' and '.join(listed)}" if review else \
        f"Cookie without {' and '.join(listed)}"
    label = f"the cookie \"{name}\"" if name else "a cookie"
    text = f"{api} creates {label}"
    if not review:
        text += f" and sends it without {' and '.join(listed)}."
        rest = [f for f in missing if f not in listed]
        if rest:
            text += f" {' and '.join(rest)} is not set in the code that was read either: check it."
    elif missing:
        text += (f"; {' and '.join(missing)} is not set in the code that was read, and the cookie leaves it. "
                 "Check that the flags are set before it is sent.")
    else:
        text += f"; {' and '.join(unknown)} is set from a value that could not be read. Check it in production."
    if state.samesite_none and "Secure" in listed:
        text += " SameSite=None is set, which browsers only accept with Secure."
    if plain:
        text += " Its name suggests a display preference: check that nothing sensitive is in it."
        review = True
    r.at(site.body, "JAVA-SESS-001", severity, title, text, site.line, review)


# -- cookie and session settings ---------------------------------------------

_PREFIXES = ("server.servlet.session.cookie.", "server.reactive.session.cookie.", "server.session.cookie.")


def _modules(model):
    for mod in model.modules:
        yield model.config_for(f"{mod.dir}/x" if mod.dir else "x")


def _cookie_settings(model, r: _Report) -> None:
    for cfg in _modules(model):
        for prefix in _PREFIXES:
            explicit_insecure = False
            for flag, label in (("secure", "Secure"), ("http-only", "HttpOnly")):
                v = cfg.get(prefix + flag)
                if v is None:
                    continue
                value = v.value.strip().lower()
                placeholder = value.startswith("${") and value.endswith(":false}")
                if value != "false" and not placeholder:
                    continue
                explicit_insecure |= flag == "secure"
                r.add("JAVA-SESS-001", "medium", f"Session cookie without {label}",
                      f"{v.raw_key} {'defaults to' if placeholder else 'is'} false in the production "
                      f"configuration, so the session cookie is sent without {label}."
                      + (" Check the value the deployment supplies." if placeholder else ""),
                      v.file, v.line, review=placeholder)
            v = cfg.get(prefix + "same-site")
            secure = cfg.get(prefix + "secure")
            if v is not None and v.value.strip().lower() == "none" and not explicit_insecure \
                    and (secure is None or secure.value.strip().lower() != "true"):
                r.add("JAVA-SESS-001", "low", "SameSite=None session cookie may not be Secure",
                      f"{v.raw_key} is none and {prefix}secure is not true. Browsers drop such a cookie unless "
                      "it is Secure: check that every request reaches the container as HTTPS.",
                      v.file, v.line, review=True)
        for key in ("server.servlet.session.timeout", "server.reactive.session.timeout",
                    "server.session.timeout", "spring.session.timeout"):
            v = cfg.get(key)
            seconds = _duration(v.value) if v is not None else None
            if seconds is not None:
                _too_long(r, seconds, v.file, v.line, f"{v.raw_key}={v.value}")


_DURATION = re.compile(r"(-?\d+)(ms|s|m|h|d)?\Z")
_ISO = re.compile(r"p(?:(\d+)d)?(?:t(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?)?\Z")
_UNITS = {"ms": 0.001, "s": 1, "m": 60, "h": 3600, "d": 86400}


def _duration(text: str) -> float | None:
    text = text.strip().lower()
    m = _DURATION.match(text)
    if m:
        return int(m[1]) * _UNITS[m[2] or "s"]
    m = _ISO.match(text)
    if m and any(m.groups()):
        return sum(int(x or 0) * u for x, u in zip(m.groups(), (86400, 3600, 60, 1)))
    return None


def _too_long(r, seconds, file, line, what, review=False, body=None) -> None:
    if 0 <= seconds <= 86400 and seconds != 0:
        return
    text = f"{what}: " + ("the session never expires." if seconds <= 0 else
                          "an idle session stays valid for more than 24 hours.")
    args = ("JAVA-SESS-002", "low", "Very long session timeout", text)
    if body is None:
        r.add(*args, file, line, review)
    else:
        r.at(body, *args, line, review)


def _web_xml(model, r: _Report) -> None:
    for w in webxml.load(model):
        try:
            data = (model.root / w.path).read_bytes()
        except OSError:
            data = b""
        if not w.parsed:
            if b"<session-config" in data:
                r.add("JAVA-SESS-001", "low", "Session settings could not be read",
                      f"{w.path} has a <session-config> but {w.reason}. Check the cookie flags and timeout.",
                      w.path, 1, review=True)
            continue
        try:
            top = webxml._tree(data)
        except Exception:  # noqa: BLE001  (load() already reported an unreadable file)
            continue
        for config in top.all("session-config"):
            for el in config.all("session-timeout"):
                minutes = el.text.strip()
                if re.fullmatch(r"-?\d{1,9}", minutes):
                    _too_long(r, int(minutes) * 60, w.path, el.line, f"<session-timeout>{minutes}</session-timeout>")
            for cookie in config.all("cookie-config"):
                for tag, label in (("secure", "Secure"), ("http-only", "HttpOnly")):
                    for el in cookie.all(tag):
                        if el.text.strip().lower() == "false":
                            r.add("JAVA-SESS-001", "medium", f"Session cookie without {label}",
                                  f"<cookie-config> sets <{tag}> to false, so the session cookie is sent "
                                  f"without {label}.", w.path, el.line)


_SETTING_CALLS = {
    "setSecure": ("Secure", ("jakarta.servlet.SessionCookieConfig",)),
    "setHttpOnly": ("HttpOnly", ("jakarta.servlet.SessionCookieConfig",)),
    "setUseSecureCookie": ("Secure", ("org.springframework.session.web.http.DefaultCookieSerializer",)),
    "setUseHttpOnlyCookie": ("HttpOnly", ("org.springframework.session.web.http.DefaultCookieSerializer",)),
}


def _fixation(model, r: _Report) -> None:
    # the session cookie flags set from code belong to SESS-001 and are read here
    for name, (label, types) in _SETTING_CALLS.items():
        for s in sites(model, name):
            if s.on(*types) and s.args and literal(s.args[0]) is False:
                r.at(s.body, "JAVA-SESS-001", "medium", f"Session cookie without {label}",
                     f"{name}(false) on the session cookie settings: it is sent without {label}.", s.line)
    found = []
    for s in sites(model, "none"):
        around = list(s.inside)
        obj = s.node.get("obj")
        while isinstance(obj, dict):
            around.append(obj)
            obj = obj.get("obj")
        if not s.args and any(n.get("name") == "sessionFixation" for n in around):
            found.append(s)
    found += [s for s in sites(model, "sessionFixation")
              if s.args and s.args[0].get("k") == "mref" and s.args[0].get("name") == "none"]
    for s in found:
        r.at(s.body, "JAVA-SESS-002", "medium", "Session fixation protection is off",
             "sessionFixation() is set to none: the session id stays the same after login, so an id planted "
             "before login is authenticated with it.", s.line, review=not _spring_security(s.body))


def _spring_security(body) -> bool:
    return any(i.startswith("org.springframework.security.") for i in body.f.imports)


_REMEMBER_ME = ("TokenBasedRememberMeServices", "PersistentTokenBasedRememberMeServices",
                "RememberMeAuthenticationProvider", "RememberMeAuthenticationFilter")


def _remember_me(model, r: _Report) -> None:
    found = []
    for s in sites(model, "key"):
        around = list(s.inside)
        obj = s.node.get("obj")
        while isinstance(obj, dict):
            around.append(obj)
            obj = obj.get("obj")
        if len(s.args) == 1 and any(n.get("name") == "rememberMe" for n in around):
            found.append((s, s.args[0]))
    for s in news(model, *_REMEMBER_ME):
        if s.args and s.on(*(f"org.springframework.security.web.authentication.rememberme.{t}"
                             for t in _REMEMBER_ME),
                           "org.springframework.security.authentication.RememberMeAuthenticationProvider"):
            found.append((s, s.args[0]))
    for s, arg in found:
        values = strings(s, arg, model)
        if values and all(values) and _spring_security(s.body):
            r.at(s.body, "JAVA-SESS-002", "high", "Remember-me key is written in the code",
                 "The remember-me key is a constant in the source. Anyone who has it can sign remember-me "
                 "cookies; read it from a secret store.", s.line)


_HTTP_SESSION = re.compile(r"Enable\w{0,40}HttpSession")


def _session_length(model, r: _Report) -> None:
    for f in model.files:
        for t in iter_types(f):
            for a in t.annotations:
                expr = a.args.get("maxInactiveIntervalInSeconds")
                if expr is None or not _HTTP_SESSION.fullmatch(a.name.rsplit(".", 1)[-1]):
                    continue
                where = SimpleNamespace(f=f, t=t, m=SimpleNamespace(params=[], body=[], annotations=[]))
                seconds = _int(model, where, expr)
                if seconds is not None:
                    _too_long(r, seconds, f.path, a.line, f"maxInactiveIntervalInSeconds = {seconds}", body=where)
    for s in sites(model, "setMaxInactiveInterval"):
        seconds = _int(model, s.body, s.args[0]) if len(s.args) == 1 else None
        if seconds is not None:
            proven = s.on("jakarta.servlet.http.HttpSession")
            _too_long(r, seconds, s.file, s.line, f"setMaxInactiveInterval({seconds})",
                      review=not proven, body=s.body)


# -- JWT (SESS-003) ----------------------------------------------------------

_AUTH0 = "com.auth0.jwt.JWT"
_ALGORITHM = "com.auth0.jwt.algorithms.Algorithm"
_NIMBUS = ("com.nimbusds.jwt.SignedJWT", "com.nimbusds.jwt.JWTParser", "com.nimbusds.jwt.PlainJWT",
           "com.nimbusds.jose.JWSObject", "com.nimbusds.jose.JOSEObject")
_JWT_HELPER = "org.springframework.security.jwt.JwtHelper"
_UNSIGNED = {"parseClaimsJwt", "parsePlaintextJwt", "parseContentJwt", "parseUnsecuredClaims",
             "parseUnsecuredContent"}
_JJWT_KEYS = {"setSigningKey", "verifyWith", "setSigningKeyResolver", "keyLocator", "setKeyLocator", "decryptWith"}
_VERIFYING = {"verify", "verifySignature", "parseClaimsJws", "parseSignedClaims", "parseSignedContent",
              "parsePlaintextJws", "process"}
# calls that only describe a token, and the steps on the way to its claims
_ABOUT_TOKEN = {"getKeyId", "getKeyID", "getExpiresAt", "getExpiresAtAsInstant", "getExpiration",
                "getExpirationTime", "getAlgorithm", "getType", "getIssuedAt", "getNotBefore", "getIssuer",
                "getContentType"}
_IDENTITY = re.compile(r"loadUserBy\w*|findBy(Username|UserName|Email|Login|Subject)\w*|setAuthentication"
                       r"|setUserPrincipal|setAttribute")


def _chain_root(node) -> tuple[dict, set[str]]:
    """The innermost call of a chain (or the plain receiver) and the method names along it."""
    names = set()
    while isinstance(node, dict) and node.get("k") == "call":
        names.add(node["name"])
        if (node.get("obj") or {}).get("k") != "call":
            break
        node = node["obj"]
    return node, names


_STRING_OPS = {"substring", "replace", "replaceFirst", "replaceAll", "trim", "strip", "split", "toString", "valueOf",
               "substringAfter", "removeStart", "removePrefix", "concat", "toCharArray"}
# calls that receive a token or a password and cannot be what checks it
_HARMLESS = _STRING_OPS | {"startsWith", "endsWith", "length", "isEmpty", "isBlank", "indexOf", "lastIndexOf",
                           "equals", "equalsIgnoreCase", "contains", "hasText", "hasLength", "isNotBlank",
                           "isNotEmpty", "isNullOrEmpty", "requireNonNull", "nonNull", "isNull", "getBytes",
                           "trace", "debug", "info", "warn", "error", "format", "just", "setDetails"}


def _class_name(e) -> bool:
    """A receiver written like a class (`StringUtils`), not a variable or a CONSTANT."""
    return isinstance(e, dict) and e.get("k") == "name" and e["id"][:1].isupper() and not e["id"].isupper()


def _source(expr, depth: int = 0) -> set[str]:
    """The names a string is made of, through string operations only: `header.substring(7)` -> header."""
    if not isinstance(expr, dict) or depth > 30:
        return set()
    k = expr.get("k")
    if k == "name":
        return {expr["id"]}
    if k == "call":
        if expr.get("name") not in _STRING_OPS:
            return set()
        parts = [expr.get("obj"), *(expr.get("args") or [])[:1]]
        if _class_name(parts[0]):
            parts = parts[1:]       # StringUtils.trim(x): made of x, not of StringUtils
    elif k == "new":
        parts = expr.get("args") or []
    else:
        parts = [v for v in expr.values() if isinstance(v, dict)]
    return set().union(*(_source(p, depth + 1) for p in parts)) if parts else set()


def _locals(body) -> list:
    """(name, value) of every declaration and assignment."""
    cached = getattr(body, "_held", None)
    if cached is None:
        cached = body._held = [
            (n.get("name") or (n.get("target") or {}).get("id"), n.get("init") or n.get("value"))
            for n in walk(body.m.body or []) if n.get("k") in ("local", "assign")]
    return cached


def _same_string(body, names: set[str]) -> set[str]:
    """`names` with the variables they were cut from and the ones cut from them."""
    out = set(names)
    pairs = [(name, _source(value)) for name, value in _locals(body) if name and value]
    for _ in range(4):
        before = len(out)
        for name, source in pairs:
            if name in out:
                out |= source
            elif source & out:
                out.add(name)
        if len(out) == before:
            break
    return out


def _has_verify(model, body) -> bool:
    cached = model.cache.setdefault("session_has_verify", {})
    if id(body.m) not in cached:
        cached[id(body.m)] = any(c.get("k") == "call" and c["name"] in _VERIFYING for c in walk(body.m.body or []))
    return cached[id(body.m)]


def _may_check(model, body, tokens: set[str], getters: set[str], reads: set[int], depth: int = 0,
               seen: set | None = None) -> bool:
    """Whether a call that receives the token could have verified it: one that is not read, or one that
    leads to a verification. `getters` are the calls that fetch the token when no variable holds it."""
    seen = set() if seen is None else seen
    key = (id(body.m), frozenset(tokens))
    if key in seen:
        return False
    seen.add(key)

    def carried(expr) -> bool:
        if not isinstance(expr, dict):
            return False
        if _source(expr) & tokens:
            return True
        if expr.get("k") == "new":
            return any(carried(a) for a in expr.get("args") or [])
        return expr.get("k") == "call" and expr["name"] in getters and id(expr) not in reads

    for call in walk(body.m.body or []):
        if call.get("k") != "call" or id(call) in reads:
            continue
        name, args = call["name"], call.get("args") or []
        if name in _HARMLESS or name == "authenticated" or _IDENTITY.fullmatch(name):
            continue
        handed = [i for i, a in enumerate(args) if carried(a)]
        piped = any(a.get("k") in ("lambda", "mref") for a in args) \
            and bool(_names(_chain_root(call.get("obj") or {})[0]) & tokens)
        if not handed and not piped:
            continue
        targets = _targets(model, body, call)
        if name in _VERIFYING or piped or not targets or depth >= 3:
            return True
        for helper, method in targets:
            params = {method.params[i].name for i in handed if i < len(method.params)}
            if _may_check(model, helper, _same_string(helper, params), set(), reads, depth + 1, seen):
                return True
    return False


def _callers(model, method) -> list:
    cached = model.cache.setdefault("session_callers", {})
    if id(method) not in cached:
        cached[id(method)] = [s for s in sites(model, method.name)
                              if any(m is method for _, m in _targets(model, s.body, s.node))]
    return cached[id(method)]


def _caller_may_check(model, body, tokens: set[str], reads: set[int], seen: set, depth: int = 0) -> bool:
    """The same for the code that hands the token to this method."""
    if (id(body.m), "callers") in seen:
        return False
    seen.add((id(body.m), "callers"))
    at = [i for i, p in enumerate(body.m.params) if p.name in tokens]
    for s in _callers(model, body.m):
        caller = s.body
        handed = set().union(*(_source(s.args[i]) for i in at if i < len(s.args))) if at else set()
        handed = _same_string(caller, handed)
        if _may_check(model, caller, handed, set(), reads, 1, seen):
            return True
        if any(_has_verify(model, helper) for c in caller.calls if c.node["k"] == "call"
               for helper, _ in _targets(model, caller, c.node)):
            return True
        if depth < 2 and _caller_may_check(model, caller, handed, reads, seen, depth + 1):
            return True
    return False


_CHECK_NAME = re.compile(r"valid|verif|check|auth|assert|ensure|require|guard|permit|allow|accept", re.I)


def _origins(body, tokens: set[str]) -> tuple[set[str], set[str]]:
    """Where a token comes from: (the names handed to the calls that produced it and the request
    parameters, the objects that produced it)."""
    params = {p.name for p in body.m.params}
    handed = {p.name for p in body.m.params if simple(p.type or "").endswith(("Request", "WebExchange"))}
    held: set[str] = set()
    for name, value in _locals(body):
        if name not in tokens or not value:
            continue
        for call in walk(value):
            if call.get("k") != "call":
                continue
            handed |= set().union(*(_names(a) for a in call.get("args") or []))
            obj = call.get("obj") or {}
            root = _chain_root(obj)[0] if obj.get("k") == "call" else obj
            if root.get("k") == "name" and not _class_name(root):
                (handed if root["id"] in params else held).add(root["id"])
    return handed - tokens, held - tokens


def _guarded(model, body, handed: set[str], held: set[str], reads: set[int]) -> bool:
    """A call that may check where the token came from, so perhaps the token: it takes the request (or is
    made on the object that produced the token) and is tested in a condition or named like a check."""
    tested: set = set()
    used: set[str] = set()
    for node in walk(body.m.body or []):
        if node.get("k") in ("if", "cond", "while", "do"):
            for x in walk(node.get("c") or {}):
                tested.add(id(x))
                if x.get("k") == "name":
                    used.add(x["id"])
    tested |= {id(x) for name, value in _locals(body) if name in used and value for x in walk(value)}
    for call in walk(body.m.body or []):
        if call.get("k") != "call" or id(call) in reads:
            continue
        name = call["name"]
        if name in _HARMLESS or name == "authenticated" or _IDENTITY.fullmatch(name) \
                or not (id(call) in tested or _CHECK_NAME.search(name)):
            continue
        obj = call.get("obj") or {}
        if not (any(_names(a) & handed for a in call.get("args") or []) or obj.get("id") in held):
            continue
        targets = _targets(model, body, call)
        if not targets or not all(_reads_nothing(model, helper) for helper, _ in targets):
            return True
    return False


def _guarded_path(model, body, tokens: set[str], reads: set[int], depth: int = 0) -> bool:
    """`_guarded` here or in a caller that hands the request down."""
    handed, held = _origins(body, tokens)
    if depth:
        handed |= tokens            # what the caller passes down is itself where the token comes from
    if _guarded(model, body, handed, held, reads):
        return True
    at = [i for i, p in enumerate(body.m.params) if p.name in handed | tokens]
    if depth >= 2 or not at:
        return False
    return any(_guarded_path(model, s.body, set().union(*(_names(s.args[i]) for i in at if i < len(s.args))),
                             reads, depth + 1)
               for s in _callers(model, body.m))


def _unverified_reads(model):
    """(site, the token expression, kind) for every call that reads a token without proving it."""
    for s in sites(model, "decode", "decodeJwt"):
        if s.args and s.on(_AUTH0):
            yield s, s.args[0], "auth0"
        elif s.args and s.name == "decode" and s.on(_JWT_HELPER):
            yield s, s.args[0], "helper"
    for s in sites(model, "parse", *_UNSIGNED):
        if not s.args:
            continue
        if s.name == "parse" and s.on(*_NIMBUS):
            yield s, s.args[0], "nimbus"
            continue
        root, names = _chain_root(s.node.get("obj") or {})
        rooted = root.get("k") == "call" and root["name"] in ("parser", "parserBuilder") \
            and is_type(s.body, s.body.type_of(root.get("obj")), "io.jsonwebtoken.Jwts")
        held = is_type(s.body, s.body.type_of(root.get("obj") if root.get("k") == "call" else root), "io.jsonwebtoken.JwtParser",
                       "io.jsonwebtoken.JwtParserBuilder")
        if not rooted and not held:
            continue
        if s.name != "parse":
            yield s, s.args[0], "jjwt"
        elif len(s.args) == 1:
            yield s, s.args[0], "jjwt-keyed" if held or names & _JJWT_KEYS else "jjwt"


_TOKEN_TEXT = {"getToken", "getBytes", "serialize", "getParsedString"}


def _carries(expr, tokens: set[str], inline) -> bool:
    """The expression is the token itself: not a claim read from it, not another part of the request."""
    if not isinstance(expr, dict):
        return False
    if _source(expr) & tokens or inline is not None and _shape(expr) == inline:
        return True
    return expr.get("k") == "call" and expr["name"] in _TOKEN_TEXT and _carries(expr.get("obj"), tokens, inline)


def _shape(node, depth: int = 0):
    """An expression without its line numbers. Too deep to compare: equal to nothing."""
    if depth > 100:
        return object()
    if isinstance(node, dict):
        return {k: _shape(v, depth + 1) for k, v in node.items() if k != "line"}
    return [_shape(v, depth + 1) for v in node] if isinstance(node, list) else node


def _verifies(model, body, tokens: set[str], depth: int = 0, skip=None, inline=None) -> bool:
    """Whether this body checks the signature of the token (the named values, or the `inline` expression),
    itself or in a helper."""
    for call in walk(body.m.body or []):
        if call.get("k") != "call" or call is skip:
            continue
        args = call.get("args") or []
        if call["name"] in _VERIFYING and (any(_carries(a, tokens, inline) for a in args)
                                           or _carries(call.get("obj"), tokens, inline)):
            return True
        if depth < 2:
            for i, a in enumerate(args):
                if _carries(a, tokens, inline):
                    for helper, method in _targets(model, body, call):
                        if i < len(method.params) and helper.m is not body.m and _verifies(
                                model, helper, {method.params[i].name}, depth + 1):
                            return True
    return False


def _uses(body, node) -> tuple[list, set[str]]:
    """What is done with a decoded token: (uses of its claims, the variables that hold them)."""
    parents = _parents(body)
    claims, holders, todo = [], set(), [node]
    while todo:
        n = todo.pop()
        about = False
        while True:
            p = parents.get(id(n))
            if p is not None and (p.get("k") == "cast" or p.get("k") == "call" and p.get("obj") is n):
                about |= p.get("name") in _ABOUT_TOKEN
                n = p
                continue
            break
        if about or p is None:
            continue
        name = p.get("name") if p.get("k") == "local" else \
            p.get("target", {}).get("id") if p.get("k") == "assign" and p.get("value") is n else None
        if name is None:
            claims.append((n, p))
        elif name not in holders:
            holders.add(name)
            todo += [x for x in walk(body.m.body or []) if x.get("k") == "name" and x.get("id") == name
                     and parents.get(id(x), {}).get("target") is not x]
    return claims, holders


def _identity_line(body, node, holders: set[str]) -> int | None:
    """Where the claims decide who the user is, or None."""
    tainted = set(holders)
    held = [(n.get("name") or (n.get("target") or {}).get("id"), n.get("init") or n.get("value"))
            for n in walk(body.m.body or []) if n.get("k") in ("local", "assign")]

    def uses(expr) -> bool:
        return any(x is node or x.get("k") == "name" and x.get("id") in tainted for x in walk(expr))

    for _ in range(3):
        tainted |= {name for name, value in held if name and value and uses(value)}
    for x in walk(body.m.body or []):
        kind = x.get("k")
        if kind == "new" and simple(x.get("type")).endswith(("AuthenticationToken", "Authentication")):
            pass
        elif kind == "call" and (_IDENTITY.fullmatch(x["name"])
                                 or x["name"] == "authenticated" and "Token" in (_dotted(x.get("obj")) or "")):
            if x["name"] == "setAttribute" and simple(body.type_of(x.get("obj"))) != "HttpSession":
                continue
        else:
            continue
        if any(uses(a) for a in x.get("args") or []):
            return x.get("line")
    return None


def _class_verifies(model, body) -> bool:
    cached = model.cache.get("session_verifying_classes")
    if cached is None:
        cached = model.cache["session_verifying_classes"] = {
            id(other.t) for other in bodies(model) if _has_verify(model, other)}
    return id(body.t) in cached


def _jwt(model, r: _Report) -> None:
    found = list(_unverified_reads(model))
    reads = {id(s.node) for s, _, _ in found}
    verdicts = []
    for s, token, kind in found:
        body = s.body
        tokens = _same_string(body, _source(token))
        getters = set() if tokens else {n["name"] for n in walk(token) if n.get("k") == "call"} - _STRING_OPS
        claims, holders = _uses(body, s.node)
        # variables that hold the decoded token itself, not a claim
        decoded = {name for name, value in _locals(body) if name and value is s.node}
        if _verifies(model, body, tokens | decoded, skip=s.node, inline=None if tokens else _shape(token)):
            continue
        parent = _parents(body).get(id(s.node)) or {}
        if parent.get("k") == "call" and parent["name"] == "accept" \
                and any((_dotted(a) or "").startswith("Jws.") for a in parent.get("args") or []):
            continue                # JJWT 0.12: only a signed token is accepted
        discarded = [p for n, p in claims if p.get("k") == "expr"]
        if not claims:
            if holders & ({x.name for x in body.t.fields}
                          - {n.get("name") for n in walk(body.m.body or []) if n.get("k") == "local"}):
                r.at(body, "JAVA-SESS-003", "medium", "JWT may be accepted without verification",
                     "A token is read without checking its signature and kept in a field. Check that the "
                     "signature is verified before any claim is trusted.", s.line, review=True)
            continue
        identity = _identity_line(body, s.node, holders)
        validator = bool(discarded) and body.m.return_type == "boolean" and kind in ("auth0", "jjwt")
        seen: set = set()
        unsure = kind == "jjwt-keyed" or not identity or _class_verifies(model, body) \
            or _may_check(model, body, tokens | decoded, getters, reads, 0, seen) \
            or _caller_may_check(model, body, tokens, reads, seen) \
            or _guarded_path(model, body, tokens, reads)
        how = {"auth0": "JWT.decode() reads a token without checking its signature",
               "nimbus": f"{s.name}() reads a token and no verify() on it was found",
               "helper": "JwtHelper.decode() reads a token without checking its signature",
               "jjwt": f"{s.name}() accepts a token that is not signed",
               "jjwt-keyed": "parse() with a signing key also accepts unsigned tokens in old JJWT versions"}[kind]
        if identity:
            after = f", and its claims decide who the user is (line {identity})."
        elif validator:
            after = ", and the method treats a successful read as a valid token."
        else:
            after = "."
        if identity:
            after += " Check whether another method verified the token before any claim is trusted."
        elif unsure:
            after += " Check that the signature is verified before any claim is trusted."
        # the reader cannot be sure no other method verified the token, so this is never certain
        verdicts.append((unsure, body, how + after, s.line))
    # the surer ones first: of two reads on one line the higher severity stays
    for unsure, body, text, line in sorted(verdicts, key=lambda v: v[0]):
        r.at(body, "JAVA-SESS-003", "medium" if unsure else "high", "JWT may be accepted without verification",
             text, line, review=True)
    _jwt_refs(model, r)
    for s in sites(model, "none"):
        if s.args or not s.on(_ALGORITHM):
            continue
        verifying = any(n.get("name") == "require" for n in s.inside)
        parent = _parents(s.body).get(id(s.node)) or {}
        if parent.get("k") == "local" or parent.get("k") == "assign":
            held = parent.get("name") or (parent.get("target") or {}).get("id")
            where = [s.body] if parent.get("k") == "local" else [b for b in bodies(model) if b.t is s.body.t]
            verifying = any(c.get("k") == "call" and c["name"] == "require"
                            and any(held in _names(a) for a in c.get("args") or [])
                            for b in where for c in walk(b.m.body or []))
        r.at(s.body, "JAVA-SESS-003", "high" if verifying else "medium", "JWT algorithm \"none\"",
             "Algorithm.none() is used to verify tokens, so an unsigned token is accepted." if verifying else
             "Algorithm.none() makes unsigned tokens. Check that nothing accepts them.",
             s.line, review=not verifying)
    for s in sites(model, "setSkipSignatureVerification"):
        if any(i.startswith("org.jose4j.") for i in s.body.f.imports):
            r.at(s.body, "JAVA-SESS-003", "medium", "JWT signature check switched off",
                 "setSkipSignatureVerification() builds a consumer that accepts any signature. Check that the "
                 "token is verified before its claims are trusted.", s.line, review=True)
    for s in sites(model, "unsecured"):
        root, _ = _chain_root(s.node.get("obj") or {})
        if root.get("name") in ("parser", "parserBuilder") \
                and is_type(s.body, s.body.type_of(root.get("obj")), "io.jsonwebtoken.Jwts"):
            r.at(s.body, "JAVA-SESS-003", "medium", "JWT parser accepts unsigned tokens",
                 "unsecured() lets this parser accept tokens with no signature. Check how its result is used.",
                 s.line, review=True)


def _jwt_refs(model, r: _Report) -> None:
    """`.map(JWT::decode)`: a token read through a method reference, which is not followed."""
    for body in bodies(model):
        for n in walk(body.m.body or []):
            if n.get("k") != "mref" or n.get("name") not in ("decode", "parse"):
                continue
            owner = simple(n.get("type") or (n.get("obj") or {}).get("id"))
            wanted = [_AUTH0] if n["name"] == "decode" else _NIMBUS
            if any(simple(q) == owner and (q in body.f.imports or q.rsplit(".", 1)[0] + ".*" in body.f.imports)
                   for q in wanted):
                r.at(body, "JAVA-SESS-003", "medium", "JWT may be accepted without verification",
                     f"{owner}::{n['name']} reads tokens without checking their signature. Check that the "
                     "signature is verified before any claim is trusted.", n.get("line") or body.m.line, review=True)


_SPRING_JWT = "org.springframework.security.oauth2.jwt."
_PARSING = {"parse", "split", "substring", "replace", "startsWith", "length", "isEmpty", "isBlank", "trim",
            "withTokenValue", "getBytes", "indexOf", "lastIndexOf"}


def _jwt_decoders(model, r: _Report) -> None:
    for body in bodies(model):
        parents = {simple(i.split("<")[0]) for i in body.t.implements + body.t.extends}
        if body.m.name == "process" and any(p.endswith("JWTProcessor") for p in parents) \
                and not any(c.node.get("name") in _VERIFYING for c in body.calls):
            r.at(body, "JAVA-SESS-003", "medium", "Custom JWT decoder may not verify",
                 "This JWT processor's process() returns claims and no signature check was found in it.",
                 body.m.line, review=True)
        implements = {simple(i.split("<")[0]) for i in body.t.implements}
        own = body.m.name == "decode" and len(body.m.params) == 1 \
            and implements & {"JwtDecoder", "ReactiveJwtDecoder"}
        made = simple((body.m.return_type or "").split("<")[0]) in ("JwtDecoder", "ReactiveJwtDecoder")
        if not (own or made):
            continue
        if not any(i.startswith(_SPRING_JWT) for i in body.f.imports):
            continue
        scopes = [body.m.body] if own else [n["body"] for n in walk(body.m.body or []) if n.get("k") == "lambda"]
        for scope in scopes:
            nodes = list(walk(scope))
            builds = [n for n in nodes if n.get("k") == "new" and simple(n.get("type")) == "Jwt"
                      or n.get("k") == "call" and n["name"] == "withTokenValue"]
            if not builds:
                continue
            calls = [n for n in nodes if n.get("k") == "call"]
            if any(c["name"] in _VERIFYING for c in calls):
                continue
            params = {p.name for p in body.m.params} if own else _names(builds[0])
            unknown = [c for c in calls if any(_names(a) & params for a in c.get("args") or [])
                       and c["name"] not in _PARSING
                       and not (c["name"] == "decode" and simple(body.type_of(c.get("obj"))) in ("JWT", "Decoder"))]
            r.at(body, "JAVA-SESS-003", "medium" if unknown else "high",
                 "Custom JWT decoder may not verify" if unknown else "Custom JWT decoder does not verify",
                 "This JwtDecoder builds a Jwt and no signature check was found in it."
                 + (f" Check whether {unknown[0]['name']}() verifies the token." if unknown else
                    " Any token is accepted."), builds[0].get("line") or body.m.line, bool(unknown))
    for s in sites(model, "setJwtValidator"):
        if len(s.args) != 1 or not any(i.startswith(_SPRING_JWT) for i in s.body.f.imports):
            continue
        arg = s.args[0]
        if arg.get("k") == "name":
            arg = next((n["init"] for n in walk(s.body.m.body or []) if n.get("k") == "local"
                        and n.get("name") == arg["id"] and n.get("init")), arg)
        seen = {n.get("name") or simple(n.get("type")) for n in walk(arg) if n.get("k") in ("call", "new")}
        if arg.get("k") in ("new", "lambda") and not seen & {"JwtTimestampValidator", "createDefault",
                                                             "createDefaultWithIssuer", "createDefaultWithValidators"}:
            r.at(s.body, "JAVA-SESS-003", "low", "JWT validators replaced",
                 "setJwtValidator() replaces the default validators and no timestamp check is visible. "
                 "Check that expiry and issuer are still checked.", s.line, review=True)


# -- authentication code (SESS-004) ------------------------------------------

_PROVIDERS = {"AuthenticationProvider", "AuthenticationManager", "ReactiveAuthenticationManager"}


def _authenticated(body, expr, held: set[str]) -> bool:
    if not isinstance(expr, dict):
        return False
    k = expr.get("k")
    if k == "call" and expr["name"] == "just" and len(expr.get("args") or []) == 1:
        return _authenticated(body, expr["args"][0], held)
    if k == "call":
        return expr["name"] == "authenticated" and (_dotted(expr.get("obj")) or "").endswith("Token")
    if k == "new":
        return simple(expr.get("type")).endswith(("AuthenticationToken", "Authentication")) \
            and len(expr.get("args") or []) >= 3
    return k == "name" and expr["id"] in held


_COMPARE_CALLS = {"equals", "equalsIgnoreCase", "contentEquals", "matches", "isEqual", "compareTo", "areEqual",
                  "contains"}
_PRESENCE = {"notNull", "notEmpty", "notBlank", "hasText", "hasLength", "checkNotNull", "isNotNull", "assertNotNull",
             "requireNonNull", "nonNull", "isNull", "isEmpty", "isBlank", "isNotBlank", "isNotEmpty", "isNullOrEmpty"}
_NOT_A_CHECK = (_HARMLESS - _COMPARE_CALLS) | _PRESENCE | {"setCredentials", "setAuthentication", "of", "ofNullable"}
_AUTH_TYPES = ("AuthenticationToken", "Authentication")


def _secret(expr, held: set[str], depth: int = 0) -> bool:
    """The expression is, or carries, the credentials."""
    if not isinstance(expr, dict) or depth > 30:
        return False
    k = expr.get("k")
    if k == "name":
        return expr["id"] in held
    if k == "call":
        if expr.get("name") == "getCredentials":
            return True
        if expr.get("name") == "unauthenticated":
            return any(_secret(a, held, depth + 1) for a in expr.get("args") or [])
        if expr.get("name") not in _STRING_OPS:
            return False
        parts = [expr.get("obj"), *(expr.get("args") or [])[:1]]
    elif k == "new":
        parts = expr.get("args") or []
    else:
        parts = [v for v in expr.values() if isinstance(v, dict)]
    return any(_secret(p, held, depth + 1) for p in parts)


def _fixed(body, expr) -> bool:
    """null, a literal or a constant: comparing the password with it does not check whose password it is."""
    if not isinstance(expr, dict):
        return False
    if expr.get("k") == "lit" or _constant(body, expr) is not None:
        return True
    return expr.get("k") in ("name", "field") and _operand_name(expr).isupper()


def _credentials_checked(model, body, held: set[str], depth: int = 0, weak: set | None = None) -> bool:
    """Whether the credentials reach a comparison or a call that could check them. Putting them into the
    token that is returned is not a check."""
    held = set(held)
    for _ in range(3):
        held |= {name for name, value in _locals(body)
                 if name and isinstance(value, dict) and _secret(value, held)}
    tokens = {name for name, value in _locals(body) if name and isinstance(value, dict)
              and value.get("k") == "new" and simple(value.get("type")).endswith(_AUTH_TYPES)}
    for node in walk(body.m.body or []):
        k = node.get("k")
        if k == "bin" and node.get("op") in ("==", "!="):
            sides = [node.get("l") or {}, node.get("r") or {}]
            if any(_secret(x, held) for x in sides):
                if not any(_fixed(body, x) for x in sides):
                    return True
                if weak is not None:
                    weak.add("fixed")
        if k != "call":
            continue
        name, args = node["name"], node.get("args") or []
        if weak is not None and name in _PRESENCE and any(_secret(a, held) for a in args):
            weak.add("fixed")
        if name in ("getCredentials", "authenticated", "unauthenticated") or name in _NOT_A_CHECK:
            continue
        handed = [i for i, a in enumerate(args) if _secret(a, held)]
        obj = node.get("obj") or {}
        on_secret = _secret(obj, held) and obj.get("id") not in tokens  # not the token being filled in
        if not handed and not on_secret:
            continue
        if name in _COMPARE_CALLS:
            others = [x for x in [obj or None, *args] if x and not _class_name(x) and not _secret(x, held)]
            if others and all(_fixed(body, x) for x in others):
                if weak is not None:
                    weak.add("fixed")
                continue
        targets = _targets(model, body, node)
        if name in _COMPARE_CALLS or on_secret or not targets or depth >= 2:
            return True
        for helper, method in targets:
            params = {method.params[i].name for i in handed if i < len(method.params)}
            if _credentials_checked(model, helper, params, depth + 1, weak):
                return True
    return False


def _reads_nothing(model, body, depth: int = 0) -> bool:
    """A project method with no step that could refuse anyone."""
    for node in walk(body.m.body or []):
        k = node.get("k")
        if k in ("throw", "if", "cond", "switch"):
            return False
        if k == "call":
            targets = _targets(model, body, node)
            if not targets or depth >= 2 or not all(_reads_nothing(model, h, depth + 1) for h, _ in targets):
                return False
    return True


def _hands_on(model, body, request: str) -> bool:
    """Something from the request goes to a method that may check it."""
    derived = {request}
    for _ in range(3):
        derived |= {name for name, value in _locals(body)
                    if name and isinstance(value, dict) and _names(value) & derived}

    def mentions(expr) -> bool:
        if expr.get("k") == "new" and simple(expr.get("type")).endswith(_AUTH_TYPES):
            return False
        return any(x.get("k") == "name" and x.get("id") in derived for x in walk(expr))

    for call in walk(body.m.body or []):
        if call.get("k") != "call" or call["name"] in _HARMLESS | {"authenticated", "of"}:
            continue
        if not any(mentions(a) for a in call.get("args") or []):
            continue
        targets = _targets(model, body, call)
        if not targets or not all(_reads_nothing(model, helper) for helper, _ in targets):
            return True
    return False


def _providers(model, r: _Report) -> None:
    for body in bodies(model):
        m = body.m
        if m.name != "authenticate" or len(m.params) != 1 or not _spring_security(body) \
                or simple((m.params[0].type or "")) != "Authentication" \
                or not {simple(i.split("<")[0]) for i in body.t.implements + body.t.extends} & _PROVIDERS:
            continue
        request = m.params[0].name
        lambdas = {id(x) for n in walk(m.body or []) if n.get("k") == "lambda" for x in walk(n["body"])}
        nodes = list(walk(m.body or []))
        calls = [n for n in nodes if n.get("k") == "call"]
        weak: set = set()
        if _credentials_checked(model, body, set(), weak=weak):
            continue
        held = {n["name"] for n in nodes if n.get("k") == "local" and _authenticated(body, n.get("init"), set())}
        held |= {_dotted(c.get("obj")) for c in calls if c["name"] == "setAuthenticated"
                 and c.get("args") and literal(c["args"][0]) is True}
        returns = [n for n in nodes if n.get("k") == "return" and id(n) not in lambdas]
        good = [n for n in returns if _authenticated(body, n.get("e"), held)]
        if not good:
            continue
        doubts = []
        if weak:
            doubts.append("the credentials are only checked for presence or against a fixed value")
        if len(good) != len(returns) or any(n.get("k") == "throw" for n in nodes):
            doubts.append("some requests are refused")
        if any(a.get("k") == "name" and a["id"] == request for c in calls for a in c.get("args") or []):
            doubts.append("the whole request is passed to another method")
        elif _hands_on(model, body, request):
            doubts.append("data from the request is passed to another method")
        if any(c["name"] in ("getPrincipal", "getDetails") for c in calls):
            doubts.append("the principal or details may be checked")
        others = [o for o in bodies(model) if o.t is body.t and o.m.name == "supports"]
        usual = ("UsernamePasswordAuthenticationToken", "Authentication")
        if any(n.get("k") == "class_lit" and n["type"] not in usual
               for o in others for n in walk(o.m.body or [])) \
                or any(n.get("k") == "cast" and simple(n.get("type")).endswith(_AUTH_TYPES)
                       and simple(n.get("type")) not in usual for n in nodes) \
                or any(n.get("k") == "new" and simple(n.get("type")) == "PreAuthenticatedAuthenticationToken"
                       for n in nodes):
            doubts.append("it serves a token type that may be verified earlier")
        text = "authenticate() returns an authenticated token and never checks the credentials"
        text += f". {'; '.join(doubts).capitalize()}: check what proves who the user is." if doubts else \
            ", on every path: any password is accepted."
        r.at(body, "JAVA-SESS-004", "medium" if doubts else "high",
             "Authentication may not check credentials" if doubts else "Authentication always succeeds",
             text, good[0].get("line") or m.line, bool(doubts))


_DETAILS_PROVIDERS = {"AbstractUserDetailsAuthenticationProvider", "DaoAuthenticationProvider"}


def _other_token(body) -> bool:
    """A supports() that is not plainly about the username and password token."""
    named = {n["type"] for n in walk(body.m.body or []) if n.get("k") == "class_lit"}
    return not named or not named <= {"UsernamePasswordAuthenticationToken", "Authentication"}


def _empty_checks(model, r: _Report) -> None:
    for body in bodies(model):
        m = body.m
        if m.name != "additionalAuthenticationChecks" or len(m.params) != 2 or not _spring_security(body) \
                or not {simple(i.split("<")[0]) for i in body.t.extends} & _DETAILS_PROVIDERS \
                or any(n.get("k") != "return" for n in m.body):
            continue
        # a retrieveUser that looks at the request, or an own authenticate(), may check the password itself; an
        # own supports() may keep this class to tokens that were verified before
        doubt = any(o.t is body.t and (
            o.m.name == "retrieveUser" and len(o.m.params) == 2 and o.m.params[1].name in _names(o.m.body or [])
            or o.m.name == "authenticate" and len(o.m.params) == 1
            or o.m.name == "supports" and _other_token(o)) for o in bodies(model))
        r.at(body, "JAVA-SESS-004", "medium" if doubt else "high",
             "Authentication may not check credentials" if doubt else "Authentication always succeeds",
             "additionalAuthenticationChecks() is empty, so the password is not compared here"
             + (". Check what else in this class verifies who the user is." if doubt else
                ": any password is accepted."),
             m.line, doubt)


_PASSWORD_GETTER = re.compile(r"get\w{0,30}(Password|Passwd|Pwd)(Hash)?")
_SECOND_ENTRY = re.compile(r"confirm|repeat|retype|again|match|new|verify|password2|pwd2", re.I)


def _operand_name(e) -> str:
    if not isinstance(e, dict):
        return ""
    return e.get("name") if e.get("k") in ("call", "field") else e.get("id") or ""


def _password_compare(model, r: _Report) -> None:
    for s in sites(model, "equals", "equalsIgnoreCase", "contentEquals"):
        if s.body.m.name in ("equals", "hashCode"):
            continue
        obj = s.node.get("obj")
        if len(s.args) == 2 and simple(s.owner) in ("Objects", "StringUtils"):
            sides = s.args
        elif len(s.args) == 1 and obj is not None:
            sides = [obj, s.args[0]]
        else:
            continue
        if not any(x.get("k") == "call" and not x.get("args") and _PASSWORD_GETTER.fullmatch(x["name"])
                   for x in sides):
            continue
        if any(x.get("k") == "lit" or _SECOND_ENTRY.search(_operand_name(x))
               or _operand_name(x).isupper() for x in sides):
            continue
        r.at(s.body, "JAVA-SESS-004", "low", "Password compared with equals()",
             "A stored password is compared with equals(): the comparison time depends on the content, and the "
             "stored value may be plain text. Check where the two values come from; use PasswordEncoder.matches "
             "or MessageDigest.isEqual.", s.line, review=True)


def _ldap(model, r: _Report) -> None:
    for s in sites(model, "put", "setProperty", "addToEnvironment"):
        if len(s.args) != 2:
            continue
        key, value = s.args
        named = (_dotted(key) or "").endswith("SECURITY_AUTHENTICATION") \
            or strings(s, key, model) == ["java.naming.security.authentication"]
        if named and [v.lower() for v in strings(s, value, model) or []] == ["none"]:
            r.at(s.body, "JAVA-SESS-004", "medium", "Anonymous LDAP bind",
                 "The LDAP connection binds with authentication \"none\". Check that this connection is only "
                 "used to search, never to decide that a user's password is right.", s.line, review=True)


# -- password storage (CRY-001) ----------------------------------------------

_ENC = "org.springframework.security.crypto.password."
_OLD = "org.springframework.security.authentication.encoding."
_BCRYPT = "org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder"
_WEAK = {_ENC + "StandardPasswordEncoder": "a fast salted SHA-256",
         _ENC + "MessageDigestPasswordEncoder": "a fast digest",
         _ENC + "LdapShaPasswordEncoder": "a fast SHA digest",
         _ENC + "Md4PasswordEncoder": "MD4",
         _OLD + "PlaintextPasswordEncoder": "plain text",
         _OLD + "Md5PasswordEncoder": "MD5",
         _OLD + "ShaPasswordEncoder": "a fast SHA digest"}
_WEAK_IDS = {"noop", "ldap", "MD4", "MD5", "sha256", *("SHA-" + bits for bits in ("1", "256"))}
_IN_MAP = {"put", "putIfAbsent", "of", "entry", "ofEntries"}
_COMPARING = {"startsWith", "replace", "replaceFirst", "indexOf", "contains", "equals", "removeStart",
              "substringAfter", "equalsIgnoreCase"}


def _weak(r: _Report, body, line, what, review=False, severity="high") -> None:
    r.at(body, "JAVA-CRY-001", severity, "Weak password storage",
         f"{what} Use BCrypt, Argon2, scrypt or PBKDF2.", line, review)


def _role(model, site) -> str:
    """What an encoder made here is for: "new" passwords, only "matching" old hashes, or only an entry
    of an encoder map ("upgrade"), where the default id decides."""
    if any(n.get("name") == "setDefaultPasswordEncoderForMatches" for n in site.inside):
        return "matching"
    if any(n.get("name") in _IN_MAP for n in site.inside):
        return "upgrade"
    body = site.body
    node = site.node
    parent = _parents(body).get(id(node)) or {}
    while parent.get("k") in ("cast", "cond"):
        node, parent = parent, _parents(body).get(id(parent)) or {}
    name, where = None, [body]
    if body.m.name.startswith("<field "):
        name = body.m.name[7:-1]
        where = [b for b in bodies(model) if b.t is body.t]
    elif parent.get("k") == "local":
        name = parent.get("name")
    elif parent.get("k") == "assign":
        target = parent.get("target") or {}
        name = target.get("id") or target.get("name")
        if any(x.name == name for x in body.t.fields):
            where = [b for b in bodies(model) if b.t is body.t]
    if not name:
        return "new"
    uses = set()
    for b in where:
        parents = _parents(b)
        for x in walk(b.m.body or []):
            if not (x.get("k") == "name" and x.get("id") == name
                    or x.get("k") == "field" and x.get("name") == name and (x.get("obj") or {}).get("k") == "this"):
                continue
            p = parents.get(id(x)) or {}
            if p.get("k") == "assign" and p.get("target") is x:
                continue
            if p.get("k") == "call" and p.get("obj") is x and p["name"] in ("matches", "upgradeEncoding") \
                    or p.get("k") == "call" and p["name"] == "setDefaultPasswordEncoderForMatches":
                uses.add("matching")
            elif p.get("k") == "call" and p.get("obj") is not x and p["name"] in _IN_MAP:
                uses.add("upgrade")
            else:
                uses.add("new")
    if not uses or "new" in uses:
        return "new"
    return "matching" if "matching" in uses else "upgrade"


_FAST_DIGESTS = {"md5Hex", "sha1Hex", "sha256Hex", "sha512Hex", "md5DigestAsHex"}


_BYTE_DIGESTS = {"md5", "sha", "sha1", "sha256", "sha384", "sha512", "md5Digest"}
# calls that only write bytes as text, on these classes
_TEXT_FORMS = {"encode", "encodeToString", "encodeAsString", "encodeBase64String", "encodeBase64URLSafeString",
               "encodeBase64", "encodeHex", "encodeHexString", "toHexString", "formatHex", "printHexBinary",
               "printBase64Binary"}
_TEXT_CLASSES = {"Base64", "Base64Utils", "Hex", "HexFormat", "HexUtils", "DatatypeConverter"}
_BCRYPTS = ("org.springframework.security.crypto.bcrypt.BCrypt", "org.mindrot.jbcrypt.BCrypt")


def _stored(expr):
    """The call whose result is returned: changes of case or form and added prefixes are looked through."""
    while isinstance(expr, dict):
        if expr.get("k") == "cast":
            expr = expr.get("e")
        elif expr.get("k") == "bin" and expr.get("op") == "+":
            left = expr.get("l") or {}
            expr = expr.get("r") if left.get("k") in ("lit", "name", "field") else left
        elif expr.get("k") == "call" and expr["name"] in (_STRING_OPS - {"valueOf"}) | {"toUpperCase", "toLowerCase"} \
                and isinstance(expr.get("obj"), dict) and not _class_name(expr["obj"]):
            expr = expr["obj"]
        elif expr.get("k") == "new" and simple(expr.get("type")) == "String" and expr.get("args"):
            expr = expr["args"][0]
        elif expr.get("k") == "call" and expr["name"] in _TEXT_FORMS and len(expr.get("args") or []) == 1 \
                and _text_class(expr.get("obj")):
            expr = expr["args"][0]
        else:
            break
    return expr


def _text_class(obj) -> bool:
    """`Base64.getEncoder()`, `java.util.HexFormat.of()`, `Hex`: written on a known class that only encodes."""
    while isinstance(obj, dict) and obj.get("k") == "call" and obj.get("obj"):
        obj = obj["obj"]
    return simple(_dotted(obj)) in _TEXT_CLASSES


def _slow_hash(body, call) -> bool:
    """The call is proven to be BCrypt or another PasswordEncoder, which salts and hashes what it is given."""
    if not isinstance(call, dict) or call.get("k") != "call":
        return False
    owner = body.type_of(call.get("obj"))
    if call["name"] == "hashpw":
        return is_type(body, owner, *_BCRYPTS)
    if call["name"] in ("hash", "hashToString"):
        return _chain_root(call.get("obj") or {})[0].get("id") == "BCrypt" \
            or (_chain_root(call.get("obj") or {})[0].get("obj") or {}).get("id") == "BCrypt"
    return call["name"] == "encode" and simple(owner).endswith("PasswordEncoder")


def _bytes_handed_on(body) -> int | None:
    """The line where a digest of the password goes into another password hash as raw bytes, not as hex or
    Base64 text."""
    raw = body.m.params[0].name
    held: set[str] = set()

    def bare(expr, depth: int = 0) -> bool:
        if not isinstance(expr, dict) or depth > 30:
            return False
        k = expr.get("k")
        if k == "name":
            return expr["id"] in held
        if k == "cast":
            return bare(expr.get("e"), depth + 1)
        if k == "new":
            return simple(expr.get("type")) == "String" and any(bare(a, depth + 1) for a in expr.get("args") or [])
        if k != "call":
            return False
        if expr["name"] in ("toCharArray", "getBytes"):
            return bare(expr.get("obj"), depth + 1)
        if expr["name"] in _BYTE_DIGESTS:
            return is_type(body, body.type_of(expr.get("obj")), "org.apache.commons.codec.digest.DigestUtils",
                           "org.springframework.util.DigestUtils") \
                and any(raw in _names(a) for a in expr.get("args") or [])
        return expr["name"] == "digest" \
            and is_type(body, body.type_of(expr.get("obj")), "java.security.MessageDigest")

    for _ in range(3):
        held |= {name for name, value in _locals(body) if name and bare(value)}
    for s in body.calls:
        name = s.node.get("name")
        if (name in ("hashpw", "hash", "hashToString") or name == "encode" and simple(s.owner).endswith(
                "PasswordEncoder")) and any(bare(a) for a in s.args):
            return s.line
    return None


def _custom_encoders(model, r: _Report) -> None:
    """A PasswordEncoder of the project: an encode() of one readable return, or one that hands a bare digest on."""
    for body in bodies(model):
        m = body.m
        if m.name != "encode" or len(m.params) != 1 \
                or "PasswordEncoder" not in {simple(i) for i in body.t.implements + body.t.extends}:  # anon: extends
            continue
        line = _bytes_handed_on(body)
        if line is not None:
            _weak(r, body, line, "This PasswordEncoder's encode() passes a bare digest on as raw bytes: bcrypt "
                  "can cut the value off at a zero byte. Pass hex or Base64 text of the digest instead.",
                  review=True, severity="medium")
            continue
        if len(m.body) != 1 or m.body[0].get("k") != "return":
            continue
        raw, expr, inner = m.params[0].name, m.body[0].get("e") or {}, False
        if _source(expr) == {raw}:
            how = "returns the password unchanged, so it is stored as plain text"
        elif digests := [s.node for s in body.calls
                         if s.name in _FAST_DIGESTS | _BYTE_DIGESTS and raw in _names(s.node.get("args") or [])
                         and s.on("org.apache.commons.codec.digest.DigestUtils",
                                  "org.springframework.util.DigestUtils")]:
            stored = _stored(expr)
            inner = not any(stored is node for node in digests)
            if inner and _slow_hash(body, stored):
                continue            # hex text of a digest, hashed again by a slow password hash
            how = ("hashes the password with a fast digest and hands the result on" if inner else
                   "hashes the password once with a fast digest")
        else:
            continue
        made = [s for s in news(model, body.t.name, "PasswordEncoder")
                if s.node.get("anon") == body.t.qualified or s.name == body.t.name]
        old = bool(made) and all(_role(model, s) != "new" for s in made)
        _weak(r, body, m.body[0].get("line") or m.line, f"This PasswordEncoder's encode() {how}."
              + (" Check that the call around it is a slow password hash." if inner else "")
              + (" It seems to be used only for old hashes: check that." if old else ""), review=old or inner,
              severity="medium" if inner else "high")


def _password_storage(model, r: _Report) -> None:
    for s in sites(model, "getInstance"):
        if s.on(_ENC + "NoOpPasswordEncoder"):
            role = _role(model, s)
            if role == "new":
                _weak(r, s.body, s.line, "NoOpPasswordEncoder keeps and compares passwords as plain text.")
            elif role == "matching":
                _weak(r, s.body, s.line, "Old stored values are compared as plain text by NoOpPasswordEncoder: "
                      "check that none exist.", review=True)
    for type_q, how in _WEAK.items():
        for s in news(model, simple(type_q)):
            if not s.on(type_q):
                continue
            role = _role(model, s)
            if role == "new":
                _weak(r, s.body, s.line, f"{simple(type_q)} stores passwords with {how}.")
            elif role == "matching":
                _weak(r, s.body, s.line, f"{simple(type_q)} ({how}) checks old stored passwords. Check that new "
                      "passwords use another encoder and old hashes are replaced at login.", review=True,
                      severity="medium")
    for s in news(model, "DelegatingPasswordEncoder"):
        if s.on(_ENC + "DelegatingPasswordEncoder") and s.args:
            ids = strings(s, s.args[0], model)
            if ids and all(i in _WEAK_IDS for i in ids):
                _weak(r, s.body, s.line, f"New passwords are stored with the \"{ids[0]}\" encoder.")
            elif ids is None and any(n.get("name") == "getInstance" for n in walk(s.body.m.body or [])):
                _weak(r, s.body, s.line, "The default encoder id could not be read and the map holds a plain text "
                      "encoder. Check the id.", review=True)
    for s in news(model, "BCryptPasswordEncoder"):
        if not s.on(_BCRYPT) or not s.args:
            continue
        strength = next((v for v in (_int(model, s.body, a) for a in s.args[:2]) if v is not None), None)
        if strength is not None and 0 <= strength < 10:
            _weak(r, s.body, s.line, f"BCrypt strength {strength} is below 10.", severity="medium")
    for s in news(model, "Pbkdf2PasswordEncoder"):
        if not s.on(_ENC + "Pbkdf2PasswordEncoder") or len(s.args) < 3:
            continue
        rounds = _int(model, s.body, s.args[1 if len(s.args) == 3 else 2])
        if rounds is not None and rounds < 100_000:
            _weak(r, s.body, s.line, f"PBKDF2 with {rounds} iterations is too fast to guess.", severity="low")
    for s in sites(model, "gensalt"):
        if s.on("org.springframework.security.crypto.bcrypt.BCrypt", "org.mindrot.jbcrypt.BCrypt"):
            strength = next((v for v in (_int(model, s.body, a) for a in s.args[:2]) if v is not None), None)
            if strength is not None and 0 <= strength < 10:
                _weak(r, s.body, s.line, f"BCrypt strength {strength} is below 10.", severity="medium")
    for s in sites(model, "withDefaultPasswordEncoder"):
        if s.on("org.springframework.security.core.userdetails.User"):
            _weak(r, s.body, s.line, "User.withDefaultPasswordEncoder() is for demos: the password is in the "
                  "code and is encoded at start-up.", severity="medium")
    _noop_values(model, r)
    _other_hashes(model, r)


def _noop_values(model, r: _Report) -> None:
    text = "The {noop} and {plain} prefixes mean the password is stored as plain text."
    for body in bodies(model):
        parents = None
        for n in walk(body.m.body or []):
            if n.get("k") != "lit" or n.get("t") != "str" or not n["v"].startswith(("{noop}", "{plain}")):
                continue
            parents = parents or _parents(body)
            p = parents.get(id(n)) or {}
            if p.get("k") == "call" and p["name"] in _COMPARING or p.get("k") == "bin" and p.get("op") != "+":
                continue
            if n["v"] in ("{noop}", "{plain}") and not (p.get("k") == "bin" and p.get("l") is n):
                continue
            _weak(r, body, n.get("line") or body.m.line, text)
    for cfg in _modules(model):
        for key in cfg.keys():
            v = cfg.get(key)
            if v is not None and v.value.startswith(("{noop}", "{plain}")) and len(v.value) > 7:
                r.add("JAVA-CRY-001", "high", "Weak password storage",
                      f"{v.raw_key}: {text} Store a hash.", v.file, v.line)


_PASSWORDISH = re.compile(r"passw|passwd|pwd", re.I)


def _other_hashes(model, r: _Report) -> None:
    """Library helpers that hash in one call: only a variable name says it is a password."""
    found = [s for s in news(model, "Md5Hash", "Sha1Hash")
             if s.on("org.apache.shiro.crypto.hash.Md5Hash", "org.apache.shiro.crypto.hash.Sha1Hash")]
    found += [s for s in sites(model, "md5Hex", "sha1Hex", "sha256Hex", "md5DigestAsHex")
              if s.on("org.apache.commons.codec.digest.DigestUtils", "org.springframework.util.DigestUtils")]
    for s in found:
        if any(_PASSWORDISH.search(_operand_name(n)) for a in s.args for n in walk(a)
               if n.get("k") in ("name", "field", "call")):
            _weak(r, s.body, s.line, f"A value named like a password is hashed once with {s.name}, a fast digest. "
                  "Check whether this is how passwords are stored.", review=True, severity="medium")
