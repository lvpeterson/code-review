"""Go credential, session and JWT rules over the watch facts: GO-SEC-001 (hardcoded credentials), GO-SESS-001..003
(cookies, session keys, secret comparison) and GO-JWT-001, 002 (JWT configuration).

A credential is a constant string stored under a credential-like name (``watch.secret_names``): a package or local
constant or variable, a struct field in a literal, a ``map`` literal key, or a connection string with a password in
it. The description names the variable and redacts the value to its first 2 characters and its length; it never
prints the value. A finding is definite (``confidence=None``) when the deciding string is a literal written at that
spot or the type checker resolved it (``watch.confidence``); anything the scanner is not sure of is ``"REVIEW"``.
"""
from __future__ import annotations

import re

from checks.secrets import is_placeholder
from core.models import Finding
from languages.go import watch
from languages.go.facts import Value
from languages.go.model import GoModel
from languages.go.tables import _tokens, load_tables

REVIEW = watch.REVIEW

# secret_names entries that exist for the logging rule (R3): a card number, an SSN, a cookie or an Authorization
# header is data, not a credential written in the source.
_LOGGING_ONLY = frozenset({"card", "ssn", "cookie", "authorization"})
# secret_names entries that mark a value to compare in constant time (a MAC, a signature, a digest). Such a value is
# computed, not written in the source, so GO-SEC-001 does not treat a constant under one of these names as a credential.
_MAC_NAMES = frozenset({"mac", "hmac", "sig", "signature", "digest"})
_NOT_A_CREDENTIAL = _LOGGING_ONLY | _MAC_NAMES
# A name that ends in one of these describes a secret (a header, a file, a lifetime), it does not hold one.
_DESCRIBES = frozenset({"ttl", "length", "len", "min", "max", "policy", "name", "path", "file", "type", "prefix",
                        "version", "header", "param", "field", "url", "uri", "endpoint", "expiry", "expiration",
                        "expires", "count", "enabled", "required", "regex", "label", "env", "var", "msg", "message",
                        "error", "err", "text", "description", "desc", "hint", "prompt", "title", "format",
                        "template", "pattern", "placeholder", "context", "ctx", "kind", "scheme", "claim", "addr",
                        "address", "alg", "algo", "algorithm", "size", "bits", "id", "chars", "characters",
                        "alphabet", "charset", "help", "usage"})
# Stand-ins that the shared placeholder test does not cover and that nobody ships as a password.
_EXTRA_PLACEHOLDERS = frozenset({"changeme", "change_me", "change-me", "changeit", "change_it", "your_password",
                                 "your-password", "yourpassword", "password_here", "todo", "tbd", "fixme"})
_GO_STANDIN = re.compile(r"<[^>]*>|[xX]{3,}|\*{3,}")
_PLAIN_WORDS = re.compile(r"[A-Za-z]+(?: +[A-Za-z]+)*")        # words only: no key material, no PEM, no line breaks
_ENV_LIKE = re.compile(r"^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$")          # DB_PASSWORD: an environment variable name
_URL_CRED = re.compile(r"://[^:/@\s]+:([^@\s]+)@")
_MYSQL_CRED = re.compile(r"^[^:/@\s]+:([^@\s]+)@[A-Za-z]+\(")
_KV_CRED = re.compile(r"(?i)\b(?:password|pwd|pass)\s*=\s*('[^']*'|\"[^\"]*\"|[^\s;]+)")
_FORMAT_VERB = re.compile(r"%[-+# 0-9.]*[a-zA-Z]")


def _secret_entries(name: str) -> set[str]:
    """The ``watch.secret_names`` entries that ``name`` matches (a token, or two adjacent tokens joined)."""
    toks = _tokens(name)
    words = set(toks) | {a + b for a, b in zip(toks, toks[1:])}
    return {e for e in load_tables().watch["secret_names"] if "".join(_tokens(e)) in words}


def _is_credential_name(name: str) -> bool:
    return bool(_secret_entries(name) - _NOT_A_CREDENTIAL)


def _describes_a_secret(name: str) -> bool:
    toks = _tokens(name)
    return bool(toks) and toks[-1] in _DESCRIBES


def _placeholder(value: str) -> bool:
    """A value in a connection string that is a stand-in (the shared test: a ``$VAR`` there is expanded by the caller)."""
    return is_placeholder(value) or value.strip().lower() in _EXTRA_PLACEHOLDERS


def _go_placeholder(value: str) -> bool:
    """A Go string is not interpolated, so ``$ecretP4ss``, ``%Sup3r!``, ``test1234`` or ``no`` are real values. Only an
    empty string, a ``${...}`` or ``{{...}}`` reference, an ``<angle>`` stand-in, a mask (``xxxx``, ``****``) and the
    stand-ins in ``_EXTRA_PLACEHOLDERS`` are not credentials."""
    v = value.strip()
    return (not v or "${" in v or "{{" in v or bool(_GO_STANDIN.fullmatch(v)) or v.lower() in _EXTRA_PLACEHOLDERS)


def _dsn_password(dsn: str) -> str | None:
    """The password written in a connection string, or None when there is none (or it is a placeholder)."""
    for rx in (_URL_CRED, _MYSQL_CRED, _KV_CRED):
        for m in rx.finditer(dsn):
            pw = m.group(1).strip("'\"")
            if pw and not _placeholder(pw) and not _FORMAT_VERB.search(pw):
                return pw
    return None


def _judge(name: str, v: Value) -> tuple[str, str] | None:
    """None when the constant is not a hardcoded credential, else ``("report" | "review", why)``."""
    if not isinstance(v.const, str):
        return None
    value = v.const
    entries = _secret_entries(name) - _NOT_A_CREDENTIAL
    if not entries:
        return None
    if entries == {"dsn"}:                                   # a DSN is a secret only when it holds a password
        return ("report", "a connection string with a password in it") if _dsn_password(value) else None
    if _describes_a_secret(name) or _go_placeholder(value):
        return None
    if _ENV_LIKE.match(value):
        if _tokens(name)[:1] in (["env"], ["flag"]):         # EnvDBPass = "APP_DB_PASS": the name of a variable
            return None
        return "review", "the value looks like the name of an environment variable, not a secret"
    if len(value.split()) > 3 and _PLAIN_WORDS.fullmatch(value.strip()):
        return "review", "the value reads like a sentence, not a secret"
    return "report", ""


def _where(scope: str) -> str:
    return {"package": "a package-level value", "field": "a struct field", "local": "a local variable"}.get(scope, scope)


def _finding(fact, name: str, v: Value, what: str, review_why: str, degraded: bool) -> Finding:
    conf = REVIEW if review_why else watch.confidence(fact, v, degraded=degraded)
    note = ""
    if conf == REVIEW:
        note = (f" It is REVIEW because {review_why}." if review_why else
                " It is REVIEW because the string is not a literal written at that spot and the type checker did not "
                "resolve it.")
    return watch.finding(
        "GO-SEC-001", "high", "Hardcoded credential",
        f"`{name}` ({what}) is set to a constant string in the source ({watch.redact(v.const)}). Anyone with the code or "
        f"the binary has it. Load credentials from the environment or a secret store, and rotate this one.{note}",
        fact, conf)


def _check_assigns(model: GoModel, seen: set[str]) -> list[Finding]:
    degraded = bool(model.degraded)
    out = []
    for a in model.facts.assigns:
        j = _judge(a.target, a.value)
        if j is None:
            continue
        state, why = j
        if _secret_entries(a.target) - _NOT_A_CREDENTIAL == {"dsn"}:
            seen.add(str(a.value.const))
        out.append(_finding(a, a.target, a.value, _where(a.scope), why if state == "review" else "", degraded))
    return out


def _check_maps(model: GoModel) -> list[Finding]:
    degraded = bool(model.degraded)
    out = []
    for c in watch.map_composites(model):
        for key, v in c.fields.items():
            j = _judge(key, v)
            if j is None:
                continue
            state, why = j
            out.append(_finding(c, key, v, "a map literal key", why if state == "review" else "", degraded))
    return out


def _check_dsns(model: GoModel, seen: set[str]) -> list[Finding]:
    degraded = bool(model.degraded)
    out = []
    for c in watch.calls_for(model, "GO-SEC-001"):
        for v in c.args:
            if not isinstance(v.const, str) or _dsn_password(v.const) is None:
                continue
            if str(v.const) in seen and not watch._is_literal(v):
                continue          # already reported where the named constant is declared
            conf = watch.confidence(c, v, degraded=degraded)
            out.append(watch.finding(
                "GO-SEC-001", "high", "Hardcoded credential in a connection string",
                f"`{c.name}` is given a connection string with a password in it ({watch.shown(v)}; "
                f"{watch.redact(v.const)}). Anyone with the code or the binary has the database password. Load it from "
                f"the environment or a secret store, and rotate this one."
                + ("" if conf is None else " It is REVIEW because the string is not a literal written at that spot "
                   "and the type checker did not resolve it."), c, conf))
    return out


def check_project(model: GoModel) -> list[Finding]:
    """Findings of GO-SEC-001 over the whole project."""
    seen: set[str] = set()
    out = _check_assigns(model, seen)
    out += _check_maps(model)
    out += _check_dsns(model, seen)
    out += (_check_cookie_values(model) + _check_gin_cookies(model) + _check_session_keys(model)
            + _check_comparisons(model) + _check_jwt_parse(model) + _check_jwt_unverified(model)
            + _check_jwt_none(model) + _check_jwt_expiry(model))
    return out


# ===================================================================================================================
# Cookies, sessions, secret comparison and JWT: GO-SESS-001..003, GO-JWT-001, GO-JWT-002
# ===================================================================================================================
from languages.go import flows as _flows                      # noqa: E402
from languages.go.facts import CallFact, CompositeFact          # noqa: E402
from languages.go.model import _owner                            # noqa: E402
from languages.go.rules_crypto import _arg, _bool, _hardcoded, _num, _written_here   # noqa: E402
from languages.go.tables import pkg_candidates                   # noqa: E402

_SPELLINGS = {"Secure": ("Secure",), "HttpOnly": ("HttpOnly", "HTTPOnly")}


def _short(pkg: str | None) -> str:
    parts = [p for p in (pkg or "").split("/") if p]
    while parts and re.fullmatch(r"v\d+", parts[-1]):
        parts.pop()
    return parts[-1] if parts else ""


def _is_same_site_none(v: Value) -> bool:
    t = v.text.replace(" ", "")
    return "SameSiteNone" in t or "SameSite=None" in t or (isinstance(v.const, str) and v.const.lower() == "none")


# -- GO-SESS-001 --------------------------------------------------------------------------------------------------
def _flag_problem(flag: str, group: list[CompositeFact], degraded: bool):
    """``(kind, fact, conf, detail)`` for one flag of one cookie or options value, or None when it is true.

    kind is ``"false"`` (set to false), ``"absent"`` (a literal that never sets it) or ``"unknown"`` (set from
    something that is not a constant). Every setting is judged on its own, as for ``tls.Config``: a false that a
    later assignment seems to undo is still reported, at REVIEW.
    """
    settings = [(f.fields[n], f) for f in group for n in _SPELLINGS[flag] if n in f.fields]
    literal = next((f for f in group if f.origin == "literal"), None)
    if not settings:
        if literal is None:                 # built field by field: the scanner never sees where the value starts
            return ("absent", group[0], REVIEW, f"`{flag}` is never set (the default is false); the value is built "
                    "field by field, so the scanner cannot see all of it")
        conf = None if (literal.resolution == "type" and not degraded) else REVIEW
        return "absent", literal, conf, f"`{flag}` is not set (the default is false)"
    bad = [(i, v, f) for i, (v, f) in enumerate(settings) if _bool(v) is False]
    if bad:
        i, v, f = bad[-1]
        conf = watch.confidence(f, v, degraded=degraded)
        detail = f"`{flag}` is set to false"
        if any(_bool(x) is not False for x, _ in settings[i + 1:]):
            conf = REVIEW
            detail += " (a later assignment sets it again, and the scanner cannot tell which one is in force)"
        return "false", f, conf, detail
    unknown = [(v, f) for v, f in settings if _bool(v) is None]
    if unknown:
        v, f = unknown[-1]
        return "unknown", f, REVIEW, f"`{flag}` is set from `{v.text}`, which is not a constant the scanner can read"
    return None


_ADD_COOKIE_SAME_LINE = re.compile(r"\.AddCookie\(\s*&?\s*(?:\w+\.)?Cookie\s*\{")
_ADD_COOKIE_OPEN = re.compile(r"\.AddCookie\(\s*$")
_COOKIE_START = re.compile(r"^\s*&?\s*(?:\w+\.)?Cookie\s*\{")


def _add_cookie_argument(model: GoModel, c: CompositeFact) -> bool:
    """True when the ``http.Cookie`` literal is the direct argument of ``.AddCookie(`` (on its own line or on the line
    after the open parenthesis), read from the source. ``AddCookie`` exists only on ``*http.Request``; the call is not a
    watched fact, so the method name is what the scanner sees. False when the source cannot be read."""
    if c.type_name != "Cookie":
        return False
    lines = _source_lines(model, c.file)
    if lines is None or not 1 <= c.line <= len(lines):
        return False
    here = _COMMENT.sub("", lines[c.line - 1])
    if len(re.findall(r"Cookie\s*\{", here)) > 1:
        return False
    if _ADD_COOKIE_SAME_LINE.search(here):
        return True
    return bool(_COOKIE_START.match(here) and c.line >= 2 and _ADD_COOKIE_OPEN.search(_COMMENT.sub("", lines[c.line - 2])))


def _check_cookie_values(model: GoModel) -> list[Finding]:
    degraded = bool(model.degraded)
    # Every literal starts its own value. An assignment belongs to the nearest earlier literal of the same variable in
    # the same function and closure; one with no literal before it is a value built field by field, judged on its own.
    chains: dict = {}
    groups: list = []
    for c in sorted(watch.composites_for(model, "GO-SESS-001"), key=lambda c: (c.file, c.line, c.origin != "literal")):
        if not c.var and _add_cookie_argument(model, c):
            continue                         # a cookie a client sends (`req.AddCookie(&http.Cookie{...})`), not one it sets
        if not c.var:
            groups.append([c])
            continue
        mine = chains.setdefault(watch._var_key(c), [])
        if c.origin == "literal" or not mine:
            mine.append([c])
            groups.append(mine[-1])
        else:
            mine[-1].append(c)
    out = []
    for group in groups:
        first = group[0]
        problems = {fl: _flag_problem(fl, group, degraded) for fl in _SPELLINGS}
        problems = {fl: p for fl, p in problems.items() if p}
        same_site = [f.fields["SameSite"] for f in group if "SameSite" in f.fields]
        none_site = bool(same_site) and _is_same_site_none(same_site[-1])
        if not problems:
            continue
        if none_site and "Secure" in problems:
            problems["Secure"] = (*problems["Secure"][:3], problems["Secure"][3] + ", and SameSite is None, which browsers "
                                  "accept only on a Secure cookie")
        conf = None if any(p[2] is None for p in problems.values()) else REVIEW
        line_fact = min((p[1] for p in problems.values()), key=lambda f: f.line)
        what = f"{_short(first.pkg)}.{first.type_name}"
        details = "; ".join(p[3] for p in problems.values())
        names = ", ".join(f"`{fl}`" for fl in problems)
        note = ""
        if conf == REVIEW:
            note = (" It is REVIEW because " + ("a flag is set from a value that is not a constant"
                    if any(p[0] == "unknown" for p in problems.values()) else
                    "this run is degraded or the type was matched by import path and name only, a later setting may "
                    "undo it, or the value is built field by field") + ".")
        out.append(watch.finding(
            "GO-SESS-001", "medium", f"Cookie without {' and '.join(problems)} ({what})",
            f"A `{what}` value is missing the flags {names}: {details}. A cookie without Secure travels over plain HTTP, "
            f"and one without HttpOnly can be read by script (XSS). Set both to true.{note}", line_fact, conf))
    return out


def _check_gin_cookies(model: GoModel) -> list[Finding]:
    degraded = bool(model.degraded)
    out = []
    for c in watch.calls_for(model, "GO-SESS-001"):
        if c.name != "SetCookie":
            continue
        if not c.args and c.recv:
            out.append(watch.finding(
                "GO-SESS-001", "medium", "Cookie flags not readable (SetCookie)",
                "`SetCookie` is used as a function value, so its Secure and HttpOnly arguments could not be read.", c,
                REVIEW))
            continue
        if len(c.args) < 7:
            continue                                   # echo's SetCookie(*http.Cookie): the literal is judged itself
        problems, conf_list = [], []
        for idx, flag in ((5, "Secure"), (6, "HttpOnly")):
            v = c.args[idx]
            b = _bool(v)
            if b is True:
                continue
            if b is False:
                problems.append(f"argument {idx} (`{flag}`) is false")
                conf_list.append(watch.confidence(c, v, degraded=degraded))
            else:
                problems.append(f"argument {idx} (`{flag}`) is `{v.text}`, which is not a constant")
                conf_list.append(REVIEW)
        if not problems:
            continue
        conf = None if None in conf_list else REVIEW
        out.append(watch.finding(
            "GO-SESS-001", "medium", "Cookie without Secure or HttpOnly (gin SetCookie)",
            f"`SetCookie` sets a cookie with " + " and ".join(problems) + ". A cookie without Secure travels over plain "
            "HTTP, and one without HttpOnly can be read by script (XSS)."
            + ("" if conf is None else " It is REVIEW because a flag is not a literal written at that spot, or the "
               "call was matched by import path and name only."), c, conf))
    return out


# -- GO-SESS-002 --------------------------------------------------------------------------------------------------
def _literal_conf(fact, v: Value, degraded: bool) -> str | None:
    """``watch.confidence`` for a value that may be a literal ``nil`` or ``""``: definite when the type checker resolved
    the call, or when the run is not degraded and the value is written at that spot."""
    if fact.resolution == "type":
        return None
    return None if (not degraded and (v.kind == "nil" or _written_here(v))) else REVIEW


def _check_session_keys(model: GoModel) -> list[Finding]:
    degraded = bool(model.degraded)
    out, seen = [], set()
    for c in watch.calls_for(model, "GO-SESS-002"):
        if (c.file, c.line, c.name, c.closure_line) in seen:
            continue
        seen.add((c.file, c.line, c.name, c.closure_line))
        first = 1 if c.name == "NewFilesystemStore" else 0
        keys = c.args[first:]
        what = f"{_short(c.pkg)}.{c.name}"
        bad, conf = None, None
        for i, v in enumerate(keys):
            if i > 1 and c.name == "New":
                break
            if v.kind == "nil" or (isinstance(v.const, str) and v.const == ""):
                if c.name == "New" and i == 1:
                    continue                           # no block key: judged below
                bad = f"key {i} is empty"
                conf = _literal_conf(c, v, degraded)
                break
            hard, shown_value = _hardcoded(v)
            if hard:
                bad = f"key {i} is a constant in the source ({watch.shown(v)}; {shown_value})"
                conf = None if (c.resolution == "type" or (not degraded and _written_here(v))) else REVIEW
                break
        if bad is None and not keys:
            bad, conf = "no key is given", (None if not degraded else REVIEW)
        if bad:
            out.append(watch.finding(
                "GO-SESS-002", "high", f"Session or cookie key hardcoded or empty ({what})",
                f"`{what}` is given a key that is not secret: {bad}. Anyone with the code or the binary can forge or "
                f"read the cookies. Load the keys from the environment or a secret store."
                + ("" if conf is None else " It is REVIEW because the call was matched by import path and name only "
                   "and the key is not a literal written at that spot."), c, conf))
            continue
        one_key = (c.name == "New" and (len(c.args) == 1 or (len(c.args) > 1 and c.args[1].kind == "nil"))) or \
                  (c.name != "New" and len(keys) == 1)
        if one_key:
            out.append(watch.finding(
                "GO-SESS-002", "high", f"Session cookie signed but not encrypted ({what})",
                f"`{what}` is given a hash key only, with no encryption key. The cookie value is signed but can be read "
                f"by the user. This is a problem only when the session holds identity or secrets. It is REVIEW because "
                f"the scanner cannot tell what the session stores.", c, REVIEW))
    return out


# -- GO-SESS-003 --------------------------------------------------------------------------------------------------
_NON_STRING = frozenset({"int", "int8", "int16", "int32", "int64", "uint", "uint16", "uint32", "uint64", "uintptr",
                         "float32", "float64", "complex64", "complex128", "bool", "error", "rune", "time.Time",
                         "time.Duration", "untyped int", "untyped float", "untyped bool", "untyped rune", "untyped nil"})
_STRING_LIKE = frozenset({"string", "[]byte", "[]uint8", "untyped string"})


_CHAIN = re.compile(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+")
_CONFIRM = frozenset({"confirm", "confirmation", "repeat", "retype"})
_STATE_WORDS = frozenset({"state", "kind", "type"})
_GENERIC_LAST = frozenset({"value", "raw", "string", "bytes", "data", "val", "text"})
_PASSWORD_WORDS = frozenset({"pass", "password", "passwd", "pwd", "passphrase"})
_STORED_WORDS = frozenset({"stored", "hash", "hashed", "db", "saved", "current", "existing"})


def _judged_names(v: Value) -> list[str]:
    """The names that decide whether an expression is a secret: for a plain selector chain (``idToken.Subject``) only
    the last one, because the qualifier says where the value lives and not what it is; for anything else (a call, an
    index) every name."""
    if _CHAIN.fullmatch(v.text.strip()) and v.names and v.names[-1] == v.text.strip().rsplit(".", 1)[1]:
        if len(v.names) > 1 and v.names[-1].lower() in _GENERIC_LAST:
            return v.names[-2:]                        # `token.Raw`: the last name says nothing, the qualifier does
        return v.names[-1:]
    return list(v.names)


def _kind_word_name(n: str) -> bool:
    """A parser state or token kind (``descriptorStateAfterToken``): ``state`` earlier in the name with other words
    between it and the end. ``stateToken`` is not this shape."""
    toks = _tokens(n)
    return any(t in _STATE_WORDS for t in toks[:-2])


def _file_imports(model: GoModel, file: str) -> set[str] | None:
    """The names the imports of one source file bind (an explicit alias, else the last path element), or None when the
    file cannot be read."""
    cache = model.cache.setdefault("session_imports", {})
    if file not in cache:
        lines = _source_lines(model, file)
        if lines is None:
            cache[file] = None
        else:
            names = set()
            for m in _IMPORT_LINE.finditer("\n".join(_COMMENT.sub("", ln) for ln in lines)):
                alias, path = m.group(1), m.group(2)
                last = path.rsplit("/", 1)[-1]
                if re.fullmatch(r"v\d+", last) and "/" in path:
                    last = path.rsplit("/", 2)[-2]
                names.add(alias or re.sub(r"\.v\d+$", "", last))
            cache[file] = names
    return cache[file]


_IMPORT_LINE = re.compile(r'(?m)^[ \t]*(?:import[ \t]+)?(?:([A-Za-z_]\w*|\.)[ \t]+)?"([^"\n]+)"[ \t]*$')


def _import_qualified(model: GoModel, file: str, v: Value) -> bool:
    """``html.ErrorToken``: an exported name taken from an imported package, so a constant or a function and not a
    value held by the code under test. False when the file cannot be read."""
    t = v.text.strip()
    if not _CHAIN.fullmatch(t) or t.count(".") != 1:
        return False
    pkg, name = t.split(".")
    imports = _file_imports(model, file)
    if not (bool(imports) and pkg in imports and name[:1].isupper()):
        return False
    if v.const is not None:
        return _type_state(v) != "string"              # the front end proved a constant
    return _type_state(v) == "other"                   # a named type (``config.Secret``) may be a string: unknown


def _secret_ident(v: Value) -> str | None:
    """The secret-like name in an expression (``cfg.Password`` gives ``Password``), or None."""
    t = load_tables()
    for n in reversed(_judged_names(v)):
        if t.is_secret_name(n) and not _describes_a_secret(n) and not _kind_word_name(n):
            return n
    return None


def _pair_secret(model: GoModel, file: str, sv: Value, ov: Value) -> str | None:
    """The secret name of ``sv`` when comparing it with ``ov`` is a secret comparison: not a constant of an imported
    package, and not a value against its confirmation (two user inputs; either side may carry the word)."""
    name = _secret_ident(sv)
    if name is None or _import_qualified(model, file, sv):
        return None
    toks = [[w for n in _judged_names(v) for w in _tokens(n)] for v in (sv, ov)]
    if any(w in _CONFIRM for ts in toks for w in ts) and all(any(w in _PASSWORD_WORDS for w in ts) for ts in toks) \
            and not any(w in _STORED_WORDS for ts in toks for w in ts):
        return None                                    # a password against its confirmation: two user inputs
    return name


def _type_state(v: Value) -> str:
    """``"string"`` (known string or bytes), ``"other"`` (known and not a string) or ``"unknown"``."""
    ty = v.type
    if ty is None:
        return "unknown"
    if ty in _STRING_LIKE or re.fullmatch(r"\[\d+\](?:byte|uint8)", ty):
        return "string"
    if ty in _NON_STRING:
        return "other"
    return "unknown"


def _empty_or_nil(v: Value) -> bool:
    return v.kind == "nil" or (isinstance(v.const, str) and v.const == "")


_NUMBER_OR_BOOL = re.compile(r"^(?:[+-]?(?:0[xXbBoO])?[0-9][0-9_.]*(?:[eE][+-]?\d+)?|true|false)$")


def _non_string_const(v: Value) -> bool:
    """A number or a bool (the front end gives a literal's constant as text, so the source text is read too), or a
    length: not a comparison of two strings."""
    t = v.text.strip()
    return ((v.const is not None and not isinstance(v.const, str)) or bool(_NUMBER_OR_BOOL.match(t))
            or t.startswith(("len(", "cap(")))


def _compare_finding(fact, what: str, secret_v: Value, other: Value, name: str, degraded: bool) -> Finding | None:
    if _empty_or_nil(secret_v) or _empty_or_nil(other) or _non_string_const(secret_v) or _non_string_const(other):
        return None                                    # an emptiness check, or not a string comparison
    states = {_type_state(secret_v), _type_state(other)}
    if "other" in states:
        return None
    sure = states == {"string"} or (_type_state(secret_v) == "string")
    conf = None if (fact.resolution == "type" and sure and not degraded) else REVIEW
    return watch.finding(
        "GO-SESS-003", "medium", "Secret compared without a constant-time function",
        f"{what} compares `{name}` with a plain comparison. It stops at the first byte that differs, so the time it "
        f"takes tells an attacker how much of a guess is right. Compare secrets, tokens, MACs and password hashes "
        f"with `subtle.ConstantTimeCompare` or `hmac.Equal`."
        + ("" if conf is None else " It is REVIEW because the type of the value is not known to be a string or bytes, "
           "or this run has no type information."), fact, conf)


def _check_comparisons(model: GoModel) -> list[Finding]:
    degraded = bool(model.degraded)
    out = []
    for c in model.facts.compares:
        for sv, ov in ((c.left, c.right), (c.right, c.left)):
            name = _pair_secret(model, c.file, sv, ov)
            if name is None:
                continue
            f = _compare_finding(c, f"The `{c.op}` comparison", sv, ov, name, degraded)
            if f is not None:
                out.append(f)
            break
    seen = set()
    for c in watch.calls_for(model, "GO-SESS-003"):
        if (c.file, c.line, c.name, c.closure_line) in seen or len(c.args) < 2:
            continue
        seen.add((c.file, c.line, c.name, c.closure_line))
        a, b = c.args[0], c.args[1]
        for sv, ov in ((a, b), (b, a)):
            name = _pair_secret(model, c.file, sv, ov)
            if name is None:
                continue
            f = _compare_finding(c, f"`{_short(c.pkg)}.{c.name}`", sv, ov, name, degraded)
            if f is not None:
                out.append(f)
            break
    return out


# -- GO-JWT-001 ---------------------------------------------------------------------------------------------------
_KEYFUNC_INDEX = {"Parse": 1, "ParseWithClaims": 2}
_METHOD_READ = re.compile(r"\.Method\b")
_COMMENT = re.compile(r"//[^\n]*")
_NONE_ALG = re.compile(r"\bUnsafeAllowNoneSignatureType\b")


def _span_source(model: GoModel, file: str, span: list[int] | None) -> str | None:
    if not span or len(span) != 2:
        return None
    cache = model.cache.setdefault("session_src", {})
    if file not in cache:
        try:
            cache[file] = (model.root / file).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            cache[file] = None
    lines = cache[file]
    if lines is None or span[0] < 1 or span[1] > len(lines):
        return None
    return _COMMENT.sub("", "\n".join(lines[span[0] - 1:span[1]]))


_JWT_PKGS = ("github.com/golang-jwt/jwt", "github.com/dgrijalva/jwt-go")
_PARSE_RECV = re.compile(r"\b([A-Za-z_]\w*)\s*\.\s*(?:Parse|ParseWithClaims)\s*\(")


_ASSIGN_OP = re.compile(r"(?<![!<>=+\-*/%&|^:])(:?=)(?!=)")
_FUNC_START = re.compile(r"^func\b")


def _receiver_var(model: GoModel, c: CallFact) -> str | None:
    """The variable a ``Parser`` method is called on (``p`` in ``p.Parse(...)``), read from the call's line, or None
    when the line cannot be read or holds no single such call."""
    lines = _source_lines(model, c.file)
    if lines is None or not 1 <= c.line <= len(lines):
        return None
    found = {m.group(1) for m in _PARSE_RECV.finditer(_COMMENT.sub("", lines[c.line - 1]))}
    return found.pop() if len(found) == 1 else None


def _source_lines(model: GoModel, file: str) -> list[str] | None:
    cache = model.cache.setdefault("session_src", {})
    if file not in cache:
        try:
            cache[file] = (model.root / file).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            cache[file] = None
    return cache[file]


def _assignments_in_function(model: GoModel, c: CallFact, var: str) -> int:
    """How many statements assign ``var`` (``:=``, ``=``, or a ``var`` line with an initialiser) in the function that
    holds the call, read from the source: from the nearest ``func`` line above the call (or the top of the file) to
    the next line that starts with ``}``."""
    lines = _source_lines(model, c.file) or []
    start = min(max(c.line - 1, 0), len(lines))
    while start > 0 and not _FUNC_START.match(lines[start]):
        start -= 1
    end = min(max(c.line - 1, 0), len(lines) - 1)
    while end < len(lines) - 1 and not lines[end].startswith("}"):
        end += 1
    name = re.compile(rf"(?<![\w.]){re.escape(var)}(?!\w)")
    count = 0
    for line in lines[start:end + 1]:
        code = _COMMENT.sub("", line)
        for m in _ASSIGN_OP.finditer(code):
            lhs = code[max(code.rfind("{", 0, m.start()), code.rfind(";", 0, m.start())) + 1:m.start()]
            if name.search(lhs):
                count += 1
    return count


def _parser_valid_in_file(model: GoModel, c: CallFact) -> bool | str | None:
    """For a ``Parser`` method call: True when the parser it is called on lists valid methods, False when it does not,
    ``"mixed"`` when the parser could not be matched and the file builds both kinds, None when no parser is built in
    the file (it comes from somewhere else).

    The receiver is matched to the nearest earlier ``NewParser`` call or ``Parser`` literal assigned to the same
    variable in the same function, but only when that variable is assigned once in the function: a variable assigned
    again (a branch, or a later assignment from anything) is not matched. When it cannot be matched, True needs every
    parser in the file to be safe.
    """
    built: list[tuple[int, bool, list[str], bool]] = []        # (line, lists valid methods, variables, same function)
    for x in model.facts.calls:
        if x.file == c.file and x.name == "NewParser" and x.pkg and any(p in pkg_candidates(x.pkg) for p in _JWT_PKGS):
            built.append((x.line, any("WithValidMethods" in a.text for a in x.args), list(x.assigned_to),
                          x.function == c.function))
    for x in model.facts.composites:
        if x.file == c.file and x.type_name == "Parser":
            built.append((x.line, "ValidMethods" in x.fields, [x.var] if x.var else [], x.function == c.function))
    if not built:
        return None
    var = _receiver_var(model, c)
    if var is not None and _assignments_in_function(model, c, var) == 1:
        near =[b for b in built if var in b[2] and b[3] and b[0] <= c.line]
        if near:
            return max(near, key=lambda b: b[0])[1]
    safe = [b[1] for b in built]
    if all(safe):
        return True
    return False if not any(safe) else "mixed"


def _dir_of(file: str) -> str:
    return file.rpartition("/")[0]


def _package_may_use_jwt(model: GoModel, file: str) -> bool:
    """False only when every ``.go`` file in the directory of ``file`` (the package) can be read and none imports a jwt
    module, and no type-checked jwt call or type is recorded there (a name-matched fact carries the row's package, not evidence). Anything unreadable counts as a use."""
    d = _dir_of(file)
    cache = model.cache.setdefault("session_pkg_jwt", {})
    if d not in cache:
        cache[d] = _scan_package_for_jwt(model, d, file)
    return cache[d]


def _scan_package_for_jwt(model: GoModel, d: str, file: str) -> bool:
    f = model.facts
    for x in (*f.calls, *f.composites):
        if x.resolution == "type" and _dir_of(x.file) == d and x.pkg and any(p in pkg_candidates(x.pkg) for p in _JWT_PKGS):
            return True
    try:
        names = sorted(p.name for p in (model.root / d if d else model.root).glob("*.go"))
    except OSError:
        return True
    files = {f"{d}/{n}" if d else n for n in names} | {file}
    for fl in files:
        lines = _source_lines(model, fl)
        if lines is None:
            return True
        text = "\n".join(_COMMENT.sub("", ln) for ln in lines)
        for m in _IMPORT_LINE.finditer(text):
            if "jwt" in m.group(2).lower():
                return True
    return False


_CALL_TEXT = re.compile(r"([A-Za-z_]\w*)\s*\(")


def _helper_checks_method(model: GoModel, c: CallFact, kf: Value) -> bool:
    """True when the keyfunc is a call to a function of the same package (``verifyKey(secret)``) whose declaration is
    found exactly once in the facts and whose body reads ``.Method``. Anything else (a method, a function in another
    package, two declarations, a longer expression, a cut-off text) is not read through."""
    t = kf.text.strip()
    m = _CALL_TEXT.match(t)
    if m is None or len(t) >= 119 or _paren_close(t, m.end() - 1) != len(t) - 1:
        return False
    d = _dir_of(c.file)
    found = [fn for fn in model.facts.functions.values()
             if fn.name == m.group(1) and fn.receiver is None and _dir_of(fn.file) == d]
    return len(found) == 1 and _literal_checks_method(_COMMENT.sub("", found[0].body))


_TOKEN_PARAM = re.compile(r"\bfunc\s*\(\s*(\w+)\s+\*(?:\w+\.)?Token\s*\)")


def _blank_strings(t: str) -> str:
    """``t`` with the inside of string and rune literals replaced by spaces (same length), for brace matching."""
    return re.sub(r'"(?:\\.|[^"\\\n])*"|`[^`]*`|\'(?:\\.|[^\'\\\n])*\'',
                  lambda m: m.group(0)[0] + " " * (len(m.group(0)) - 2) + m.group(0)[-1], t)


def _literal_checks_method(body: str) -> bool:
    """True when a function literal in ``body`` that takes a ``*jwt.Token`` compares or type-asserts that token's
    ``Method`` (or its ``alg`` header). A ``.Method`` that is only read or logged, or belongs to another value, is not
    a check."""
    blank = _blank_strings(body).replace("interface{}", "interface__").replace("struct{}", "struct__")
    for m in _TOKEN_PARAM.finditer(blank):
        param = re.escape(m.group(1))
        start = blank.find("{", m.end())
        if start < 0:
            continue
        depth, end = 0, len(blank)
        for j in range(start, len(blank)):
            depth += blank[j] == "{"
            depth -= blank[j] == "}"
            if depth == 0:
                end = j
                break
        if not re.search(r"\breturn\b[^{};\n]*$", blank[:m.start()]):
            continue                                   # only a literal that the helper returns is the keyfunc
        lit = body[start:end + 1]
        subject = (rf"\b{param}\.Method(?:\.Alg\(\))?|\b{param}\.Header\[\s*\"alg\"\s*\]")
        if re.search(rf"(?:{subject})\s*(?:==|!=)|(?:==|!=)\s*(?:{subject})|\b{param}\.Method\.\(", lit):
            return True
    return False


def _paren_close(t: str, i: int) -> int:
    """Index of the parenthesis that closes the one at ``i``, or -1 (strings are not parsed: a quote gives -1)."""
    depth = 0
    for j in range(i, len(t)):
        ch = t[j]
        if ch in "\"'`":
            return -1
        depth += ch == "("
        depth -= ch == ")"
        if depth == 0:
            return j
    return -1


_CONTEXT_NAMES = frozenset({"ctx", "context", "opt", "opts", "option", "options"})
_CALL_RESULT = re.compile(r"[A-Za-z_][\w.]*\(.*\)", re.S)


def _key_like_argument(kf: Value) -> bool:
    """False only for the shapes of another library's ``Parse`` (a context or option name, a call result, a literal,
    none of them naming a key): a name-matched ``Parse`` is dropped only then. Any other argument (a name such as
    ``kf`` or ``lookup``, a method value, a function literal) may be a keyfunc and is kept."""
    if kf.kind == "func" or any("key" in n.lower() for n in (*kf.names, kf.text)):
        return True
    t = kf.text.strip()
    if kf.kind in ("const", "composite", "nil") or t in ("nil",):
        return False
    if t.lower() in _CONTEXT_NAMES:
        return False
    return not (kf.kind == "other" and _CALL_RESULT.fullmatch(t))


def _check_jwt_parse(model: GoModel) -> list[Finding]:
    degraded = bool(model.degraded)
    out, seen = [], set()
    for c in watch.calls_for(model, "GO-JWT-001"):
        if c.name not in _KEYFUNC_INDEX or (c.file, c.line, c.name, c.closure_line) in seen:
            continue
        seen.add((c.file, c.line, c.name, c.closure_line))
        idx = _KEYFUNC_INDEX[c.name]
        what = f"{_short(c.pkg)}.{'Parser.' if c.recv else ''}{c.name}"
        if len(c.args) <= idx:
            out.append(watch.finding(
                "GO-JWT-001", "high", f"JWT keyfunc not readable ({what})",
                f"`{what}` is used without its arguments in view, so the keyfunc could not be read.", c, REVIEW))
            continue
        if any("WithValidMethods" in a.text for a in c.args[idx + 1:]):
            continue
        if c.recv and c.resolution == "name" and not _package_may_use_jwt(model, c.file) \
                and not _key_like_argument(c.args[idx]):
            continue                  # a name-matched `Parse` on a receiver in a package that imports no jwt module
        origin = _parser_valid_in_file(model, c) if c.recv else False
        if origin is True:
            continue
        kf = c.args[idx]
        conf, why = REVIEW, ""
        src = _span_source(model, c.file, kf.span) if kf.kind == "func" else None
        if kf.kind == "func" and src is not None:
            if _METHOD_READ.search(src):
                continue
            conf = None if not degraded else REVIEW
            if origin is None and c.recv:
                conf, why = REVIEW, " It is REVIEW because the parser is built in another file and may list valid methods."
            elif origin == "mixed":
                conf, why = REVIEW, (" It is REVIEW because the file builds parsers with and without valid methods and "
                                     "the scanner could not tell which one this call uses.")
        elif kf.kind == "func":
            why = " It is REVIEW because the source of the keyfunc could not be read."
        elif _helper_checks_method(model, c, kf):
            continue
        else:
            why = (f" It is REVIEW because the keyfunc is `{kf.text}`, a function the scanner did not read; check that "
                   f"it rejects tokens whose signing method is not the expected one.")
        out.append(watch.finding(
            "GO-JWT-001", "high", f"JWT signing method not checked ({what})",
            f"`{what}` is given a keyfunc that never reads `token.Method`, and no `WithValidMethods` option. The token "
            f"chooses its own algorithm, so an attacker can switch to `none`, or to HS256 using a public key as the "
            f"secret. Check `token.Method` in the keyfunc or pass `jwt.WithValidMethods`.{why}", c, conf))
    return out


def _check_jwt_unverified(model: GoModel) -> list[Finding]:
    degraded = bool(model.degraded)
    out, seen = [], set()
    for c in watch.calls_for(model, "GO-JWT-001"):
        if c.name != "ParseUnverified" or (c.file, c.line, c.closure_line) in seen:
            continue
        seen.add((c.file, c.line, c.closure_line))
        route = _flows.route_for(c, model.facts)
        conf = None if (route is not None and c.resolution == "type" and not degraded) else REVIEW
        where = (f"in a route handler ({route.path})" if route is not None else
                 "outside any route handler the scanner found")
        out.append(watch.finding(
            "GO-JWT-001", "high", "JWT parsed without verifying the signature (ParseUnverified)",
            f"`ParseUnverified` is called {where}. It reads the claims without checking the signature, so anyone can "
            f"forge them. Use `Parse` with a keyfunc."
            + ("" if conf is None else " It is REVIEW because the call is not in a route handler the scanner could "
               "tie to a route, or this run has no type information."), c, conf))
    return out


def _check_jwt_none(model: GoModel) -> list[Finding]:
    degraded = bool(model.degraded)
    out, seen = [], set()
    for fn in model.facts.functions.values():
        for i, line in enumerate(fn.body.splitlines()):
            if _NONE_ALG.search(_COMMENT.sub("", line)):
                key = (fn.file, fn.start_line + i)
                if key in seen:
                    continue
                seen.add(key)
                out.append(Finding(
                    check_id="GO-JWT-001", severity="high", title="JWT `none` algorithm allowed (UnsafeAllowNoneSignatureType)",
                    description="`jwt.UnsafeAllowNoneSignatureType` lets an unsigned token pass as valid. It exists "
                                "for tests only. Remove it, and reject the `none` algorithm."
                                + (" It is REVIEW because this run has no type information." if degraded else ""),
                    file=fn.file, line=fn.start_line + i, route=None, confidence=REVIEW if degraded else None))
    for c in watch.calls_for(model, "GO-JWT-001"):
        if c.name != "WithInsecureNoSignature" or (c.file, c.line) in seen:
            continue
        seen.add((c.file, c.line))
        conf = None if (c.resolution == "type" and not degraded) else REVIEW
        out.append(watch.finding(
            "GO-JWT-001", "high", "JWT signing without a signature (WithInsecureNoSignature)",
            "`jws.WithInsecureNoSignature` produces or accepts a token with no signature, so anyone can forge it. "
            "Remove it." + ("" if conf is None else " It is REVIEW because the call was matched by import path and "
                            "name only."), c, conf))
    return out


# -- GO-JWT-002 ---------------------------------------------------------------------------------------------------
_MAX_LIFETIME_NS = 30 * 24 * 3600 * 1_000_000_000
_EXP_IN_CLAIMS = re.compile(r'"exp"|\bExpiresAt\b')


def _module_of(model: GoModel, file: str) -> str | None:
    return _owner(file, [m.dir for m in model.facts.modules])


def _claims_state(v: Value | None) -> str:
    """``"exp"``, ``"noexp"`` (a claims literal that holds no expiry) or ``"unknown"`` (a variable or a call)."""
    if v is None or v.kind != "composite" or len(v.text) >= 119:
        return "unknown"
    return "exp" if _EXP_IN_CLAIMS.search(v.text) else "noexp"


def _check_jwt_expiry(model: GoModel) -> list[Finding]:
    degraded = bool(model.degraded)
    calls = watch.calls_for(model, "GO-JWT-002")
    out = []
    for c in calls:
        if c.name == "VerifyExpiresAt":
            v = _arg(c, 1)
            if v is None:
                continue
            b = _bool(v)
            if b is True:
                continue
            conf = watch.confidence(c, v, degraded=degraded) if b is False else REVIEW
            out.append(watch.finding(
                "GO-JWT-002", "medium", "JWT expiry not required (VerifyExpiresAt)",
                f"`VerifyExpiresAt` is called with `required` "
                + ("false" if b is False else f"set from `{v.text}`") +
                ", so a token with no `exp` claim passes the check and never expires. Pass true."
                + ("" if conf is None else " It is REVIEW because the value is not a literal written at that spot, or "
                   "this run has no type information."), c, conf))
    mints = [c for c in calls if c.name == "NewWithClaims"]
    for c in calls:
        if c.name != "NewParser" or "v5" not in (c.pkg or "").split("/"):
            continue
        if any("WithExpirationRequired" in a.text for a in c.args):
            continue
        mod = _module_of(model, c.file)
        states = [(m, _claims_state(_arg(m, 1))) for m in mints if _module_of(model, m.file) == mod]
        noexp = [m for m, s in states if s == "noexp"]
        unknown = [m for m, s in states if s == "unknown"]
        if not noexp and not unknown:
            continue
        sure = [m for m in noexp if m.resolution == "type"]
        conf = None if (sure and c.resolution == "type" and not degraded) else REVIEW
        ref = (sure or noexp or unknown)[0]
        out.append(watch.finding(
            "GO-JWT-002", "medium", "JWT parser does not require an expiry (NewParser)",
            f"`jwt.NewParser` is built without `WithExpirationRequired`, and this module mints tokens "
            + (f"whose claims hold no `exp` (for example at {ref.file}:{ref.line})" if noexp else
               f"whose claims the scanner could not read (for example at {ref.file}:{ref.line})")
            + ". A token without `exp` is then accepted and never expires. Add `jwt.WithExpirationRequired()`."
            + ("" if conf is None else " It is REVIEW because the claims are not a literal that is read at that spot, "
               "or this run has no type information."), c, conf))
    for c in calls:
        if c.name != "Add" or c.recv != "Time":
            continue
        n = _num(_arg(c, 0)) if c.args else None
        if n is None or n <= _MAX_LIFETIME_NS:
            continue
        if not any(m.file == c.file and m.function == c.function for m in mints):
            continue
        out.append(watch.finding(
            "GO-JWT-002", "medium", "JWT lifetime over 30 days",
            f"A token is minted in this function with a lifetime of about {n // (24 * 3600 * 10**9)} days. A stolen "
            f"token stays useful that long. It is REVIEW because the scanner cannot tell whether this value is the "
            f"token lifetime.", c, REVIEW))
    return out
