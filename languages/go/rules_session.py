"""Go credential, session and JWT rules over the watch facts: GO-SEC-001 (hardcoded credentials).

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
# A name that ends in one of these describes a secret (a header, a file, a lifetime), it does not hold one.
_DESCRIBES = frozenset({"ttl", "length", "len", "min", "max", "policy", "name", "path", "file", "type", "prefix",
                        "version", "header", "param", "field", "url", "uri", "endpoint", "expiry", "expiration",
                        "expires", "count", "enabled", "required", "regex", "label", "env", "var", "msg", "message",
                        "error", "err", "text", "description", "desc", "hint", "prompt", "title", "format",
                        "template", "pattern", "placeholder", "context", "ctx", "kind", "scheme", "claim"})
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
    return bool(_secret_entries(name) - _LOGGING_ONLY)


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
    entries = _secret_entries(name) - _LOGGING_ONLY
    if not entries:
        return None
    if entries == {"dsn"}:                                   # a DSN is a secret only when it holds a password
        return ("report", "a connection string with a password in it") if _dsn_password(value) else None
    if _describes_a_secret(name) or _go_placeholder(value):
        return None
    if _ENV_LIKE.match(value):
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
        if _secret_entries(a.target) - _LOGGING_ONLY == {"dsn"}:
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
    return out
