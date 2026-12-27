"""Django configuration rules (framework rule `django_config`), read from the configuration model.

Every setting is read with `config_model.django_settings`; each view is one settings module and
what it inherits. The config policy applies to every row:

- a readable insecure `const` gives the listed severity;
- `unknown` gives the same id at REVIEW, one severity lower (low stays low);
- `env` gives nothing, except `os.getenv("X")` without a default (`optional`), which ships `None`:
  where `None` is insecure that is REVIEW one lower;
- a "missing" rule fires at the listed severity when the view is complete, else at REVIEW one
  lower; `SettingsView.get` answers `absent` for an incomplete view too, so every rule checks
  `view.complete` itself;
- a container that could only be partly read keeps its readable items in `value`: a readable
  insecure item ships (listed severity); a "required item missing" rule is REVIEW. A readable
  value of an `unknown` setting is never used to decide that something is safe.

One finding per rule, setting and assignment: several views inheriting one assignment give one
finding that lists the settings modules. A missing setting is anchored at line 1 of each view.
"""
from __future__ import annotations

import ast
import re
from typing import Callable, Optional

from checks import config as config_checks
from checks.py import config_model as cm
from checks.py.project import PyProject
from checks.py.rulebase import any_api, call_sites, py_finding

_LOWER = {"high": "medium", "medium": "low", "low": "low", "info": "info"}

_SEC = "django.middleware.security.SecurityMiddleware"
_CSRF = "django.middleware.csrf.CsrfViewMiddleware"
_XFO = "django.middleware.clickjacking.XFrameOptionsMiddleware"
_AUTHMW = "django.contrib.auth.middleware.AuthenticationMiddleware"

_BAD_REFERRER = frozenset({"unsafe-url", "no-referrer-when-downgrade", "origin-when-cross-origin"})
_WORD = re.compile(r"[A-Z]+[0-9]*(?![a-z])|[A-Z]?[a-z]+[0-9]*|[0-9]+")
_WEAK_WORDS = frozenset({"md5", "sha1", "unsalted"})
_KDF_WORDS = ("pbkdf", "bcrypt", "argon", "scrypt")
_CORS_ALL = ("CORS_ALLOW_ALL_ORIGINS", "CORS_ORIGIN_ALLOW_ALL")
_CORS_REGEX = ("CORS_ALLOWED_ORIGIN_REGEXES", "CORS_ORIGIN_REGEX_WHITELIST")
_CORS_CREDS = "CORS_ALLOW_CREDENTIALS"
_PROBES = ("https://evil.example", "http://evil.example")
_BY_SHAPE = frozenset({"AUTH_PASSWORD_VALIDATORS"})  # judged by emptiness, which a partial list settles
_MAX_AGE = 2592000
_MAX_UPLOAD = 104857600


# -- collecting findings ---------------------------------------------------------------------------


class _Report:
    """Findings keyed by rule, setting, kind and location; views sharing one are merged."""

    def __init__(self, api: Optional[bool]):
        self.api = api
        self.items: dict = {}
        self.unproven = False  # views nothing shows Django loads: only what they assign, at REVIEW

    def add(self, view, rid: str, setting: str, severity: str, review: bool, title: str, desc: str,
            value: Optional[cm.Value] = None) -> None:
        if value is not None and value.state != "absent" and value.file and value.line:
            file, line = value.file, value.line
        else:
            file, line = view.file, 1
        if self.unproven:
            if value is None or value.state == "absent":
                return
            review = True
            desc = desc.rstrip(".") + (". Nothing shows that Django loads this module (no DJANGO_SETTINGS_MODULE "
                                       "names it and it sets no core Django setting), so confirm that it ships.")
        if review:
            severity = _LOWER[severity]
        key = (rid, setting, title, severity, review, desc, file, line)
        inherited = file.replace("\\", "/") != str(view.file).replace("\\", "/")
        self.items.setdefault(key, []).append((view.module, inherited))

    def findings(self) -> list:
        out = []
        for (rid, setting, title, severity, review, desc, file, line), views in self.items.items():
            mods = sorted({m for m, _ in views})
            if len(mods) > 1 or any(inh for _, inh in views):
                plural = "s" if len(mods) > 1 else ""
                desc = desc.rstrip(".") + f". Affects settings module{plural}: {', '.join(mods)}."
            if rid == "CONFIG-001":
                f = config_checks.debug_mode_finding(file, line, desc.rstrip("."))
                f.file = f.file.replace("\\", "/")
            elif rid == "CONFIG-002":
                f = config_checks.cors_wildcard_finding(file, line, desc.rstrip("."))
                f.file = f.file.replace("\\", "/")
            else:
                f = py_finding(rid, severity, title, desc, file, line)
            f.severity = severity
            f.confidence = "REVIEW" if review else None
            f.api_surface = self.api
            out.append(f)
        return out


# -- reading helpers -----------------------------------------------------------------------------------


def _num(x) -> Optional[float]:
    if isinstance(x, bool):
        return None
    if isinstance(x, (int, float)):
        return x
    if isinstance(x, str):
        try:
            return float(x.strip())
        except ValueError:
            return None
    return None


def _seq(x) -> Optional[list]:
    return list(x) if isinstance(x, (list, tuple)) else None


def _slots(v: cm.Value) -> Optional[list]:
    """The elements of a list or tuple setting in place. A partly readable one has placeholders
    (`cm.is_placeholder`) where an element could not be read; None when the shape is not known."""
    if v.state == "const":
        return _seq(v.value)
    if v.state == "unknown" and v.partial:
        return _seq(v.full)
    return None


def _unread(items: list) -> bool:
    return any(cm.is_placeholder(x) for x in items)


def _why(v: cm.Value, name: str, kind: str) -> str:
    if kind == "missing":
        return f"{name} is not set in this settings module, and Django's default is insecure."
    if kind == "none":
        return (f"{name} is read from the environment with no default, so it is None when the variable "
                "is unset.")
    if kind == "unknown":
        return f"{name} could not be read statically."
    if kind == "incomplete":
        return (f"{name} is not set in what could be read of this settings module, which is not fully "
                "readable, so it may be set where the engine could not look.")
    return ""


def _scalar(view, name: str, bad: Callable, *, none_bad: bool, missing_bad: bool):
    """(kind, value, review) for a scalar setting, or None when there is nothing to report.
    kind is const | missing | incomplete | none | unknown."""
    v = view.get(name)
    if v.state == "absent":
        if not missing_bad:
            return None
        return ("missing", v, False) if view.complete else ("incomplete", v, True)
    if v.state == "const":
        return ("const", v, False) if bad(v.value) else None
    if v.state == "env":
        return ("none", v, True) if (v.optional and none_bad) else None
    if v.partial and name in _BY_SHAPE and isinstance(v.full, (list, tuple)) and v.full:
        return None  # the elements are not known, but there is at least one
    return ("unknown", v, True)


def _scalar_rule(rep: _Report, view, rid: str, name: str, severity: str, title: str, text: str, bad: Callable,
                 *, none_bad: bool = False, missing_bad: bool = False) -> None:
    hit = _scalar(view, name, bad, none_bad=none_bad, missing_bad=missing_bad)
    if hit is None:
        return
    kind, v, review = hit
    desc = _why(v, name, kind) if kind != "const" else f"{name} = {_show(v.value)}."
    rep.add(view, rid, name, severity, review, title, f"{desc} {text}", v)


def _show(x) -> str:
    s = repr(x)
    return s if len(s) <= 60 else s[:57] + "..."


def _bad_hsts(x) -> bool:
    n = _num(x)
    return not x or (n is not None and n == 0)


def _bad_samesite(x) -> bool:
    return x is None or x is False or (isinstance(x, str) and x.strip().lower() == "none")


def _bad_xfo(x) -> bool:
    return not (isinstance(x, str) and x.strip().upper() in ("DENY", "SAMEORIGIN"))


def _bad_referrer(x) -> bool:
    if isinstance(x, str):
        tokens = [t.strip().lower() for t in x.split(",")]
    elif isinstance(x, (list, tuple)):
        tokens = [t.strip().lower() for t in x if isinstance(t, str)]
    else:
        return False
    tokens = [t for t in tokens if t]
    return bool(tokens) and tokens[-1] in _BAD_REFERRER  # a browser applies the last policy it knows


def _over(limit: int) -> Callable:
    return lambda x: (_num(x) or 0) > limit


# -- scalar rows -----------------------------------------------------------------------------------------

# rule id, setting, severity, title, text, insecure predicate, None is insecure, missing is insecure
_SCALARS = (
    ("PY-CFG-002", "SECURE_SSL_REDIRECT", "low", "SECURE_SSL_REDIRECT does not redirect HTTP to HTTPS",
     "Plain HTTP requests are served instead of being redirected to HTTPS.", lambda x: not x, True, True),
    ("PY-CFG-002", "SECURE_HSTS_SECONDS", "low", "SECURE_HSTS_SECONDS does not enable HSTS",
     "Without Strict-Transport-Security browsers keep trying plain HTTP first.", _bad_hsts, True, True),
    ("PY-CFG-004", "X_FRAME_OPTIONS", "low", "X_FRAME_OPTIONS is not DENY or SAMEORIGIN",
     "Other values let other sites frame the pages (clickjacking).", _bad_xfo, False, False),
    ("PY-CFG-004", "SECURE_CONTENT_TYPE_NOSNIFF", "low", "SECURE_CONTENT_TYPE_NOSNIFF is off",
     "The X-Content-Type-Options: nosniff header is not sent.", lambda x: not x, True, False),
    ("PY-CFG-004", "SECURE_REFERRER_POLICY", "low", "SECURE_REFERRER_POLICY sends full URLs to other origins",
     "The referrer policy leaks the full URL (paths, query strings) to other sites.", _bad_referrer, False, False),
    ("AUTH-006", "SESSION_COOKIE_SECURE", "medium", "SESSION_COOKIE_SECURE does not mark the session cookie Secure",
     "The session cookie is also sent over plain HTTP.", lambda x: not x, True, True),
    ("AUTH-006", "CSRF_COOKIE_SECURE", "medium", "CSRF_COOKIE_SECURE does not mark the CSRF cookie Secure",
     "The CSRF cookie is also sent over plain HTTP.", lambda x: not x, True, True),
    ("AUTH-006", "SESSION_COOKIE_HTTPONLY", "medium", "SESSION_COOKIE_HTTPONLY does not mark the session cookie HttpOnly",
     "Script on the page can read the session cookie.", lambda x: not x, True, False),
    ("AUTH-006", "SESSION_COOKIE_SAMESITE", "low", "SESSION_COOKIE_SAMESITE turns SameSite off",
     "The session cookie is sent on cross-site requests.", _bad_samesite, True, False),
    ("PY-SESS-002", "AUTH_PASSWORD_VALIDATORS", "low", "AUTH_PASSWORD_VALIDATORS enforces no password rules",
     "Users can choose weak passwords.", lambda x: not x, True, True),
    ("PY-SESS-003", "SESSION_COOKIE_AGE", "low", "SESSION_COOKIE_AGE keeps sessions for more than 30 days",
     "A stolen session stays valid for longer than 30 days.", _over(_MAX_AGE), False, False),
    ("PY-RES-002", "DATA_UPLOAD_MAX_MEMORY_SIZE", "medium", "DATA_UPLOAD_MAX_MEMORY_SIZE has no limit",
     "Request bodies of any size are read into memory.", lambda x: x is None, True, False),
    ("PY-RES-002", "DATA_UPLOAD_MAX_NUMBER_FIELDS", "medium", "DATA_UPLOAD_MAX_NUMBER_FIELDS has no limit",
     "A request can carry any number of form fields.", lambda x: x is None, True, False),
    ("PY-RES-002", "FILE_UPLOAD_MAX_MEMORY_SIZE", "low", "FILE_UPLOAD_MAX_MEMORY_SIZE is over 100 MiB",
     "Uploads of that size are held in memory.", _over(_MAX_UPLOAD), False, False),
)


def _debug(rep: _Report, view) -> None:
    v = view.get("DEBUG")
    if v.state == "const" and v.value:
        rep.add(view, "CONFIG-001", "DEBUG", "medium", False, "DEBUG is enabled",
                f"DEBUG = {_show(v.value)}", v)
    elif v.state == "unknown":
        rep.add(view, "CONFIG-001", "DEBUG", "medium", True, "DEBUG is enabled",
                "DEBUG could not be read and may be enabled", v)


# -- containers -------------------------------------------------------------------------------------------


def _allowed_hosts(rep: _Report, view) -> None:
    v = view.get("ALLOWED_HOSTS")
    title = "ALLOWED_HOSTS allows any host"
    if v.state in ("absent", "env"):
        return
    items = _slots(v) if v.partial else v.value
    if isinstance(items, str):
        star = "*" in items
    else:
        star = isinstance(items, (list, tuple, set, frozenset)) and any(isinstance(x, str) and x == "*" for x in items)
    if v.state == "const":
        if star:
            rep.add(view, "PY-CFG-001", "ALLOWED_HOSTS", "medium", False, title,
                    "ALLOWED_HOSTS contains '*', so the Host header is not validated (cache poisoning, "
                    "password-reset link poisoning).", v)
        return
    if star:
        rep.add(view, "PY-CFG-001", "ALLOWED_HOSTS", "medium", False, title,
                "ALLOWED_HOSTS contains '*' (the list could only be read in part), so the Host header is "
                "not validated.", v)
    elif v.partial and not any(x is cm.UNREADABLE for x in items):
        return  # every element is a readable host or an environment read
    else:
        rep.add(view, "PY-CFG-001", "ALLOWED_HOSTS", "medium", True, title,
                "ALLOWED_HOSTS could not be read completely and may contain '*'.", v)


def _weak_hasher(path: str) -> bool:
    """The class name has a word MD5, SHA1 or Unsalted and is not a key-derivation hasher
    (PBKDF2SHA1 and BCryptSHA256 stretch the hash)."""
    words = [w.lower() for w in _WORD.findall(path.rsplit(".", 1)[-1])]
    if any(w.startswith(_KDF_WORDS) for w in words):
        return False
    return any(w in _WEAK_WORDS for w in words)


def _hashers(rep: _Report, view) -> None:
    v = view.get("PASSWORD_HASHERS")
    title = "PASSWORD_HASHERS stores passwords with a weak hash"
    items = _slots(v)
    if items is not None:
        first = items[0] if items else None
        if isinstance(first, str) and _weak_hasher(first):
            rep.add(view, "PY-SESS-002", "PASSWORD_HASHERS", "high", False, title,
                    f"The first hasher, {first}, is used for every new password hash and is fast or unsalted.", v)
        elif cm.is_placeholder(first):
            rep.add(view, "PY-SESS-002", "PASSWORD_HASHERS", "high", True, title,
                    "The first entry of PASSWORD_HASHERS could not be read, so the hasher used for new "
                    "passwords is not known.", v)
    elif v.state == "unknown":
        rep.add(view, "PY-SESS-002", "PASSWORD_HASHERS", "high", True, title,
                "PASSWORD_HASHERS could not be read, so its first (default) hasher is not known.", v)


def _proxy_header(rep: _Report, view) -> None:
    v = view.get("SECURE_PROXY_SSL_HEADER")
    title = "SECURE_PROXY_SSL_HEADER trusts a proxy header"
    text = ("Django treats requests carrying this header as HTTPS. Safe only behind a proxy that strips "
            "the header from client requests; otherwise a client can forge it.")
    if v.state == "const" and v.value:
        rep.add(view, "PY-CFG-002", "SECURE_PROXY_SSL_HEADER", "low", True, title, text, v)
    elif v.state == "unknown":
        rep.add(view, "PY-CFG-002", "SECURE_PROXY_SSL_HEADER", "low", True, title,
                "SECURE_PROXY_SSL_HEADER could not be read and may be set. " + text, v)


# -- middleware -------------------------------------------------------------------------------------------


def _mw_state(entries: list, path: str) -> str:
    """yes: the class is listed by its full path; maybe: a class with that name from another module
    is listed (a subclass or a stand-in); no."""
    names = [e for e in entries if isinstance(e, str)]
    if path in names:
        return "yes"
    last = path.rsplit(".", 1)[-1]
    return "maybe" if any(e.rsplit(".", 1)[-1] == last for e in names) else "no"


def _has(view, name: str, pred: Callable, absent_no: bool) -> str:
    v = view.get(name)
    if v.state == "absent":
        return "no" if (absent_no and view.complete) else "maybe"
    items = _slots(v)
    if items is not None:
        if any(isinstance(e, str) and pred(e) for e in items):
            return "yes"
        return "maybe" if _unread(items) else "no"
    return "maybe"


def _is_auth_app(e: str) -> bool:
    return e == "django.contrib.auth" or e.startswith("django.contrib.auth.")


def _is_cors(e: str) -> bool:
    return e.split(".", 1)[0] == "corsheaders"


def _middleware(rep: _Report, view) -> None:
    v = view.get("MIDDLEWARE")
    rid = "PY-CFG-003"
    if v.state == "absent":
        rep.add(view, rid, "MIDDLEWARE", "medium", True, "MIDDLEWARE is not set",
                "MIDDLEWARE is not set in this settings module (Django's default is empty, which has no "
                "security, CSRF or clickjacking middleware); it may be set where the engine could not look.", v)
        return
    if v.state == "env":
        return
    entries = _slots(v)
    if entries is None:
        rep.add(view, rid, "MIDDLEWARE", "medium", True, "MIDDLEWARE could not be read",
                "MIDDLEWARE could not be read completely, so SecurityMiddleware, CsrfViewMiddleware, "
                "XFrameOptionsMiddleware and AuthenticationMiddleware could not be confirmed.", v)
        return
    unread = _unread(entries)
    for path, severity in ((_SEC, "medium"), (_CSRF, "medium"), (_XFO, "low")):
        cls = path.rsplit(".", 1)[-1]
        state = _mw_state(entries, path)
        if state == "yes":
            continue
        if state == "no" and unread:
            state, text = "maybe", (f"MIDDLEWARE does not list {path}, but an entry of the list could not be "
                                    "read and may be it.")
        else:
            text = {"no": f"MIDDLEWARE does not include {path}.",
                    "maybe": f"MIDDLEWARE lists a class named {cls} from another module, not {path}; "
                             "check that it does the same job."}[state]
        rep.add(view, rid, "MIDDLEWARE", severity, state == "maybe", f"MIDDLEWARE does not include {cls}", text, v)
    state = _mw_state(entries, _AUTHMW)
    if state != "yes":
        apps = _has(view, "INSTALLED_APPS", _is_auth_app, True)
        if apps != "no":
            review = state == "maybe" or apps == "maybe" or unread
            text = (f"MIDDLEWARE does not include {_AUTHMW}, so request.user is not set"
                    + ("" if apps == "yes" else " (INSTALLED_APPS could not be read, so whether django.contrib.auth "
                                                "is installed is not known)")
                    + ("; an entry of the list could not be read and may be it" if unread else "") + ".")
            if state == "maybe":
                text = (f"MIDDLEWARE lists a class named AuthenticationMiddleware from another module, not "
                        f"{_AUTHMW}; check that it does the same job.")
            rep.add(view, rid, "MIDDLEWARE", "medium", review, "MIDDLEWARE does not include AuthenticationMiddleware",
                    text, v)
    if _mw_state(entries, _SEC) == "yes":
        idx = entries.index(_SEC)
        if idx > 0 and not _unread(entries[:idx]):
            rep.add(view, rid, "MIDDLEWARE", "low", False, "MIDDLEWARE does not list SecurityMiddleware first",
                    "SecurityMiddleware is not the first entry, so earlier middleware handle requests before the "
                    "HTTPS redirect and security headers apply.", v)


# -- CORS ---------------------------------------------------------------------------------------------------


def _parse(pattern: str):
    try:
        from re import _parser as sre  # type: ignore[attr-defined]
    except ImportError:  # Python 3.10
        import sre_parse as sre  # type: ignore[no-redef]
    try:
        return sre.parse(pattern)
    except Exception:
        return None


_REPEATS = ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT")


def _in_class(av, ch: str) -> bool:
    """Is `ch` in a parsed character class."""
    hit, negate = False, False
    for op, a in av:
        name = str(op)
        if name == "NEGATE":
            negate = True
        elif name == "LITERAL":
            hit = hit or ord(ch) == a
        elif name == "RANGE":
            hit = hit or a[0] <= ord(ch) <= a[1]
        elif name == "CATEGORY":
            cat = str(a)
            hit = hit or {
                "CATEGORY_DIGIT": ch.isdigit(), "CATEGORY_NOT_DIGIT": not ch.isdigit(),
                "CATEGORY_SPACE": ch.isspace(), "CATEGORY_NOT_SPACE": not ch.isspace(),
                "CATEGORY_WORD": ch.isalnum() or ch == "_", "CATEGORY_NOT_WORD": not (ch.isalnum() or ch == "_"),
            }.get(cat, True)
        else:
            hit = True  # a form not understood: assume it can match
    return hit != negate


def _flat(tree) -> list:
    """The items of a parsed pattern, groups that are not repeated opened in place."""
    out: list = []
    for item in tree:
        if str(item[0]) == "SUBPATTERN":
            out.extend(_flat(item[1][-1]))
        else:
            out.append(item)
    return out


def _delimited(sub) -> bool:
    """The body of a repeated group is a run of plain pieces in which every inner repeat is
    followed by a literal the repeated piece cannot match (a label then a dot), so it cannot be
    split in two ways and does not backtrack badly."""
    items = _flat(sub)
    for i, (op, av) in enumerate(items):
        name = str(op)
        if name in ("LITERAL", "IN", "CATEGORY"):
            continue
        if name in _REPEATS:
            lo, hi, body = av
            inner = _flat(body)
            if len(inner) != 1 or str(inner[0][0]) not in ("LITERAL", "IN"):
                return False
            if i + 1 >= len(items) or str(items[i + 1][0]) != "LITERAL":
                return False
            sep = chr(items[i + 1][1])
            piece = inner[0]
            if (ord(sep) == piece[1]) if str(piece[0]) == "LITERAL" else _in_class(piece[1], sep):
                return False
            continue
        return False
    return True


def _simple(tree, stats: dict, in_repeat: bool) -> bool:
    """False for a shape that can backtrack badly: a repeat inside a repeat (unless the body is a
    delimited run), an alternative or a back reference inside one, a back reference or look-around
    anywhere, or wide alternations."""
    for op, av in tree:
        name = str(op)
        if name in _REPEATS:
            lo, hi, sub = av
            if in_repeat:
                return False
            stats["repeats"] += 1
            if not _simple(sub, stats, hi > 1 and not _delimited(sub)):
                return False
        elif name == "SUBPATTERN":
            if not _simple(av[-1], stats, in_repeat):
                return False
        elif name == "BRANCH":
            if in_repeat:
                return False
            stats["branches"] += 1
            if len(av[1]) > 12 or any(not _simple(b, stats, in_repeat) for b in av[1]):
                return False
        elif name in ("GROUPREF", "GROUPREF_EXISTS", "ASSERT", "ASSERT_NOT", "ATOMIC_GROUP"):
            return False
    return True


def _has_dot(tree) -> bool:
    """Does the pattern spell a fixed domain: a literal dot."""
    for op, av in tree:
        name = str(op)
        if name == "LITERAL" and av == 46:
            return True
        if name == "SUBPATTERN" and _has_dot(av[-1]):
            return True
        if name == "BRANCH" and any(_has_dot(b) for b in av[1]):
            return True
        if name in _REPEATS and _has_dot(av[2]):
            return True
    return False


def _takes_any(items) -> bool:
    """One piece that matches both a letter and a dot (`.`, `[\\s\\S]`, `[^/]`)."""
    if len(items) != 1:
        return False
    op, av = items[0]
    name = str(op)
    if name == "IN":
        return _in_class(av, "a") and _in_class(av, ".")
    return name == "ANY" or (name == "NOT_LITERAL" and av != ord("."))


def _open_tail(items) -> bool:
    """The match ends in a repeat that takes any character (dots too), with no literal `/` before
    it to end the host, so the end anchor holds nothing. Items that can be empty are looked past."""
    for i in range(len(items) - 1, -1, -1):
        op, av = items[i]
        if str(op) == "BRANCH":
            return any(_open_tail(items[:i] + _flat(b)) for b in av[1])
        if str(op) not in _REPEATS:
            return False
        lo, hi, sub = av
        body = _flat(sub)
        if hi > 1 and _takes_any(body):
            return not (i and str(items[i - 1][0]) == "LITERAL" and items[i - 1][1] == ord("/"))
        if _open_tail(items[:i] + body):
            return True
        if lo:
            return False
    return False


def _end_anchored(tree) -> bool:
    items = _flat(tree)
    if not items:
        return False
    op, av = items[-1]
    if str(op) == "AT":
        return str(av) in ("AT_END", "AT_END_STRING") and not _open_tail(items[:-1])
    if str(op) == "BRANCH":
        return all(_end_anchored(b) for b in av[1])
    return False


def _absorbs_letters(sub) -> bool:
    items = _flat(sub)
    if len(items) != 1:
        return False
    op, av = items[0]
    name = str(op)
    return name in ("ANY", "NOT_LITERAL") or (name == "IN" and _in_class(av, "a"))


def _wild_before_literal(tree) -> bool:
    """A repeat that can absorb letters sits directly before a literal letter or digit, with no
    separator between them (a wildcard then example.com: `https://evilexample.com` matches)."""
    items = _flat(tree)
    for i, (op, av) in enumerate(items):
        name = str(op)
        if name == "BRANCH" and any(_wild_before_literal(b) for b in av[1]):
            return True
        if name in _REPEATS and i + 1 < len(items) and str(items[i + 1][0]) == "LITERAL":
            if not chr(items[i + 1][1]).isalnum() or not _absorbs_letters(av[2]):
                continue
            return True
    return False


def _regex_verdict(pattern) -> str:
    """bad: the pattern matches a probe origin on another site; review: it could not be judged
    safely or has a loose shape; ok. The pattern comes from scanned code, so it is parsed, never
    run, unless its shape rules out catastrophic backtracking; it is matched as django-cors-headers
    does, with `re.match`."""
    if not isinstance(pattern, str) or len(pattern) > 300:
        return "review"
    tree = _parse(pattern)
    if tree is None:
        return "review"
    stats = {"repeats": 0, "branches": 0}
    if not _simple(tree, stats, False) or stats["repeats"] > 6 or stats["branches"] > 4:
        return "review"
    try:
        rx = re.compile(pattern)
        if any(rx.match(o) for o in _PROBES):
            return "bad"
    except Exception:
        return "review"
    if (_has_dot(tree) and not _end_anchored(tree)) or _wild_before_literal(tree):
        return "review"
    return "ok"


def _cors_credentials(view) -> tuple:
    """(severity of a certain allow-all finding, credentials not confirmed): high only when
    CORS_ALLOW_CREDENTIALS is readably true."""
    v = view.get(_CORS_CREDS)
    if v.state == "const":
        return ("high", False) if v.value else ("medium", False)
    if v.state == "absent":
        return ("medium", not view.complete)
    if v.state == "env" and v.optional:
        return ("medium", False)  # unset ships None
    return ("medium", True)  # unknown, or set from the environment


def _cors_items(v: cm.Value):
    """The patterns of a regex setting: a list, tuple or one bare string; None when not known."""
    if v.state == "const" and isinstance(v.value, str):
        return [v.value]
    return _slots(v)


def _cors(rep: _Report, view) -> None:
    names = [n for n in _CORS_ALL + _CORS_REGEX if view.get(n).state != "absent"]
    if not names:
        return
    apps = _has(view, "INSTALLED_APPS", _is_cors, False)
    mws = _has(view, "MIDDLEWARE", lambda e: _is_cors(e), False)
    if apps == "no" and mws == "no":
        return  # django-cors-headers is not installed: the settings have no effect
    severity, uncertain = _cors_credentials(view)
    title = "CORS allows requests from any origin"
    cred = (" CORS_ALLOW_CREDENTIALS is true, so any site can make authenticated requests."
            if severity == "high" else
            " CORS_ALLOW_CREDENTIALS could not be confirmed false: this is high if credentials are allowed."
            if uncertain else "")
    for name in _CORS_ALL:
        v = view.get(name)
        if v.state == "const" and v.value:
            rep.add(view, "CONFIG-002", name, severity, False, title,
                    f"{name} is true, so every origin is allowed.{cred}", v)
        elif v.state == "unknown":
            rep.add(view, "CONFIG-002", name, severity, True, title,
                    f"{name} could not be read and may allow every origin.{cred}", v)
    for name in _CORS_REGEX:
        v = view.get(name)
        if v.state in ("absent", "env"):
            continue
        items = _cors_items(v)
        verdicts = []
        for p in items or []:
            if p is cm.ENV_READ:
                verdicts.append("ok")
            elif p is cm.UNREADABLE:
                verdicts.append("review")
            else:
                verdicts.append(_regex_verdict(p))
        if "bad" in verdicts:
            bad = [p for p, r in zip(items, verdicts) if r == "bad"][0]
            rep.add(view, "CONFIG-002", name, severity, False, title,
                    f"{name} has a pattern, {_show(bad)}, that matches an origin on any other site "
                    f"(it matches {_PROBES[0]}).{cred}", v)
        elif "review" in verdicts or (v.state == "unknown" and not v.partial):
            rep.add(view, "CONFIG-002", name, severity, True, title,
                    f"{name} could not be read or judged completely, or has a pattern that may match origins "
                    f"on other sites (no end anchor, or a wildcard in front of the domain).{cred}", v)


# -- errors and logging -----------------------------------------------------------------------------------------


_RANK = {"no": 0, "maybe": 1, "yes": 2}


def _binds_handler500(tree: ast.Module) -> str:
    """yes / maybe / no: does this urls module bind `handler500` at its top level (maybe: only
    inside an if/try/with, or a star import that could bring it)."""
    best = "no"

    def bump(level: str) -> None:
        nonlocal best
        if _RANK[level] > _RANK[best]:
            best = level

    def walk(body, nested: bool) -> None:
        for st in body:
            hit = False
            if isinstance(st, ast.Assign):
                hit = any(isinstance(t, ast.Name) and t.id == "handler500" for t in st.targets) and not (
                    isinstance(st.value, ast.Constant) and st.value.value is None)
            elif isinstance(st, ast.AnnAssign):
                hit = isinstance(st.target, ast.Name) and st.target.id == "handler500" and st.value is not None
            elif isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                hit = st.name == "handler500"
            elif isinstance(st, ast.ImportFrom):
                hit = any((a.asname or a.name) == "handler500" for a in st.names)
                if any(a.name == "*" for a in st.names):
                    bump("maybe")
            if hit:
                bump("maybe" if nested else "yes")
            if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            for attr in ("body", "orelse", "finalbody"):
                inner = getattr(st, attr, None)
                if isinstance(inner, list):
                    walk(inner, True)
            for h in getattr(st, "handlers", None) or []:
                walk(h.body, True)

    walk(tree.body, False)
    return best


def _handler500(project: PyProject, view) -> str:
    urls = [m for m in project.iter_modules() if m.pf.path.name == "urls.py"]
    root = view.get("ROOT_URLCONF")
    if root.state == "const" and isinstance(root.value, str):
        m = project.module(root.value)
        if m is not None:
            return _binds_handler500(m.pf.tree)
    states = [_binds_handler500(m.pf.tree) for m in urls]
    # the root URLconf is not known: a handler elsewhere may not be the one Django uses
    return "maybe" if any(s != "no" for s in states) else "no"


def _propagate(rep: _Report, view, project: PyProject) -> None:
    v = view.get("DEBUG_PROPAGATE_EXCEPTIONS")
    if v.state == "const" and v.value:
        review = False
    elif v.state == "unknown":
        review = True
    else:
        return
    state = _handler500(project, view)
    if state == "yes":
        return
    text = ("Exceptions propagate to the server instead of Django's error handling, and no handler500 is "
            "defined in the root URLconf, so users can see the server's own error output.")
    if state == "maybe":
        text += " A handler500 may exist where the engine could not tell it applies."
    rep.add(view, "PY-ERR-004", "DEBUG_PROPAGATE_EXCEPTIONS", "low", review or state == "maybe",
            "DEBUG_PROPAGATE_EXCEPTIONS is on without a handler500",
            ("DEBUG_PROPAGATE_EXCEPTIONS is true. " if v.state == "const" else
             "DEBUG_PROPAGATE_EXCEPTIONS could not be read and may be true. ") + text, v)


def _logging(rep: _Report, view) -> None:
    v = view.get("LOGGING")
    title = "LOGGING disables existing loggers without defining handlers"
    d = v.value if v.state == "const" else v.full if (v.state == "unknown" and v.partial) else None
    if not isinstance(d, dict):
        if v.state == "unknown":
            rep.add(view, "PY-LOG-004", "LOGGING", "low", True, title,
                    "LOGGING could not be read completely, so whether it disables the existing loggers without "
                    "defining handlers is not known.", v)
        return
    handlers = d.get("handlers", None)
    if cm.is_placeholder(handlers):
        h = "unknown"
    elif isinstance(handlers, dict) and handlers:
        h = "set"
    elif handlers is None or isinstance(handlers, dict):
        h = "empty"
    else:
        h = "unknown"
    if h == "set":
        return
    if "disable_existing_loggers" not in d:
        flag = "default"  # Django hands LOGGING to dictConfig, whose default is to disable the others
    else:
        flag = d["disable_existing_loggers"]
    if flag is cm.ENV_READ:
        return
    if flag is cm.UNREADABLE or flag == "default":
        if h == "empty":
            rep.add(view, "PY-LOG-004", "LOGGING", "low", True, title,
                    "LOGGING defines no handlers and disable_existing_loggers is not set to a readable value; "
                    "it may disable the existing loggers, which drops their output.", v)
        return
    if not flag:
        return
    if h == "empty":
        rep.add(view, "PY-LOG-004", "LOGGING", "low", False, title,
                "LOGGING sets disable_existing_loggers and defines no handlers, so log output (including "
                "security events) is dropped.", v)
    else:
        rep.add(view, "PY-LOG-004", "LOGGING", "low", True, title,
                "LOGGING sets disable_existing_loggers and its handlers could not be read, so whether log "
                "output is dropped is not known.", v)


def _logging_config(rep: _Report, view, project: PyProject) -> None:
    v = view.get("LOGGING_CONFIG")
    title = "LOGGING_CONFIG is None and no logging.config call configures logging"
    if v.state == "const" and v.value is not None:
        return
    if v.state in ("absent", "env") and not (v.state == "env" and v.optional):
        return
    if _configures_logging(project):
        return
    if v.state == "unknown":
        desc = "LOGGING_CONFIG could not be read and may be None."
    else:
        desc = "LOGGING_CONFIG is None, so Django does not configure logging."
    rep.add(view, "PY-LOG-004", "LOGGING_CONFIG", "low", v.state != "const", title,
            desc + " No call to logging.config was found in the project, so nothing configures logging.", v)


def _configures_logging(project: PyProject) -> bool:
    key = "_config_logging_call"
    hit = project.__dict__.get(key)
    if hit is None:
        hit = project.__dict__[key] = any(
            s.qualified == "logging.config" or s.qualified.startswith("logging.config.") for s in call_sites(project))
    return hit


def _legacy_debug(rep: _Report, project: PyProject, views: list) -> None:
    """The first Django debug check read every `settings.py` for a literal `DEBUG = True`, wherever
    it sat (inside a function, a loop). The model follows assignments at module level and what
    they run, so an assignment it did not follow is still a REVIEW here, unless the view that owns
    the file has any reading of DEBUG, which is the model's verdict."""
    seen = {key[6:8] for key in rep.items if key[0] == "CONFIG-001"}
    for m in project.iter_modules():
        if m.pf.path.name != "settings.py":
            continue
        file = m.pf.rel.replace("\\", "/")
        for node in ast.walk(m.pf.tree):
            if (isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "DEBUG" for t in node.targets)
                    and isinstance(node.value, ast.Constant) and node.value.value is True
                    and (file, node.lineno) not in seen):
                owner = next((v for v in views if v.file.replace("\\", "/") == file), None)
                if owner is None or owner.get("DEBUG").state != "absent":
                    continue
                rep.add(owner, "CONFIG-001", "DEBUG", "medium", True, "DEBUG is enabled",
                        "DEBUG = True is assigned here, in code the configuration reader did not follow "
                        "(not at module level), so whether it applies could not be confirmed",
                        cm.Value("unknown", None, file, node.lineno, None, owner.module))


# -- the rule ----------------------------------------------------------------------------------------------------------


def django_config(project: PyProject, routes: list, framework: str) -> list:
    if framework != "django":
        return []
    rep = _Report(any_api(routes))
    views = cm.django_settings(project)
    unproven = cm.unproven_settings(project)
    for view in views + unproven:
        rep.unproven = view in unproven
        _debug(rep, view)
        _allowed_hosts(rep, view)
        _proxy_header(rep, view)
        _middleware(rep, view)
        _cors(rep, view)
        _hashers(rep, view)
        _propagate(rep, view, project)
        _logging(rep, view)
        _logging_config(rep, view, project)
        for rid, name, severity, title, text, bad, none_bad, missing_bad in _SCALARS:
            _scalar_rule(rep, view, rid, name, severity, title, text, bad,
                         none_bad=none_bad, missing_bad=missing_bad)
    rep.unproven = False
    _legacy_debug(rep, project, views + unproven)
    return rep.findings()
