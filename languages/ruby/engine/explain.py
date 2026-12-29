"""The short explanation of an `unknown` login result: which login check was seen, and the one or two reasons that
decide it. It only reads the finished reason list, so it can never change a verdict; `reasons` stays complete."""
from __future__ import annotations

import re

from languages.ruby.engine.tables import AUTHENTICATE_SCOPE_RE, KNOWN_AUTHENTICATORS

MAX_CAUSES = 2
_PLACE = r"(?P<file>[^\s():]+\.\w+):(?P<line>\d+)"
_CALLBACK = re.compile(r"(?:(?:prepend|append)_)?(?:before|around)_(?:action|filter) (?P<name>[\w:]+[!?=]?) \("
                       + _PLACE + r"\)")
_ANY_PLACE = re.compile(_PLACE)
_FILTER = re.compile(r"^(?P<name>(?:before|before_validation|after_validation)(?: filter)?) \(" + _PLACE + r"\)")
# Names a person reads as "turns away visitors who are not logged in". Only used together with a reason that says
# the callback can turn a request away; the text says "seen", never that it works.
_CHECK_NAME = re.compile(r"authenticat|log_?in|logged_in|sign_?in|signed_in|api_key"
                         r"|require_(?:user|admin|moderator|auth)")
_NOT_A_CHECK = re.compile(r"(?:^|_)(?:no|not|if|unless|skip|already)_|read_only|unauthenticated")
# "redirect_logged_in", "prevent_signed_in": turns away the visitors who ARE logged in. "redirect_to_login" does not.
_TURNS_USERS_AWAY = re.compile(r"^(?:redirect|prevent|block|reject|forbid|disallow|deny)_(?!to_|unless_)"
                               r".*(?:authenticated|logged_?in|signed_?in)")
_FORM = "authenticator form not on the proven list: "
_SOURCE = re.compile(r"^(?:(?P<inline>inline(?: guard)?) |(?P<name>[^()]+?) \()" + _PLACE)
_CAN_DENY = re.compile(r"conditional deny|denies without testing|if: / unless: option|not trusted")


def _place(text: str) -> tuple:
    m = _ANY_PLACE.search(text)
    return (m["file"], int(m["line"])) if m else (None, None)


def _check(reason: str) -> tuple[int, dict] | None:
    """(rank, check) when this reason is about a login check; rank 0 is one the engine itself recognised."""
    text = reason.removeprefix(_FORM).removeprefix("callback authenticator ")
    recognised = text != reason or "not trusted" in reason
    m = _CALLBACK.match(text)
    if m is None:
        if not recognised and "denies without testing" not in reason:
            return None
        m = _SOURCE.match(text)
        if m is None:
            return None
        name = "check inside the action" if m["inline"] else m["name"]
        return (0 if recognised else 1), {"name": name, "file": m["file"], "line": int(m["line"])}
    name = m["name"]
    found = {"name": name, "file": m["file"], "line": int(m["line"])}
    if recognised:
        return 0, found
    known = name in KNOWN_AUTHENTICATORS or bool(AUTHENTICATE_SCOPE_RE.match(name))
    named_so = ((_CHECK_NAME.search(name) and not _NOT_A_CHECK.search(name))
                or re.search(r"_unless_(?:logged|signed)_in", name))
    if known or (named_so and not _TURNS_USERS_AWAY.search(name) and _CAN_DENY.search(reason)):
        return 1, found
    return None


def _cause(reason: str, is_check: bool) -> tuple[int, dict]:
    """(rank, cause): the lower the rank, the more it decides."""
    def out(rank: int, key: str, text: str, place: tuple | None = None) -> tuple[int, dict]:
        file, line = _place(reason) if place is None else place
        return rank, {"key": key, "text": text, "file": file, "line": line}

    r = reason
    if "stopped at the solver limit" in r:
        return out(0, "scan-limit", "the scanner reached its time, memory or size limit before it finished the login "
                                    "analysis")
    if r.startswith("route target ") or (r.startswith(("controller class", "API class"))
                                         and "could not be resolved" in r):
        return out(1, "target-not-found", "the code behind the route was not found")
    if r.startswith("mounted Rack app"):
        return out(1, "mounted-app", "the route opens a mounted app that the scanner does not read")
    if r.startswith("framework entry point overridden"):
        return out(2, "framework-changed", "the project replaces a framework method that login checks rely on")
    if "not trusted" in r and "may establish identity" in r:
        m = _CALLBACK.search(r.split("may establish identity", 1)[1])
        if m:
            return out(3, "earlier-code", f"{m['name']} runs before the check and may set who the user is",
                       (m["file"], int(m["line"])))
        return out(3, "earlier-code", "code that runs before the check may set who the user is")
    if "not trusted" in r and "default value" in r:
        return out(3, "default-value", "a default value that runs before the check may set who the user is")
    if r.startswith("callback authenticator "):
        inner = r.split(" not trusted: ", 1)
        if len(inner) == 2:
            return _cause(inner[1], False)
    m = re.match(r"ancestor (\S+) is not in the project", r)
    if m:
        return out(4, f"library-not-read:{m[1]}",
                   f"{m[1]} comes from a library that was not scanned; it may change the login checks", (None, None))
    if r.startswith(_FORM) or "denies without testing who the caller is" in r:
        return out(5, "check-form", "the check is written in a way the scanner does not recognise")
    if r.startswith("route constraint") or "is conditional or has a non-literal scope" in r:
        return out(5, "route-constraint", "a condition in the routes file decides who reaches the route, and the "
                                          "scanner cannot follow it")
    cb = _CALLBACK.search(r.split(": ", 1)[0])
    if "if: / unless: option" in r and is_check:
        return out(6, "conditional-check", "the check only runs under a condition (if: or unless:)")
    if is_check:
        return out(6, "check-not-followed", "the scanner could not follow every path through the check")
    if "outside the class body" in r or "hook may declare or skip" in r:
        return out(7, "changed-elsewhere", "other code may add or remove login checks for this controller")
    if "inside a block / conditional" in r or "is dynamic" in r or "is partial" in r or "syntax error" in r:
        return out(8, "class-not-readable", "part of the controller could not be read, so "
                                           "checks may be missing or removed")
    if cb is not None:
        return out(9, "callback-not-followed",
                   f"the scanner could not follow {cb['name']}, which runs before the action", (cb["file"], int(cb["line"])))
    if "_action with a lambda" in r or "_filter with a lambda" in r or _FILTER.match(r):
        return out(9, "callback-not-followed", "the scanner could not follow a block that runs before the action")
    return out(10, "other", "the scanner could not read this: " + (r if len(r) <= 120 else r[:117] + "..."))


def why_unknown(reasons: list[str], seen: str = "") -> dict:
    """{"check_found": {name, file, line} | None, "causes": [{key, text, file, line}, ...]} with 1-2 causes.
    `seen`: the authenticator a later gate set aside, when the reasons no longer name it."""
    texts = [str(r) for r in reasons]
    checks = [_check(r) for r in texts]
    set_aside = [_check(_FORM + seen)] if seen else []
    found = min((c for c in set_aside + checks if c is not None), key=lambda c: c[0], default=None)
    ranked = sorted((_cause(r, c is not None) for r, c in zip(texts, checks)), key=lambda c: c[0])
    causes: list[dict] = []
    for _, c in ranked:
        if c["line"] and any((c["file"], c["line"]) == (x["file"], x["line"]) for x in causes):
            continue        # the same callback seen from another side
        same = [x for x in causes if x["key"] == c["key"]]
        if not same or (c["key"] == "other" and c["text"] not in {x["text"] for x in same}):
            causes.append(c)
    if not causes:
        causes = [{"key": "other", "text": "the scanner gave no reason", "file": None, "line": None}]
    return {"check_found": found[1] if found else None, "causes": causes[:MAX_CAUSES]}
