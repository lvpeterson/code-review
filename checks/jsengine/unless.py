"""`middleware.unless({ path: [...] })` (express-unless): the middleware is skipped when the request
path is exactly one of the listed strings.

Only that shape is read: one object whose single key is `path`, with a literal string or an array of
literal strings. A route is then covered when no listed string is a URL the route answers to.
"""
from __future__ import annotations

import re

from checks.jsengine.options import UNREADABLE, option_sets


def listed_paths(model, origin, fn) -> list[str] | None:
    """The strings of `.unless({ path })` for the method origin `origin`; None when the call has any
    other shape."""
    args = (origin.site or {}).get("args") or []
    if len(args) != 1 or args[0].get("k") == "spread" or fn is None:
        return None
    sets = option_sets(model, origin.file, args[0], fn)
    if not sets:
        return None
    out: list[str] = []
    for opts in sets:
        if opts is None or UNREADABLE in opts or set(opts) != {"path"}:
            return None
        value = opts["path"]  # literal in place: a variable could be changed
        items = value.get("items") or [] if value.get("k") == "arr" else [value]
        if not all(i.get("k") == "str" for i in items):
            return None
        out += [i.get("v", "") for i in items]
    return out


def _route_pattern(path: str) -> re.Pattern:
    """Every URL path the route may answer to (case and a trailing slash ignored, as Express does);
    anything that is not a literal or a `:name` segment may stand for any number of segments."""
    out = ""
    for seg in (s for s in path.split("/") if s):
        if re.fullmatch(r":\w+", seg):
            out += "/[^/]+"
        elif re.fullmatch(r"[\w.~%@!&=,;'$-]+", seg):
            out += "/" + re.escape(seg)
        else:
            out += "(?:/.*)?"
    return re.compile(out + "/?", re.IGNORECASE)


def covers(listed: list[str], path: str) -> str:
    """Does the middleware run for the route `path`? "yes" | "no" (the route's own path is listed) |
    "maybe" (some request the route answers is listed)."""
    if not re.search(r"[:*?+()\[\]{}|^$]", path) and path in listed:
        return "no"
    pattern = _route_pattern(path)
    return "maybe" if any(pattern.fullmatch(s) for s in listed) else "yes"
