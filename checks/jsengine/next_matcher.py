"""Does a Next.js middleware `matcher` cover a route path?

The matcher is a path-to-regexp source. Read here: literal text, `:name` with `?`, `*`, `+` and a
custom `(..)` pattern, and unnamed `(..)` groups. A path without parameters is matched as it is. A
route parameter stands for any text, so for a path with parameters `yes` is only said when the parts
of the matcher show it: `:name`, literal alternatives, and `(?!..).*` whose exclusions cannot reach
the route. Sample values only tell `no` from `maybe`.
"""
from __future__ import annotations

import itertools
import re
from functools import lru_cache
from typing import Literal

_SAMPLES = ["x1", "a.b", "a.png", "favicon.ico", "_next", "api"]
_SEGMENT = "[^/#?]+?"
_MAX_PATTERN = 600
_MAX_QUANTIFIERS = 6
_MAX_VALUES = 200
_MAX_PATHS = 4000
_PARAM = re.compile(r":([A-Za-z0-9_]+)")  # in a matcher
_ROUTE_PARAM = re.compile(r"(?<![^/]):[^/]*")  # in a route path: the whole segment, whatever its name
_HOLE, _REST = object(), object()  # a route parameter; a catch-all


def _closing(text: str, start: int) -> int | None:
    """The index of the `)` that closes the `(` at `start`."""
    depth, i, in_class = 0, start, False
    while i < len(text):
        c = text[i]
        if c == "\\":
            i += 2
            continue
        if in_class:
            in_class = c != "]"
        elif c == "[":
            in_class = True
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if not depth:
                return i
        i += 1
    return None


def _readable(group: str) -> bool:
    """May this group text be run as a Python `re`, in bounded time? No capturing group, no
    repeated group that itself repeats or branches."""
    if group.startswith("?") and not group.startswith(("?!", "?=", "?:")):
        return False
    opened, i = [], 0
    while i < len(group):
        c = group[i]
        if c == "\\":
            i += 2
            continue
        if c == "(":
            if group[i + 1:i + 3] not in ("?!", "?=", "?:"):
                return False
            opened.append(i)
        elif c == ")":
            if not opened:
                return False
            start = opened.pop()
            if group[i + 1:i + 2] in ("*", "+", "{") and re.search(r"[*+{|]", group[start:i]):
                return False
        i += 1
    return not opened


def _split(text: str) -> list[str]:
    """The alternatives of `text`: cut at each `|` that no group or class holds."""
    out, depth, start, i, in_class = [], 0, 0, 0, False
    while i < len(text):
        c = text[i]
        if c == "\\":
            i += 2
            continue
        if in_class:
            in_class = c != "]"
        elif c == "[":
            in_class = True
        elif c in "()":
            depth += 1 if c == "(" else -1
        elif c == "|" and not depth:
            out.append(text[start:i])
            start = i + 1
        i += 1
    return out + [text[start:]]


def _literal(alternative: str) -> tuple[str, bool, bool]:
    """(the literal text it starts with, is that all of it, does a `$` end it)."""
    out, i = [], 0
    while i < len(alternative):
        c = alternative[i]
        if c == "\\" and i + 1 < len(alternative) and not alternative[i + 1].isalnum():
            out.append(alternative[i + 1])
            i += 2
            continue
        if c == "$" and i == len(alternative) - 1:
            return "".join(out), True, True
        if c in "*+?{":
            return "".join(out[:-1]), False, False  # the character before it need not be there
        if c in "\\.()[]{}|^$":
            return "".join(out), False, False
        out.append(c)
        i += 1
    return "".join(out), True, False


def _words(body: str) -> list[str] | None:
    """The texts of a group that only names them: `en|fr`."""
    found = [_literal(a) for a in _split(body[2:] if body.startswith("?:") else body)]
    return [w for w, _, _ in found] if all(plain and not end for _, plain, end in found) else None


def _exclusions(body: str) -> tuple[list, str] | None:
    """(excluded alternatives, `.*` or `.+`) of a group "any text but these": `(?!a|b).*`."""
    out = []
    while body.startswith("(?!"):
        end = _closing(body, 0)
        if end is None:
            return None
        out += _split(body[3:end])
        body = body[end + 1:]
    return (out, body) if body in (".*", ".+") else None


def _can_start(rest: tuple, word: str, exact: bool) -> bool:
    """May a URL of the route go on, from here, with `word` (`exact`: and end there)?"""
    reached = {0}  # how much of `word` the atoms so far can spell
    for atom in rest:
        if not exact and len(word) in reached:
            return True
        further = set()
        for i in reached:
            if atom is _HOLE or atom is _REST:
                stop = "?#" if atom is _REST else "/?#"
                j = i
                while j < len(word) and word[j] not in stop:
                    j += 1
                    further.add(j)
            elif i < len(word) and word[i] == atom:
                further.add(i + 1)
        reached = further
    return len(word) in reached or word.endswith("/") and len(word) - 1 in reached  # a trailing slash


def _harmless(alternative: str, rest: tuple) -> bool:
    """Can the excluded `alternative` match no URL of the route, from here on?"""
    word, plain, end = _literal(alternative)
    if plain:
        return not _can_start(rest, word, end)
    fixed = "".join(itertools.takewhile(lambda a: isinstance(a, str), rest))
    return not (fixed.startswith(word) or word.startswith(fixed))


def _every(tokens: list, route: tuple, i: int = 0, at: int = 0) -> bool:
    """Do the matcher parts from `i` on match every URL the route can have from `at` on? False when
    that is not shown."""
    if i == len(tokens):
        return route[at:] in ((), ("/",))
    token = tokens[i]
    if isinstance(token, str):
        return route[at:at + 1] == (token,) and _every(tokens, route, i + 1, at + 1)
    prefix, body, mod = token
    if mod in ("?", "*") and _every(tokens, route, i + 1, at):
        return True
    if prefix:
        if route[at:at + 1] != (prefix,):
            return False
        at += 1
    last = i + 1 == len(tokens)
    if body is None:
        if last and mod in ("*", "+"):
            return prefix == "/" and at < len(route)  # any number of further segments
        end = at
        while end < len(route) and route[end] not in ("/", _REST):
            end += 1
        return end > at and _every(tokens, route, i + 1, end)
    words = _words(body)
    if words is not None:
        return any(route[at:at + len(w)] == tuple(w) and _every(tokens, route, i + 1, at + len(w)) for w in words)
    found = _exclusions(body)
    if found is None or not last:
        return False
    excluded, tail = found
    rest = route[at:]
    return (bool(rest) or tail == ".*") and all(_harmless(a, rest) for a in excluded)


def _compile(matcher: str):
    """(regex, its parts: a character, or (prefix, pattern or None, modifier)), or None when the
    matcher is not read."""
    if not matcher.startswith("/") or len(matcher) > _MAX_PATTERN \
            or sum(matcher.count(q) for q in "*+{") > _MAX_QUANTIFIERS:
        return None
    parts: list[str] = []
    tokens: list = []
    prefix = None  # the `/` or `.` just written: it belongs to a parameter that follows it
    i, n = 0, len(matcher)
    while i < n:
        c = matcher[i]
        name = _PARAM.match(matcher, i) if c == ":" else None
        if c == "\\" and i + 1 < n:
            parts.append(re.escape(matcher[i + 1]))
            tokens.append(matcher[i + 1])
            prefix, i = None, i + 2
        elif name or c == "(":
            i = name.end() if name else i
            body, custom = _SEGMENT, None
            if i < n and matcher[i] == "(":
                end = _closing(matcher, i)
                if end is None:
                    return None
                body = matcher[i + 1:end]
                if not body or body.startswith("?") or not _readable(body):
                    return None
                custom = body
                i = end + 1
            mod = matcher[i] if i < n and matcher[i] in "?*+" else ""
            i += bool(mod)
            before = re.escape(prefix) if prefix else ""
            if prefix:
                parts.pop()
                tokens.pop()
            tokens.append((prefix, custom, mod))
            if mod in ("*", "+"):
                if not prefix:
                    return None
                piece = f"{before}(?:{body})(?:{before}(?:{body}))*"
            else:
                piece = f"{before}(?:{body})"
            parts.append(f"(?:{piece})?" if mod in ("?", "*") else f"(?:{piece})")
            prefix = None
        elif c in "{}*+?):":
            return None
        else:
            parts.append(re.escape(c))
            tokens.append(c)
            prefix, i = c if c in "/." else None, i + 1
    try:
        return re.compile("".join(parts) + "[/#?]?"), tokens
    except (re.error, RecursionError, OverflowError):
        return None


def _values(matcher: str, catch_all: bool) -> tuple[list, list]:
    """(values for a parameter, further values for a catch-all)."""
    bare = matcher.replace(".*", " ").replace(".+", " ").replace("\\", "")
    words = re.findall(r"[\w\-~.]+", bare)
    values = list(_SAMPLES)
    for w in words:
        values += [w, "a" + w, "a." + w.lstrip("."), w + "x", w.strip(".") or w]
    values = list(dict.fromkeys(values))
    deeper = []
    if catch_all:
        phrases = [p.strip("/") for p in re.findall(r"[\w\-~./]+", bare) if p.strip("/")]
        deeper = ["x1/a.png"] + phrases
        for v in values:
            deeper += ["x1/" + v, v + "/x1"]
    return values, list(dict.fromkeys(deeper))


@lru_cache(maxsize=4096)
def covers(matcher: str, route_path: str, catch_all: bool) -> Literal["yes", "no", "maybe"]:
    """`yes` when the matcher runs for every URL of the route, `no` when for none that was tried."""
    built = _compile(matcher)
    if built is None:
        return "maybe"
    regex, tokens = built
    texts = _ROUTE_PARAM.split(route_path)  # the text around the parameters
    holes = len(texts) - 1
    if not holes:
        return "yes" if regex.fullmatch(route_path) else "no"
    atoms = list(texts[0])
    for at, text in enumerate(texts[1:]):
        atoms += [_REST if catch_all and at == holes - 1 else _HOLE, *text]
    if _every(tokens, tuple(atoms)):
        return "yes"
    values, deeper = _values(matcher, catch_all)
    if len(values) > _MAX_VALUES or len(values) ** (holes - 1) * len(values + deeper) > _MAX_PATHS:
        return "maybe"
    for combo in itertools.product(*[values] * (holes - 1), values + deeper):
        if regex.fullmatch(texts[0] + "".join(v + t for v, t in zip(combo, texts[1:]))):
            return "maybe"
    return "no"
