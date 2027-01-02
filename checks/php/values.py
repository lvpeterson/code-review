"""A followed value, and `safe_for`: the only place that decides that a value is harmless for a use.

A value is one leaf, pieces joined into one text, or alternatives of which one is chosen. Every leaf says which uses
it is safe for; in SQL, shell, URL, path and pattern text its place among the constant pieces counts as well. Values
are small: beyond a size they are folded into one leaf that keeps only what was safe wherever the whole stood.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field, replace

from checks.php.tables import (ALL_USES, CHOSEN_REPLY, CODE_OPTIONS, OBJECT_MARKS, REPLY, SAFE_PROGRAMS,
                               SHELL_CODE, SHELLS, SQL_TEXT, Use)

TAINTED, PLAIN, UNKNOWN_STATE = "tainted", "plain", "unknown"
_RANK = {PLAIN: 0, UNKNOWN_STATE: 1, TAINTED: 2}
MAX_PARTS = 300     # leaves in one value
MAX_EITHER = 16     # alternatives
MAX_DEPTH = 6       # of pieces inside alternatives inside pieces
_MERGE = 2_000      # constant pieces up to this length are joined into one
_NONE = frozenset()
_CONTEXT_USES = frozenset({Use.SQL, Use.SQL_QUOTED, Use.COMMAND})
_SQL = frozenset({Use.SQL, Use.SQL_QUOTED})
_URLS = frozenset({Use.URL, Use.HEADER})     # an outbound request and a redirect
_PLACED = _CONTEXT_USES | _URLS | {Use.PATH_READ, Use.INCLUDE, Use.REGEX, Use.PHAR}     # where the leaf stands counts
# the last of these says what an object can be asked
_KEPT_MARKS = frozenset({"mixed", "lost", "quotes", "dbconn", "process", "guessed"}) | OBJECT_MARKS
# A redirect whose constant start cannot lead to another host, whatever follows (the design, added after the Task 5
# review): one "/" and the start of a path, or a relative file name and "?".
_IN_QUERY = re.compile(r"\0no[^?#]*[?#]")      # of an address: a value, then constant text that begins a query
_SAME_SITE = re.compile(r"/[^/\\\s\x00-\x1f]|(?:[\w~-]+/)*[\w~-][\w.~-]*\.[A-Za-z0-9]+\?")


@dataclass(frozen=True)
class Value:
    state: str = UNKNOWN_STATE
    source: str | None = None
    parts: tuple = ()
    safe: frozenset = _NONE         # of a leaf
    const: str | None = None
    either: bool = False            # the parts are alternatives, not pieces of one text
    params: frozenset = _NONE       # parameters of the function that flow into it
    maybe: frozenset = _NONE        # uses for which nothing is certain either way
    marks: frozenset = _NONE        # "array", "num", "base", "lost", "quotes", "built", "callable", ("delim", c), ...
    keys: Value | None = None       # of an array
    items: tuple | None = None      # of an array that was written out, in order
    # Of an array: ((constant key, its value), ...). An element named here has that value; any other is like the whole.
    fields: tuple | None = None
    each: tuple | None = None       # the same, for every element that is itself an array
    closed: bool = False            # of an array: `fields` names all its elements, and each is certainly there
    size: int = 1
    depth: int = 0
    # of a written `false`: (file, line), of the 'verify' entry it is in; kept out of comparing
    off: tuple | None = field(default=None, compare=False)


PLAIN_VALUE = Value(PLAIN)
UNKNOWN = Value()
LOST = Value(marks=frozenset({"lost"}))


def lit(text: str) -> Value:
    quotes = any(c in text for c in "'\"`#") or "--" in text or "/*" in text
    return Value(PLAIN, const=text, marks=frozenset({"quotes"}) if quotes else _NONE)


def worst(values) -> str:
    return max((v.state for v in values), key=_RANK.__getitem__, default=PLAIN)


# what a link or an ordinary form of another site cannot send
_NO_LINK = re.compile(r"php://input\b|\$_SERVER\['HTTP_(?!REFERER|HOST|COOKIE)")


def reach(source: str | None) -> int:
    """Who chooses what comes from a source: 0 any site that the user opens, 1 the client itself, 2 another server,
    3 a server that the request is not known to choose."""
    if (source or "").startswith(CHOSEN_REPLY):
        return 2
    return 3 if (source or "").startswith(REPLY) else 1 if _NO_LINK.match(source or "") else 0


def easiest(values) -> tuple[str | None, bool]:
    """(the source that is the easiest to abuse, whether another one may be easier). In a called function a source is
    a placeholder, which says nothing about what the caller gives: mixed with another it is not known which counts."""
    found = [v.source for v in values if v.state == TAINTED and v.source]
    return min(found, key=reach, default=None), len(set(found)) > 1 and any(s.startswith("\0") for s in found)


def _shared(values) -> dict:
    """What a value made of others takes over from them."""
    params, marks = _NONE, _NONE
    source, mixed = easiest(values)
    for value in values:
        params |= value.params
        marks |= value.marks & _KEPT_MARKS
    return {"params": params, "marks": marks | {"mixed"} if mixed else marks, "source": source}


def concat(values) -> Value:
    """The values joined into one text."""
    pieces: list[Value] = []
    for value in values:
        inner = value.parts if value.parts and not value.either and not value.maybe else (value,)
        for piece in inner:
            last = pieces[-1] if pieces else None
            if (last is not None and last.const is not None and piece.const is not None
                    and len(last.const) + len(piece.const) <= _MERGE):
                pieces[-1] = lit(last.const + piece.const)
            elif piece.const != "":
                pieces.append(piece)
    if not pieces:
        return lit("")
    if len(pieces) == 1:
        return pieces[0]
    out = Value(worst(pieces), parts=tuple(pieces), size=sum(p.size for p in pieces),
                depth=1 + max(p.depth for p in pieces), **_shared(pieces))
    return collapse(out) if out.size > MAX_PARTS or out.depth > MAX_DEPTH else out


def _covers(wide: Value, narrow: Value) -> bool:
    """Whether a folded leaf already says all that the other value would add."""
    return (not wide.parts and "folded" in wide.marks and _RANK[narrow.state] <= _RANK[wide.state]
            and wide.safe <= _kept(narrow) and narrow.params <= wide.params and narrow.maybe <= wide.maybe
            and narrow.marks & {"lost", "array"} <= wide.marks
            and not (narrow.state == TAINTED and "mixed" not in wide.marks and (
                "mixed" in narrow.marks or reach(narrow.source) < reach(wide.source) or easiest((wide, narrow))[1]))
            and not _any_certain(narrow, wide.maybe - wide.safe))


def _any_certain(value: Value, uses: frozenset) -> bool:
    """Whether the value certainly brings request data into one of these uses."""
    doubts = None
    for use in uses:
        if use in _PLACED or use is Use.MONGO:
            if _certain(value, use):
                return True
            continue
        if doubts is None:      # where a leaf stands does not count: one look at them answers for all such uses
            doubts = [(leaf, doubt | leaf.maybe) for leaf, doubt in _doubts(value) if leaf.state == TAINTED]
        if any(use not in leaf.safe and use not in doubt for leaf, doubt in doubts):
            return True
    return False


def _empty(value: Value) -> bool:
    """Whether the value certainly has no elements."""
    return value.const == "" or "array" in value.marks and value.items == ()


def _common(a: Value, b: Value, name: str) -> tuple | None:
    """The elements known in both of two values. One without any element takes nothing from the other."""
    left, right = getattr(a, name), getattr(b, name)
    if _empty(a) or _empty(b):
        only, other = (right, a) if _empty(a) else (left, b)
        if only and "array" in other.marks:     # an empty array is a real other way: the element may not be there
            only = tuple((k, replace(v, off=None) if v.off else v) for k, v in only)
        return only
    if left is None or right is None:
        return None
    other = dict(right)
    return tuple((k, join(v, other[k])) for k, v in left if k in other) or None


def join(a: Value, b: Value) -> Value:
    """A value that is one of two."""
    if a is b or a == b:
        return a if not a.off or b.off else replace(a, off=None)
    out = _join(a, b)
    if out.closed:
        out = replace(out, closed=False)
    if out.items is not None and a.items != b.items:
        out = replace(out, items=None)
    if a.fields is None and b.fields is None and a.each is None and b.each is None:
        return out
    fields, each = _common(a, b, "fields"), _common(a, b, "each")
    return out if (out.fields, out.each) == (fields, each) else replace(out, fields=fields, each=each)


def _join(a: Value, b: Value) -> Value:
    if _covers(a, b):
        return a
    if _covers(b, a):
        return b
    choices: list[Value] = []
    for value in (a, b):
        for choice in value.parts if value.either else (value,):
            if choice.fields is not None or choice.each is not None:
                # only those of the whole value are read; kept on the choices they would make a loop grow for ever
                choice = replace(choice, fields=None, each=None)
            if value.either and value.maybe:
                choice = replace(choice, maybe=choice.maybe | value.maybe)
            if choice not in choices:
                choices.append(choice)
    if len(choices) == 1:
        return choices[0]
    shared = _shared(choices)
    if "array" in a.marks or "array" in b.marks:
        shared["marks"] |= {"array"}
    keys = None
    if a.keys is not None or b.keys is not None:
        left, right = (v.keys if v.keys is not None else v if v.const != "" else lit("") for v in (a, b))
        keys = fold(join(left, right)) if left is not right else left
    out = Value(worst(choices), parts=tuple(choices), either=True, keys=keys,
                items=a.items if a.items == b.items else None,
                size=sum(c.size for c in choices), depth=1 + max(c.depth for c in choices), **shared)
    if len(choices) > MAX_EITHER or out.size > MAX_PARTS or out.depth > MAX_DEPTH:
        return collapse(out)
    return out


def fold(value: Value) -> Value:
    return collapse(value) if value.parts else value


def collapse(value: Value) -> Value:
    """One leaf for a value that grew: safe only for what the whole was safe for, wherever it may be placed."""
    if not value.parts:
        return value
    leaves = list(_leaves(value))
    rest = [x for x in leaves if x.state != PLAIN and "num" not in x.marks] or leaves
    safe, marks = _kept(value), value.marks & {"array", "mixed"}
    maybe = value.maybe
    doubts = _doubts(value)
    for use in ALL_USES - safe:
        # nothing is certain where only unknown or doubted pieces are in the way, at the place they have in the whole
        if use in _PLACED or use is Use.MONGO:
            bad = _walk(value, use, _start(use), None, False)[0]
        else:       # where a leaf stands does not count: one look at them answers for all such uses
            bad = [(leaf, use in doubt or use in leaf.maybe) for leaf, doubt in doubts if use not in leaf.safe]
        if bad:
            if not any(leaf.state == TAINTED and not soft for leaf, soft in bad):
                maybe |= {use}
        elif any(use in leaf.maybe for leaf in leaves):
            maybe |= {use}
    # a quote or comment that the whole leaves open changes what follows it; pairs that close do not
    open_ = any(_walk(value, use, _start(use), None, False)[1][0] for use in (Use.SQL, Use.COMMAND))
    for leaf in leaves:
        marks |= leaf.marks & ({"mixed", "lost", "quotes", "guessed"} if open_ else {"mixed", "lost", "guessed"})
    if SQL_TEXT.search(const_text(value)):
        marks |= {"sql"}
    inputs = [leaf for leaf in leaves if leaf.state == TAINTED and "num" not in leaf.marks]
    if inputs and all("called" in leaf.marks for leaf in inputs):     # all of it came out of an unknown function
        marks |= {"called"}
    built = not value.either or "built" in value.marks or any(c.parts and not c.either for c in value.parts)
    return Value(worst(rest), value.source, safe=safe, params=value.params, maybe=maybe,
                 marks=marks | {"folded"} | ({"built"} if built else set()), keys=value.keys, fields=value.fields,
                 each=value.each)


def _doubts(value: Value) -> list:
    """[(leaf that is not a constant, the uses that are doubted on the way to it)]."""
    out, todo = [], [(value, _NONE)]
    while todo:
        current, doubt = todo.pop()
        if current.maybe:
            doubt = doubt | current.maybe
        if current.parts:
            todo.extend((part, doubt) for part in reversed(current.parts))
        elif current.const is None and current.state != PLAIN:
            out.append((current, doubt))
    return out


def _certain(value: Value, use: Use) -> bool:
    return any(leaf.state == TAINTED and not soft for leaf, soft in _walk(value, use, _start(use), None, False)[0])


def _kept(value: Value) -> frozenset:
    """The uses that one leaf, standing for this value, is safe for. Where it is put is judged when it is used, so a
    value that is one of several is safe for what each of them is safe for as a leaf."""
    if value.either and value.parts:
        out = ALL_USES
        for choice in value.parts:
            out &= _kept(choice)
        return out - value.maybe
    if (value.parts or value.state == PLAIN or value.const is not None
            or any(isinstance(m, tuple) and m[0] == "delim" for m in value.marks)):
        return safe_uses(value)
    return value.safe - value.maybe


def safe_uses(value: Value) -> frozenset:
    uses, out = ALL_USES, set()
    if not value.parts:
        if value.state != PLAIN and value.const is None:
            return value.safe
        if "quotes" not in value.marks or value.const is None:
            return ALL_USES
        uses, out = _CONTEXT_USES, set(ALL_USES.difference(_CONTEXT_USES))
    # a use where the place does not count is safe when every part is; the others are only walked when they may be
    every, base, escaped = uses, False, True
    for leaf in _leaves(value):
        if leaf.state != PLAIN:
            every = every & leaf.safe - leaf.maybe
            base |= "base" in leaf.marks
            escaped &= not _SQL.isdisjoint(leaf.safe - leaf.maybe)    # which of the two, the place says
    out.update(every - _PLACED - value.maybe)
    if value.parts and not value.either:
        out.add(Use.MONGO)      # a joined text is no array
    for use in uses & _PLACED:
        if (use not in every and use not in _URLS and use is not Use.PHAR
                and not (base and use in (Use.PATH_READ, Use.INCLUDE))
                and not (escaped and use in _SQL)):
            continue
        bad, context = _walk(value, use, _start(use), None, False)
        if not bad and (use not in _CONTEXT_USES or context[0] == _start(use)[0]):
            out.add(use)
    return frozenset(out)


def escaped_uses(value: Value) -> frozenset:
    """`safe_uses`, without the one that every text has: whether something in the value was made harmless."""
    return safe_uses(value) - {Use.MONGO}


def soft_uses(value: Value) -> frozenset:
    """The uses for which nothing is certain about any tainted piece of the value."""
    out, todo = None, [(value, _NONE)]
    while todo:
        current, soft = todo.pop()
        soft = soft | current.maybe if current.maybe else soft
        if current.parts:
            todo.extend((part, soft) for part in current.parts)
        elif current.state == TAINTED and "num" not in current.marks:
            out = soft if out is None else out & soft
            if not out:
                break
    return out or _NONE


def _leaves(value: Value):
    todo = [value]
    while todo:
        current = todo.pop()
        if current.parts:
            todo.extend(reversed(current.parts))
        else:
            yield current


def is_built(value: Value) -> bool:
    """Whether the value is a text put together from pieces."""
    todo = [value]
    while todo:
        current = todo.pop()
        if "built" in current.marks or current.parts and not current.either:
            return True
        todo.extend(current.parts)
    return False


def is_number(value: Value) -> bool:
    """Whether everything in the value is a constant or was made a number."""
    return all(x.state == PLAIN or "num" in x.marks for x in _leaves(value))


def const_text(value: Value) -> str:
    """The constant pieces of a value, to see what kind of text it is."""
    return " ".join(x.const or "select" for x in _leaves(value) if x.const or "sql" in x.marks)


# ---------------------------------------------------------------- where in the text a leaf stands

# A context is (the quote or comment that is open, what the constant text before says).
def _start(use: Use) -> tuple:
    return ("'" if use is Use.SQL_QUOTED else "", "")


def _lex(use: Use, context: tuple, text: str) -> tuple:
    quote, tail = context
    if use in (Use.SQL, Use.SQL_QUOTED, Use.COMMAND):
        sql = use is not Use.COMMAND
        i, n = 0, len(text)
        while i < n and quote != "?":
            c = text[i]
            if quote in ("'", '"'):
                if c == "\\" and (sql or quote == '"'):
                    if i + 1 >= n:
                        quote = "?"     # what follows is escaped
                    i += 2
                    continue
                if c == quote:
                    quote = ""
            elif quote == "`":
                if c == "`":
                    quote = ""
            elif quote == "--":
                if c == "\n":
                    quote = ""
            elif quote == "/*":
                if text.startswith("*/", i):
                    quote, i = "", i + 1
            elif c == "\\":
                if i + 1 >= n:
                    quote = "?"
                i += 2
                continue
            elif c in "'\"" or c == "`" and sql:
                quote = c
            elif sql and (c == "#" or text.startswith("--", i)):
                quote = "--"
            elif sql and text.startswith("/*", i):
                quote, i = "/*", i + 1
            i += 1
        if not sql:
            tail = (tail + text)[-200:]
    elif use in _URLS:
        if tail != "\0fixed":
            if tail == "\0base":
                tail = "\0fixed" if text[:1] in ("/", "?", "#") else "\0no"
            else:
                tail += text[:500]
                if (re.match(r"(?:[a-z][a-z0-9+.-]*:)?//[^/?#\\\s]+[/?#]", tail, re.I)
                        or use is Use.HEADER and _SAME_SITE.match(tail)):
                    tail = "\0fixed"
    elif use in (Use.PATH_READ, Use.INCLUDE):
        tail = text[-200:]
    elif use is Use.REGEX:
        tail = tail or text[:1]
    elif use is Use.PHAR:
        tail = tail or text[:5].lower()
    return quote, tail


def _after_leaf(use: Use, context: tuple, leaf: Value) -> tuple:
    """The context after something that is not a constant."""
    quote, tail = context
    if leaf.state == PLAIN and "quotes" in leaf.marks:
        quote = "?"
    if use is Use.COMMAND:
        tail = (tail + "x")[-200:]
    elif use is Use.PHAR:
        tail = tail or "plain" if leaf.state == PLAIN else tail or "?"
    elif use in _URLS:
        if tail == "" and leaf.state == PLAIN:
            tail = "\0base"             # a host that the operator set
        elif tail not in ("\0fixed",):
            tail = "\0no?" if _IN_QUERY.match(tail) else "\0no"
    elif use in (Use.PATH_READ, Use.INCLUDE, Use.REGEX):
        tail = tail if use is Use.REGEX else ""
    return quote, tail


def _has_program(tail: str) -> bool:
    """Whether the command, up to here, already names the program that will get what follows."""
    return re.search(r"\S\s", re.split(r"[;&|\n(`]", tail)[-1].lstrip()) is not None


def _leaf_safe(leaf: Value, use: Use, context: tuple, after: Value | None) -> tuple[bool, bool]:
    """(safe here, nothing certain either way)."""
    quote, tail = context
    if use in (Use.SQL, Use.SQL_QUOTED):
        needed = (Use.SQL,) if quote == "" else (Use.SQL_QUOTED,) if quote in ("'", '"') else (Use.SQL, Use.SQL_QUOTED)
        return all(u in leaf.safe for u in needed), any(u in leaf.maybe for u in needed)
    soft = use in leaf.maybe
    if "num" in leaf.marks:
        return use in leaf.safe, soft
    if use is Use.COMMAND:
        return (use in leaf.safe and quote == "" and _has_program(tail) and not SHELL_CODE.search(tail)), soft
    if use is Use.PHAR:       # only a path that the client begins, or one that says phar://, unpacks an archive
        return use in leaf.safe or "base" in leaf.marks or tail not in ("", "phar:"), soft
    if use in _URLS:
        if tail == "\0fixed":
            return True, soft
        # behind a value and then a "?": which address it is was already decided, as far as that value allows
        return use in leaf.safe and tail == "", soft or bool(_IN_QUERY.match(tail))
    if use in (Use.PATH_READ, Use.INCLUDE) and "base" in leaf.marks:
        ext = after.const if after is not None else None
        return (tail.endswith("/") and ext is not None and re.match(r"\.\w", ext) is not None), soft
    if use is Use.REGEX:
        delims = [m[1] for m in leaf.marks if isinstance(m, tuple) and m[0] == "delim"]
        if delims:
            return use in leaf.safe and tail == delims[0], soft
    return use in leaf.safe, soft


def _merge_contexts(use: Use, contexts: list) -> tuple:
    if len(set(contexts)) == 1:
        return contexts[0]
    quotes = {c[0] for c in contexts}
    quote = quotes.pop() if len(quotes) == 1 else "?"
    tails = [c[1] for c in contexts]
    if use is Use.COMMAND:
        tail = "x " if all(_has_program(t) for t in tails) else ""
    elif use in (Use.PATH_READ, Use.INCLUDE):
        tail = "/" if all(t.endswith("/") for t in tails) else ""
    else:
        tail = tails[0] if len(set(tails)) == 1 else "\0no"
    return quote, tail


def _walk(value: Value, use: Use, context: tuple, after: Value | None, soft: bool) -> tuple[list, tuple]:
    """([(leaf that is not safe where it stands, nothing certain)], the context after the value). The depth of a value
    is bounded, so this is."""
    soft = soft or use in value.maybe
    if use is Use.MONGO and value.parts and not value.either:
        return [], context
    if not value.parts:
        if value.const is not None:
            return [], _lex(use, context, value.const)
        if value.state != PLAIN:
            safe, unsure = _leaf_safe(value, use, context, after)
            if not safe:
                return [(value, soft or unsure)], _after_leaf(use, context, value)
        return [], _after_leaf(use, context, value)
    bad: list = []
    if value.either:
        contexts = []
        for choice in value.parts:
            found, out = _walk(choice, use, context, after, soft)
            bad += found
            contexts.append(out)
        return bad, _merge_contexts(use, contexts)
    for i, piece in enumerate(value.parts):
        found, context = _walk(piece, use, context, value.parts[i + 1] if i + 1 < len(value.parts) else after, soft)
        bad += found
    return bad, context


def _program(value: Value) -> str:
    return re.split(r"[\\/]", value.const or "")[-1].lower().removesuffix(".exe")


def _argv(value: Value) -> list:
    """An array run as a command, without a shell: the program is the first element."""
    soft = Use.COMMAND in value.maybe
    if value.state == PLAIN:
        return []
    if value.items is None:
        return [(value, True)]
    if not value.items:
        return []
    program, rest = value.items[0], value.items[1:]
    if program.state == TAINTED:
        return [(program, soft)]
    others = [x for x in rest if x.state != PLAIN]
    if program.state == PLAIN and all(x.state == PLAIN for x in rest):
        return []
    name = _program(program)
    if program.const is not None and name in SAFE_PROGRAMS:
        return []
    shell = name in SHELLS and any((x.const or "").lower() in CODE_OPTIONS for x in rest)
    worst_first = sorted(others or [program], key=lambda x: -_RANK[x.state])
    return [(worst_first[0], soft or not shell)]


def judge(value: Value, use: Use) -> list:
    """[(leaf, nothing certain)] for what is not safe in this use; empty when the value is harmless."""
    if use is Use.COMMAND and "array" in value.marks:
        return _argv(value)
    return _walk(value, use, _start(use), None, False)[0]


def safe_for(value: Value, use: Use) -> bool:
    return not judge(value, use)
