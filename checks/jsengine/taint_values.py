"""The values the data-flow solver computes, and the operations on them.

A value is never changed after it is made: every operation returns a new one. `traces` say which
request reads (or which parameters of a first-party function) may be in it; `unk` says why a value
with no trace is still not a constant. A value with neither is a constant.
"""
from __future__ import annotations

from typing import NamedTuple

MAX_STEPS = 10
MAX_PATH = 4
MAX_FIELDS = 40
MAX_DEPTH = 4
MAX_WEIGHT = 150  # traces and properties in one value; a heavier one is made coarser

ANY, STRMAP, TEXT = "any", "strmap", "text"  # shape: anything | object of strings | a string
NOT_LITERAL = object()


class Trace(NamedTuple):
    src: tuple  # ("s", what was read) or ("p", function id, parameter index)
    source: tuple | None = None  # (file, line, text) of the request read
    path: tuple = ()  # properties read from a parameter
    clean: frozenset = frozenset()  # sink kinds it is clean for
    shape: str = ANY
    steps: tuple = ()
    doubts: frozenset = frozenset()
    whole: bool = False  # a parameter, or a named property of one, handed on or copied: nothing was made of it

    @property
    def key(self):
        return self.src, self.path, self.clean, self.shape


MERGED = "too many values come together here to follow each one"


def _cost(t: Trace):
    # without MERGED, which is put on again after each merge: counting it would let two traces take turns
    merged = MERGED in t.doubts
    return len(t.doubts) - merged, merged, len(t.steps)


def better(a: Trace, b: Trace) -> Trace:
    """Of two traces of one thing, the one that is more proven."""
    return b if _cost(b) < _cost(a) else a


def add(into: dict, t: Trace) -> None:
    key = t.key  # both have the same one
    old = into.get(key)
    if old is None:
        into[key] = t
        return
    best = better(old, t)
    into[key] = best if old.whole == t.whole or not best.whole else best._replace(whole=False)


class Val:
    __slots__ = ("traces", "unk", "fields", "closed", "obj", "funcs", "syms", "cls", "lit", "heavy", "coarse")

    def __init__(self, traces=None, unk=None, fields=None, closed=False, obj=None, funcs=frozenset(),
                 syms=frozenset(), cls=frozenset(), lit=NOT_LITERAL):
        self.traces = traces or {}
        self.unk = unk
        self.fields = fields  # name -> Val; "*" stands for names that are not known
        self.closed = closed  # an object or array literal whose `fields` are all it holds
        self.obj = obj  # a framework object (request, response); see taint_sources
        self.funcs = funcs  # ids of the first-party functions it may be
        self.syms = syms  # (package, member path) it may be, or be an instance of
        self.cls = cls  # (file, class name, line) it may be, or be an instance of
        self.lit = lit
        self.heavy = None  # its weight, once asked for
        self.coarse = False  # made coarser once: it stays so, or it would never settle

    def with_(self, **kw) -> "Val":
        v = Val.__new__(Val)
        for s in Val.__slots__:
            setattr(v, s, kw[s] if s in kw else getattr(self, s))
        v.heavy = None
        return v

    def __repr__(self):
        return f"Val({list(self.traces.values())}, unk={self.unk!r}, fields={self.fields})"


CONST = Val()


def unknown(why: str) -> Val:
    return Val(unk=why)


def traced(t: Trace) -> Val:
    return Val({t.key: t})


class Work:
    """How much joining was done; the solver holds it against its work limit."""
    done = 0


def weight(v: Val) -> int:
    if v.heavy is None:
        v.heavy = len(v.traces) + sum(1 + weight(f) for f in (v.fields or {}).values())
    return v.heavy


def _merged(traces: dict) -> dict:
    """One trace for each parameter and for each part of the request, less precise and in doubt."""
    out: dict = {}
    for t in traces.values():
        src = t.src if t.src[0] == "p" else ("s", ".".join(t.src[1].split(".")[:2]))
        old = out.get(src)
        clean = t.clean if old is None else t.clean & old.clean
        first = t if old is None else better(old, t)
        out[src] = first._replace(src=src, path=(), clean=clean, shape=ANY, whole=False, doubts=first.doubts | {MERGED})
    return {t.key: t for t in out.values()}


def coarser(v: Val) -> Val:
    """`v` with its properties kept one level deep and its traces merged: nothing in it is lost."""
    if v.coarse:
        return v
    def leaf(f):
        traces, unk = flatten(f)
        return f.with_(traces=_merged(traces), unk=unk or MERGED, fields=None, closed=False, lit=NOT_LITERAL)

    fields = {k: leaf(f) for k, f in v.fields.items()} if v.fields is not None else None
    out = v.with_(traces=_merged(v.traces), fields=fields, lit=NOT_LITERAL)
    if weight(out) > MAX_WEIGHT:
        out = leaf(v)
    out.coarse = True
    return out


def join(a: Val, b: Val, depth: int = 0) -> Val:
    if a is b:
        return a
    if _empty(a):
        return b
    if _empty(b):
        return a
    if depth == 0 and a.coarse and not b.coarse:
        b = coarser(b)
    if _covers(a, b):
        return a
    traces = dict(a.traces)
    Work.done += 1 + len(traces) + len(b.traces)
    for t in b.traces.values():
        add(traces, t)
    fields = None
    if a.fields is not None or b.fields is not None:
        fields = {}
        if depth < MAX_DEPTH:
            names = list(a.fields or ()) + [k for k in (b.fields or ()) if k not in (a.fields or ())]
            for name in names[:MAX_FIELDS]:
                if a.fields and b.fields and name in a.fields and name in b.fields:
                    # as stored: what "*" may add is joined under its own name, and equal parts stay one object
                    fields[name] = join(a.fields[name], b.fields[name], depth + 1)
                else:
                    fields[name] = join(member(a, name), member(b, name), depth + 1)
        else:
            for side in (a, b):
                for f in (side.fields or {}).values():
                    for t in flatten(f)[0].values():
                        add(traces, t)
    out = Val(traces, a.unk or b.unk, fields, a.closed and b.closed, a.obj or b.obj, a.funcs | b.funcs,
              a.syms | b.syms, a.cls | b.cls, a.lit if a.lit is not NOT_LITERAL and a.lit == b.lit else NOT_LITERAL)
    if depth == 0 and (a.coarse or b.coarse or weight(out) > MAX_WEIGHT):
        return coarser(out)
    return out


def _covers(a: Val, b: Val) -> bool:
    """Does joining `b` into `a` add nothing? So it is for most joins of the fixed point. Another way to the
    same trace adds nothing either, unless it is proven and the known one is not."""
    if a is b:
        return True
    if (b.coarse and not a.coarse or b.unk and not a.unk or a.closed and not b.closed or b.obj and not a.obj
            or a.lit is not NOT_LITERAL and a.lit != b.lit or (a.fields is None) != (b.fields is None)
            or not (b.funcs <= a.funcs and b.syms <= a.syms and b.cls <= a.cls)):
        return False
    Work.done += 1 + len(b.traces)
    for key, t in b.traces.items():
        old = a.traces.get(key)
        if old is None or old is not t and (old.whole and not t.whole or old.doubts and not t.doubts):
            return False
    if a.fields is None:
        return True
    return a.fields.keys() == b.fields.keys() and all(_covers(f, b.fields[k]) for k, f in a.fields.items())


def _empty(v: Val) -> bool:
    return v is CONST


def join_all(values) -> Val:
    out = CONST
    for v in values:
        out = join(out, v)
    return out


def member(v: Val, name: str) -> Val:
    """`v.name`."""
    if v.fields is not None and name in v.fields:
        got = v.fields[name]
        return join(got, v.fields["*"]) if "*" in v.fields and name != "*" else got
    # a length is a number, whatever was stored in the list
    extra = v.fields.get("*") if v.fields is not None and name != "length" else None
    if v.obj is not None:
        got = v.obj.member(name)
    else:
        traces = {}
        for t in v.traces.values():
            if name == "length":
                continue
            if t.src[0] == "p" and len(t.path) < MAX_PATH:
                t = t._replace(path=t.path + (name,))
            elif t.src[0] == "s" and not t.doubts and name != "*" and t.src[1].count(".") < MAX_PATH:
                text = f"{t.src[1]}.{name}"
                t = t._replace(src=("s", text), source=t.source[:2] + (text,))
            add(traces, t._replace(shape=TEXT if t.shape in (STRMAP, TEXT) else ANY, whole=t.whole and name != "*"))
        syms = frozenset((spec, path + (name,)) for spec, path in v.syms if len(path) < MAX_PATH)
        got = Val(traces, None if name == "length" else v.unk, syms=syms)
    return join(got, extra) if extra is not None else got


SPREAD = 8  # how many arguments of a rest parameter that is spread again are handed on by position
UNPLACED = "which argument the spread hands on is not followed"


def any_one(v: Val) -> Val:
    """One element of the list `v`, taken at a position that is not followed. From a list with several
    positions it is in doubt; of a parameter the caller is asked the same (`?` in the path)."""
    if v.obj is not None:
        return elements(v)
    if v.fields is None:
        return Val(_one_of(v.traces, "?"), v.unk, funcs=v.funcs, syms=v.syms, cls=v.cls)
    got = join_all(v.fields.values())
    if sum(k == "*" or k.isdigit() for k in v.fields) > 1:
        got = doubt(got, UNPLACED)
    if not v.closed:
        got = join(got, Val(_one_of(v.traces, "?"), v.unk))
    return got


def after_spread(v: Val) -> Val:
    """What the list `v` holds after the positions that a spread hands on one by one; of a parameter the
    caller is asked the same (`+` in the path)."""
    if v.fields is None:
        return Val(_one_of(v.traces, "+"), v.unk)
    got = join_all(f for k, f in v.fields.items() if k == "*" or k.isdigit() and int(k) >= SPREAD)
    if not v.closed:
        got = join(got, Val(_one_of(v.traces, "+"), v.unk))
    return got


def elements(v: Val) -> Val:
    """Any element or property of `v`."""
    if v.fields is not None:
        got = join_all(v.fields.values())
        if not v.closed:
            got = join(got, Val(_one_of(v.traces), v.unk))
        return got
    if v.obj is not None:
        traces, unk = flatten(v)
        return Val(traces, unk)
    return Val(_one_of(v.traces), v.unk, funcs=v.funcs, syms=v.syms, cls=v.cls)


def _one_of(traces: dict, mark: str = "*") -> dict:
    """The traces of one element: of a parameter, the caller knows which elements there are."""
    out: dict = {}
    for t in traces.values():
        if t.src[0] == "p" and len(t.path) < MAX_PATH and t.shape not in (TEXT, STRMAP):
            # in an element of an element, positions are those of the values, not of a list that was handed on
            t = t._replace(path=t.path + ("*" if mark == "?" and "*" in t.path else mark,))
        elif t.whole:
            t = t._replace(whole=False)
        add(out, t)
    return out


def _used(traces: dict) -> dict:
    """The traces of something made of the values; see `Trace.whole`."""
    if not any(t.whole for t in traces.values()):
        return traces
    return {k: t._replace(whole=False) if t.whole else t for k, t in traces.items()}


def flatten(v: Val) -> tuple[dict, str | None]:
    """(traces, why unknown) of everything in `v`, its properties included."""
    traces, unk = everything_in(v)
    return _used(traces), unk


def everything_in(v: Val, depth: int = 0) -> tuple[dict, str | None]:
    """As `flatten`, for a value that is only handed on."""
    if v.obj is not None:
        v = join(v.obj.whole(), v.with_(obj=None))
    if v.fields is None:
        return v.traces, v.unk
    traces, unk = dict(v.traces), v.unk
    if depth < MAX_DEPTH:
        for f in v.fields.values():
            more, why = everything_in(f, depth + 1)
            unk = unk or why
            for t in more.values():
                add(traces, t)
    return traces, unk


def flat(v: Val) -> Val:
    traces, unk = flatten(v)
    return Val(traces, unk)


def set_path(base: Val, path: tuple, value: Val, depth: int = 0) -> Val:
    """`base` with `value` stored at `path`; a None in the path is a name that is not known."""
    if not path:
        return value
    name = path[0] if path[0] is not None else "*"
    fields = dict(base.fields or {})
    if name not in fields and len(fields) >= MAX_FIELDS:
        name = "*"
    if depth >= MAX_DEPTH:
        return join(base, flat(value))
    old = member(base, name) if name != "*" else fields.get("*", CONST)
    new = set_path(old, path[1:], value, depth + 1)
    fields[name] = join(old, new) if name == "*" else new
    return base.with_(fields=fields, lit=NOT_LITERAL)


def map_traces(v: Val, fn, depth: int = 0) -> Val:
    """`v` with `fn` applied to every trace in it; a trace `fn` returns None for is dropped."""
    if v.obj is not None:
        v = v.with_(obj=v.obj.mapped(fn))
    if not v.traces and v.fields is None:
        return v
    traces = {}
    for t in v.traces.values():
        t = fn(t)
        if t is not None:
            add(traces, t)
    fields = None
    if v.fields is not None and depth < MAX_DEPTH:
        fields = {k: map_traces(f, fn, depth + 1) for k, f in v.fields.items()}
    return v.with_(traces=traces, fields=fields)


def doubt(v: Val, why: str) -> Val:
    return map_traces(v, lambda t: t if why in t.doubts else t._replace(doubts=t.doubts | {why}))


def clean(v: Val, kinds) -> Val:
    return map_traces(v, lambda t: t._replace(clean=t.clean | frozenset(kinds)))


def reshape(v: Val, shape: str, only: str | None = None) -> Val:
    """`v` parsed or built into something of `shape`; `only` limits which traces change."""
    return map_traces(v, lambda t: t._replace(shape=shape, whole=False) if only is None or t.shape == only else t)


def as_text(v: Val) -> Val:
    """`v` converted to a string."""
    traces, unk = flatten(v)
    out = {}
    for t in traces.values():
        add(out, t._replace(shape=TEXT))
    return Val(out, unk)


def step(v: Val, file: str, line: int, text: str) -> Val:
    def one(t):
        if len(t.steps) >= MAX_STEPS or (t.steps and t.steps[-1] == (file, line, text)):
            return t
        return t._replace(steps=t.steps + ((file, line, text),))
    return map_traces(v, one)


def at_line(v: Val, file: str, line: int) -> Val:
    """`v`, just read from a request object on `line`."""
    def one(t):
        if t.src[0] != "s" or t.source[:2] == (file, line):
            return t
        source = (file, line, t.source[2])
        return t._replace(source=source, steps=((file, line, f"request data read from `{source[2]}`"),))
    return map_traces(v, one)


def signature(v: Val, depth: int = 0):
    """What must stop changing for the fixed point."""
    fields = None
    if v.fields is not None and depth < MAX_DEPTH:
        fields = tuple(sorted((k, signature(f, depth + 1)) for k, f in v.fields.items()))
    return (frozenset((t.key, bool(t.doubts), t.whole) for t in v.traces.values()), v.unk is None, fields,
            v.funcs, v.syms, v.cls, v.obj is not None)


def substitute(v: Val, fid: str, args: list, depth: int = 0, pick=lambda a, whole: a) -> Val:
    """`v` of function `fid` seen by a caller that passes `args`; `pick` is what counts of each argument,
    given whether the function hands the argument on as it is."""
    own = [t for t in v.traces.values() if t.src[0] == "p" and t.src[1] == fid]
    fields = v.fields
    if fields is not None and depth < MAX_DEPTH:
        fields = {k: substitute(f, fid, args, depth + 1, pick) for k, f in fields.items()}
    if not own:
        return v if fields is v.fields else v.with_(fields=fields)

    def arg(t):
        a = args[t.src[2]] if t.src[2] < len(args) else CONST
        for name in t.path:
            a = (elements(a) if name == "*" else any_one(a) if name == "?"
                 else after_spread(a) if name == "+" else member(a, name))
        return pick(a, t.whole and t.shape == ANY)

    if len(v.traces) == 1 and v.fields is None and v.unk is None:
        t = own[0]
        if not t.path and not t.clean and not t.doubts and t.shape == ANY:
            a = arg(t)
            if not t.whole:  # the function made something of it, whatever the caller then does
                a = map_traces(a, lambda m: m._replace(whole=False) if m.whole else m)
            for s in t.steps:
                a = step(a, *s)
            return a
    traces = {k: t for k, t in v.traces.items() if not (t.src[0] == "p" and t.src[1] == fid)}
    out = v.with_(traces=traces, fields=fields)
    for t in own:
        more, unk = everything_in(arg(t))
        got = {}
        for m in more.values():
            add(got, m._replace(clean=m.clean | t.clean, doubts=m.doubts | t.doubts,
                                shape=t.shape if t.shape != ANY else m.shape,
                                steps=(m.steps + t.steps)[:MAX_STEPS], whole=m.whole and t.whole))
        for m in got.values():
            add(out.traces, m)
        out.unk = out.unk or unk
    return out
