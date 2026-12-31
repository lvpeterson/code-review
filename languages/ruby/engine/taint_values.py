"""Taint values: where a value came from, what it is already safe for, and how it got here. No Ruby knowledge.

A `Value` is never mutated after it is built. `flows` holds one `Flow` per origin, so a safe origin joined with an
unsafe one leaves the unsafe one reported. A value is never cleaner than any of the values it was built from.

Conventions between the evaluator and `sinks.py` (which sees only values):
  * an array literal has tag "array" and its elements in `fields["0"]`, `fields["1"]`, ...; `flows` holds them all;
  * a hash has tag "hash"; a hash literal keeps the taint of its non-literal keys in `fields[KEYS]`;
  * `literal` is the leading literal text of a string, or `SERVER_PREFIX` when the string starts with a part that is
    not literal and carries no taint (a configured base URL, a constant).
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace

MAX_HOPS = 12
KEYS = "<keys>"
PUT = "<put>"           # the field of a project object holding what was put into it in place
RECORD = "@%record"     # inside a model method: what the record was given, for a column it reads
SERVER_PREFIX = "\x00"


@dataclass(frozen=True, order=True)
class Origin:
    kind: str       # "source" | "param" | "ivar" | "external" | "stored"
    detail: str
    file: str
    line: int


@dataclass(frozen=True)
class Flow:
    cleansed: frozenset[str] = frozenset()     # sink kinds this flow is safe for; "*" = all
    weak: bool = False
    path: tuple[tuple[str, int, str], ...] = ()


@dataclass(frozen=True)
class Value:
    flows: dict[Origin, Flow]
    tag: str = ""       # "" | record | relation | http_client | http_response | pathname | html_safe | params |
    #                     upload | array | hash
    cls: str | None = None
    fields: dict[str, "Value"] = field(default_factory=dict)
    literal: str | None = None
    rows: str | None = None     # a collection of records: their model, "" when not known


def rows_of(v: Value) -> str | None:
    if v.rows is not None:
        return v.rows
    return (v.cls or "") if v.tag == "relation" else None


def from_request(v: Value) -> bool:
    """Carries something other than stored data that a sink could still report."""
    return any(o.kind != "stored" and "*" not in f.cleansed for o, f in v.flows.items())


def _joined_rows(values: tuple) -> str | None:
    """Records only when everything that carries something is: a redirect to an element of them is then quiet."""
    # a summary's placeholder for an instance variable or parameter says nothing yet
    held = [v for v in values if rows_of(v) is not None or any(o.kind not in ("ivar", "param") for o in v.flows)]
    if not any(v.rows is not None for v in held) or any(rows_of(v) is None and v.tag != "record" for v in held):
        return None
    found = {rows_of(v) if rows_of(v) is not None else v.cls or "" for v in held}
    return found.pop() if len(found) == 1 else ""


CLEAN = Value({})


def _union(a: frozenset, b: frozenset) -> frozenset:
    return frozenset("*") if "*" in a or "*" in b else a | b


def _intersect(a: frozenset, b: frozenset) -> frozenset:
    if "*" in a:
        return b
    return a if "*" in b else a & b


def _within(a: frozenset, b: frozenset) -> bool:
    return "*" in b or ("*" not in a and a <= b)


def _join_flow(a: Flow, b: Flow) -> Flow:
    cleansed = _intersect(a.cleansed, b.cleansed)
    # firm only when a firm flow is safe for nothing more than the result is: a firm path that is already safe for
    # some kind must not make a doubtful path to that kind certain
    weak = not any(not f.weak and _within(f.cleansed, cleansed) for f in (a, b))
    pool = [f for f in (a, b) if weak or (not f.weak and _within(f.cleansed, cleansed))]
    return Flow(cleansed, weak, min((f.path for f in pool), key=lambda p: (len(p), p)))


def _merge_flows(into: dict[Origin, Flow], origin: Origin, flow: Flow) -> None:
    old = into.get(origin)
    into[origin] = flow if old is None else _join_flow(old, flow)


def join(*values: Value) -> Value:
    if not values:
        return CLEAN
    if len(values) == 1:
        return values[0]
    flows: dict[Origin, Flow] = {}
    by_key: dict[str, list[Value]] = {}
    for v in values:
        for o, f in v.flows.items():
            _merge_flows(flows, o, f)
        for k, x in v.fields.items():
            by_key.setdefault(k, []).append(x)
    first = values[0]

    def agreed(name: str, default):
        a = getattr(first, name)
        return a if all(getattr(v, name) == a for v in values) else default

    return Value(flows, agreed("tag", ""), agreed("cls", None), {k: join(*xs) for k, xs in by_key.items()},
                 agreed("literal", None), _joined_rows(values))


def _map_flows(v: Value, fn) -> Value:
    """`v` with `fn` applied to every flow, its fields' included."""
    return replace(v, flows={o: fn(f) for o, f in v.flows.items()},
                   fields={k: _map_flows(x, fn) for k, x in v.fields.items()})


def cleanse(v: Value, *kinds: str) -> Value:
    return _map_flows(v, lambda f: replace(f, cleansed=_union(f.cleansed, frozenset(kinds))))


def weaken(v: Value) -> Value:
    return _map_flows(v, lambda f: replace(f, weak=True))


def _cap(path: tuple) -> tuple:
    half = MAX_HOPS // 2
    return path if len(path) <= MAX_HOPS else path[:half] + path[-half:]


def add_hop(v: Value, file: str, line: int, text: str) -> Value:
    hop = (file, line, text)
    return _map_flows(v, lambda f: f if f.path[-1:] == (hop,) else replace(f, path=_cap(f.path + (hop,))))


def substitute(v: Value, mapping: dict[Origin, Value]) -> Value:
    """`v` (written over the callee's placeholder origins) with each mapped origin replaced by the caller's value.
    An origin that is not mapped stays."""
    flows: dict[Origin, Flow] = {}
    extra: list[dict[str, Value]] = []
    for origin, f in v.flows.items():
        m = mapping.get(origin)
        if m is None:
            _merge_flows(flows, origin, f)
            continue
        for o2, f2 in m.flows.items():
            _merge_flows(flows, o2, Flow(_union(f.cleansed, f2.cleansed), f.weak or f2.weak, _cap(f2.path + f.path)))
        if m.fields:
            extra.append({k: _map_flows(x, lambda g, f=f: Flow(_union(f.cleansed, g.cleansed), f.weak or g.weak,
                                                              _cap(g.path + f.path)))
                          for k, x in m.fields.items()})
    by_key: dict[str, list[Value]] = {k: [substitute(x, mapping)] for k, x in v.fields.items()}
    for fields in extra:
        for k, x in fields.items():
            by_key.setdefault(k, []).append(x)
    return Value(flows, v.tag, v.cls, {k: join(*xs) for k, xs in by_key.items()}, v.literal, v.rows)


def state_key(v: Value) -> tuple:
    """Everything except the paths; two values with one key behave the same."""
    return (tuple(sorted((o, tuple(sorted(f.cleansed)), f.weak) for o, f in v.flows.items())), v.tag, v.cls,
            v.literal, tuple(sorted((k, state_key(x)) for k, x in v.fields.items())), v.rows)
