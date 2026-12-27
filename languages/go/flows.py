"""Flow attribution to routes and flow selection (one flow per rule, sink and API)."""

from __future__ import annotations

import re
from functools import lru_cache
from typing import NamedTuple

from checks.idor import _is_id_like
from languages.go.facts import Facts, Flow, RouteFact
from languages.go.frontend_common import _default_name
from languages.go.tables import load_tables

# A flow of one of these classes is judged by the same rule as the first one (see the plan's rule tables).
_RULE_GROUP = {"xss_html": "xss_html", "xss_context": "xss_html"}
_IDENTITY_RANK = {"none": 0, "unknown": 1, "compare": 2, "query": 3}
_SOURCE_RANK = {"request": 0, "outbound": 1, "unproven": 2}
_INLINE_LINES = 3


def route_for(point, facts: Facts) -> RouteFact | None:
    """The route a flow point belongs to: the route whose handler is the point's function, else the
    nearest route above an inline handler (a func literal that starts at most 3 lines below it)."""
    if point.function is not None:
        for r in facts.routes:
            if r.handler == point.function:
                return r
    if point.closure_line is None:
        return None
    best = None
    for r in facts.routes:
        if r.handler is not None or r.file != point.file:
            continue
        if 0 <= point.closure_line - r.line <= _INLINE_LINES and (best is None or r.line > best.line):
            best = r
    return best


def _rule_key(f: Flow) -> tuple:
    if f.source.kind == "outbound":
        return ("consume", f.cls)
    key = (_RULE_GROUP.get(f.cls, f.cls),)
    if f.cls == "model_write":
        # a map write or an unknown struct is never hidden by a harmless struct
        key += (f.type,)
    return key


_API = re.compile(r"^(?:\(\*?([\w.]+)\.(\w+)\)|([\w.]+))\.(\w+)$")


@lru_cache(maxsize=1)
def _marked_object_sources() -> frozenset:
    """(package default name, receiver type or None, name) of every catalog source that is marked object_id."""
    rows = load_tables().taint["sources"]
    return frozenset((_default_name(r["pkg"]), r["recv"], r["name"]) for r in rows if r.get("object_id"))


def _object_source_known(f: Flow) -> bool:
    """True when an object-id flow's source says why it is an object id: a name that is id-like (the last part
    of a dotted bound-field name counts), or a catalog source marked ``object_id`` (a path parameter). A whole
    body, URL, BasicAuth or bound struct is neither: whether it holds an id is a guess."""
    name = f.source.name
    if name and _is_id_like(name.rsplit(".", 1)[-1]):
        return True
    m = _API.match(f.source.api or "")
    if m is None:
        return False
    if m.group(1) is not None:
        return (m.group(1).rsplit(".", 1)[-1], m.group(2), m.group(4)) in _marked_object_sources()
    return (m.group(3).rsplit(".", 1)[-1], None, m.group(4)) in _marked_object_sources()


def review_causes(f: Flow) -> list[str]:
    """Why a flow is REVIEW rather than proven, as stable short keys (empty: proven). Flow selection and
    the checks that report flows share this one definition."""
    causes = []
    if f.resolution == "name":
        causes.append("name")
    if f.via_unknown:
        causes.append("via_unknown")
    if f.source.kind == "unproven":
        causes.append("unproven")
    if f.detail == "content_type_unknown":
        causes.append("content_type_unknown")
    if f.cls == "alloc" and f.detail in ("alloc_bound_seen", "alloc_negative_limit"):
        causes.append(f.detail)
    elif f.cls == "alloc" and (f.detail or "").startswith("alloc_bound_large:"):
        causes.append("alloc_bound_large")
    if f.cls == "object_id" and f.source.kind == "request" and not _object_source_known(f):
        causes.append("object_source")
    return causes


def _outcome_rank(f: Flow) -> int:
    """For an object id, by what the report does with it: a finding first (0, or 1 with a REVIEW cause),
    then REVIEW (2), then a flow the identity check lets through (3 with a REVIEW cause, else 4). A safe
    identity never hides a flow that would be reported."""
    if f.cls != "object_id":
        return 0
    review = bool(review_causes(f))
    if f.identity == "none":
        return 1 if review else 0
    if f.identity == "unknown":
        return 2
    return 3 if review else 4


def _quality(f: Flow) -> tuple:
    """Smaller is better. Every REVIEW cause ranks below a proven flow, so a REVIEW flow never
    replaces one that is proven. For an object id the outcome comes before all of it."""
    ident = _IDENTITY_RANK.get(f.identity, 0) if f.cls == "object_id" else 0
    return (
        _outcome_rank(f),
        ident,
        f.via_unknown,
        f.resolution != "type",
        f.detail == "content_type_unknown",
        _SOURCE_RANK.get(f.source.kind, 3),
        f.detail != "shell",          # a command flow that reaches a shell keeps saying so
        len(f.hops),
        f.source.file,
        f.source.line,
        f.source.api,
        f.sink.arg if f.sink.arg is not None else -1,
    )


def _group_key(f: Flow) -> tuple:
    return (_rule_key(f), f.sink.file, f.sink.line, f.sink.api)


def select_groups(flows: list[Flow]) -> list[tuple[Flow, list[Flow]]]:
    """One flow per (rule key, sink file, sink line, sink api), with the others folded into it."""
    groups: dict[tuple, list[Flow]] = {}
    for f in flows:
        groups.setdefault(_group_key(f), []).append(f)
    out = []
    for key in sorted(groups, key=lambda k: (k[1], k[2], k[3], repr(k[0]))):
        members = groups[key]
        best = min(members, key=_quality)
        out.append((best, [m for m in members if m is not best]))
    return out


def select(flows: list[Flow]) -> list[tuple[Flow, int]]:
    """One flow per (rule key, sink file, sink line, sink api), with the number of others merged."""
    return [(f, len(rest)) for f, rest in select_groups(flows)]


# --------------------------------------------------------------------------
# Shared by the taint rules (rules_taint) and the object rules (rules_object)

class Selected(NamedTuple):
    flow: Flow
    merged: int       # other flows folded into this one
    shell: bool       # this flow or a merged one reaches a shell
    folded: tuple = ()  # the flows merged into this one (the object rules name their routes)


def selection(model) -> list[Selected]:
    """`select` over ALL flows of the model, once per model (cached in model.cache). Every rules
    module reads this list, so a flow is chosen the same way whichever analyzer reports it."""
    cached = model.cache.get("flow_selection")
    if cached is not None:
        return cached
    flows = model.facts.flows
    shell_keys = {_group_key(f) for f in flows if f.detail == "shell"}
    out = [Selected(f, len(rest), f.detail == "shell" or _group_key(f) in shell_keys, tuple(rest))
           for f, rest in select_groups(flows)]
    model.cache["flow_selection"] = out
    return out


def flow_route(f: Flow, facts: Facts) -> RouteFact | None:
    """The route of a flow: that of its source, else that of its sink."""
    return route_for(f.source, facts) or route_for(f.sink, facts)


def where(p) -> str:
    return f"{p.api} at {p.file}:{p.line}"


def path_text(f: Flow) -> str:
    """The flow as text: source, every hop as file:line, sink."""
    hops = " -> ".join(f"{h.file}:{h.line} ({h.note})" for h in f.hops)
    return (f"Source: {where(f.source)}. "
            + (f"Path: {hops}. " if hops else "Path: the value reaches the sink directly. ")
            + f"Sink: {where(f.sink)}.")


_CAUSE_TEXT = {
    "name": "a call was matched by name only, not by type",
    "via_unknown": "the value passes through a call that could not be analysed",
    "unproven": "untrusted input was not proven to reach the sink",
    "content_type_unknown": "the response content type could not be determined",
    "alloc_bound_seen": "a limit check was seen for this value but it was not proven to hold at the sink (the check "
                        "may not cover every path, or the value may have changed after it)",
    "alloc_bound_large": "a limit check was seen but its bound is larger than the accepted maximum ({big})",
    "alloc_negative_limit": "only the lower bound is missing: the upper bound holds, but a negative limit means no "
                            "limit in GORM and SQLite",
    "object_source": "the value read from the request has no id-like name and is not a path parameter, so it "
                     "may not be an object id",
}


def review_text(model, f: Flow) -> str:
    """Why a flow is REVIEW, as one sentence ('' when it is proven)."""
    why = ([f"the analysis is degraded ({model.degraded})"] if model.degraded else [])
    why += [_CAUSE_TEXT[c].replace("{big}", (f.detail or "").partition(":")[2])
            for c in review_causes(f) if c in _CAUSE_TEXT]
    return ("REVIEW, verify by hand: " + "; ".join(why) + ".") if why else ""


def is_review(model, f: Flow) -> bool:
    return bool(model.degraded) or bool(review_causes(f))
