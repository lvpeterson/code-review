"""Flow attribution to routes and flow selection (one flow per rule, sink and API)."""

from __future__ import annotations

from languages.go.facts import Facts, Flow, RouteFact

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


def select(flows: list[Flow]) -> list[tuple[Flow, int]]:
    """One flow per (rule key, sink file, sink line, sink api), with the number of others merged."""
    groups: dict[tuple, list[Flow]] = {}
    for f in flows:
        groups.setdefault((_rule_key(f), f.sink.file, f.sink.line, f.sink.api), []).append(f)
    out = []
    for key in sorted(groups, key=lambda k: (k[1], k[2], k[3], repr(k[0]))):
        members = groups[key]
        out.append((min(members, key=_quality), len(members) - 1))
    return out
