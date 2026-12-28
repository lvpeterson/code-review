"""Injection findings from the taint solver: SQL, command, path traversal and SSRF, one per sink
line and rule. A finding is certain only when the whole flow was followed; otherwise it is REVIEW."""
from __future__ import annotations

from checks.javaengine import taint_solver, taint_sources
from checks.javaengine.findings import java_finding

_TITLES = {
    "JAVA-INJ-001": "SQL injection",
    "JAVA-INJ-003": "Command injection",
    "JAVA-PATH-001": "Path traversal",
    "JAVA-SSRF-001": "Server-side request forgery",
}
_CERTAIN_KINDS = frozenset({"request", "archive"})
_UNRESOLVED = (" (unresolved)", " (reflection)")


def _certain(hit, cut: dict) -> bool:
    value = hit.taint
    return (bool(value.origins) and all(o.kind in _CERTAIN_KINDS for o in value.origins)
            and not value.via_unknown and not value.truncated and hit.method_key not in cut)


def _method(key: str) -> str:
    """"com.example.Type#name:line" -> "Type.name"."""
    owner, _, name = key.partition("#")
    return f"{owner.rsplit('.', 1)[-1]}.{name.partition(':')[0]}"


def _cause(hit, cut: dict) -> str:
    value = hit.taint
    for h in value.hops:
        for mark in _UNRESOLVED:
            if h.text.endswith(mark):
                call = h.text[:-len(mark)].removeprefix("passes through ")
                return f"the flow passes through {call}, which the scan could not resolve"
    for key, reason in cut.items():
        name = _method(key)
        if key == hit.method_key or any(f"passes through {name}(" in h.text for h in value.hops):
            return f"analysis was cut short in {name}: {reason}"
    if value.truncated:
        return "too many inputs reach this point to track them all"
    if cut:
        key, reason = next(iter(cut.items()))
        return f"analysis was cut short in {_method(key)}: {reason}"
    return ("part of the flow could not be followed (an unresolved call, unreadable code or an unknown "
            "receiver type)")


def _what(origin) -> str:
    if origin.kind == "archive":
        return f"an archive entry name ({origin.label.rsplit('.', 2)[-2]}.getName)"
    if "." in origin.label:
        return f"request input ({'.'.join(origin.label.rsplit('.', 2)[-2:])})"
    return f"request parameter {origin.label}"


def _description(hit, cut: dict, certain: bool) -> str:
    value, sink = hit.taint, hit.sink
    origins = sorted(value.origins, key=lambda o: (o.file, o.line, o.label))
    what = list(dict.fromkeys(_what(o) for o in origins))
    source = ", ".join(what[:3]) + (" and others" if len(what) > 3 else "") if what else "request input"
    owner = sink.type.rsplit(".", 1)[-1]
    call = f"new {owner}(...)" if sink.ctor else f"{owner}.{sink.method}(...)"
    path = [f"{h.file}:{h.line} {h.text}" for h in value.hops]
    path.append(f"{hit.file}:{hit.line} reaches {call}")
    text = f"{source[0].upper()}{source[1:]} reaches {call}. Path: " + "; ".join(path) + "."
    if not certain:
        text += f" Review: {_cause(hit, cut)}."
    return text


def check(model, routes: list) -> list:
    seeds = taint_sources.seeds(model, routes)
    handlers = {(o.file, o.line, o.label): s.route
                for s in seeds if s.route is not None for v in s.params.values() for o in v.origins}
    result = taint_solver.solve(model, seeds)
    for note in result.notes:
        if note not in model.notes:
            model.notes.append(note)
    out = []
    for hit in result.hits:          # one per file, line and rule
        certain = _certain(hit, result.cut_methods)
        keys = sorted((o.file, o.line, o.label) for o in hit.taint.origins if o.kind == "request")
        route = next((handlers[k] for k in keys if k in handlers), None)
        out.append(java_finding(
            hit.sink.rule, hit.sink.severity, _TITLES[hit.sink.rule],
            _description(hit, result.cut_methods, certain), hit.file, hit.line,
            route=route, confidence=None if certain else "REVIEW"))
    return out
