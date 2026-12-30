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
_UNRESOLVED = (" (unresolved)", " (reflection)")

# Added to every scan the taint rules run on: what they can get wrong or miss. The README says the same at length.
LIMITS_NOTE = (
    "A certain injection finding may still be blocked by the app's own filter or check: the scanner "
    "recognises only some of those (they give REVIEW), so look for one on the path. "
    "Injection rules (SQL, command, path, SSRF) can miss a flow through: second-order (stored) data; "
    "a Feign client with a URI parameter; sort input in a Sort or Pageable object (ORDER BY, "
    "JAVA-INJ-002, not built); a Lombok @Builder object handed to a thread; exception messages (from "
    "library calls or helpers) are not followed into sinks; a statically imported container "
    "(LIST.add(q)); a bound request getter used as a Supplier (request::getQueryString); a builder alias (c = b; c.host(q)); "
    "list.toArray(arr); a helper called inside code nested over 100 levels deep; Files existence and metadata reads (not sinks); and reflection, which gives "
    "REVIEW only when its result is used.")


def _method(key: str) -> str:
    """"com.example.Type#name:line" -> "Type.name"."""
    owner, _, name = key.partition("#")
    return f"{owner.rsplit('.', 1)[-1]}.{name.partition(':')[0]}"


def _cause(hit, cut: dict) -> str:
    value = hit.taint
    if hit.sink.review:
        return hit.sink.review
    if value.all_filtered:
        helpers = sorted({h for _, h in value.filtered})
        named = ", ".join(f"{h}(...)" for h in helpers[:3]) + (" and others" if len(helpers) > 3 else "")
        return (f"the app's own {named} {'checks or cleans' if len(helpers) == 1 else 'check or clean'} this value "
                "first; the scan does not judge whether that stops an attack, so read it")
    for h in value.hops:
        if h.text.endswith(" (unknown receiver)"):
            call = h.text.removeprefix("source: ").removesuffix(" (unknown receiver)")
            what = "an archive entry name" if any(o.kind == "archive" for o in value.origins) else "request input"
            return f"the receiver type of {call} could not be told, so it may not be {what}"
        for mark in _UNRESOLVED:
            if h.text.endswith(mark):
                call = h.text[:-len(mark)].removeprefix("passes through ")
                return f"the flow passes through {call}, which the scan could not resolve"
    if cut.get(hit.method_key) == "time budget":
        return "analysis stopped at the time budget"
    for key, reason in cut.items():
        name = _method(key)
        if key == hit.method_key or any(f"passes through {name}(" in h.text for h in value.hops):
            return f"analysis was cut short in {name}: {reason}"
    if value.truncated:
        return "too many inputs reach this point to track them all"
    if hit.sink.cls == "ssrf" and value.fixed_host and not value.via_unknown:
        where = ("comes from configuration" if value.configured else "is fixed" if value.host_from is None
                 else "is not taken from the request, as far as the scan can tell")
        return f"the host {where}; the request controls the path or query"
    return ("part of the flow could not be followed (an unresolved call, unreadable code, an aspect that "
            "rewrites the arguments, or an unknown receiver type)")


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
    if sink.where:
        call = f"{owner}.{sink.method}(...)"
    path = [f"{h.file}:{h.line} {h.text}" for h in value.hops]
    path.append(f"{hit.file}:{hit.line} reaches {call}")
    text = f"{source[0].upper()}{source[1:]} reaches {call}. Path: " + "; ".join(path) + "."
    if sink.where:
        text += f" {sink.where}."
    if not certain:
        text += f" Review: {_cause(hit, cut)}."
    elif sink.cls == "ssrf" and value.bare_base:
        text += " Note: if the configured base has no trailing slash, the input can change the host."
    return text


def _title(sink, origins) -> str:
    title = _TITLES[sink.rule]
    if sink.rule == "JAVA-PATH-001" and any(o.kind == "archive" for o in origins):
        return f"{title} (zip slip)"
    owner = sink.type.rsplit(".", 1)[-1]
    call = sink.title or (f"new {owner}" if sink.ctor else f"{owner}.{sink.method}")
    return f"{title} via {call}"


def _routes_of(seeds: list, origins: list, handlers: dict):
    """The route of a request parameter, else of the handler the source call sits in."""
    keys = [(o.file, o.line, o.label) for o in origins]
    found = next((handlers[k] for k in keys if k in handlers), None)
    if found is not None:
        return found
    for file, line, _ in keys:
        around = [(s.method.end_line - s.method.start_line, i) for i, s in enumerate(seeds)
                  if s.route is not None and s.file == file and s.method.start_line <= line <= s.method.end_line]
        if around:
            return seeds[min(around)[1]].route
    return None


def check(model, routes: list) -> list:
    if LIMITS_NOTE not in model.notes:
        model.notes.append(LIMITS_NOTE)
    seeds = taint_sources.seeds(model, routes)
    handlers = {(o.file, o.line, o.label): s.route
                for s in seeds if s.route is not None for v in s.params.values() for o in v.origins}
    result = taint_solver.solve(model, seeds, taint_sources.field_taints(model))
    for note in result.notes:
        if note not in model.notes:
            model.notes.append(note)
    out = []
    for hit in result.hits:          # one per file, line and rule
        certain = taint_solver.certain(hit, result.cut_methods)
        origins = sorted((o for o in hit.taint.origins if o.kind == "request"),
                         key=lambda o: (o.file, o.line, o.label))
        route = _routes_of(seeds, origins, handlers)
        out.append(java_finding(
            hit.sink.rule, hit.sink.severity, _title(hit.sink, hit.taint.origins),
            _description(hit, result.cut_methods, certain), hit.file, hit.line,
            route=route, confidence=None if certain else "REVIEW"))
    return out
