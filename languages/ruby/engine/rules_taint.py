"""Taint hits become findings: one per (rule, file, line).

Certain (no `confidence`) is an allow-list: a raw request value, at a dangerous call that is fully understood, on a
route that is reached, with every step read and nothing that could have stopped or changed the value on the way.
Everything else is REVIEW. A finding's text holds names and positions only, never a literal from the code."""
from __future__ import annotations

import re

from core.models import Finding, Route
from languages.ruby.engine.findings import rb_finding
from languages.ruby.engine.stores import THROUGH
from languages.ruby.engine.view_xss import unproven_output

RULE_FOR_KIND: dict[str, tuple[str, str, str]] = {
    "sql": ("RB-INJ-001", "high", "Request data in SQL text"),
    "cmd": ("RB-INJ-002", "high", "Request data in a system command"),
    "code": ("RB-INJ-003", "high", "Request data chooses or becomes code"),
    "template": ("RB-INJ-004", "high", "Request data is rendered as a template"),
    "ldap": ("RB-INJ-005", "high", "Request data in an LDAP filter"),
    "html": ("RB-XSS-001", "high", "Request data is output as unescaped HTML"),
    "unquoted": ("RB-XSS-001", "high", "Request data is written into markup outside quotes"),
    "url": ("RB-XSS-002", "medium", "Request data becomes a link target"),
    "script": ("RB-XSS-004", "medium", "Request data in script output"),
    "path": ("RB-PATH-001", "high", "Request data in a file path"),
    "redirect": ("RB-REDIR-001", "medium", "Request data chooses a redirect target"),
    "ssrf": ("RB-SSRF-001", "high", "Request data chooses the address of an outbound request"),
    "deser": ("RB-DESER-001", "high", "Request data is deserialized into objects"),
    "log": ("RB-LOG-003", "low", "Request data is written to the log"),
}
_CONSUME = ("RB-CONSUME-001", "medium", "Data from another service is used unchecked")
_CONSUME_KINDS = frozenset("sql cmd code deser redirect html".split())

# origins the client writes freely: parameters, body, headers, unsigned cookies
_RAW = re.compile(r"(params|captures)(\[|$)|declared\(params\)|request\[\]"
                  r"|request\.(body|raw_post|query_string|query_parameters|request_parameters|GET|POST|params|"
                  r"user_agent|cookies|cookie_jar)\b|(request\.)?(headers|env)\[|cookies(\.permanent)?(\[|$)")
# header and env names a proxy or the server's own checks shape
_SHAPED = re.compile(r"(headers|env)\[.*(host|forwarded|referr?er|remote|server)", re.I)

_NAMED_ROUTES = 3


def _route_name(route: Route) -> str:
    return f"{'/'.join(route.methods)} {route.path}"


def _run_doubt(r) -> str:
    """Why nothing this route does is certain, or ""."""
    run = r.run
    if r.unread:
        return r.unread
    if run.notes:
        return "part of what runs for this route was not read"
    if run.doubt:
        return run.doubt
    return "" if run.complete else "part of what runs for this route was not read"


def _doubt(hit, run) -> str:
    """Why this hit is not certain; "" when it is."""
    detail = hit.origin.detail
    if THROUGH in detail:
        return "the value went through the session, `Current` or an interactor's context"
    if hit.review:
        return hit.why or "not proven"
    if hit.origin.kind != "source":
        return "the data was stored or came from another service"
    if not _RAW.match(detail) or _SHAPED.search(detail):
        return "the client does not choose this value freely"
    if hit.kind == "log":
        return "whether the log format escapes line breaks is not known"
    if hit.kind == "path" and any("original_filename" in t for _, _, t in hit.flow.path):
        return "Rack strips the folders from an upload's name"
    if run is None:
        return "" if hit.rooted else "no route reaches this code"
    if hit.kind == "html" and run.run.framework == "grape":
        return "the response of a Grape API is not rendered as HTML by default"
    if any(detail == v or detail.startswith(v + "[") for v in run.run.validated):
        return "Grape validates this parameter and what it allows was not read"
    if detail in run.run.doubted or run.run.changed and detail.startswith("params["):
        return "the code may change `params` before this"
    return _run_doubt(run)


def _rule(hit) -> tuple[str, str, str] | None:
    if hit.origin.kind == "external":
        return _CONSUME if hit.kind in _CONSUME_KINDS else None
    return RULE_FOR_KIND.get(hit.kind)


class _Sink:
    def __init__(self, rule: tuple, file: str, line: int):
        self.rule, self.file, self.line = rule, file, line
        self.hits: dict = {}            # (hit, doubt) without repeats, in order of arrival
        self.routes: dict = {}          # id(route) -> (route, certain for it)

    def add(self, hit, doubt: str, route: Route | None) -> None:
        self.hits[(hit, doubt)] = None
        if route is not None:
            _, certain = self.routes.get(id(route), (route, False))
            self.routes[id(route)] = (route, certain or not doubt)

    def finding(self, running: list) -> Finding:
        check_id, severity, title = self.rule
        certain = [h for h, d in self.hits if not d]
        shown = min(certain or [h for h, _ in self.hits],
                    key=lambda h: (len(h.flow.path), h.flow.path, h.origin))
        why = "" if certain else min(d for h, d in self.hits if h is shown or h == shown)
        sources = sorted({h.origin.detail for h in (certain or [h for h, _ in self.hits])})
        steps = [f"{shown.origin.file}:{shown.origin.line} {shown.origin.detail}",
                 *(f"{f}:{ln} {t}" for f, ln, t in shown.flow.path),
                 f"{self.file}:{self.line} {shown.label}"]
        taken = shown.origin.detail
        if shown.origin.kind == "stored":
            taken = f"stored data from a record ({taken}), not the request"
        text = [f"{shown.label} takes {taken}.", "Flow: " + " -> ".join(steps) + "."]
        if len(sources) > 1:
            more = f" and {len(sources) - 3} more" if len(sources) > 3 else ""
            text.append(f"Sources: {', '.join(sources[:3])}{more}.")
        if why:
            text.append(f"Review: {why}.")

        def order(entry) -> tuple:
            route, sure = entry
            return (not sure, route.meta.get("api_surface") is not True,
                    route.meta.get("auth", {}).get("state") not in ("unprotected", "anonymous"),
                    route.path, route.methods, route.file, route.line)

        every = sorted(self.routes.values(), key=order)
        usable = [r for r, _ in every if r.meta.get("framework") in running]
        if every:
            names = list(dict.fromkeys(_route_name(r) for r, _ in every))
            more = f" and {len(names) - _NAMED_ROUTES} more" if len(names) > _NAMED_ROUTES else ""
            text.append(f"Reached from {', '.join(names[:_NAMED_ROUTES])}{more}.")
        return rb_finding(check_id, severity, title, " ".join(text), self.file, self.line,
                          route=usable[0] if usable else None, confidence=None if certain else "REVIEW")


def taint_findings(project, results: list, unreached: list, running: list) -> list[Finding]:
    sinks: dict = {}

    def add(hit, run) -> None:
        rule = _rule(hit)
        if rule is None:
            return
        at = (rule[0], hit.file, hit.line)
        if at not in sinks:
            sinks[at] = _Sink(rule, hit.file, hit.line)
        sinks[at].add(hit, _doubt(hit, run), run.run.route if run is not None else None)

    for r in results:
        for hit in r.hits:
            add(hit, r)
    for hit in unreached:
        add(hit, None)
    out = [sinks[k].finding(running) for k in sorted(sinks, key=lambda k: (k[1], k[2], k[0]))]
    taken = {(file, line) for rule, file, line in sinks if rule.startswith("RB-XSS")}
    return out + unproven_output(project, taken)
