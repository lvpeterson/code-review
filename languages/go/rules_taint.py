"""GO taint rules over the selected flows of the Go fact model.

GO-INJ-001..005   sql, command, nosql, ldap, template
GO-XSS-001..003   html (and context), text template, raw write
GO-PATH-001       path traversal
GO-REDIR-001      open redirect
GO-SSRF-001       server-side request forgery
GO-LOG-001        log injection
GO-DESER-001      unsafe deserialization
GO-CONSUME-001    a value read from an outbound call reaches a sql, command, path, redirect or
                  template sink
GO-RES-004        a request number reaches a query limit or an allocation size that is not proven small
                  (class alloc: gorm Limit, mongo SetLimit, a SQL LIMIT placeholder, make)

`object_id` and `model_write` flows belong to the object rules. A flow of an unknown class (from a
newer helper) is never dropped silently: the owner adds a note.
"""

from __future__ import annotations

from core.models import Finding, Route
from languages.go import flows as fl
from languages.go.auth import AuthVerdict, resolve
from languages.go.facts import RouteFact
from languages.go.model import GoModel
from languages.go.routes import to_route
from languages.go.tables import load_tables

# class -> (rule id, severity, title, what happens)
_RULES = {
    "sql": ("GO-INJ-001", "high", "SQL injection", "reaches a SQL query"),
    "command": ("GO-INJ-002", "high", "Command injection", "reaches a command execution"),
    "nosql": ("GO-INJ-003", "high", "NoSQL injection", "reaches a NoSQL query"),
    "ldap": ("GO-INJ-004", "high", "LDAP injection", "reaches an LDAP query"),
    "template": ("GO-INJ-005", "high", "Template injection", "is parsed as a template"),
    "xss_html": ("GO-XSS-001", "high", "Cross-site scripting in HTML output",
                 "reaches HTML output unescaped"),
    "xss_context": ("GO-XSS-001", "high", "Cross-site scripting in HTML output",
                    "reaches HTML output unescaped"),
    "xss_text_template": ("GO-XSS-002", "high", "Cross-site scripting through a text template",
                          "reaches HTML output through a text template"),
    "xss_write": ("GO-XSS-003", "medium", "Cross-site scripting in a raw response write",
                  "is written to the response body"),
    "path": ("GO-PATH-001", "high", "Path traversal", "reaches a file path"),
    "redirect": ("GO-REDIR-001", "medium", "Open redirect", "reaches a redirect target"),
    "ssrf": ("GO-SSRF-001", "high", "Server-side request forgery", "reaches an outbound request URL"),
    "log": ("GO-LOG-001", "low", "Log injection", "is written to a log"),
    "deser": ("GO-DESER-001", "medium", "Unsafe deserialization", "is deserialized"),
    "alloc": ("GO-RES-004", "medium", "Unbounded allocation or query limit",
              "is used as an allocation size or a query limit with no upper bound"),
}
_CONSUME = ("GO-CONSUME-001", "medium", "Unsafe consumption of an outbound response")
_CONSUME_CLASSES = {"sql": "a SQL query", "command": "a command execution", "path": "a file path",
                    "redirect": "a redirect target", "template": "a template"}
# classes the object rules report (Task 12): no finding here, and not unknown
_OBJECT_CLASSES = {"object_id", "model_write"}


def _finding(model: GoModel, sel: fl.Selected, route: Route | None) -> Finding | None:
    f = sel.flow
    if f.source.kind == "outbound":
        if f.cls not in _CONSUME_CLASSES:
            return None
        rid, sev, title = _CONSUME
        what = f"A value read from an outbound call (database, HTTP client or similar) reaches {_CONSUME_CLASSES[f.cls]}."
    elif f.cls in _RULES:
        rid, sev, title, how = _RULES[f.cls]
        if f.cls == "alloc" and (f.detail or "").startswith(("alloc_bound_seen", "alloc_bound_large",
                                                              "alloc_negative_limit")):
            sev = "low"                  # a limit check was seen: only the proof is missing
            how = "is used as an allocation size or a query limit; a limit check was seen but not proven"
            if f.detail == "alloc_negative_limit":
                how = "is used as a query limit; only its lower bound is missing"
        what = f"A request value {how}."
        if f.source.kind == "unproven":
            what = f"A value {how}; where it came from could not be determined."
    else:
        return None
    parts = [what, fl.path_text(f)]
    if sel.merged:
        parts.append(f"+{sel.merged} more source(s) reach this sink.")
    if f.cls == "command" and sel.shell:
        parts.append("The value reaches a shell.")
    review = fl.review_text(model, f)
    if review:
        parts.append(review)
    return Finding(
        check_id=rid, severity=sev, title=title, description=" ".join(parts),
        file=f.sink.file, line=f.sink.line, route=route,
        confidence="REVIEW" if fl.is_review(model, f) else None)


def _known(cls: str) -> bool:
    return cls in _RULES or cls in _OBJECT_CLASSES


def check(model: GoModel, routes: list[tuple[RouteFact, Route, AuthVerdict]], framework: str,
          orphans: list[str], owner: bool) -> list[Finding]:
    """Findings of the selected flows that belong to this analyzer: a flow of a route of this
    framework or of one of its orphans, and (owner only) every flow without a route or whose route
    framework no analyzer runs."""
    mine = {framework, *orphans}
    ran = set(model.cache.get("enumerated") or [framework])
    by_route = {id(rf): route for rf, route, _ in routes}
    tables = None
    out: list[Finding] = []
    for sel in fl.selection(model):
        rf = fl.flow_route(sel.flow, model.facts)
        if rf is None:
            if not owner:
                continue
        elif rf.framework not in mine and not (owner and rf.framework not in ran):
            continue
        route = None
        if rf is not None:
            route = by_route.get(id(rf))
            if route is None:
                tables = tables or load_tables()
                route = to_route(rf, model.facts, resolve(rf, model.facts, tables),
                                 degraded=bool(model.degraded))
        finding = _finding(model, sel, route)
        if finding is not None:
            out.append(finding)
    return out


def notes(model: GoModel) -> list[str]:
    """One note per flow class this module does not know (the owner adds them to the result)."""
    unknown = sorted({f.cls for f in model.facts.flows if not _known(f.cls)})
    return [f"Go taint: unknown flow class {c} was not reported; update the scanner" for c in unknown]
