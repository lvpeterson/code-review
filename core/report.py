"""Turns ScanResults into human-readable console output, JSON, or a single
worst-severity verdict for CI exit-code purposes.
"""
from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

from core.models import Finding, Route, ScanResult
from core.secret_masking import hide_in_source
from core.unknown_auth import count_text, from_tests, summary_lines

_SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


_ROUTE_MARKS = (("methods_unknown", "methods incomplete"), ("path_unknown", "address may lack a prefix"),
                ("test_code", "from test code"))


def _owasp_labels(finding: Finding) -> list[str]:
    """"A01:2025", "A01:2021", "API5:2023" for whichever tags are present,
    in that fixed order (the code:year prefix of each owasp value)."""
    return [finding.owasp[k].split(" ", 1)[0] for k in ("2025", "2021", "api2023") if k in finding.owasp]


def print_console(results: list[ScanResult]) -> None:
    if not results:
        print("No supported language/framework detected in target.")
        return

    for result in results:
        header = f"=== {result.language} / {result.framework} ==="
        print(f"\n{header}")
        if result.degraded:
            print(f"DEGRADED: {result.degraded}")
        print(f"routes found: {len(result.routes)}{count_text(result.routes)}")
        if result.analysis_gaps:
            print(f"ANALYSIS GAPS: {len(result.analysis_gaps)}")
            for gfile, gline, greason in result.analysis_gaps[:10]:
                print(f"  gap: {gfile}:{gline} -- {greason}")
            if len(result.analysis_gaps) > 10:
                print(f"  ... {len(result.analysis_gaps) - 10} more (all gaps are in the JSON and HTML reports)")
        for title, tests in (("auth states", False), ("auth states of test code", True)):
            auth_states = [(r.meta.get("auth") or {}).get("state") for r in result.routes
                           if isinstance(r.meta, dict) and not r.meta.get("auth_state") and from_tests(r) == tests]
            if not any(auth_states):
                continue
            counts = {s: auth_states.count(s) for s in ("protected", "anonymous", "unprotected", "unknown")}
            print(f"{title}: " + ", ".join(f"{s} {n}" for s, n in counts.items() if n))
        for line in summary_lines(result.routes):
            print(line)

        for route in sorted(result.routes, key=from_tests):
            methods = ",".join(route.methods) or "?"
            auth = ",".join(route.auth_decorators) if route.auth_decorators else "-"
            # An analyzer that could not resolve auth (ASP.NET Core) says so: "?" is not "unprotected".
            if not route.auth_decorators and (route.meta.get("auth") or {}).get("state") == "unknown":
                auth = "?"
            state = (route.meta.get("auth") or {}).get("state")
            if result.language == "java" and route.auth_decorators and state not in (None, "protected"):
                auth += f" [{state}]"    # the annotation alone does not say it protects
            marks = [text for key, text in _ROUTE_MARKS if route.meta.get(key)]
            tail = f"  ({'; '.join(marks)})" if marks else ""
            print(f"  [{methods}] {route.path} -> {route.handler_name}  ({route.file}:{route.line})  auth={auth}{tail}")

        if result.entry_points:
            print(f"\nentry points found: {len(result.entry_points)}")
            for entry_point in result.entry_points:
                detail = f" ({entry_point.detail})" if entry_point.detail else ""
                print(
                    f"  [{entry_point.kind}] {entry_point.handler_name}{detail}"
                    f"  ({entry_point.file}:{entry_point.line})"
                )

        if result.findings:
            print(f"\nbaseline findings: {len(result.findings)}")
            for finding in sorted(result.findings, key=lambda f: _SEVERITY_ORDER.get(f.severity, 9)):
                badge = f" [{finding.confidence}]" if finding.confidence == "REVIEW" else ""
                print(f"  [{finding.severity.upper():6}] {finding.check_id}{badge}  {finding.title}")
                if finding.category:
                    print(f"           OWASP {finding.category}")
                if finding.owasp:
                    print(f"           OWASP {' | '.join(_owasp_labels(finding))}")
                print(f"           {finding.description}")
                print(f"           {finding.file}:{finding.line}")
        else:
            print("\nbaseline findings: none")

        for note in result.notes:
            print(f"note: {note}")

        if result.global_auth_source:
            gfile, gline, gdescription = result.global_auth_source
            print(f"global auth: {gfile}:{gline} -- {gdescription}")


def _finding_to_dict(finding: Finding) -> dict:
    # Deliberately excludes `finding.route` -- it's a full copy of a Route
    # already present in this same ScanResult's `routes` list (dataclasses
    # asdict() would otherwise recursively re-embed the whole object here),
    # and `file`/`line` already say exactly which route this finding is
    # about without the duplication.
    return {
        "check_id": finding.check_id,
        "severity": finding.severity,
        "title": finding.title,
        "description": finding.description,
        "file": finding.file,
        "line": finding.line,
        "confidence": finding.confidence,
        "category": finding.category,
        "owasp": dict(finding.owasp),
    }


def _route_to_dict(route: Route) -> dict:
    data = asdict(route)
    if route.raw_snippet:        # rules read the full text, so it is only hidden here
        data["raw_snippet"] = hide_in_source(route.raw_snippet, route.source_file or route.file)
    return data


def _scan_result_to_dict(result: ScanResult) -> dict:
    data = {
        "language": result.language,
        "framework": result.framework,
        "routes": [_route_to_dict(route) for route in result.routes],
        "entry_points": [asdict(ep) for ep in result.entry_points],
        "findings": [_finding_to_dict(f) for f in result.findings],
        "notes": result.notes,
        "degraded": result.degraded,
        "analysis_gaps": [list(g) for g in result.analysis_gaps],
        "global_auth_source": list(result.global_auth_source) if result.global_auth_source else None,
    }
    if result.failed:
        data["failed"] = result.failed
    return data


def write_json(results: list[ScanResult], out_path: Path) -> None:
    payload = [_scan_result_to_dict(result) for result in results]
    out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def worst_severity(results: list[ScanResult]) -> str | None:
    """The single worst finding severity across every result, or None if
    there are no findings at all -- used to decide a CI exit code.
    """
    all_findings = [f for r in results for f in r.findings]
    if not all_findings:
        return None
    return min(all_findings, key=lambda f: _SEVERITY_ORDER.get(f.severity, 9)).severity


def meets_or_exceeds(severity: str, threshold: str) -> bool:
    """True if `severity` is at least as bad as `threshold` (e.g. a "high"
    finding meets_or_exceeds("medium")). Unknown severities never trigger.
    """
    if severity not in _SEVERITY_ORDER or threshold not in _SEVERITY_ORDER:
        return False
    return _SEVERITY_ORDER[severity] <= _SEVERITY_ORDER[threshold]
