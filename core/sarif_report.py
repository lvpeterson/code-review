"""SARIF (Static Analysis Results Interchange Format) 2.1.0 export.

SARIF is the standard interchange format most static-analysis consumers
already understand -- GitHub Code Scanning (upload via `github/codeql-
action/upload-sarif`, surfaced as PR annotations and Security-tab alerts),
VS Code's SARIF Viewer extension (a proper triage UI: open in the Problems
panel, page through and mark each result), Azure DevOps, and others. This
tool's own HTML report is for browsing findings in context (route cards,
code snippets); a SARIF viewer's whole job is letting a reviewer work
through a flat list and mark each one off, so rather than reinventing that
workflow, findings are exported in a shape those tools already know how to
present that way.

By default every finding across the whole scan is included -- route-tied
ones (IDOR, VALID, MASS, SORT, XML) map onto SARIF just as naturally as the
project-wide ones, since SARIF's location model is just file+line either
way and has no separate concept of "route." That's the right default for
`write_sarif`'s CLI/CI use (e.g. a GitHub Code Scanning upload wants every
finding surfaced as a PR annotation, not a subset).

`build_sarif(..., route_none_only=True, exclude_auth=True)` is what the
HTML report's own "Download SARIF" button uses instead, narrowed to
*exactly* the Findings tab's own contents: route-tied findings already have
a much richer native UI (route cards: code snippets, highlighting, IDE
links, reviewed checkboxes), and AUTH-* project-wide findings already have
their own reviewed checkboxes in the Auth tab's own "Project-wide" section
-- including either in a side-by-side SARIF viewer would just be
re-triaging the same finding twice in two different views.

Findings are grouped by check_id into SARIF "rules" (tool.driver.rules) --
every SARIF-aware viewer groups/filters by rule automatically, which is
what gives the "run through one category at a time" experience. Each
Finding becomes one SARIF "result" referencing its rule, carrying the
finding's own file:line as its location.
"""
from __future__ import annotations

import json
from pathlib import Path

from core.models import Finding, ScanResult

_SEVERITY_TO_SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note", "info": "none"}


def _rule(check_id: str, sample: Finding) -> dict:
    # SARIF wants a relatively static per-rule description; Finding
    # instances carry per-occurrence detail (a resolved value, a specific
    # API name) in their own title/description instead. Seeding the rule's
    # text from whichever finding of this check_id happened to be first is
    # a reasonable approximation without needing a second, separate
    # "generic description per check_id" registry to maintain in parallel
    # with every checks/*.py module.
    rule = {
        "id": check_id,
        "shortDescription": {"text": sample.title},
        "fullDescription": {"text": sample.description},
        "defaultConfiguration": {"level": _SEVERITY_TO_SARIF_LEVEL.get(sample.severity, "warning")},
    }
    if sample.category:
        # SARIF viewers (and GitHub Code Scanning) filter on rule tags.
        rule["properties"] = {"tags": ["owasp-infrastructure-top-10", sample.category.split(":", 1)[0], sample.category]}
    tags = owasp_tags(sample)
    if tags:
        # Merged with any ISR tags above.
        rule.setdefault("properties", {}).setdefault("tags", []).extend(tags)
    return rule


def owasp_tags(finding: Finding) -> list[str]:
    """owasp-2025:A01 / owasp-2021:A01 / owasp-api-2023:API5 for each present key."""
    prefixes = (("2025", "owasp-2025"), ("2021", "owasp-2021"), ("api2023", "owasp-api-2023"))
    return [f"{prefix}:{finding.owasp[key].split(':', 1)[0]}" for key, prefix in prefixes if key in finding.owasp]


def _result(finding: Finding) -> dict:
    result = {
        "ruleId": finding.check_id,
        "level": _SEVERITY_TO_SARIF_LEVEL.get(finding.severity, "warning"),
        "message": {"text": f"{finding.title}\n\n{finding.description}"},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": finding.file.replace("\\", "/")},
                    "region": {"startLine": max(finding.line, 1)},
                }
            }
        ],
    }
    properties = {}
    if finding.confidence:
        properties["confidence"] = finding.confidence
    if finding.category:
        properties["owaspInfrastructureRisk"] = finding.category
    if finding.owasp:
        properties["owasp"] = dict(finding.owasp)
    if properties:
        result["properties"] = properties
    return result


def build_sarif(results: list[ScanResult], route_none_only: bool = False, exclude_auth: bool = False) -> dict:
    all_findings = [f for r in results for f in r.findings]
    if route_none_only:
        all_findings = [f for f in all_findings if f.route is None]
    if exclude_auth:
        # AUTH-* project-wide findings live in the Auth tab's own
        # "Project-wide" section, which already has its own reviewed
        # checkboxes -- excluded here so the HTML report's download button
        # matches exactly what's in the Findings tab, not that plus Auth.
        all_findings = [f for f in all_findings if not f.check_id.startswith("AUTH-")]

    rules: dict[str, dict] = {}
    for finding in all_findings:
        rules.setdefault(finding.check_id, _rule(finding.check_id, finding))

    # Analyzers of one scan repeat the same reasons and notes: keep each once, in order.
    degraded = "; ".join(dict.fromkeys(r.degraded for r in results if r.degraded))
    notes = list(dict.fromkeys(n for r in results for n in r.notes))
    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "appsec-review",
                        "version": "0.1.0",
                        "rules": [rules[check_id] for check_id in sorted(rules)],
                    }
                },
                "results": [_result(f) for f in all_findings],
            }
        ],
    }
    if degraded:
        sarif["runs"][0]["properties"] = {"degraded": degraded}
    failed = any(r.failed for r in results)
    if notes or failed:
        # What the scan could not analyse: without this a SARIF-only reader would take silence for clean.
        sarif["runs"][0]["invocations"] = [{
            "executionSuccessful": not failed,
            "toolExecutionNotifications": [{"level": "warning", "message": {"text": n}} for n in notes],
        }]
    gaps = [{"file": gf, "line": gl, "reason": gr} for r in results for gf, gl, gr in r.analysis_gaps]
    if gaps:
        # Analysis gaps are what the engine could not evaluate: a clean result is not clean without them.
        sarif["runs"][0].setdefault("properties", {})["analysis_gaps"] = gaps
    return sarif


def write_sarif(results: list[ScanResult], out_path: Path) -> None:
    out_path.write_text(json.dumps(build_sarif(results), indent=2), encoding="utf-8")
