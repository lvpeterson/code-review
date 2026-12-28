"""JS-NODE-001: a package whose server framework is not recognised, so its routes may be missing."""
from __future__ import annotations

from checks.jsengine import routes_node
from checks.jsengine.findings import js_finding
from core.models import Finding

TITLE = "Server framework not recognised: routes were not fully extracted"


def check(model) -> list[Finding]:
    return [js_finding(
        "JS-NODE-001", "info", TITLE,
        f"{'This package' if pkg else 'This code'} is not of a framework the scanner reads: {why}. Routes and "
        "their authentication were not fully extracted; review them by hand.",
        file, line, model=model, confidence="REVIEW")
        for pkg, why, file, line in routes_node._unrecognised(model)]
