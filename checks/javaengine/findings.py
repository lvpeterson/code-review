"""Finding construction for the Java engine."""
from __future__ import annotations

from typing import Optional

from core.models import Finding, Route
from core.owasp_web import RULES


def java_finding(
    check_id: str,
    severity: str,
    title: str,
    description: str,
    file: str,
    line: int,
    *,
    route: Optional[Route] = None,
    confidence: Optional[str] = None,
) -> Finding:
    """Build a Finding for a mapped JAVA-* id. `owasp` is left to `tag_results`."""
    assert check_id in RULES, f"{check_id} is not mapped in core.owasp_web.RULES"
    return Finding(
        check_id=check_id,
        severity=severity,
        title=title,
        description=description,
        file=file,
        line=line,
        route=route,
        confidence=confidence,
    )
