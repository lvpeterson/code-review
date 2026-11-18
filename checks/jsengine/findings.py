"""Finding construction for the JS engine rules: one place that applies the
REVIEW rule for degraded or approximate IR and fills the OWASP tags."""
from __future__ import annotations

from typing import Optional

from checks.jsengine import project
from core.models import Finding, Route
from core.owasp_web import owasp_for


def js_finding(
    check_id: str,
    severity: str,
    title: str,
    description: str,
    file: str,
    line: int,
    *,
    model: project.ProjectModel,
    route: Optional[Route] = None,
    api_surface: bool = False,
    confidence: Optional[str] = None,
) -> Finding:
    """Build a Finding tagged with OWASP Web 2025/2021 (+ API 2023 when it applies).

    Confidence is forced to REVIEW when `file` was lowered from degraded or
    approximate IR: such a finding is a pointer for a human, never a verdict.
    """
    if project.is_review(model, file):
        confidence = "REVIEW"
    return Finding(
        check_id=check_id, severity=severity, title=title, description=description,
        file=file, line=line, route=route, confidence=confidence,
        owasp=owasp_for(check_id, api_surface),
    )
