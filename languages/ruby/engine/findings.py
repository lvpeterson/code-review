"""Finding constructor shared by the Ruby rules. OWASP tags are added later by
`core.owasp_web.tag_results`, never here."""
from __future__ import annotations

from core.models import Finding, Route


def rb_finding(check_id: str, severity: str, title: str, description: str, file: str, line: int, *,
               route: Route | None = None, confidence: str | None = None) -> Finding:
    return Finding(check_id=check_id, severity=severity, title=title, description=description,
                   file=file, line=line, route=route, confidence=confidence)
