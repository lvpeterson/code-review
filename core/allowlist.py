"""Filters out AUTH-001 findings for routes the user has explicitly told us
are intentionally public (health checks, login endpoints, public webhooks,
...) via glob patterns matched against the route path -- addresses the TODO
in checks/auth.py: without this, the same intentionally-public routes get
reflagged on every single run with no way to permanently mark them clean.
"""
from __future__ import annotations

import fnmatch

from core.models import ScanResult

# Missing-authentication check ids the allowlist may suppress: the generic
# AUTH-001, the .NET legacy analyzer's DNL-AUTHZ-001, the JS engine's JS-AUTHZ-001, Go's GO-AUTHZ-001,
# the ORDS handler check ORDS-AUTH-001, the Ruby engine's RB-AUTHN-001 (route without authentication) and
# Java's JAVA-AUTHZ-001.
MISSING_AUTH_IDS = {"AUTH-001", "DNL-AUTHZ-001", "JS-AUTHZ-001", "GO-AUTHZ-001", "ORDS-AUTH-001", "RB-AUTHN-001",
                    "JAVA-AUTHZ-001"}


def apply_allowlist(results: list[ScanResult], patterns: list[str]) -> None:
    """Mutate `results` in place, dropping AUTH-001 findings for any route
    whose path matches one of `patterns` (fnmatch-style wildcards -- `*`
    and `?` -- e.g. "/health", "/api/public/*", "/webhooks/*").

    Deliberately only touches the missing-auth ids: an allowlisted route being public
    on purpose doesn't mean its IDOR-001 candidacy or a CONFIG-* finding
    stops mattering.
    """
    if not patterns:
        return
    for result in results:
        result.findings = [
            f for f in result.findings
            if not (f.check_id in MISSING_AUTH_IDS and f.route
                    and _matches_any(f.route.path, patterns, ignore_case=f.check_id.startswith(("DNL-", "JS-"))))
        ]


def _matches_any(path: str, patterns: list[str], ignore_case: bool = False) -> bool:
    if ignore_case:
        # ASP.NET and Express routes are case-insensitive; fnmatch.fnmatch only folds case on Windows.
        return any(fnmatch.fnmatchcase(path.lower(), pattern.lower()) for pattern in patterns)
    return any(fnmatch.fnmatch(path, pattern) for pattern in patterns)
