"""Which Python rule can fire for which framework, and the coverage table built from it.

Every rule id of the Python family is listed, ids as quoted literals. A framework is listed for an id only
where tests/test_py_coverage.py sees it fire for that framework (its NOT_OBSERVED set names exceptions).
tests/owasp_inventory.py skips this file, so listing an id here never counts as emitting it.
"""
from __future__ import annotations

from core.owasp_web import TITLES

FRAMEWORKS = ("flask", "fastapi", "django", "aws_lambda")

_ALL = frozenset(FRAMEWORKS)
_WEB = frozenset({"flask", "fastapi", "django"})
_LAMBDA = frozenset({"aws_lambda"})
_DJANGO = frozenset({"django"})
_FLASK = frozenset({"flask"})
_FLASK_DJANGO = frozenset({"flask", "django"})
_FASTAPI_DJANGO = frozenset({"fastapi", "django"})
_NEVER: frozenset = frozenset()

CATALOG: dict[str, frozenset[str]] = {}


def _declare(frameworks: frozenset, ids: tuple) -> None:
    CATALOG.update(dict.fromkeys(ids, frameworks))


# Code rules (run once, by the owner framework: whichever of the four is alone or first), the taint rules,
# their regex fallback for unparsed files, and the framework rules that also have a Lambda twin. PY-SCA-* and
# CONFIG-003 are project-level. SECRET-* and CONFIG-003 also belong to other languages; only Python is meant.
_declare(_ALL, (
    "AUTH-006", "CMD-001", "CONFIG-001", "CONFIG-003", "DESER-001", "MASS-001", "PATH-001", "PY-AUTHZ-001",
    "PY-AUTHZ-003", "PY-CONSUME-001", "PY-CONSUME-002", "PY-CRY-001", "PY-CRY-002", "PY-CRY-003", "PY-CRY-004",
    "PY-CRY-005", "PY-CRY-006", "PY-DES-001", "PY-ERR-002", "PY-ERR-003", "PY-INJ-001", "PY-INJ-002", "PY-INJ-003",
    "PY-INJ-004", "PY-INT-001", "PY-INT-002", "PY-INT-003", "PY-LOG-001", "PY-LOG-002", "PY-LOG-004", "PY-RES-001",
    "PY-RES-003", "PY-RES-004", "PY-RES-005", "PY-SCA-001", "PY-SCA-002", "PY-SCA-003", "PY-SCA-004", "PY-SCA-005",
    "PY-SCA-006", "PY-SESS-001", "PY-SESS-002", "PY-SESS-003", "PY-SESS-005", "PY-SSTI-001", "PY-XSS-001",
    "PY-XSS-002", "REDIRECT-001", "SECRET-001", "SECRET-002", "SECRET-003", "SECRET-004", "SECRET-005",
    "SECRET-006", "SQLI-001", "SSRF-001", "XML-001"))
# Rules that need a route or a web framework's configuration.
_declare(_WEB, (
    "AUTH-001", "CONFIG-002", "IDOR-001", "PY-AUTHZ-004", "PY-CFG-001", "PY-ERR-001", "PY-INV-001", "PY-INV-002",
    "PY-INV-003", "PY-LOG-003", "PY-XSS-003", "SORT-001"))
# Emitted by the Lambda analyzer alone.
_declare(_LAMBDA, (
    "LMB-001", "LMB-002", "LMB-003", "LMB-004", "LMB-005", "LMB-006", "LMB-007", "LMB-008", "LMB-009", "LMB-010",
    "LMB-011", "LMB-012", "LMB-013", "LMB-014", "LMB-015", "LMB-016", "LMB-017", "LMB-018", "LMB-019"))
# CSRF, proxy, header, error-handler and body-limit rules that read Flask or Django configuration.
_declare(_FLASK_DJANGO, (
    "AUTH-003", "PY-CFG-002", "PY-CFG-004", "PY-ERR-004", "PY-RES-002"))
# Response exposure is read from FastAPI return types and DRF serializers.
_declare(_FASTAPI_DJANGO, (
    "PY-AUTHZ-002",))
# Django settings and URL rules.
_declare(_DJANGO, (
    "PY-CFG-003", "PY-INV-004"))
# PY-SESS-004 only reads modules that import flask.
_declare(_FLASK, (
    "PY-SESS-004",))
# The inventory counts these for Python because a Python module imports the Terraform graph, which
# imports the policy checker. No Python analyzer emits them.
_declare(_NEVER, (
    "POL-001", "POL-002", "POL-003", "POL-004", "POL-005", "POL-006", "POL-007", "POL-008", "POL-009", "POL-010",
    "POL-011"))


def rules_for(framework: str) -> list[str]:
    """The catalog ids that can fire for `framework`, sorted."""
    return sorted(r for r, frameworks in CATALOG.items() if framework in frameworks)


def coverage_table(rules: dict) -> list[str]:
    """Markdown: one row per Web 2025 and API 2023 category, one column per framework, each cell the number
    of catalog rules of that framework tagged with the category in `rules` (core.owasp_web.RULES)."""
    ids = {fw: rules_for(fw) for fw in FRAMEWORKS}
    lines = ["| Category | " + " | ".join(FRAMEWORKS) + " |", "|---" * (len(FRAMEWORKS) + 1) + "|"]
    for key, column in (("2025", 0), ("api2023", 2)):
        for code, title in TITLES[key].items():
            cells = [str(sum(1 for r in ids[fw] if rules[r][column] == code)) for fw in FRAMEWORKS]
            lines.append(f"| {code} {title} | " + " | ".join(cells) + " |")
    return lines
