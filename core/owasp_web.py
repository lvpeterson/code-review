"""Maps check IDs to OWASP Web Top 10 2025, Web Top 10 2021 and API Top 10 2023.
https://owasp.org/Top10/ and https://owasp.org/API-Security/

Every language is tagged: dotnet_legacy fills Finding.owasp when a finding
is created (checks.dnl.findings.dnl_finding); every other finding is filled
by tag_results() after the analyzers run. This is separate from
core/owasp_isr.py, which tags the infrastructure ISR category and stays in
Finding.category.

Lookup order: exact check id, then longest matching prefix. The API 2023 tag
is only emitted when the rule's api_mode is "always", or it is
"api_surface" and the caller says the finding sits on an API surface.
"""
from __future__ import annotations

from typing import Optional

TITLES: dict[str, dict[str, str]] = {
    "2025": {
        "A01": "Broken Access Control",
        "A02": "Security Misconfiguration",
        "A03": "Software Supply Chain Failures",
        "A04": "Cryptographic Failures",
        "A05": "Injection",
        "A06": "Insecure Design",
        "A07": "Authentication Failures",
        "A08": "Software or Data Integrity Failures",
        "A09": "Security Logging and Alerting Failures",
        "A10": "Mishandling of Exceptional Conditions",
    },
    "2021": {
        "A01": "Broken Access Control",
        "A02": "Cryptographic Failures",
        "A03": "Injection",
        "A04": "Insecure Design",
        "A05": "Security Misconfiguration",
        "A06": "Vulnerable and Outdated Components",
        "A07": "Identification and Authentication Failures",
        "A08": "Software and Data Integrity Failures",
        "A09": "Security Logging and Monitoring Failures",
        "A10": "Server-Side Request Forgery",
    },
    "api2023": {
        "API1": "Broken Object Level Authorization",
        "API2": "Broken Authentication",
        "API3": "Broken Object Property Level Authorization",
        "API4": "Unrestricted Resource Consumption",
        "API5": "Broken Function Level Authorization",
        "API6": "Unrestricted Access to Sensitive Business Flows",
        "API7": "Server Side Request Forgery",
        "API8": "Security Misconfiguration",
        "API9": "Improper Inventory Management",
        "API10": "Unsafe Consumption of APIs",
    },
}

_YEARS = {"2025": "2025", "2021": "2021", "api2023": "2023"}

# family -> {category code (Web 2025 "A05" or API 2023 "API6"): why a static
# rule cannot reach it}. Listed codes drop out of that family's coverage gaps;
# families in tests/owasp_inventory.FULL_COVERAGE_FAMILIES must cover every
# other category.
NOT_APPLICABLE: dict[str, dict[str, str]] = {
    "sql": {
        "API6": (
            "Abuse of a business flow (scripted purchasing, booking, sign-up) is "
            "controlled at the application or edge; neither stored code nor an "
            "ORDS handler definition carries a signal a static rule could use "
            "without guessing which procedures are sensitive flows."
        ),
    },
}

# id -> (code2025, code2021, api code or None, api_mode)
RULES: dict[str, tuple[str, str, Optional[str], str]] = {}


def _add(ids, c25, c21, api, mode="api_surface"):
    for i in ids:
        RULES[i] = (c25, c21, api, mode)


_add([f"DNL-CFG-00{n}" for n in range(1, 8)], "A02", "A05", "API8")
_add(["DNL-CFG-008", "DNL-CFG-009"], "A02", "A05", "API8")
_add(["DNL-CFG-010", "DNL-CFG-011", "DNL-CFG-013", "DNL-CFG-014", "DNL-CFG-015"], "A02", "A05", "API8")
_add(["DNL-CFG-012"], "A02", "A05", "API8")
_add(["DNL-XSS-002"], "A05", "A03", None)
_add([f"DNL-SESS-00{n}" for n in range(1, 5)], "A07", "A07", "API2")
_add(["DNL-SESS-005"], "A04", "A02", "API2")
_add(["DNL-SESS-009"], "A07", "A07", "API2")
_add(["DNL-SESS-010", "DNL-SESS-011"], "A07", "A07", "API2")
_add(["DNL-INT-001", "DNL-INT-002"], "A08", "A08", None)
_add(["DNL-SEC-001", "DNL-SEC-002"], "A07", "A07", "API2")
_add(["DNL-SEC-004"], "A07", "A07", "API2")
_add(["DNL-SEC-005", "DNL-SEC-006", "DNL-SEC-007"], "A07", "A07", "API2")
_add(["DNL-INV-001"], "A02", "A05", "API9", "always")
_add(["DNL-INV-003", "DNL-INV-004"], "A02", "A05", "API9", "always")
_add(["DNL-CRY-009"], "A04", "A02", None)
_add(["DNL-RES-001"], "A06", "A04", "API4")
_add(["DNL-RES-004", "DNL-RES-005"], "A06", "A04", "API4")
_add([f"DNL-AUTHZ-00{n}" for n in range(1, 5)], "A01", "A01", "API5")
_add(["DNL-AUTHZ-008"], "A01", "A01", "API5")
_add(["DNL-CSRF-001"], "A01", "A01", None)
_add(["DNL-CSRF-002"], "A01", "A01", None)
# Taint-analysis rules (Plan 2).
_add([f"DNL-INJ-00{n}" for n in range(1, 7)], "A05", "A03", "API8")
_add(["DNL-XSS-001", "DNL-XSS-003", "DNL-XSS-004"], "A05", "A03", None)
_add(["DNL-PATH-001", "DNL-REDIR-001"], "A01", "A01", None)
_add(["DNL-SSRF-001"], "A01", "A10", "API7")
_add(["DNL-LOG-001"], "A09", "A09", None)
_add(["DNL-AUTHZ-005"], "A01", "A01", "API1")
_add(["DNL-AUTHZ-006", "DNL-AUTHZ-007"], "A06", "A04", "API3")
# WCF configuration rules (Plan 3).
_add(["DNL-WCF-001", "DNL-WCF-002"], "A02", "A05", "API8")
_add(["DNL-WCF-003"], "A02", "A05", "API9", "always")
_add(["DNL-WCF-004"], "A06", "A04", "API4")
# Crypto and hardcoded secrets in code (Plan 3).
_add(["DNL-CRY-001", "DNL-CRY-002", "DNL-CRY-003", "DNL-CRY-004", "DNL-CRY-005", "DNL-CRY-007", "DNL-CRY-008"],
     "A04", "A02", None)
_add(["DNL-CRY-006"], "A08", "A08", "API10", "always")
_add(["DNL-SEC-003"], "A07", "A07", "API2")
# Insecure deserialization and XXE (Plan 3).
_add(["DNL-DESER-001", "DNL-DESER-002", "DNL-DESER-003"], "A08", "A08", None)
_add(["DNL-XXE-001", "DNL-XXE-002"], "A02", "A05", "API8")
# Integrity markup and session/auth code rules (Plan 3).
_add(["DNL-INT-003", "DNL-INT-004"], "A08", "A08", None)
_add(["DNL-SESS-006", "DNL-SESS-007", "DNL-SESS-008"], "A07", "A07", "API2")
# Exception handling.
_add(["DNL-ERR-001", "DNL-ERR-003"], "A10", "A04", None)
_add(["DNL-ERR-002"], "A10", "A05", "API8")
# Logging, business-flow, resource, inventory and API-consumption rules.
_add(["DNL-LOG-002", "DNL-LOG-003", "DNL-LOG-004"], "A09", "A09", None)
_add(["DNL-DES-001"], "A06", "A04", "API6", "always")
_add(["DNL-RES-002", "DNL-RES-003"], "A06", "A04", "API4")
_add(["DNL-INV-002"], "A02", "A05", "API9", "always")
_add(["DNL-CONSUME-001", "DNL-CONSUME-002"], "A08", "A08", "API10", "always")
# Offline SCA rules (Plan 4).
_add(["DNL-SCA-001", "DNL-SCA-002", "DNL-SCA-004", "DNL-SCA-006"], "A03", "A06", None)
_add(["DNL-SCA-003"], "A03", "A06", "API9", "always")
_add(["DNL-SCA-005"], "A03", "A08", None)

# ---------------------------------------------------------------------------
# Application rules (checks/auth.py, idor.py, injection.py, ... and the
# Lambda / PL/SQL scanners). Where a DNL rule covers the same risk the
# category pair mirrors it, so one risk reads the same in every language.
# ---------------------------------------------------------------------------
# Access control. AUTH-001 / AUTH-002 / AUTH-005 / PROXY-001 are
# function-level (API5); IDOR is object-level (API1).
_add(["AUTH-001", "AUTH-002", "AUTH-005", "PROXY-001"], "A01", "A01", "API5")
_add(["AUTH-003"], "A01", "A01", None)                      # CSRF, as DNL-CSRF-001
_add(["AUTH-004"], "A02", "A05", "API8")                    # exposed actuator endpoints = misconfig
_add(["AUTH-006"], "A07", "A07", "API2")                    # cookie flags, as DNL-SESS-001/002
_add(["IDOR-001", "RB-IDOR-001"], "A01", "A01", "API1")
# Go (languages/go): function-level authorization, as AUTH-001.
_add(["GO-AUTHZ-001", "GO-AUTHZ-004", "GO-AUTHZ-007"], "A01", "A01", "API5")
# Go object-level rules (languages/go/rules_object.py): object id as IDOR (API1); model write and
# response exposure as mass assignment / excessive exposure (API3), as MASS-001.
_add(["GO-AUTHZ-003"], "A01", "A01", "API1")
_add(["GO-AUTHZ-005", "GO-AUTHZ-006"], "A06", "A04", "API3")
# Go taint rules (languages/go/rules_taint.py), as the shared injection, XSS, path, redirect,
# SSRF, deserialization and logging rows. GO-CONSUME-001 is unsafe consumption of APIs (API10).
_add([f"GO-INJ-00{n}" for n in range(1, 6)], "A05", "A03", "API8")
_add([f"GO-XSS-00{n}" for n in range(1, 4)], "A05", "A03", None)
_add(["GO-PATH-001", "GO-REDIR-001"], "A01", "A01", None)
_add(["GO-SSRF-001"], "A01", "A10", "API7", "always")
_add(["GO-DESER-001"], "A08", "A08", None)
_add(["GO-CONSUME-001"], "A08", "A08", "API10", "always")
_add(["GO-LOG-001"], "A09", "A09", None)
# Errors and logging (languages/go/rules_errors.py), as the spec's mapping: sensitive data logged and denials not
# logged (GO-LOG-002, 003) are logging failures like GO-LOG-001. Ignored errors and missing panic recovery (GO-ERR-001,
# 003) are mishandled exceptional conditions (A10 in 2025, Insecure Design in 2021). Error text in a response
# (GO-ERR-002) is the same in 2025 and security misconfiguration in 2021, and reads as API8 on an API surface.
_add(["GO-LOG-002", "GO-LOG-003"], "A09", "A09", None)
_add(["GO-ERR-001", "GO-ERR-003"], "A10", "A04", None)
_add(["GO-ERR-002"], "A10", "A05", "API8")
# A middleware that lets a request through when its token or session check fails is a fail-open error path (A10 in
# 2025) and broken authentication (A07 in 2021, API2).
_add(["GO-ERR-004"], "A10", "A07", "API2")
# Go configuration rules (languages/go/rules_crypto.py): weak ciphers, TLS settings, small keys and password
# hashing are cryptographic failures, as DNL-CRY-009. GO-CRY-006 (certificate verification off) is an
# integrity failure of the peer, and a call to another service is unsafe consumption (API10), as GO-CONSUME-001.
_add(["GO-CRY-003", "GO-CRY-005", "GO-CRY-007", "GO-CRY-008"], "A04", "A02", None)
_add(["GO-CRY-006"], "A08", "A08", "API10", "always")
# Weak hashes and generators, and hardcoded keys (languages/go/rules_crypto.py), are cryptographic failures as
# above. A hardcoded credential (languages/go/rules_session.py) is an authentication failure, as DNL-SEC-001.
_add(["GO-CRY-001", "GO-CRY-002", "GO-CRY-004"], "A04", "A02", None)
# Cookies, session keys, secret comparison and JWT settings (languages/go/rules_session.py) are authentication and
# session failures, as the credential rule above and DNL-SESS-001/002.
_add(["GO-SEC-001", "GO-SESS-001", "GO-SESS-002", "GO-SESS-003", "GO-JWT-001", "GO-JWT-002"], "A07", "A07", "API2")
# Server and framework configuration (languages/go/rules_config.py): debug mode, CORS, profiling endpoints, plaintext
# listeners, security headers and gRPC transport are security misconfiguration, as CONFIG-001/002. Server and client
# timeouts (GO-RES-001, 003) are unrestricted resource consumption (API4), a resource and design weakness.
_add([f"GO-CFG-00{n}" for n in range(1, 7)], "A02", "A05", "API8")
_add(["GO-RES-001", "GO-RES-002", "GO-RES-003", "GO-RES-004", "GO-RES-005"], "A06", "A04", "API4")
# Route-level flow rules (languages/go/rules_flows.py), as the spec's mapping: a cookie-authenticated form route with no CSRF
# protection is broken access control (A01, as AUTH-003 and DNL-CSRF-001, no API row), and a sensitive business flow with
# no rate limit or CAPTCHA is insecure design and API6 on any API.
_add(["GO-CSRF-001"], "A01", "A01", None)
_add(["GO-DES-001"], "A06", "A04", "API6", "always")
# Inventory and request size (languages/go/rules_inventory.py), as the spec's mapping: debug endpoints, API
# documentation, old API versions and gRPC reflection are improper inventory management (API9) and a misconfiguration
# of the deployed surface, on any API; an unbounded request body and a missing rate limit are unrestricted resource
# consumption (API4), as GO-RES-001 and GO-RES-003.
_add(["GO-INV-001", "GO-INV-002", "GO-INV-003", "GO-INV-004"], "A02", "A05", "API9", "always")
# Go supply chain (languages/go/rules_sca.py, buildfiles.py), as the DNL-SCA rows: a vulnerable or abandoned module is a
# vulnerable and outdated component (A03 in 2025, A06 in 2021, no API row); an end-of-support Go version is the same and
# also an unpatched version of the deployed surface (API9, as CONFIG-003 and DNL-SCA-003). A missing or incomplete go.sum,
# a replaced module and checksum protection switched off are failures of software supply chain integrity (A03 in 2025,
# software and data integrity A08 in 2021), as DNL-SCA-005.
_add(["GO-SCA-001"], "A03", "A06", None)
_add(["GO-SCA-002"], "A03", "A06", "API9", "always")
_add(["GO-SCA-003", "GO-SCA-004", "GO-SCA-005"], "A03", "A08", None)
# Mass assignment: API3 (object property level). The web categories follow
# DNL-AUTHZ-006/007 (over-posting) -> Insecure Design; CWE-915 is also
# listed under A08, but the DNL precedent is kept so one risk reads the same.
_add(["MASS-001"], "A06", "A04", "API3")
# Injection family. API8 mirrors DNL-INJ-*; it only appears on an API surface.
_add(["SQLI-001", "CMD-001", "SORT-001"], "A05", "A03", "API8")
_add(["PHP-INJ-001", "PHP-INJ-002"], "A05", "A03", "API8")    # PHP engine (checks/php/)
_add(["PHP-INJ-003", "PHP-INJ-004", "PHP-INJ-005"], "A05", "A03", "API8")
_add(["PHP-XSS-001", "PHP-XSS-002"], "A05", "A03", None)
_add(["PHP-UPL-001"], "A06", "A04", None)
_add(["PHP-CMP-001"], "A07", "A07", "API2")
_add(["PHP-LOG-001"], "A09", "A09", None)
_add(["PHP-RES-002"], "A06", "A04", "API4")
_add(["PHP-CONSUME-001"], "A08", "A08", "API10", "always")
_add(["PHP-AUTHZ-004"], "A01", "A01", "API5")                 # a check that stops no one
_add(["VALID-001", "VALID-002"], "A05", "A03", None)         # CWE-20 sits under Injection in both lists
_add(["PATH-001", "REDIRECT-001"], "A01", "A01", None)       # as DNL-PATH-001 / DNL-REDIR-001
# SSRF: merged into A01 in 2025, A10 in 2021. API7 is tagged unconditionally.
_add(["SSRF-001"], "A01", "A10", "API7", "always")
_add(["XML-001"], "A02", "A05", "API8")                      # XXE review, as DNL-XXE-001
_add(["DESER-001"], "A08", "A08", None)
_add(["CONFIG-001", "CONFIG-002"], "A02", "A05", "API8")     # debug mode / CORS, as DNL-CFG-*
_add(["CONFIG-003"], "A03", "A06", "API9", "always")         # EOL framework, as DNL-SCA-003
_add(["SCA-001"], "A03", "A06", None)                        # as DNL-SCA-001
# Hardcoded credentials follow DNL-SEC-*; key material is cryptographic.
_add(["SECRET-001", "SECRET-003", "SECRET-004", "SECRET-005", "SECRET-006"], "A07", "A07", "API2")
_add(["SECRET-002"], "A04", "A02", None)
# AWS Lambda handler code (checks/aws_lambda.py).
_add(["LMB-001", "LMB-002", "LMB-004"], "A05", "A03", "API8")
_add(["LMB-003"], "A08", "A08", None)
_add(["LMB-005"], "A01", "A10", "API7", "always")
_add(["LMB-006", "LMB-013", "LMB-016", "LMB-017", "LMB-018", "LMB-019"], "A01", "A01", None)
_add(["LMB-007"], "A09", "A09", None)
_add(["LMB-008"], "A08", "A08", "API10", "always")           # TLS check off, as DNL-CRY-006
_add(["LMB-009"], "A06", "A04", "API4")                      # no timeout, as DNL-RES-*
_add(["LMB-010"], "A04", "A02", None)
_add(["LMB-011"], "A07", "A07", None)                        # secret in config, as TF-VAR-002
_add(["LMB-012"], "A10", "A05", "API8")                      # as DNL-ERR-002
_add(["LMB-014"], "A07", "A07", "API2")
_add(["LMB-015"], "A02", "A05", "API8")                      # as DNL-CFG-007
# Python engine (checks/py/).
_add(["PY-INJ-001"], "A05", "A03", "API8")
_add(["PY-SSTI-001"], "A05", "A03", "API8")
_add(["PY-XSS-001"], "A05", "A03", None)
_add(["PY-CRY-001", "PY-CRY-002", "PY-CRY-003", "PY-CRY-004", "PY-CRY-005"], "A04", "A02", None)
_add(["PY-CRY-006"], "A08", "A08", "API10", "always")
_add(["PY-AUTHZ-001"], "A01", "A01", "API1")
_add(["PY-AUTHZ-004"], "A01", "A01", "API5")
_add(["PY-AUTHZ-002"], "A01", "A01", "API3")
_add(["PY-AUTHZ-003"], "A01", "A01", "API5")
_add(["PY-INJ-002", "PY-INJ-003", "PY-INJ-004"], "A05", "A03", "API8")
_add(["PY-XSS-002", "PY-XSS-003"], "A05", "A03", None)
_add(["PY-LOG-001"], "A09", "A09", None)
_add(["PY-RES-004"], "A06", "A04", "API4")
_add(["PY-CONSUME-001"], "A08", "A08", "API10", "always")
_add(["PY-CFG-001", "PY-CFG-002", "PY-CFG-003", "PY-CFG-004"], "A02", "A05", "API8")
_add(["PY-SESS-001", "PY-SESS-002", "PY-SESS-003", "PY-SESS-004"], "A07", "A07", "API2")
_add(["PY-SESS-005"], "A04", "A02", "API2")
_add(["PY-ERR-001"], "A10", "A05", "API8")
_add(["PY-SCA-001"], "A03", "A06", None)
_add(["PY-SCA-002", "PY-SCA-003", "PY-SCA-004", "PY-SCA-005", "PY-SCA-006"], "A03", "A08", None)
_add(["PY-ERR-002", "PY-ERR-003"], "A10", "A04", None)
_add(["PY-LOG-002", "PY-LOG-003"], "A09", "A09", None)
_add(["PY-ERR-004"], "A10", "A04", None)
_add(["PY-LOG-004"], "A09", "A09", None)
_add(["PY-RES-002"], "A06", "A04", "API4")
_add(["PY-RES-001", "PY-RES-003", "PY-RES-005"], "A06", "A04", "API4")
_add(["PY-INT-001", "PY-INT-002", "PY-INT-003"], "A08", "A08", None)
_add(["PY-CONSUME-002"], "A08", "A08", "API10", "always")
_add(["PY-DES-001"], "A06", "A04", "API6", "always")
_add(["PY-INV-001", "PY-INV-002", "PY-INV-003", "PY-INV-004"], "A02", "A05", "API9", "always")
# Oracle PL/SQL (checks/sqlcode/plsql_rules.py). API tags only reach findings on an API
# surface (ORDS, Plan 4) unless marked always.
_add([f"PLSQL-INJ-00{n}" for n in range(1, 7)], "A05", "A03", "API8")
_add(["PLSQL-EXC-001", "PLSQL-EXC-002", "PLSQL-EXC-003"], "A10", "A04", None)        # as DNL-ERR-003
_add([f"PLSQL-AUTHZ-00{n}" for n in range(1, 6)], "A01", "A01", "API5")
_add(["PLSQL-CRED-001", "PLSQL-CRED-002", "PLSQL-CRED-003"], "A07", "A07", "API2")
_add(["PLSQL-NET-001"], "A01", "A10", "API7", "always")                          # outbound UTL_HTTP: SSRF-shaped
_add(["PLSQL-NET-002", "PLSQL-PRIV-003", "PLSQL-SYN-001"], "A01", "A01", None)
_add(["PLSQL-NET-003", "PLSQL-PRIV-001", "PLSQL-PRIV-002", "PLSQL-XSS-001", "PLSQL-XSS-002"], "A05", "A03", None)
_add(["PLSQL-NET-004", "PLSQL-DATA-002"], "A04", "A02", None)
_add([f"PLSQL-CRYPTO-00{n}" for n in range(1, 5)], "A04", "A02", None)
_add(["PLSQL-TXN-001"], "A06", "A04", None)
_add(["PLSQL-DATA-001"], "A06", "A04", "API3")
_add(["PLSQL-EXC-004"], "A10", "A05", "API8")
_add(["PLSQL-AUTHZ-006"], "A01", "A01", "API1")
_add(["PLSQL-CRED-004"], "A07", "A07", "API2")
_add([f"PLSQL-CFG-00{n}" for n in range(1, 4)], "A02", "A05", "API8")
_add(["PLSQL-SC-001", "PLSQL-SC-002"], "A03", "A08", None)
_add(["PLSQL-SC-003"], "A03", "A06", "API9", "always")
_add([f"PLSQL-INT-00{n}" for n in range(1, 5)], "A08", "A08", None)
_add([f"PLSQL-LOG-00{n}" for n in range(1, 6)], "A09", "A09", None)
_add(["PLSQL-CONSUME-001"], "A08", "A08", "API10", "always")
# T-SQL (checks/sqlcode/tsql_rules.py).
_add(["TSQL-INJ-001", "TSQL-INJ-002", "TSQL-INJ-003", "TSQL-INJ-004", "TSQL-INJ-005"], "A05", "A03", "API8")
_add(["TSQL-CMD-001"], "A05", "A03", "API8")
_add(["TSQL-CMD-002", "TSQL-PRIV-001", "TSQL-PRIV-002"], "A05", "A03", None)
_add(["TSQL-INT-004"], "A08", "A08", None)
_add(["TSQL-EXC-001", "TSQL-EXC-002", "TSQL-EXC-004"], "A10", "A04", None)
_add(["TSQL-EXC-003"], "A10", "A05", "API8")
_add(["TSQL-LOG-003"], "A09", "A09", None)
_add(["TSQL-AUTHZ-001", "TSQL-AUTHZ-002", "TSQL-AUTHZ-003", "TSQL-AUTHZ-004", "TSQL-AUTHZ-005"], "A01", "A01", "API5")
_add(["TSQL-CRED-001", "TSQL-CRED-002", "TSQL-CRED-003"], "A07", "A07", "API2")
_add(["TSQL-CFG-001", "TSQL-CFG-002", "TSQL-CFG-003"], "A02", "A05", "API8")
_add(["TSQL-LOG-001", "TSQL-LOG-002"], "A09", "A09", None)
_add(["TSQL-CRYPTO-001", "TSQL-CRYPTO-002", "TSQL-CRYPTO-003", "TSQL-CRYPTO-004"], "A04", "A02", None)
_add(["TSQL-SC-001", "TSQL-SC-002", "TSQL-SC-003", "TSQL-SC-005"], "A03", "A08", None)
_add(["TSQL-SC-004"], "A03", "A06", "API9", "always")
_add(["TSQL-INT-001", "TSQL-INT-002", "TSQL-INT-003"], "A08", "A08", None)
_add(["TSQL-NET-001", "TSQL-NET-002"], "A01", "A10", "API7", "always")
_add(["TSQL-NET-003"], "A01", "A01", None)
_add(["TSQL-XSS-001"], "A05", "A03", None)
_add(["TSQL-DATA-001"], "A06", "A04", "API3")
_add(["TSQL-DATA-002"], "A04", "A02", None)
_add(["TSQL-CONSUME-001"], "A08", "A08", "API10", "always")
# ORDS (checks/sqlcode/ords.py). Every API tag is api_surface: the handler rules carry their route;
# ORDS-CFG-001 and ORDS-EXPOSE-001 sit on an ORDS.ENABLE_* call, which has no route: the ORDS analyzer
# tags them with api_surface=True itself (AutoREST is an API surface).
_add(["ORDS-AUTH-001"], "A01", "A01", "API5")
_add(["ORDS-AUTHZ-001"], "A01", "A01", "API1")
_add(["ORDS-CFG-001"], "A02", "A05", "API8")
_add(["ORDS-EXPOSE-001"], "A01", "A01", "API3")
_add(["ORDS-RES-001"], "A06", "A04", "API4")
_add(["SQL-COV-001"], "A06", "A04", None)  # coverage gap, not a risk category; excluded from family coverage
_add(["LANG-COV-001"], "A06", "A04", None)  # the same, for a language no analyzer covers (core/coverage.py)
_add(["SCAN-FAIL-001"], "A06", "A04", None)  # the same, for a part of the scan that failed (core/failures.py)
_add(["SCAN-READ-001"], "A06", "A04", None)  # a file that could not be read (core/unread.py)

# ---------------------------------------------------------------------------
# Infrastructure rules (Terraform, IAM policy JSON, GitLab CI, shell, repo
# files). Misconfiguration is A02:2025 / A05:2021. API Gateway and Lambda
# function URLs are API-serving resources, so they carry an API tag
# unconditionally ("always": no route says so for IaC); everything else has
# no API 2023 equivalent. Pinning and pipeline-integrity rules use A03:2025
# supply chain with A08:2021 (A06:2021 is about known-vulnerable versions).
# ---------------------------------------------------------------------------
_MISCONF = ("A02", "A05")
_CRYPTO = ("A04", "A02")
_AC = ("A01", "A01")
_LOGGING = ("A09", "A09")
_SECRETS = ("A07", "A07")
_PINNING = ("A03", "A08")
_OUTDATED = ("A03", "A06")
_INTEGRITY = ("A08", "A08")
_INJECTION = ("A05", "A03")


def _grp(ids, pair, api=None, mode="api_surface"):
    _add(ids, pair[0], pair[1], api, mode)


# Terraform
_grp(["TF-S3-001", "TF-S3-002", "TF-S3-007", "TF-IAM-001", "TF-IAM-002", "TF-LMB-006", "TF-LMB-007",
      "TF-LMB-008", "TF-OIDC-001"], _AC)
_grp(["TF-API-001", "TF-LMB-004"], _AC, "API5", "always")    # unauthenticated API entry point
_grp(["TF-S3-003", "TF-S3-006", "TF-DB-002", "TF-DB-005", "TF-DB-006", "TF-LMB-003", "TF-EKS-002",
      "TF-ENC-001", "TF-ENC-002", "TF-ENC-003", "TF-ENC-004", "TF-KMS-001", "TF-TLS-001", "TF-TLS-002",
      "TF-SEC-002", "TF-SEC-003", "TF-STATE-001", "TF-STATE-004", "TF-LOG-003", "TF-LOG-004"], _CRYPTO)
_grp(["TF-S3-004", "TF-S3-008", "TF-S3-009", "TF-EC2-001", "TF-EC2-002", "TF-NET-001", "TF-NET-002",
      "TF-NET-004", "TF-NET-005", "TF-NET-007", "TF-NET-008", "TF-DB-001", "TF-DB-003", "TF-DB-010",
      "TF-EKS-001", "TF-STATE-002", "TF-STATE-003", "TF-VAR-001", "TF-VAR-003", "TF-ASSET-001",
      "TF-ECS-001", "TF-ECS-003", "TF-CB-001"], _MISCONF)
_grp(["TF-LMB-005"], _MISCONF, "API8", "always")
_grp(["TF-S3-005", "TF-LOG-001", "TF-LOG-002", "TF-LOG-005", "TF-LOG-006", "TF-LOG-007", "TF-LOG-008",
      "TF-LOG-009", "TF-NET-006"], _LOGGING)
_grp(["TF-API-002"], _LOGGING, "API8", "always")             # request/response bodies end up in logs
_grp(["TF-DB-004", "TF-DB-008", "TF-DB-009", "TF-LMB-002", "TF-SEC-001", "TF-VAR-002", "TF-PROV-001",
      "TF-IAM-003", "TF-IAM-004", "TF-IAM-005", "TF-IAM-006", "TF-OIDC-002", "TF-ECS-002", "TF-CB-002"],
     _SECRETS)
_grp(["TF-DB-007", "TF-LMB-001", "TF-ECR-002"], _OUTDATED)
_grp(["TF-SUP-001", "TF-SUP-002", "TF-SUP-003", "TF-SUP-004"], _PINNING)
_grp(["TF-ECR-001", "TF-PROV-002", "TF-TLS-003", "TF-EXEC-002"], _INTEGRITY)
_grp(["TF-EXEC-001"], _INJECTION)                            # variables interpolated into a shell command
# IAM policy documents
_grp(["POL-001", "POL-002", "POL-003", "POL-004", "POL-005", "POL-006", "POL-007", "POL-010"], _AC)
_grp(["POL-008"], _CRYPTO)
_grp(["POL-009"], _SECRETS)
_grp(["POL-011"], _MISCONF)
# GitLab CI
_grp(["GL-001", "GL-011"], _MISCONF)
_grp(["GL-002", "GL-003"], _INJECTION)
_grp(["GL-004", "GL-007", "GL-008", "GL-013"], _SECRETS)
_grp(["GL-005", "GL-TF-003"], _CRYPTO)
_grp(["GL-006", "GL-012"], ("A06", "A04"))                   # security gate missing / non-blocking
_grp(["GL-IMG-001", "GL-INC-001", "GL-INC-002", "GL-INC-003"], _PINNING)
_grp(["GL-TF-001", "GL-TF-002", "GL-TF-004"], _INTEGRITY)
# Shell
_grp(["SH-001", "SH-002", "SH-007"], _INTEGRITY)
_grp(["SH-003"], _INJECTION)
_grp(["SH-004", "SH-023", "SH-025"], _AC)
_grp(["SH-005", "SH-008"], _MISCONF)
_grp(["SH-006", "SH-020", "SH-021", "SH-022"], ("A10", "A04"))  # failure ignored or unchecked
_grp(["SH-009", "SH-011", "SH-012", "SH-013", "SH-014", "SH-024"], _CRYPTO)
_grp(["SH-010", "SH-015", "SH-016", "SH-017"], _LOGGING)
# Repo hygiene
_grp(["REPO-001", "REPO-002", "REPO-004"], _CRYPTO)
_grp(["REPO-003"], _SECRETS)
_grp(["REPO-005"], _MISCONF)

# ---------------------------------------------------------------------------
# Crypto rules (Java / PHP crypto scanners, Bouncy Castle FIPS checks).
# Weak or misused cryptography is A04:2025 / A02:2021. TLS validation off
# follows DNL-CRY-006 (A08, API10 always).
# ---------------------------------------------------------------------------
_grp([f"JC-{n:03d}" for n in (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 14, 15, 17)], _CRYPTO)
_grp(["JC-011"], _INTEGRITY, "API10", "always")
_grp(["JC-013"], _SECRETS, "API2")                           # hardcoded keystore password
_grp(["JC-016", "PHP-009"], _LOGGING)
_grp(["JC-FIPS-001", "JC-FIPS-002", "JC-FIPS-003", "JC-FIPS-004", "JC-FIPS-007"], _CRYPTO)
_grp(["JC-FIPS-005", "JC-FIPS-006", "JC-FIPS-008", "JC-INV-001", "PHP-010"], _OUTDATED)
_grp([f"PHP-{n:03d}" for n in (1, 2, 3, 4, 5, 6, 7, 8, 13, 14, 15)], _CRYPTO)
_grp(["PHP-011"], _AC)
_grp(["PHP-012"], _INTEGRITY, "API10", "always")

# JavaScript / TypeScript engine (checks/jsengine, languages/javascript).
_add(["JS-AUTHZ-001", "JS-AUTHZ-002"], "A01", "A01", "API5")
_add(["JS-AUTHZ-004"], "A01", "A01", "API1")                  # a record named by the request (IDOR-001)
_add(["JS-AUTHZ-005", "JS-AUTHZ-006"], "A06", "A04", "API3")  # mass assignment and exposed fields, as MASS-001
_add(["JS-CFG-001"], "A02", "A05", "API8")
_add(["JS-INJ-001", "JS-INJ-002", "JS-INJ-003", "JS-INJ-004", "JS-INJ-005", "JS-INJ-007"], "A05", "A03", "API8")
_add(["JS-NODE-001"], "A01", "A01", "API9", "always")
_add(["JS-INJ-006"], "A05", "A03", "API8")
_add(["JS-PATH-001", "JS-REDIR-001"], "A01", "A01", None)
_add(["JS-SSRF-001"], "A01", "A10", "API7", "always")
_add(["JS-XSS-001", "JS-XSS-002"], "A05", "A03", None)
_add(["JS-LOG-001"], "A09", "A09", None)
_add(["JS-PROTO-001", "JS-DESER-001"], "A08", "A08", None)
_add(["JS-RES-004"], "A06", "A04", "API4")
_add(["JS-XXE-001"], "A02", "A05", "API8")

# Ruby (languages/ruby)
_add(["RB-AUTHN-001", "RB-AUTHN-002", "RB-AUTHZ-001", "RB-AUTHZ-002", "RB-AUTHZ-003", "RB-AUTHZ-004"], "A01", "A01", "API5")
_add(["RB-CSRF-001"], "A01", "A01", None)
_add(["RB-CFG-001", "RB-CFG-002", "RB-CFG-003", "RB-CFG-004", "RB-CFG-005"], "A02", "A05", "API8")
_add(["RB-CRY-004"], "A04", "A02", "API8")
_add(["RB-SEC-001", "RB-SESS-001", "RB-AUTH-001"], "A07", "A07", "API2")
_add(["RB-DESER-001"], "A08", "A08", None)
_add(["RB-XSS-004"], "A05", "A03", None)
_add(["RB-LOG-001", "RB-LOG-005"], "A09", "A09", None)
_add(["RB-AUTH-003"], "A07", "A07", "API2")
_add(["RB-RES-003"], "A06", "A04", "API4")
_add(["RB-DES-001"], "A06", "A04", "API6", "always")
_add(["RB-INV-001", "RB-INV-002"], "A02", "A05", "API9", "always")
_add(["RB-SCA-001"], "A03", "A06", None)
_add(["RB-SCA-002"], "A03", "A06", "API9", "always")
_add(["RB-SCA-003", "RB-SCA-004", "RB-SCA-005"], "A03", "A08", None)
_add(["RB-XXE-001"], "A02", "A05", "API8")
_add(["RB-CRY-001", "RB-CRY-002", "RB-CRY-003"], "A04", "A02", None)
_add(["RB-AUTH-002", "RB-AUTH-004", "RB-AUTH-005"], "A07", "A07", "API2")
_add(["RB-INT-001", "RB-INT-003"], "A08", "A08", None)
_add(["RB-INT-002"], "A08", "A08", "API10", "always")
_add(["RB-LOG-002", "RB-LOG-004"], "A09", "A09", None)
_add(["RB-ERR-001", "RB-ERR-003", "RB-ERR-004"], "A10", "A04", None)
_add(["RB-ERR-002"], "A10", "A05", "API8")
_add(["RB-MASS-001", "RB-MASS-002"], "A06", "A04", "API3")
_add(["RB-RES-001", "RB-RES-004"], "A06", "A04", "API4")
_add(["RB-INJ-001", "RB-INJ-002", "RB-INJ-003", "RB-INJ-004", "RB-INJ-005"], "A05", "A03", "API8")
_add(["RB-XSS-001", "RB-XSS-002"], "A05", "A03", None)
_add(["RB-XSS-003"], "A05", "A03", None)
_add(["RB-PATH-001", "RB-REDIR-001"], "A01", "A01", None)
_add(["RB-SSRF-001"], "A01", "A10", "API7", "always")
_add(["RB-LOG-003"], "A09", "A09", None)
_add(["RB-CONSUME-001"], "A08", "A08", "API10", "always")

# ---------------------------------------------------------------------------
# Java engine (checks/javaengine). Each row is added by the task that first
# emits the id.
# ---------------------------------------------------------------------------
_add(["JAVA-AUTHZ-001"], "A01", "A01", "API5")
_add(["JAVA-AUTHZ-002"], "A01", "A01", "API5", "api_surface")
_add(["JAVA-AUTHZ-003"], "A01", "A01", "API5")
_add(["JAVA-AUTHZ-005"], "A01", "A01", "API5", "api_surface")
_add(["JAVA-AUTHZ-007"], "A01", "A01", "API5", "api_surface")
_add(["JAVA-AUTHZ-008"], "A01", "A01", "API5")
_add(["JAVA-FW-001"], "A01", "A01", "API9", "always")
_add(["JAVA-PARSE-001"], "A02", "A05", None, "api_surface")
_add(["JAVA-PARSE-002"], "A02", "A05", None, "api_surface")   # older Spring checks did not run
_add(["JAVA-INJ-001", "JAVA-INJ-003"], "A05", "A03", "API8")
_add(["JAVA-PATH-001"], "A01", "A01", None)
_add(["JAVA-SSRF-001"], "A01", "A10", "API7", "always")
_add(["JAVA-SESS-001", "JAVA-SESS-002", "JAVA-SESS-003", "JAVA-SESS-004"], "A07", "A07", "API2")
_add(["JAVA-CRY-001"], "A04", "A02", None)
_add(["JAVA-SCA-001", "JAVA-SCA-003"], "A03", "A06", None)
_add(["JAVA-SCA-002"], "A03", "A06", "API9", "always")
_add(["JAVA-SCA-004", "JAVA-SCA-005", "JAVA-SCA-006"], "A03", "A08", None)
_add(["JAVA-AUTHZ-004"], "A01", "A01", "API1")
_add(["JAVA-AUTHZ-006"], "A01", "A01", "API5", "api_surface")
_add(["JAVA-AUTHZ-009"], "A06", "A04", "API3", "api_surface")
_add(["JAVA-AUTHZ-010"], "A06", "A04", "API3")
_add(["JAVA-SEC-001"], "A07", "A07", "API2")
_add(["JAVA-CRY-003", "JAVA-CRY-004"], "A04", "A02", None)
_add(["JAVA-REDIR-001"], "A01", "A01", None)
_add(["JAVA-XSS-001", "JAVA-XSS-002", "JAVA-VALID-001"], "A05", "A03", None)
_add(["JAVA-XXE-001"], "A02", "A05", "API8")
_add(["JAVA-DESER-001", "JAVA-INT-001"], "A08", "A08", None)
_add(["JAVA-INJ-002", "JAVA-INJ-004", "JAVA-INJ-005", "JAVA-INJ-006", "JAVA-INJ-007", "JAVA-INJ-008"], "A05", "A03", "API8")
_add([f"JAVA-RES-00{n}" for n in (1, 2, 3, 4, 6)], "A06", "A04", "API4")
_add(["JAVA-DES-001"], "A06", "A04", "API6", "always")
_add(["JAVA-CONSUME-001", "JAVA-CONSUME-002"], "A08", "A08", "API10", "always")
_add(["JAVA-LOG-001", "JAVA-LOG-002", "JAVA-LOG-003", "JAVA-LOG-004"], "A09", "A09", None)
_add(["JAVA-ERR-001", "JAVA-ERR-003", "JAVA-ERR-004"], "A10", "A04", None)
_add(["JAVA-ERR-002"], "A10", "A05", "API8")
_add(["JAVA-CSRF-001"], "A01", "A01", None)
_add(["JAVA-CFG-001", "JAVA-CFG-002", "JAVA-CFG-003", "JAVA-CFG-004"], "A02", "A05", "API8", "api_surface")
_add(["JAVA-INV-001", "JAVA-INV-002"], "A02", "A05", "API9", "always")
_add(["JAVA-CRY-002"], "A04", "A02", None)

_PREFIX: list[tuple[str, tuple[str, str, Optional[str], str]]] = []


def _label(key: str, code: str) -> str:
    return f"{code}:{_YEARS[key]} {TITLES[key][code]}"


def owasp_for(check_id: str, api_surface: bool = False) -> dict[str, str]:
    """{"2025": "A05:2025 Injection", "2021": ..., "api2023": ...} or {}."""
    rule = RULES.get(check_id)
    if rule is None:
        for prefix, r in sorted(_PREFIX, key=lambda p: -len(p[0])):
            if check_id.startswith(prefix):
                rule = r
                break
    if rule is None:
        return {}
    c25, c21, api, mode = rule
    out = {"2025": _label("2025", c25), "2021": _label("2021", c21)}
    if api and (mode == "always" or api_surface):
        out["api2023"] = _label("api2023", api)
    return out


# Frameworks whose whole purpose is serving an API, so every finding in the
# scan is on an API surface even when it has no route (project-wide config).
# Frameworks that serve both pages and JSON (Flask, Express, Rails, Spring
# MVC, ASP.NET MVC, net/http) are too vague to guess from the name; those
# analyzers either stamp Route.meta["api_surface"] (Spring: @RestController,
# ASP.NET Core: [ApiController] or a minimal-API route) or stay False.
API_FRAMEWORKS = frozenset({"fastapi", "gin", "grape", "hono", "echo", "fiber", "grpc"})


def api_surface_for(result, finding) -> bool:
    """Whether `finding` sits on an API surface.

    0. The finding itself says so: Finding.api_surface (not None).
    1. Otherwise the finding's route says so explicitly: Route.meta["api_surface"].
    2. A route-less finding follows ScanResult.api_surface when it is set.
    3. Otherwise the scan's framework is API-only (API_FRAMEWORKS).
    4. Otherwise False -- infra, crypto and PL/SQL findings never count.
    """
    if finding.api_surface is not None:
        return finding.api_surface
    route = finding.route
    if route is not None and "api_surface" in route.meta:
        return bool(route.meta["api_surface"])
    if route is None and result.api_surface is not None:
        return result.api_surface
    return result.framework in API_FRAMEWORKS


def tag_results(results) -> None:
    """Fill Finding.owasp on every finding that has none yet.

    Runs after the analyzers (and again after --sca results are appended),
    before any report is written. Findings
    that already carry tags (dotnet_legacy fills its own) are left alone, so
    calling this twice is harmless.
    """
    for result in results:
        for finding in result.findings:
            if not finding.owasp:
                finding.owasp = owasp_for(finding.check_id, api_surface_for(result, finding))
