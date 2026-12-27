"""Registry and entry points of the Python configuration and API rules.

A task that adds a rule appends it to the tuple of its kind:
  CODE_RULES       (project) -> list[Finding]               run once, by the owner framework
  FRAMEWORK_RULES  (project, routes, framework) -> list     run by each web framework analyzer
  LAMBDA_RULES     (project, entry_points) -> list          run by the Lambda analyzer

A Lambda rule sets `api_surface` itself (True when a handler that reaches the code has an API
trigger by `lambda_analyzer._is_api_trigger`, else False); `stamp_api_surface` keeps it.
"""
from __future__ import annotations

from checks.py import rulebase
from checks.py.project import PyProject
from checks.py.rules_config_django import django_config
from checks.py.rules_config_web import asgi_config, cookie_calls, flask_config, logging_disabled
from checks.py.rules_crypto import crypto_calls, secret_scan, tls_calls
from checks.py.rules_csrf import django_csrf, flask_csrf
from checks.py.rules_integrity import (dynamic_code, insecure_upstream, runtime_install, signed_data,
                                       template_integrity)
from checks.py.rules_errors import error_detail, fail_open, swallowed_errors
from checks.py.rules_logging import auth_failure_logging, sensitive_logging
from checks.py.rules_flows import business_flows, lambda_flows
from checks.py.rules_inventory import api_versions, debug_endpoints, django_admin, docs_exposed
from checks.py.rules_object import lambda_object_authz, object_authz
from checks.py.rules_property import (exposure, function_level, lambda_function_level, lambda_mass_assignment,
                                      mass_assignment)
from checks.py.rules_sca import end_of_life, vulnerable_dependencies
from checks.py.rules_sca_hygiene import (install_time_code, mutable_reference, no_lock_or_hashes, unpinned,
                                         untrusted_index)
from checks.py.rules_resources import (decompression, http_timeouts, lambda_decompression, lambda_pagination,
                                       lambda_regex, pagination, regex_literals)
from checks.py.rules_session import jwt_rules, password_hashing, session_fixation, timing_compare

CODE_RULES: tuple = (secret_scan, crypto_calls, tls_calls, jwt_rules, password_hashing, session_fixation,
                     timing_compare, cookie_calls, logging_disabled,
                     swallowed_errors, fail_open, sensitive_logging,
                     http_timeouts, template_integrity, dynamic_code, signed_data, runtime_install, insecure_upstream,
                     vulnerable_dependencies, unpinned, untrusted_index, mutable_reference, no_lock_or_hashes,
                     install_time_code, end_of_life)
FRAMEWORK_RULES: tuple = (django_config, django_csrf, flask_csrf, flask_config, asgi_config,
                          error_detail, auth_failure_logging, object_authz,
                          mass_assignment, exposure, function_level,
                          regex_literals, pagination, decompression,
                          business_flows, docs_exposed, api_versions, debug_endpoints, django_admin)
LAMBDA_RULES: tuple = (lambda_object_authz, lambda_mass_assignment, lambda_function_level,
                       lambda_regex, lambda_pagination, lambda_decompression, lambda_flows)


def code_findings(project: PyProject) -> list:
    """Code-rule findings, computed once per project. The objects are shared: copy before changing."""
    hit = project.__dict__.get("_code_findings")
    if hit is None:
        hit = rulebase.run(project, CODE_RULES)
        for f in hit:
            f._code_rule = True  # type: ignore[attr-defined]  # lets merge attribute and dedupe them
        project.__dict__["_code_findings"] = hit
    return list(hit)


def framework_findings(project: PyProject, routes: list, framework: str) -> list:
    return rulebase.run(project, FRAMEWORK_RULES, routes, framework)


def lambda_rule_findings(project: PyProject, entry_points: list) -> list:
    found = rulebase.run(project, LAMBDA_RULES, entry_points)
    for f in found:
        f._lambda_rule = True  # type: ignore[attr-defined]  # merge collapses only true duplicates
    return found
