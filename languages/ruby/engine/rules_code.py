"""The Ruby rules that read code and need no request flow (`code_findings`)."""
from __future__ import annotations

from core.models import Finding, Route
from languages.ruby.engine import rules_crypto, rules_data, rules_errors, rules_login
from languages.ruby.engine.code_walk import Out
from languages.ruby.engine.project import RubyProject

_MODULES = (rules_crypto, rules_errors, rules_login, rules_data)


# what the rules can miss without a finding or a gap
LIMITS = ("Ruby code rules can miss: a webhook whose HMAC, library `verify*` call or key lookup does not really decide "
          "(RB-INT-003); a rescue that ends in a call only named like a refusal (RB-ERR-003); a list where `limit`, a "
          "page or the current user appears elsewhere in the action (RB-RES-001); a secret compared with a literal "
          "under 8 characters (RB-AUTH-002).")


def code_notes(project: RubyProject) -> list[str]:
    """For the scan's notes; call it after `code_findings`."""
    unread = project.cache.get("rb_unread_tables")
    return [LIMITS] + ([unread] if unread else [])


def code_findings(project: RubyProject, routes: list[Route]) -> list[Finding]:
    out = Out()
    for module in _MODULES:
        for rule in module.RULES:
            try:
                rule(project, routes, out)
            except Exception as e:  # noqa: BLE001 -- a failed rule is a gap, never a clean result
                project.gap(".", 1, f"ruby {rule.__name__} rule failed: {type(e).__name__}: {e}")
    return out.all()
