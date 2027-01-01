"""The `config` result of a Ruby project: rules that read settings and
secrets. It has no routes and runs whenever Ruby is detected, so a project
with no web app still has its secrets checked."""
from __future__ import annotations

from core.models import Finding
from core.registry import register
from languages.ruby._base import RubyAnalyzerBase
from languages.ruby.engine.project import RubyProject
from languages.ruby.engine.rules_config import config_findings
from languages.ruby.engine.rules_secrets import secret_findings


NOTES = ["Ruby secrets: a password literal with spaces is not reported (it reads like a label), except in "
         "`http_basic_authenticate_with`; search for such values by hand."]


def build(project: RubyProject) -> list[Finding]:
    found: list[Finding] = []
    for name, rule in (("configuration", config_findings), ("secret", secret_findings)):
        try:
            found += rule(project)
        except Exception as e:  # noqa: BLE001 -- a failed rule is a gap, never a clean result
            project.gap(".", 1, f"ruby {name} rules failed: {type(e).__name__}: {e}")
    return found


@register("ruby", "config")
class ConfigAnalyzer(RubyAnalyzerBase):
    pass
