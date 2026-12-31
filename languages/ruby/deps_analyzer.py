"""The `deps` result: Gemfile and lockfile rules. It has no routes and runs whenever Ruby is detected."""
from __future__ import annotations

from datetime import date

from core.models import Finding
from core.registry import register
from languages.ruby._base import RubyAnalyzerBase
from languages.ruby.engine import rules_sca
from languages.ruby.engine.project import RubyProject


def _today() -> date:
    return date.today()


def build(project: RubyProject) -> tuple[list[Finding], list[str]]:
    table, problems = rules_sca.load_table()
    for reason in problems:
        project.gap(".", 1, reason)
    try:
        return rules_sca.check(project, table, _today())
    except Exception as e:  # noqa: BLE001 -- a failed rule is a gap, never a clean result
        project.gap(".", 1, f"ruby dependency rules failed: {type(e).__name__}: {e}")
        return [], ["Ruby dependencies: known vulnerabilities were not checked by the built-in rules: the rules failed. "
                    "Use --sca for a full check; its own result says whether it ran."]


@register("ruby", "deps")
class DepsAnalyzer(RubyAnalyzerBase):
    pass
