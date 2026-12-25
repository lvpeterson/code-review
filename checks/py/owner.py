"""Owner framework selection -- Python project-level findings (unparsed-file
fallback findings and the unparsed note) must be emitted exactly once per scan,
so exactly one running Python framework analyzer owns them."""
from __future__ import annotations

from pathlib import Path
from typing import Optional

from checks.py import env
from checks.py.parse import fallback_findings, unparsed_note
from checks.py.project import get_project
from core.models import Finding, ScanResult

# Explicit precedence, not alphabetical.
OWNER_ORDER = ("django", "flask", "fastapi", "generic", "aws_lambda")


def owner_framework(running: list[str]) -> Optional[str]:
    for name in OWNER_ORDER:
        if name in running:
            return name
    return None


def project_level(root: Path, framework: str, peers: Optional[list[str]]) -> tuple[list[Finding], list[str]]:
    """Fallback findings + unparsed note, only when `framework` is the owner."""
    if peers is not None:
        running = list(peers)
    else:
        from languages.python.detector import detect_frameworks
        running = detect_frameworks(root) + [framework]
    if owner_framework(running) != framework:
        return [], []
    project = get_project(root)
    unparsed = project.unparsed
    findings: list[Finding] = []
    for pf in unparsed:
        found = fallback_findings(pf)
        if env.is_test_file(pf.rel):
            found = [f for f in found if str(f.check_id).startswith("SECRET-")]
        findings.extend(found)
    from checks.py.config_model import config_notes
    from checks.py.lambda_response import reply_note
    from checks.py.rulebase import run
    from checks.py.rules import code_findings
    from checks.py.rules_sca import sca_notes
    from checks.py.rules_taint import project_findings
    from checks.py.summaries import get_summaries
    findings.extend(project_findings(project))
    findings.extend(code_findings(project))  # only the owner emits them: once per scan
    cache = get_summaries(project)  # notes after the pass: the budget may have been hit during it
    notes = [n for n in (unparsed_note(unparsed), project.skipped_note(), cache.cut_off_note(),
                         cache.failed_note(), reply_note(project)) if n]
    notes.extend(run(project, (config_notes, sca_notes)))  # a failure is recorded and becomes the failure note
    return findings, notes


def append_project_level(analyzer, result: ScanResult) -> None:
    """Append this analyzer's project-level findings and notes to `result`."""
    findings, notes = project_level(analyzer.target_path, analyzer.framework, analyzer.peer_frameworks)
    from checks.py.merge import collapse
    result._taint_root = analyzer.target_path  # type: ignore[attr-defined]
    result.findings = collapse(result.findings + findings)
    result.notes.extend(notes)
