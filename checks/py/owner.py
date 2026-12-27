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


_BY_COLUMN = "DynamoDB calls taken as the caller's own because of a column name: "


def _column_note(project) -> None:
    """One note, on the owner's result, for the reads, deletes and queries that only the name of a
    column cleared. Every analyzer adds to the same set of call sites and rewrites the note."""
    notes = project.__dict__.get("_owner_notes_list")
    if notes is None:
        return
    count = len(project.__dict__.get("_dynamo_by_column", ()))
    notes[:] = [n for n in notes if not n.startswith(_BY_COLUMN)]
    if count:
        notes.append(f"{_BY_COLUMN}{count}. The column name (for example `user_id`) says it holds the owner, and no "
                     "table definition could be tied to these calls, so check that the column does hold the owner.")


def project_level(root: Path, framework: str, peers: Optional[list[str]]) -> tuple[list[Finding], list[str]]:
    """Fallback findings + unparsed note, only when `framework` is the owner."""
    if peers is not None:
        running = list(peers)
    else:
        from languages.python.detector import detect_frameworks
        running = detect_frameworks(root) + [framework]
    project = get_project(root)
    if owner_framework(running) != framework:
        _column_note(project)  # the owner may have run already
        return [], []
    unparsed = project.unparsed
    findings: list[Finding] = []
    for pf in unparsed:
        found = fallback_findings(pf)
        if env.is_test_file(pf.rel):
            found = [f for f in found if str(f.check_id).startswith("SECRET-")]
        findings.extend(found)
    from checks.py.config_model import config_notes
    from checks.py.gap_notes import gap_notes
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
    notes.extend(run(project, (gap_notes,), running))
    project.__dict__["_owner_notes_list"] = notes
    _column_note(project)
    return findings, notes


def append_project_level(analyzer, result: ScanResult) -> None:
    """Append this analyzer's project-level findings and notes to `result`."""
    findings, notes = project_level(analyzer.target_path, analyzer.framework, analyzer.peer_frameworks)
    from checks.py.merge import collapse
    result._taint_root = analyzer.target_path  # type: ignore[attr-defined]
    result.findings = collapse(result.findings + findings)
    result.notes.extend(notes)
    if notes:  # the owner: later analyzers rewrite the note on this list
        project = get_project(analyzer.target_path)
        project.__dict__["_owner_notes_list"] = result.notes
        _column_note(project)
