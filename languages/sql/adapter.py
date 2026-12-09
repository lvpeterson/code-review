"""What the SQL dialect analyzers share: turning an engine hit into a Finding, the scan notes
(degraded, over-long and unreadable files, inferred and mixed dialects), one scan per dialect
per target, and the combined report for files that two dialects scan.

A file is scanned by every dialect it has. When two dialects scan the same file (an unmarked
file in a repo with both dialects, or a file with both kinds of marker), the report shows one
hit per (file, line, family): see engine.merge_by_family.
"""
from __future__ import annotations

from pathlib import Path

from checks.sqlcode import engine, plsql_rules, tsql_rules
from checks.sqlcode.dialect import PLSQL, Classification
from core.models import Finding, ScanResult

_SEVERITY = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}


def hit_to_finding(hit: engine.SqlHit, relative_file: str) -> Finding:
    guidance = hit.block_note or hit.rule.note
    if hit.block_note and hit.rule.note:
        guidance = f"{hit.block_note} {hit.rule.note}"
    return Finding(
        check_id=hit.rule.id,
        severity=_SEVERITY[hit.rule.severity],
        title=f"{hit.rule.category}: {hit.title}",
        description=guidance,
        file=relative_file,
        line=hit.line_no,
        route=None,
        confidence=hit.confidence,
    )


def add_scan_notes(result: ScanResult, outcome: engine.ScanOutcome, classification: Classification,
                   dialect: str, root: Path) -> None:
    """Append one note to result.notes for every file the scan did not read or match in full,
    and for the files whose dialect was inferred or mixed. Nothing is skipped silently."""
    unterminated = set(outcome.unterminated_files)
    long_lines = set(outcome.long_line_files)
    for name in sorted(outcome.degraded_files):
        rel = Path(name).relative_to(root)
        if name in long_lines:
            result.notes.append(
                f"{rel}: a line longer than {engine.MAX_LINE_CHARS} characters was not "
                "pattern-matched (generated or minified code?); review that file by hand")
            if name not in unterminated:
                continue
        if name in unterminated:
            result.notes.append(
                f"{rel}: an unterminated string literal or comment was found; text after it "
                "may not have been fully scanned; unit-scoped checks ran at file "
                "scope and hits there are marked REVIEW")
        else:
            result.notes.append(
                f"{rel}: unit structure could not be parsed; "
                "unit-scoped checks ran at file scope and their hits are marked REVIEW")
    for name in sorted(outcome.unreadable_files):
        rel = Path(name).relative_to(root)
        result.notes.append(
            f"{rel}: the file could not be read and was not scanned; review that file by hand")
    files = set(classification.files_for(dialect))
    for path in sorted(classification.inferred & files):
        result.notes.append(
            f"dialect inferred from the rest of the repo: {path.relative_to(root)}")
    for path in sorted(classification.mixed & files):
        result.notes.append(
            f"mixed dialect markers: {path.relative_to(root)}")


def scan_dialect(classification: Classification, dialect: str) -> engine.ScanOutcome:
    """The scan of every file of `dialect`, made once per classification: the analyzer of the
    other dialect reads the same outcome for the files they share."""
    out = classification.scans.get(dialect)
    if out is None:
        if dialect == "plsql":
            out = engine.scan_files(classification.files_for("plsql"), plsql_rules.RULES, PLSQL)
        else:
            out = tsql_rules.scan_paths(classification.files_for("tsql"))
        classification.scans[dialect] = out
    return out


def findings_for(root: Path, classification: Classification, dialect: str,
                 outcome: engine.ScanOutcome) -> list[Finding]:
    """The findings of one dialect's analyzer: its hits, with the hits of the other dialect on
    the files both scan merged in (one hit per file, line and family; the other id is named)."""
    other = "tsql" if dialect == "plsql" else "plsql"
    shared = set(classification.files_for("plsql")) & set(classification.files_for("tsql"))
    hits = outcome.hits
    if shared:
        other_hits = [h for h in scan_dialect(classification, other).hits if Path(h.file) in shared]
        hits = engine.merge_by_family(hits, other_hits)
    return [hit_to_finding(h, str(Path(h.file).relative_to(root))) for h in hits]
