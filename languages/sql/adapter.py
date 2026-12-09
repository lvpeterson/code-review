"""What the SQL dialect analyzers share: turning an engine hit into a Finding, the scan notes
(degraded, over-long and unreadable files, inferred and mixed dialects), one scan per dialect
per run, and the combined report for files that two dialects scan.

A file is scanned by every dialect it has. When two dialects scan the same file (an unmarked
file in a repo with both dialects, or a file with both kinds of marker), the report shows one
hit per (file, line, family): see engine.merge_by_family.
"""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path

from checks.sqlcode import engine, ords, plsql_rules, tsql_rules
from checks.sqlcode.files import read_sql_text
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


_RUN: ContextVar[dict | None] = ContextVar("sql_scan_run", default=None)


@contextmanager
def scan_run():
    """One scan run (one enumerate_target call): the analyzers of the two dialects share one
    scan per dialect inside it. Nothing is kept after it ends, so a later scan of the same
    directory (another path spelling, changed files) always scans fresh."""
    token = _RUN.set({})
    try:
        yield
    finally:
        _RUN.reset(token)


_REPORTING = "reporting"


def set_reporting(frameworks) -> None:
    """Record which dialect analyzers report in this scan run. A hit is merged away for the
    other dialect's hit only when that other analyzer runs too (a forced --framework runs
    one); outside a scan_run, or before this is called, both are assumed to report."""
    run = _RUN.get()
    if run is not None:
        run[_REPORTING] = set(frameworks)


def scan_dialect(classification: Classification, dialect: str, root: Path) -> engine.ScanOutcome:
    """The scan of every file of `dialect`. Inside a scan_run the outcome is made once per
    root and dialect, so the other dialect's analyzer reads it for the files they share."""
    run = _RUN.get()
    key = (str(root), dialect)
    if run is not None and key in run:
        return run[key]
    if dialect == "plsql":
        out = engine.scan_files(classification.files_for("plsql"), plsql_rules.RULES, PLSQL)
    else:
        out = tsql_rules.scan_paths(classification.files_for("tsql"))
    if run is not None:
        run[key] = out
    return out


def _outside_source_hits(path: Path, spans: list[tuple[int, int]]) -> dict[int, list[engine.SqlHit]]:
    """The PL/SQL hits of the file once every literal `p_source` is blanked out (the hits whose match lies
    outside the literals, code before or after one on its boundary lines included), deduped like the main
    scan, by line."""
    text = "\n".join(read_sql_text(path).splitlines())
    chars = list(text)
    for a, b in spans:
        for i in range(max(a, 0), min(b, len(chars))):
            if chars[i] != "\n":
                chars[i] = " "
    hits, _d, _u, _l = engine.scan_text("".join(chars), str(path), plsql_rules.RULES, PLSQL, engine.ProjectFacts())
    by_line: dict[int, list[engine.SqlHit]] = {}
    for h in engine.dedup(hits, prefer_confirm=PLSQL.name == "tsql", keep_apart=PLSQL.keep_apart):
        by_line.setdefault(h.line_no, []).append(h)
    return by_line


def _without_embedded(hits: list[engine.SqlHit], classification: Classification) -> list[engine.SqlHit]:
    """Drop the PL/SQL hits that lie inside an ORDS handler's literal `p_source`: the ORDS analyzer scans
    that source on its own and reports its hits under the handler's route. On a line the literal overlaps,
    the main scan's hit is replaced by the hits of a rescan with the literal blanked out (code on the line
    before the literal starts or after it closes), so a rule that only fired outside the literal is not lost
    when it was folded into a hit from inside. Only called when the ORDS analyzer reports in this run; a
    forced `--framework plsql` keeps every hit."""
    ords_files = {str(p) for p in classification.files_for("ords")}
    if not ords_files:
        return hits
    line_spans: dict[str, list[tuple[int, int]]] = {}
    outside: dict[str, dict[int, list[engine.SqlHit]]] = {}
    emitted: set[tuple[str, int]] = set()
    kept = []
    for h in hits:
        if h.file in ords_files:
            if h.file not in line_spans:
                try:
                    line_spans[h.file] = ords.source_line_spans(Path(h.file))
                except OSError:
                    line_spans[h.file] = []
            if any(a <= h.line_no <= b for a, b in line_spans[h.file]):
                if h.file not in outside:
                    try:
                        outside[h.file] = _outside_source_hits(Path(h.file), ords.source_spans(Path(h.file)))
                    except OSError:
                        outside[h.file] = {}
                if (h.file, h.line_no) not in emitted:
                    emitted.add((h.file, h.line_no))
                    kept.extend(outside[h.file].get(h.line_no, []))
                continue
        kept.append(h)
    return kept


def findings_for(root: Path, classification: Classification, dialect: str,
                 outcome: engine.ScanOutcome) -> list[Finding]:
    """The findings of one dialect's analyzer: its hits, with the hits of the other dialect on
    the files both scan merged in (one hit per file, line and family; the other id is named)."""
    other = "tsql" if dialect == "plsql" else "plsql"
    shared = set(classification.files_for("plsql")) & set(classification.files_for("tsql"))
    hits = outcome.hits
    run = _RUN.get()
    reporting = run.get(_REPORTING) if run is not None else None
    if dialect == "plsql" and (reporting is None or "ords" in reporting):
        hits = _without_embedded(hits, classification)
    if shared and (reporting is None or other in reporting):
        other_hits = [h for h in scan_dialect(classification, other, root).hits if Path(h.file) in shared]
        hits = engine.merge_by_family(hits, other_hits)
    return [hit_to_finding(h, str(Path(h.file).relative_to(root))) for h in hits]
