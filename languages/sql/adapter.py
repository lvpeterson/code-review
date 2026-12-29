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


def _outside_source_hits(path: Path, spans: list[tuple[int, int]]) -> list[engine.SqlHit]:
    """The PL/SQL hits of an ORDS file scanned with every literal `p_source` blanked out (same length,
    newlines kept), deduped like the main scan. The PL/SQL masker does not know `q'[..]'` quotes, so an
    apostrophe inside a handler source would otherwise change how all the later code is read."""
    text = "\n".join(read_sql_text(path).splitlines())
    chars = list(text)
    for a, b in spans:
        for i in range(max(a, 0), min(b, len(chars))):
            if chars[i] != "\n":
                chars[i] = " "
    hits, _d, _u, _l = engine.scan_text("".join(chars), str(path), plsql_rules.RULES, PLSQL, engine.ProjectFacts())
    return engine.dedup(hits, prefer_confirm=PLSQL.name == "tsql", keep_apart=PLSQL.keep_apart)


def _without_embedded(hits: list[engine.SqlHit], classification: Classification) -> list[engine.SqlHit]:
    """The PL/SQL hits of an ORDS file that has handler sources: the file's hits come from a scan of its
    text with every literal `p_source` blanked out. A handler source is scanned on its own by the ORDS
    analyzer and reported under its route, so the PL/SQL copy has no hit inside it; blanking also keeps the
    PL/SQL masker (which does not understand `q'[..]'`) from misreading the code after a source. Code on a
    line a literal touches is still scanned. Only called when the ORDS analyzer reports in this run; a
    forced `--framework plsql` keeps every hit."""
    rescans: dict[str, list[engine.SqlHit]] = {}
    for p in classification.files_for("ords"):
        try:
            spans = ords.source_spans(p)
            if spans:
                rescans[str(p)] = _outside_source_hits(p, spans)
        except OSError:
            continue
    if not rescans:
        return hits
    kept: list[engine.SqlHit] = []
    done: set[str] = set()
    for h in hits:
        if h.file in rescans:
            if h.file not in done:
                done.add(h.file)
                kept.extend(rescans[h.file])
            continue
        kept.append(h)
    for f, hs in rescans.items():
        if f not in done:
            kept.extend(hs)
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
        try:
            partner = scan_dialect(classification, other, root)
        except MemoryError:
            raise
        except Exception:
            # Nothing is folded away. The other dialect's analyzer runs the same scan and is the one that fails.
            if reporting is None:
                raise
        else:
            hits = engine.merge_by_family(hits, [h for h in partner.hits if Path(h.file) in shared])
    return [hit_to_finding(h, str(Path(h.file).relative_to(root))) for h in hits]
