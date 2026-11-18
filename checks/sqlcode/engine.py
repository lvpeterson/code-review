"""SQL rule engine -- dialect-neutral. Regex rules run over comment/string
masked text; the masking, enclosing-unit extraction and ||-chain analysis are
supplied by a DialectProfile (see dialect.py), so another dialect only has to
provide its own profile and rule list.

Run by `languages/sql/plsql_analyzer.py`, which converts each SqlHit
into a core.models.Finding. The rule sets live next to this file
(plsql_rules.py today).
"""
from __future__ import annotations

import bisect
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable

from checks.sqlcode.files import read_sql_text

@dataclass
class Rule:
    id: str
    category: str
    severity: str          # HIGH | MEDIUM | LOW
    description: str
    pattern: str
    note: str = ""
    # .txt only counts once looks_like_sql() says so -- see files.iter_sql_files.
    file_exts: tuple = (".sql", ".pls", ".pkb", ".pks", ".pck", ".fnc", ".prc", ".trg", ".typ", ".txt")
    # If block_suppress is set the finding is dropped when the pattern matches
    # anywhere in the extracted enclosing program-unit body.
    block_suppress: str | None = None
    # If block_require is set the finding is dropped when the pattern does NOT
    # match anywhere in the enclosing body.
    block_require: str | None = None
    # Human-readable reason shown when a finding survives block checking.
    block_note: str | None = None
    # CONFIRM → block analysis is confident enough to call it real
    # REVIEW  → manual verification still needed
    confidence: str = "CONFIRM"
    # When True the initial per-line pattern match runs against the
    # comment-only-masked text (string literal contents are visible). Use this
    # only for rules whose pattern must see inside a string value, e.g.
    # PLSQL-CRED-001 which matches password := 'literal'. For all other rules leave
    # False so that keywords appearing inside a string literal (e.g.
    # 'EXECUTE IMMEDIATE ...' inside a log message) cannot cause false
    # positives. Block-check suppression patterns always run on comment-masked
    # text regardless of this flag.
    match_in_strings: bool = False
    # When True: if the ||-joined operand chain (spanning wrapped lines) is built
    # entirely from string/numeric literals the finding is suppressed -- literal-only
    # concatenation inside EXECUTE IMMEDIATE is not injectable.
    literal_concat_suppress: bool = False
    # For literal_concat_suppress rules: sub-pattern that locates the point inside
    # the match where the || operand chain actually starts. When None the chain
    # starts at the first single-quote in the match span.
    chain_anchor_pattern: str | None = None
    # What block_suppress / block_require are checked against:
    #   "unit"    → the whole enclosing PROCEDURE/FUNCTION/TRIGGER/PACKAGE BODY
    #   "handler" → only the exception handler starting at the matched line,
    #               up to the next sibling WHEN ... THEN or the closing END
    block_scope: str = "unit"
    # Name of a function in POST_CHECKS that gets the match plus the whole
    # file (both masked views) and decides whether the finding is kept. For
    # rules a per-line regex can't express on its own: following a variable
    # back to its assignment, splitting a call's argument into || operands,
    # reading a unit header that wraps onto several lines. When it keeps the
    # finding, block_note is attached as the explanation.
    post_check: str | None = None
    # When True the pattern is matched against the whole statement (from just
    # after the previous ';' or '/' line to the next ';'), newlines collapsed to
    # spaces, instead of one line at a time, so a statement wrapped over several
    # lines still fires. The hit is reported at the line where the match starts,
    # one hit per statement. Other rules match single-line statements only.
    match_statement: bool = False


# A line longer than this is never pattern-matched (regex time on a pathological
# line grows quickly); the file is reported as degraded so it is never silently clean.
MAX_LINE_CHARS = 20_000

DEGRADED_NOTE = "Unit structure could not be parsed; checked at file scope."
UNTERMINATED_NOTE = (
    "An unterminated string literal or comment was found; text after it may not "
    "have been fully scanned, and hits there are marked REVIEW. Checked at file scope.")

SEV_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}


@dataclass
class SqlHit:
    rule:       Rule
    file:       str
    line_no:    int
    line:       str
    confidence: str = "CONFIRM"
    block_note: str | None = None
    # Other rule IDs that fired on this same line and were folded into this
    # hit by dedup(). Lives on the hit, never on the shared Rule object.
    also_matched: list[str] = field(default_factory=list)

    @property
    def title(self) -> str:
        if not self.also_matched:
            return self.rule.description
        return f"{self.rule.description}  [also matched: {', '.join(self.also_matched)}]"


@dataclass
class ProjectFacts:
    """Cross-file facts a post-check may consult. Empty for now."""
    values: dict[str, set[str]] = field(default_factory=dict)


@dataclass(frozen=True)
class DialectProfile:
    name: str
    # (lines, mask_strings) -> (masked lines, unterminated)
    mask: Callable[[list[str], bool], tuple[list[str], bool]]
    # (masked_lines, match_line_idx) -> (first, last, ok)
    block_bounds: Callable[[list[str], int], tuple[int, int, bool]]
    # (masked_lines, text_lines, match_line_idx) -> (text, ok)
    handler_block: Callable[[list[str], list[str], int], tuple[str, bool]]
    # (text, start_idx) -> True when a non-literal operand is in the chain
    chain_contains_variable: Callable[[str, int], bool]
    concat_op: str


@dataclass
class ScanOutcome:
    hits: list[SqlHit]
    degraded_files: list[str]
    # Subset of degraded_files whose masking ended inside a literal or comment.
    unterminated_files: list[str] = field(default_factory=list)
    # Subset of degraded_files with at least one line over MAX_LINE_CHARS.
    long_line_files: list[str] = field(default_factory=list)


def find_chain_start_col(rule: Rule, match: re.Match) -> int:
    """
    Column (within the matched line) where the || operand chain starts.
    If chain_anchor_pattern is set we start right after that anchor match;
    otherwise we start at the first single-quote in the match span (the
    opening of the first string literal in the SQL text being built).
    """
    span = match.group()
    if rule.chain_anchor_pattern:
        anchor = re.search(rule.chain_anchor_pattern, span)
        if anchor:
            return match.start() + anchor.end()
        return match.start()
    q = re.search(r"'", span)
    return match.start() + (q.start() if q else 0)


# -- Post checks (Rule.post_check) ---------------------------------------------
@dataclass
class FileView:
    """Both masked views of one file, per-line and joined. Masking is
    length-preserving, so a single offset indexes into either joined string,
    and fully_masked keeps literal quotes (see dialect.py), so walking it
    sees exactly where each literal starts and ends while comment_masked
    supplies the actual operand text."""
    fully_masked:   list[str]
    comment_masked: list[str]
    joined_fm:      str
    joined_cm:      str
    offsets:        list[int]   # offsets[i] = start of line i in either joined string
    dialect:        DialectProfile
    degraded:       bool = False    # masking ended inside a comment or literal
    # Line indexes whose enclosing-unit / handler lookup was not ok (a guessed
    # unit). Filled by apply_block_check and by post-checks.
    unsound_lines:  set[int] = field(default_factory=set)
    # Per-file scratch for post-checks (e.g. per-unit indexes), keyed by the check.
    cache:          dict = field(default_factory=dict)


# name -> fn(match, line_idx, view, facts) -> bool. Dialect rule modules
# register into this on import (plsql_rules for Oracle).
POST_CHECKS: dict[str, Callable[[re.Match, int, FileView, ProjectFacts], bool]] = {}


# -- Block check ---------------------------------------------------------------
def apply_block_check(
    rule:     Rule,
    view:     "FileView",
    line_idx: int,
) -> tuple[bool, str | None]:
    """
    Returns (keep_finding, block_note).
    keep_finding=False means the check determined it is a false positive.
    """
    if rule.block_suppress is None and rule.block_require is None:
        return True, None

    if rule.block_scope == "handler":
        block, ok = view.dialect.handler_block(
            view.fully_masked, view.comment_masked, line_idx)
    else:
        first, last, ok = view.dialect.block_bounds(view.fully_masked, line_idx)
        # The text comes from comment-only masked lines so real string-literal
        # arguments (e.g. the 'EXCEPTION' keyword in a RAISE_APPLICATION_ERROR
        # call) remain visible to block_suppress / block_require patterns.
        block = "\n".join(view.comment_masked[first:last + 1])

    if not ok:
        view.unsound_lines.add(line_idx)
    if view.degraded or not ok:
        # Unit structure is a guess: never suppress on it. A required pattern
        # is looked for in the whole file; a hit that survives is REVIEW.
        if rule.block_require and not re.search(rule.block_require, view.joined_cm):
            return False, None
        lead = UNTERMINATED_NOTE if view.degraded else DEGRADED_NOTE
        note = lead if not rule.block_note else f"{lead} {rule.block_note}"
        return True, note

    if rule.block_require and not re.search(rule.block_require, block):
        return False, None   # required pattern absent -> suppress

    if rule.block_suppress and re.search(rule.block_suppress, block):
        return False, None   # suppression pattern present -> false positive

    return True, rule.block_note


# ── Deduplication ─────────────────────────────────────────────────────────────
def dedup(findings: list[SqlHit]) -> list[SqlHit]:
    """
    When multiple rules fire on the exact same (file, line), keep only the
    highest-severity one and record the extra rule IDs on that hit's
    also_matched (shown via SqlHit.title). Never mutates the shared Rule --
    appending to rule.description here used to leak "[also matched: ...]"
    into every later hit of that rule and into the SARIF rule descriptors.
    """
    grouped: dict[tuple, list[SqlHit]] = defaultdict(list)
    for f in findings:
        grouped[(f.file, f.line_no)].append(f)

    result = []
    for _, group in grouped.items():
        group.sort(key=lambda f: SEV_ORDER[f.rule.severity])
        primary = group[0]
        primary.also_matched = [g.rule.id for g in group[1:]]
        result.append(primary)
    return result


# -- Statements ----------------------------------------------------------------
_STMT_BOUNDARY_RE = re.compile(r";|(?m:^[ \t]*/[ \t]*$)")


def iter_statements(joined_fm: str):
    """(start, end) spans of the statements in the fully-masked joined text: from
    just after the previous ';' (or a line that is only '/', or the file start)
    to the next ';' inclusive (or a '/' line, exclusive, or the end of file).
    Strings and comments are blanked there, so a ';' inside either never splits."""
    start = 0
    for m in _STMT_BOUNDARY_RE.finditer(joined_fm):
        if m.group() == ";":
            yield start, m.end()
            start = m.end()
        else:
            if m.start() > start:
                yield start, m.start()
            start = m.end()
    if start < len(joined_fm):
        yield start, len(joined_fm)


def _statement_matches(rx: re.Pattern, flat: str, offsets: list[int],
                       statements: list[tuple[int, int]]):
    """Yield (line index, match) per statement whose flattened text matches the
    pattern. The match is re-run on text starting at the line of the match, with
    the part of the statement before that line's start dropped and the part before
    the statement on that line blanked, so match.start() is a column within the
    line (the post-checks and the chain walker expect that) and cannot match
    earlier statements on the same line."""
    for s, e in statements:
        first = rx.search(flat, s, e)
        if not first:
            continue
        line_idx = bisect.bisect_right(offsets, first.start()) - 1
        seg = offsets[line_idx]
        sliced = " " * max(0, s - seg) + flat[max(s, seg):e]
        match = rx.search(sliced)
        if match:
            yield line_idx, match


def _line_matches(rule: Rule, use_cm: bool, comment_masked: list[str],
                  fully_masked: list[str], long_idx: set[int]):
    """Yield (line index, match) for each line the rule pattern matches."""
    src = comment_masked if use_cm else fully_masked
    for idx, check_line in enumerate(src):
        if idx in long_idx or not check_line.strip():
            continue
        match = re.search(rule.pattern, check_line, re.IGNORECASE)
        if match:
            yield idx, match


# -- Scanner -------------------------------------------------------------------
def scan_file(
    path:    Path,
    rules:   list[Rule],
    dialect: DialectProfile,
    facts:   ProjectFacts,
) -> tuple[list[SqlHit], bool, bool, bool]:
    """Returns (hits, degraded, unterminated, long_lines). degraded is True when
    masking ended unterminated, any block/handler/post-check unit lookup was not
    ok, or a line was over MAX_LINE_CHARS (such a line is not pattern-matched);
    unterminated is True when masking ended inside a literal or comment."""
    findings: list[SqlHit] = []
    try:
        text = read_sql_text(path)
    except Exception:
        return findings, False, False, False

    lines = text.splitlines()
    long_idx = {i for i, ln in enumerate(lines) if len(ln) > MAX_LINE_CHARS}

    # comment-only masked: rules fire against this (string contents preserved)
    comment_masked, cm_unterminated = dialect.mask(lines, False)
    # fully masked: used for BEGIN/END depth counting only
    fully_masked, fm_unterminated = dialect.mask(lines, True)

    # Single joined string for cross-line || chain analysis.
    # Always built from comment_masked (strings visible) so the chain walker
    # can identify string-literal operands correctly, even when the trigger
    # pattern ran against fully_masked. Masking is length-preserving so
    # per-line column offsets are valid for both masked views.
    cm_offsets: list[int] = []
    _off = 0
    for cml in comment_masked:
        cm_offsets.append(_off)
        _off += len(cml) + 1
    joined_cm = "\n".join(comment_masked)
    view = FileView(
        fully_masked=fully_masked,
        comment_masked=comment_masked,
        joined_fm="\n".join(fully_masked),
        joined_cm=joined_cm,
        offsets=cm_offsets,
        dialect=dialect,
        degraded=bool(cm_unterminated or fm_unterminated),
    )
    file_degraded = view.degraded or bool(long_idx)

    statements: list[tuple[int, int]] | None = None
    flat_views: dict[bool, str] = {}

    def flat_of(use_cm: bool) -> str:
        # Newlines -> spaces (length preserving); over-long lines blanked.
        if use_cm not in flat_views:
            src = comment_masked if use_cm else fully_masked
            flat_views[use_cm] = " ".join(
                " " * len(ln) if k in long_idx else ln for k, ln in enumerate(src))
        return flat_views[use_cm]

    for rule in rules:
        if not any(str(path).lower().endswith(ext) for ext in rule.file_exts):
            continue

        # Which masked view to trigger against:
        #   comment_masked (strings visible) -- when the rule needs to see
        #     string literal content (PLSQL-CRED-001 etc.) OR when it has
        #     literal_concat_suppress (chain anchor must land on the first
        #     quote, not on blanked-out space where the string was).
        #   fully_masked (strings blanked) -- for all other rules, so that
        #     keywords that happen to appear inside a string literal (e.g.
        #     'EXECUTE IMMEDIATE...' in a log message) can't false-positive.
        use_cm = rule.match_in_strings or rule.literal_concat_suppress
        if rule.match_statement:
            if statements is None:
                statements = list(iter_statements(view.joined_fm))
            candidates = _statement_matches(
                re.compile(rule.pattern, re.IGNORECASE), flat_of(use_cm),
                cm_offsets, statements)
        else:
            candidates = _line_matches(rule, use_cm, comment_masked, fully_masked, long_idx)

        for line_idx, match in candidates:
            i = line_idx + 1
            raw_line = lines[line_idx]

            # Literal-only || chain → safe, suppress.
            # The chain walker must always run against comment-masked text
            # (strings visible) so it can identify 'literal' operands even
            # when the trigger pattern matched against fully-masked text.
            # Positions are compatible because masking is length-preserving.
            if rule.literal_concat_suppress:
                col         = find_chain_start_col(rule, match)
                chain_start = cm_offsets[i - 1] + col
                if not dialect.chain_contains_variable(joined_cm, chain_start):
                    continue

            if rule.post_check and not POST_CHECKS[rule.post_check](match, i - 1, view, facts):
                continue

            keep, block_note = apply_block_check(rule, view, i - 1)
            if not keep:
                continue
            if rule.post_check:
                block_note = block_note or rule.block_note

            confidence = rule.confidence
            if view.degraded or (i - 1) in view.unsound_lines:
                confidence = "REVIEW"
                lead = UNTERMINATED_NOTE if view.degraded else DEGRADED_NOTE
                if not (block_note or "").startswith(lead):
                    block_note = f"{lead} {block_note}" if block_note else lead

            findings.append(SqlHit(
                rule=rule,
                file=str(path),
                line_no=i,
                line=raw_line.rstrip(),
                confidence=confidence,
                block_note=block_note,
            ))

    return (findings, file_degraded or bool(view.unsound_lines),
            view.degraded, bool(long_idx))


def scan_files(
    paths:   Iterable[Path],
    rules:   list[Rule],
    dialect: DialectProfile,
) -> ScanOutcome:
    facts = ProjectFacts()
    all_findings: list[SqlHit] = []
    degraded: list[str] = []
    unterminated: list[str] = []
    long_lines: list[str] = []
    for path in paths:
        hits, was_degraded, was_unterminated, was_long = scan_file(path, rules, dialect, facts)
        if was_long:
            long_lines.append(str(path))
        all_findings.extend(hits)
        if was_degraded:
            degraded.append(str(path))
        if was_unterminated:
            unterminated.append(str(path))
    return ScanOutcome(hits=dedup(all_findings), degraded_files=degraded,
                       unterminated_files=unterminated, long_line_files=long_lines)
