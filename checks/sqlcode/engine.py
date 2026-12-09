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
import dataclasses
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

# After this many rejected matches on one line (or in one statement) the next
# match is kept as REVIEW without running its gates, so a hostile line costs a
# bounded amount of work and nothing is dropped.
MAX_CANDIDATES = 200
CANDIDATE_CAP_NOTE = "Too many similar matches here to check each one; review this line by hand."

UNPLACED_NOTE = "This match could not be checked automatically; review this line by hand."
# A match that cannot be reproduced on the line slice is re-run on the whole
# statement only when the statement is no longer than this (so the retry cannot
# turn into a per-candidate copy of a huge statement).
UNPLACED_RETRY_CHARS = 4 * MAX_LINE_CHARS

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
    """Cross-file facts a post-check may consult (values), and the files a dialect's build_facts has
    already loaded: `views` maps str(path) to what load_file_view returned, and scan_file takes its
    view from there (once) instead of reading and masking the file again. A dialect that keeps views
    bounds their size; a file that is not in it is loaded as usual."""
    values: dict[str, set[str]] = field(default_factory=dict)
    views: dict = field(default_factory=dict)
    # Files the scan could not read (str(path)); scan_files copies them to ScanOutcome.unreadable_files.
    unreadable: list = field(default_factory=list)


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
    # (fully-masked joined text) -> sorted, non-overlapping (start, end) statement spans
    statement_spans: Callable[[str], list[tuple[int, int]]]
    # Pairs of rule ids (frozensets) that dedup never folds into one hit.
    keep_apart: frozenset = frozenset()


@dataclass
class ScanOutcome:
    hits: list[SqlHit]
    degraded_files: list[str]
    # Subset of degraded_files whose masking ended inside a literal or comment.
    unterminated_files: list[str] = field(default_factory=list)
    # Subset of degraded_files with at least one line over MAX_LINE_CHARS.
    long_line_files: list[str] = field(default_factory=list)
    # Files the scan could not read: skipped, and reported by the analyzers as a scan note.
    unreadable_files: list[str] = field(default_factory=list)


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
class _MarkSet(set):
    """unsound_lines that logs each line newly added while `log` is a list, so the
    engine can undo exactly the marks a rejected candidate's gates made."""
    log: list | None = None

    def add(self, line):
        if self.log is not None and line not in self:
            self.log.append(line)
        super().add(line)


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
    # A post-check may set this to keep the hit but downgrade it to REVIEW with
    # this note (the file is not marked degraded). The engine clears it before
    # each post-check and reads it only when the hit is kept.
    review_note:    str | None = None


# name -> fn(match, line_idx, view, facts) -> bool. Dialect rule modules
# register into this on import (plsql_rules for Oracle).
POST_CHECKS: dict[str, Callable[[re.Match, int, FileView, ProjectFacts], bool]] = {}


# -- Block check ---------------------------------------------------------------
# Answers are memoised on the view: a block pattern is searched once per
# (first line, last line, pattern), and the whole-file search used for degraded
# hits once per pattern, so many hits in one unit cost one join and one search.
def _unit_has(view: "FileView", first: int, last: int, pattern: str) -> bool:
    key = ("block", first, last, pattern)
    ans = view.cache.get(key)
    if ans is None:
        block = "\n".join(view.comment_masked[first:last + 1])
        ans = view.cache[key] = re.search(pattern, block) is not None
    return ans


def _file_has(view: "FileView", pattern: str) -> bool:
    key = ("block_file", pattern)
    ans = view.cache.get(key)
    if ans is None:
        ans = view.cache[key] = re.search(pattern, view.joined_cm) is not None
    return ans


def _handler_answers(view: "FileView", line_idx: int,
                     patterns: tuple[str, ...]) -> tuple[bool, dict[str, bool]]:
    """(ok, {pattern: found}) for the handler starting at line_idx, extracted at
    most once per line and searched at most once per pattern. A handler that is not ok
    is never searched (it cannot suppress anything), so its patterns report False."""
    entry = view.cache.setdefault(("handler", line_idx), {})
    if "ok" not in entry or any(p not in entry for p in patterns):
        block, ok = view.dialect.handler_block(
            view.fully_masked, view.comment_masked, line_idx)
        entry["ok"] = ok
        for p in patterns:
            if p not in entry:
                entry[p] = ok and re.search(p, block) is not None
    return entry["ok"], {p: entry[p] for p in patterns}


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

    patterns = tuple(p for p in (rule.block_require, rule.block_suppress) if p)
    if rule.block_scope == "handler":
        ok, found = _handler_answers(view, line_idx, patterns)
        has = found.__getitem__
    else:
        first, last, ok = view.dialect.block_bounds(view.fully_masked, line_idx)
        # The text comes from comment-only masked lines so real string-literal
        # arguments (e.g. the 'EXCEPTION' keyword in a RAISE_APPLICATION_ERROR
        # call) remain visible to block_suppress / block_require patterns.
        def has(p: str) -> bool:
            return _unit_has(view, first, last, p)

    if not ok:
        view.unsound_lines.add(line_idx)
    if view.degraded or not ok:
        # Unit structure is a guess: never suppress on it. A required pattern
        # is looked for in the whole file; a hit that survives is REVIEW.
        if rule.block_require and not _file_has(view, rule.block_require):
            return False, None
        lead = UNTERMINATED_NOTE if view.degraded else DEGRADED_NOTE
        note = lead if not rule.block_note else f"{lead} {rule.block_note}"
        return True, note

    if rule.block_require and not has(rule.block_require):
        return False, None   # required pattern absent -> suppress

    if rule.block_suppress and has(rule.block_suppress):
        return False, None   # suppression pattern present -> false positive

    return True, rule.block_note


# ── Deduplication ─────────────────────────────────────────────────────────────
def dedup(findings: list[SqlHit], prefer_confirm: bool = False,
          keep_apart: frozenset = frozenset()) -> list[SqlHit]:
    """
    When multiple rules fire on the exact same (file, line), keep only the
    highest-severity one and record the extra rule IDs on that hit's
    also_matched (shown via SqlHit.title). Never mutates the shared Rule --
    appending to rule.description here used to leak "[also matched: ...]"
    into every later hit of that rule and into the SARIF rule descriptors.
    With prefer_confirm (T-SQL), a CONFIRM hit is always primary over a REVIEW hit, whatever
    the severities; the sort is stable, so within one confidence the order is still severity,
    then the rule order. Without it (Oracle) the order is severity only, as before.
    keep_apart is a set of frozenset({id, id}) pairs that are never folded into one hit (two
    rules that carry different OWASP tags and can share a line): both are reported.
    """
    grouped: dict[tuple, list[SqlHit]] = defaultdict(list)
    for f in findings:
        grouped[(f.file, f.line_no)].append(f)

    result = []
    for _, group in grouped.items():
        if prefer_confirm:
            # Rank by the confidence of the first hit of each rule: later hits of one rule on the
            # line (past a look-ahead) keep the order they always had.
            first: dict[str, str] = {}
            for f in group:
                first.setdefault(f.rule.id, f.confidence)
            group.sort(key=lambda f: (first[f.rule.id] != "CONFIRM", SEV_ORDER[f.rule.severity]))
        else:
            group.sort(key=lambda f: SEV_ORDER[f.rule.severity])
        primaries: list[SqlHit] = []
        for g in group:
            home = next((p for p in primaries
                         if frozenset((p.rule.id, g.rule.id)) not in keep_apart), None)
            if home is None:
                g.also_matched = []
                primaries.append(g)
            else:
                home.also_matched.append(g.rule.id)
        result.extend(primaries)
    return result


# -- Statements ----------------------------------------------------------------
def view_statement_spans(view: FileView) -> list[tuple[int, int]]:
    """The statement spans of the file (the dialect's splitter run once on the
    fully-masked joined text), cached on the view."""
    spans = view.cache.get("statement_spans")
    if spans is None:
        spans = view.cache["statement_spans"] = view.dialect.statement_spans(view.joined_fm)
    return spans


def _statement_candidates(rx: re.Pattern, flat: str, offsets: list[int],
                          s: int, e: int, first: re.Match):
    """Yield (line index, match or None) for each match of the pattern in the statement
    [s, e), in order, each found by searching on from one character after the
    previous match start. Each match is re-run on text starting at the line of
    the match (at most MAX_LINE_CHARS characters from that line start, or up to
    just past the match if that is further), with the part of the statement
    before that line's start dropped and the part before the statement on that
    line blanked, so match.start() is a column within the line (the post-checks
    and the chain walker expect that) and cannot match earlier statements on the
    same line."""
    found: re.Match | None = first
    while found is not None:
        line_idx = bisect.bisect_right(offsets, found.start()) - 1
        seg = offsets[line_idx]
        col = found.start() - seg
        lead = " " * max(0, s - seg)
        cut = min(e, max(seg + MAX_LINE_CHARS, found.end() + 256))
        match = rx.search(lead + flat[max(s, seg):cut], col)
        if (match is None or match.start() != col) and e - seg <= UNPLACED_RETRY_CHARS:
            match = rx.search(lead + flat[max(s, seg):e], col)   # rare: needs more text
        # None: the match cannot be reproduced at a trusted column; the engine
        # keeps it as a REVIEW hit on this line without running its gates.
        yield line_idx, (match if match is not None and match.start() == col else None)
        found = rx.search(flat, found.start() + 1, e)


def _line_candidates(rx: re.Pattern, line: str, idx: int, first: re.Match):
    """Yield (line index, match) for each match on one line, in order."""
    found: re.Match | None = first
    while found is not None:
        yield idx, found
        nxt = found.start() + 1
        found = rx.search(line, nxt) if nxt <= len(line) else None


def _candidate_groups(rule: Rule, rx: re.Pattern, view: FileView, use_cm: bool,
                      flat_of: Callable[[bool], str], long_idx: set[int]):
    """Yield one iterator of (line index, match) candidates per line (or, for
    match_statement rules, per statement) the pattern matches."""
    if rule.match_statement:
        flat = flat_of(use_cm)
        for s, e in view_statement_spans(view):
            first = rx.search(flat, s, e)
            if first:
                yield _statement_candidates(rx, flat, view.offsets, s, e, first)
        return
    src = view.comment_masked if use_cm else view.fully_masked
    for idx, check_line in enumerate(src):
        if idx in long_idx or not check_line.strip():
            continue
        first = rx.search(check_line)
        if first:
            yield _line_candidates(rx, check_line, idx, first)


# -- Scanner -------------------------------------------------------------------
def load_file_view(path: Path, dialect: DialectProfile) -> tuple[FileView, list[str], set[int]]:
    """read_sql_text, then build_file_view. Raises when the file cannot be read, and when masking fails."""
    return build_file_view(read_sql_text(path), dialect)


def build_file_view(text: str, dialect: DialectProfile) -> tuple[FileView, list[str], set[int]]:
    """(view, lines, long_idx) of the text of a file, exactly as the scan reads it: the two masks of the
    dialect, the joined texts and the offsets. `long_idx` holds the lines over MAX_LINE_CHARS, which the scan
    never matches. An error in masking is not caught. The scan and the project facts of a dialect both
    build their view here, so they see the same text."""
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
    view = FileView(
        fully_masked=fully_masked,
        comment_masked=comment_masked,
        joined_fm="\n".join(fully_masked),
        joined_cm="\n".join(comment_masked),
        offsets=cm_offsets,
        dialect=dialect,
        degraded=bool(cm_unterminated or fm_unterminated),
    )
    return view, lines, long_idx


def scan_file(
    path:    Path,
    rules:   list[Rule],
    dialect: DialectProfile,
    facts:   ProjectFacts,
) -> tuple[list[SqlHit], bool, bool, bool]:
    """Read the file (or take its kept view), then scan it: see `_scan_view`."""
    kept = facts.views.pop(str(path), None)
    if kept is None:
        try:
            text = read_sql_text(path)
        except Exception:                      # an unreadable file is skipped, as it always was ...
            facts.unreadable.append(str(path))  # ... and said so: the analyzers add a scan note
            return [], False, False, False
        kept = build_file_view(text, dialect)  # an error in masking is raised
    return _scan_view(kept, str(path), rules, dialect, facts, 0)


def scan_text(
    text:        str,
    label:       str,
    rules:       list[Rule],
    dialect:     DialectProfile,
    facts:       ProjectFacts,
    line_offset: int = 0,
) -> tuple[list[SqlHit], bool, bool, bool]:
    """Scan a piece of text as if it were the file `label` (the label names the file in each hit and its
    extension picks the rules). Hit lines are `line_offset` plus the line inside `text`."""
    return _scan_view(build_file_view(text, dialect), label, rules, dialect, facts, line_offset)


def _scan_view(
    kept:        tuple,
    label:       str,
    rules:       list[Rule],
    dialect:     DialectProfile,
    facts:       ProjectFacts,
    line_offset: int,
) -> tuple[list[SqlHit], bool, bool, bool]:
    """Returns (hits, degraded, unterminated, long_lines). degraded is True when
    masking ended unterminated, any block/handler/post-check unit lookup was not
    ok, or a line was over MAX_LINE_CHARS (such a line is not pattern-matched);
    unterminated is True when masking ended inside a literal or comment.

    Per rule, every match on a line (or in a statement) is tried in order and the
    first one that passes every gate (literal-chain check, post-check, block
    check) is reported: at most one hit per rule and line or statement."""
    findings: list[SqlHit] = []
    view, lines, long_idx = kept
    cm_offsets = view.offsets
    joined_cm = view.joined_cm
    comment_masked = view.comment_masked
    fully_masked = view.fully_masked
    file_degraded = view.degraded or bool(long_idx)
    marks = view.unsound_lines = _MarkSet()
    # A rejected candidate's unsound-unit mark is undone (it must not turn other
    # hits on that line into REVIEW), but the file stays reported as degraded.
    dropped_unsound = False

    flat_views: dict[bool, str] = {}

    def flat_of(use_cm: bool) -> str:
        # Newlines -> spaces (length preserving); over-long lines blanked.
        if use_cm not in flat_views:
            src = comment_masked if use_cm else fully_masked
            flat_views[use_cm] = " ".join(
                " " * len(ln) if k in long_idx else ln for k, ln in enumerate(src))
        return flat_views[use_cm]

    def gate(rule: Rule, match: re.Match, line_idx: int) -> tuple[bool, str | None, bool]:
        """(keep, block_note, review) for one candidate: literal-chain check,
        post-check, block check, in that order."""
        # Literal-only || chain → safe, suppress.
        # The chain walker must always run against comment-masked text
        # (strings visible) so it can identify 'literal' operands even
        # when the trigger pattern matched against fully-masked text.
        # Positions are compatible because masking is length-preserving.
        if rule.literal_concat_suppress:
            col         = find_chain_start_col(rule, match)
            chain_start = cm_offsets[line_idx] + col
            if not dialect.chain_contains_variable(joined_cm, chain_start):
                return False, None, False

        view.review_note = None
        if rule.post_check and not POST_CHECKS[rule.post_check](match, line_idx, view, facts):
            return False, None, False
        review_note = view.review_note if rule.post_check else None

        keep, block_note = apply_block_check(rule, view, line_idx)
        if not keep:
            return False, None, False
        if rule.post_check:
            block_note = block_note or rule.block_note
            if review_note:
                block_note = f"{block_note} {review_note}" if block_note else review_note
        return True, block_note, bool(review_note)

    def add_hit(rule: Rule, line_idx: int, block_note: str | None, review: bool) -> None:
        confidence = "REVIEW" if review else rule.confidence
        if view.degraded or line_idx in view.unsound_lines:
            confidence = "REVIEW"
            lead = UNTERMINATED_NOTE if view.degraded else DEGRADED_NOTE
            if not (block_note or "").startswith(lead):
                block_note = f"{lead} {block_note}" if block_note else lead
        findings.append(SqlHit(
            rule=rule,
            file=label,
            line_no=line_idx + 1 + line_offset,
            line=lines[line_idx].rstrip(),
            confidence=confidence,
            block_note=block_note,
        ))

    for rule in rules:
        if not any(label.lower().endswith(ext) for ext in rule.file_exts):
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
        rx = re.compile(rule.pattern, re.IGNORECASE)

        for group in _candidate_groups(rule, rx, view, use_cm, flat_of, long_idx):
            rejected = 0
            for line_idx, match in group:
                if rejected >= MAX_CANDIDATES:
                    # Too many look-alikes to check one by one: keep the next
                    # as REVIEW instead of dropping anything.
                    add_hit(rule, line_idx, CANDIDATE_CAP_NOTE, True)
                    break
                if match is None:
                    add_hit(rule, line_idx, UNPLACED_NOTE, True)
                    break
                marks.log = []
                keep, block_note, review = gate(rule, match, line_idx)
                added, marks.log = marks.log, None
                if keep:
                    add_hit(rule, line_idx, block_note, review)
                    break
                rejected += 1
                for ln in added:       # a rejected candidate leaves no mark behind
                    marks.discard(ln)
                    dropped_unsound = True

    return (findings, file_degraded or bool(view.unsound_lines) or dropped_unsound,
            view.degraded, bool(long_idx))


def scan_files(
    paths:       Iterable[Path],
    rules:       list[Rule],
    dialect:     DialectProfile,
    build_facts: Callable[[list[Path]], ProjectFacts] | None = None,
) -> ScanOutcome:
    path_list = list(paths)
    facts = build_facts(path_list) if build_facts else ProjectFacts()
    all_findings: list[SqlHit] = []
    degraded: list[str] = []
    unterminated: list[str] = []
    long_lines: list[str] = []
    for path in path_list:
        hits, was_degraded, was_unterminated, was_long = scan_file(path, rules, dialect, facts)
        if was_long:
            long_lines.append(str(path))
        all_findings.extend(hits)
        if was_degraded:
            degraded.append(str(path))
        if was_unterminated:
            unterminated.append(str(path))
    return ScanOutcome(hits=dedup(all_findings, prefer_confirm=dialect.name == "tsql",
                                 keep_apart=dialect.keep_apart), degraded_files=degraded,
                       unterminated_files=unterminated, long_line_files=long_lines,
                       unreadable_files=list(facts.unreadable))


# -- Files that two dialects scan -----------------------------------------------------------
def _family(hit: SqlHit) -> str:
    """The family of a hit: the second part of its rule id (PLSQL-AUTHZ-003 -> AUTHZ)."""
    parts = hit.rule.id.split("-")
    return parts[1] if len(parts) > 2 else hit.rule.id


def _rank(hit: SqlHit) -> tuple:
    """Sort key of the hit that stays: higher severity first, a tie to Oracle (PLSQL- ids),
    then the id, so that exactly one of two hits is the winner."""
    return (SEV_ORDER[hit.rule.severity], 0 if hit.rule.id.startswith("PLSQL-") else 1, hit.rule.id)


def merge_by_family(mine: list[SqlHit], other: list[SqlHit]) -> list[SqlHit]:
    """The hits of `mine` to report when another dialect has scanned the same files. The report
    shows one hit per (file, line, family); of two hits in one group, the higher severity wins
    and a tie goes to Oracle. A winner lists the ids of the other side's hits (and the ids
    already folded into them) in also_matched, so no id disappears; a loser is left out, and
    the other analyzer reports its ids when it runs this with the sides swapped. A hit with no
    partner is returned as it is. Neither list is changed: a winner with partners is a copy."""
    groups: dict[tuple, list[SqlHit]] = defaultdict(list)
    for h in other:
        groups[(h.file, h.line_no, _family(h))].append(h)
    out: list[SqlHit] = []
    for h in mine:
        partners = groups.get((h.file, h.line_no, _family(h)))
        if not partners:
            out.append(h)
            continue
        if _rank(h) > min(_rank(p) for p in partners):
            continue                            # the other side's hit is the one reported
        ids = list(h.also_matched)
        for p in partners:
            for rid in (p.rule.id, *p.also_matched):
                if rid != h.rule.id and rid not in ids:
                    ids.append(rid)
        out.append(dataclasses.replace(h, also_matched=ids))
    return out
