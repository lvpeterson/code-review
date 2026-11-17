"""Dialect profiles for the SQL engine. PLSQL bundles the Oracle masker
(-- and /* */ comments, '' string escape), the BEGIN/END enclosing-unit
extractor, the exception-handler extractor and the || chain walker.
"""
from __future__ import annotations

import re

from checks.sqlcode.engine import DialectProfile

# -- Comment / string masking --------------------------------------------------
def _mask_plsql(lines: list[str], mask_strings: bool) -> tuple[list[str], bool]:
    """
    PL/SQL comment + optional string masker.

    Always blanks:
      - -- line comments (to end of line)
      - /* ... */ block comments (spanning lines)

    When mask_strings=True also blanks single-quoted string contents, but
    keeps the delimiting quotes themselves -- so 'abc' becomes '   '. Rules
    still can't see keywords inside a literal, but can tell a literal was
    there (PLSQL-INJ-004's "first argument isn't a literal" check depends on it), and
    the operand walker can find literal boundaries without re-lexing. The ''
    in-string escape is blanked to two spaces, so in fully masked text every
    remaining quote is a real delimiter.
    in_string persists across lines because PL/SQL allows multi-line literals.

    Returns (masked lines, unterminated) where unterminated is True when the
    text ends inside a string literal or a block comment.
    """
    out: list[str] = []
    in_block_comment = False
    in_string = False          # persists across lines (PL/SQL multi-line strings)

    for line in lines:
        result: list[str] = []
        i = 0
        n = len(line)

        while i < n:
            ch  = line[i]
            two = line[i:i + 2]

            if in_block_comment:
                if two == '*/':
                    result.append('  ')
                    i += 2
                    in_block_comment = False
                else:
                    result.append(' ')
                    i += 1
                continue

            if in_string:
                if ch == "'":
                    if i + 1 < n and line[i + 1] == "'":
                        result.append('  ' if mask_strings else "''")
                        i += 2          # '' = escaped quote -- stay in string
                    else:
                        result.append(ch)
                        i += 1
                        in_string = False
                else:
                    result.append(' ' if mask_strings else ch)
                    i += 1
                continue

            # Not in any comment or string
            if two == '--':
                result.append(' ' * (n - i))
                i = n
            elif two == '/*':
                result.append('  ')
                i += 2
                in_block_comment = True
            elif ch == "'":
                result.append(ch)
                i += 1
                in_string = True
            else:
                result.append(ch)
                i += 1

        out.append(''.join(result))
    return out, (in_string or in_block_comment)


def mask_comments_only(lines: list[str]) -> list[str]:
    """
    Blank comments while leaving string literal contents intact.
    Used for per-line rule matching so patterns in live string arguments
    remain visible (e.g. the DBMS_ASSERT suppression patterns).
    """
    return _mask_plsql(lines, mask_strings=False)[0]


def mask_comments_and_strings(lines: list[str]) -> list[str]:
    """
    Blank both comments and string literal contents.
    Used for BEGIN/END depth counting so that BEGIN or END appearing
    inside a string literal does not corrupt the block-boundary counter.
    """
    return _mask_plsql(lines, mask_strings=True)[0]


# ── BEGIN/END block extraction ────────────────────────────────────────────────
# Matches bare END or END <label>; explicitly excludes END IF / END LOOP /
# END CASE / END CURSOR so those don't close the wrong depth level.
_END_RE    = re.compile(r'(?i)\bEND\b(?!\s+(?:IF|LOOP|CASE|CURSOR)\b)')
_BEGIN_RE  = re.compile(r'(?i)\bBEGIN\b')
_HEADER_RE = re.compile(r'(?i)\b(?:PROCEDURE|FUNCTION|TRIGGER|PACKAGE(?:\s+BODY)?)\b')


def _find_matching_end(masked_lines: list[str], start_i: int, limit: int) -> int | None:
    """
    Starting at a line containing a PROCEDURE/FUNCTION/TRIGGER/PACKAGE header,
    return the index of the line that closes that unit's own body.

    A unit's declare section may contain local nested subprograms (e.g. a
    helper logging procedure) each with their own self-contained BEGIN...END.
    Those are skipped as opaque units -- via recursion -- so their BEGIN/END
    aren't mistaken for the enclosing unit's own body boundaries. Without
    this, a nested subprogram's END would prematurely look like the outer
    unit's closing END, truncating the extracted block before it ever
    reaches the real EXCEPTION section that follows.

    Returns None if no BEGIN is found before `limit` (e.g. a package-spec-only
    declaration with no body).
    """
    depth = 0
    in_body = False
    i = start_i
    while i < limit:
        line = masked_lines[i]

        if i != start_i and not in_body and _HEADER_RE.search(line):
            nested_end = _find_matching_end(masked_lines, i, limit)
            if nested_end is None:
                i += 1
                continue
            i = nested_end + 1
            continue

        begin_count = len(_BEGIN_RE.findall(line))
        end_count   = len(_END_RE.findall(line))

        depth += begin_count
        if begin_count:
            in_body = True

        if in_body:
            depth -= end_count
            if depth <= 0:
                return i

        i += 1

    return None



def plsql_block_bounds(masked_lines: list[str], match_line_idx: int) -> tuple[int, int, bool]:
    """
    (first, last, ok) line index, inclusive, of the tightest enclosing
    PROCEDURE / FUNCTION / TRIGGER / PACKAGE BODY that contains
    match_line_idx -- or a fixed +/-60 line window when no enclosing header
    is found. Depth counting runs on fully masked lines so 'BEGIN' or 'END'
    inside a string literal can't corrupt the counter.

    ok is False only when a header candidate was seen but none had a matching
    END spanning the line (the window fallback after a header). A script with
    no header at all falls back to the window with ok=True.
    """
    total = len(masked_lines)

    # Walk backward over candidate headers looking for the one whose own body
    # (per _find_matching_end, which skips nested subprograms as opaque units)
    # actually spans match_line_idx. The nearest preceding header is not
    # necessarily the right one -- it may belong to an earlier sibling helper
    # subprogram declared in the same declare section whose body closes
    # before match_line_idx is ever reached; in that case keep walking
    # backward for the real enclosing unit.
    saw_header = False
    for i in range(match_line_idx, max(-1, match_line_idx - 250), -1):
        if not _HEADER_RE.search(masked_lines[i]):
            continue
        saw_header = True
        candidate_end = _find_matching_end(masked_lines, i, min(i + 500, total))
        if candidate_end is not None and candidate_end >= match_line_idx:
            return i, candidate_end, True

    return max(0, match_line_idx - 60), min(total, match_line_idx + 60) - 1, not saw_header


# END LOOP / END CASE / END IF are matched as one token so their trailing
# keyword isn't also counted as an opener.
_HANDLER_TOKEN_RE = re.compile(r'(?i)\b(?:END(?:\s+(IF|LOOP|CASE))?|BEGIN|CASE|LOOP|WHEN)\b')
_HANDLER_START_RE = re.compile(r'(?i)\bWHEN\s+OTHERS\s+THEN\b')


def extract_handler_block(
    masked_lines:   list[str],   # comment+string masked -- for token scanning
    text_lines:     list[str],   # comment-only masked -- returned text
    match_line_idx: int,
    max_lines:      int = 200,
) -> tuple[str, bool]:
    """
    Text of the single exception handler that starts on match_line_idx:
    everything after its WHEN ... THEN up to the next sibling WHEN or the
    END that closes the EXCEPTION section. Nested BEGIN/CASE/LOOP blocks
    inside the handler are depth-tracked so a CASE's WHEN, an EXIT WHEN, or
    a nested block's END doesn't end the handler early.

    Scoping PLSQL-EXC-002 to this (instead of the whole enclosing unit) is what stops
    a RAISE somewhere else in the procedure from hiding a handler that
    genuinely swallows the exception.

    Returns (text, ok); ok is False when the token loop ran out without
    reaching the closing END or a sibling WHEN.
    """
    end_idx = min(len(masked_lines), match_line_idx + max_lines)
    joined_masked = "\n".join(masked_lines[match_line_idx:end_idx])
    joined_text   = "\n".join(text_lines[match_line_idx:end_idx])

    start = _HANDLER_START_RE.search(joined_masked)
    pos = start.end() if start else 0

    depth = 0
    for tok in _HANDLER_TOKEN_RE.finditer(joined_masked, pos):
        word = tok.group().split()[0].upper()
        suffix = (tok.group(1) or "").upper()
        if word in ("BEGIN", "CASE", "LOOP"):
            depth += 1
        elif word == "END":
            if suffix == "IF":
                continue
            if depth == 0:
                return joined_text[pos:tok.start()], True
            depth -= 1
        elif word == "WHEN" and depth == 0:
            return joined_text[pos:tok.start()], True

    return joined_text[pos:], False


# -- || concatenation chain analysis -------------------------------------------
def plsql_chain_contains_variable(text: str, start_idx: int, max_scan: int = 4000) -> bool:
    """
    Walk a PL/SQL ||-joined operand chain starting at start_idx.

    Returns True  the moment a non-literal operand is found (variable,
                  function call, etc.) -- the chain is potentially injectable.
    Returns True  on anything inconclusive (unterminated literal, hit max_scan).
    Returns False only when the chain cleanly ends having seen nothing but
                  string and/or numeric literals -- literal-only concat is safe.

    PL/SQL strings use single quotes; '' is the in-string escaped quote.
    """
    n = min(len(text), start_idx + max_scan)
    i = start_idx

    while i < n and text[i] in ' \t\r\n':
        i += 1

    while i < n:
        ch = text[i]

        if ch == "'":
            # Single-quoted string literal
            i += 1
            closed = False
            while i < n:
                if text[i] == "'":
                    i += 1
                    if i < n and text[i] == "'":
                        i += 1   # '' escape -- stay in string
                        continue
                    closed = True
                    break
                i += 1
            if not closed:
                return True   # ran off end of text mid-literal -- inconclusive

        elif ch.isdigit():
            # Numeric literal (integer or simple float)
            while i < n and (text[i].isdigit() or text[i] in '.eE'):
                i += 1

        else:
            return True   # non-literal operand -- variable or expression

        # Skip whitespace after operand
        while i < n and text[i] in ' \t\r\n':
            i += 1

        # Check for || continuation
        if i + 1 < n and text[i:i + 2] == '||':
            i += 2
            while i < n and text[i] in ' \t\r\n':
                i += 1
            continue   # consume next operand

        return False   # chain ended cleanly with literal(s) only

    return True   # hit max_scan -- inconclusive


PLSQL = DialectProfile(
    name="plsql",
    mask=_mask_plsql,
    block_bounds=plsql_block_bounds,
    handler_block=extract_handler_block,
    chain_contains_variable=plsql_chain_contains_variable,
    concat_op="||",
)
