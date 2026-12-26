"""Dialect profiles for the SQL engine. PLSQL bundles the Oracle masker
(-- and /* */ comments, '' string escape), the BEGIN/END enclosing-unit
extractor, the exception-handler extractor and the || chain walker.
"""
from __future__ import annotations

import bisect
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from checks.sqlcode.engine import DialectProfile
from checks.sqlcode.ords import masked_text as ords_masked_text
from checks.sqlcode.files import iter_sql_files, looks_like_sql, read_sql_text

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


# First token that decides whether a header line opens a unit: IS/AS (spec or
# body), BEGIN/DECLARE (trigger, no IS/AS) mean yes; a ';' first means a
# forward declaration, package-spec member or call spec: no body follows.
_HEADER_DECIDER_RE = re.compile(r'(?i)\b(?:IS|AS|BEGIN|DECLARE)\b|;')
_HEADER_LOOKAHEAD = 100

# Forward search (lines past the hit) and backward walk (lines before it) of
# plsql_block_bounds. Beyond these a unit is treated as not found.
FORWARD_CAP = 5000
BACKWARD_CAP = 2500


def _is_unit_header(masked_lines: list[str], i: int, limit: int) -> bool:
    """True if line i holds a PROCEDURE/FUNCTION/TRIGGER/PACKAGE keyword that
    starts a unit with a body, not a bare declaration ending in ';'."""
    m = _HEADER_RE.search(masked_lines[i])
    if not m:
        return False
    j = i
    pos = m.end()
    stop = min(limit, i + _HEADER_LOOKAHEAD)
    while j < stop:
        d = _HEADER_DECIDER_RE.search(masked_lines[j], pos)
        if d:
            return d.group() != ';'
        j += 1
        pos = 0
    return True   # undecided: keep treating it as a header


def _find_matching_end(masked_lines: list[str], start_i: int, limit: int,
                       memo: dict | None = None) -> int | None:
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

    Header lines that are only declarations (ending in ';' before IS/AS) are
    not units. Results are memoised per (start, limit) in `memo` so repeated
    nested walks stay polynomial.

    A PACKAGE spec (not PACKAGE BODY) closes at its first END, with no BEGIN
    required. Returns None if no closing END (or, for other units, no BEGIN)
    is found before `limit`.
    """
    if memo is None:
        memo = {}
    key = (start_i, limit)
    if key in memo:
        return memo[key]
    hm = _HEADER_RE.search(masked_lines[start_i])
    is_spec = bool(hm and re.fullmatch(r'(?i)PACKAGE', hm.group()))
    if is_spec:
        # A package spec has no BEGIN: it closes at its first END (bare or
        # END <name>). Members that end in ';' are not headers, so none of
        # their text can be mistaken for the closing END.
        spec_end: int | None = None
        for k in range(start_i, limit):
            if _END_RE.search(masked_lines[k]):
                spec_end = k
                break
        memo[key] = spec_end
        return spec_end
    depth = 0
    in_body = False
    i = start_i
    result: int | None = None
    while i < limit:
        line = masked_lines[i]

        if i != start_i and not in_body and _is_unit_header(masked_lines, i, limit):
            nested_end = _find_matching_end(masked_lines, i, limit, memo)
            if nested_end is None:
                if not _BEGIN_RE.search(line):
                    # The nested walk started in the same state we are in
                    # (depth 0, no body yet) and found nothing to the limit,
                    # so continuing from the next line finds nothing either.
                    break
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
                result = i
                break

        i += 1

    memo[key] = result
    return result


# Per-file memo shared by successive plsql_block_bounds calls on the same masked
# list (the engine asks once per hit, and a file with many hits otherwise redoes
# the whole header walk each time). Holds the last list only; both caches are
# keyed by every argument they depend on, so a stale entry can never be reused.
_bounds_state: dict = {"lines": None, "end_memo": {}, "headers": None, "bounds": {}}


def _state_for(masked_lines: list[str]) -> dict:
    if _bounds_state["lines"] is not masked_lines:
        _bounds_state.update(lines=masked_lines, end_memo={}, headers=None, bounds={})
    return _bounds_state


def plsql_block_bounds(masked_lines: list[str], match_line_idx: int) -> tuple[int, int, bool]:
    st = _state_for(masked_lines)
    cached = st["bounds"].get(match_line_idx)
    if cached is None:
        cached = st["bounds"][match_line_idx] = _plsql_block_bounds(masked_lines, match_line_idx, st)
    return cached


def _plsql_block_bounds(masked_lines: list[str], match_line_idx: int,
                        st: dict) -> tuple[int, int, bool]:
    """
    (first, last, ok) line index, inclusive, of the tightest enclosing
    PROCEDURE / FUNCTION / TRIGGER / PACKAGE BODY that contains
    match_line_idx -- or a fixed +/-60 line window when no enclosing header
    is found. Depth counting runs on fully masked lines so 'BEGIN' or 'END'
    inside a string literal can't corrupt the counter.

    ok is False only when a header candidate was seen whose unit never closes
    (no matching END) and no unit spans the line. Headers whose units close
    before the line mean the line is outside any unit: ok stays True. A script with
    no header at all falls back to the window with ok=True. Search reach is
    FORWARD_CAP lines past the hit and BACKWARD_CAP lines before it.
    """
    total = len(masked_lines)
    # One limit for the whole file, so the header and END walks memoised in `st`
    # are shared by every hit. The forward reach is applied to the result instead
    # (an END past match_line_idx + FORWARD_CAP counts as not found), which keeps
    # the old semantics without a per-hit limit defeating the memo.
    limit = total
    reach = match_line_idx + FORWARD_CAP
    memo: dict = st["end_memo"]

    # Walk backward over candidate headers looking for the one whose own body
    # (per _find_matching_end, which skips nested subprograms as opaque units)
    # actually spans match_line_idx. The nearest preceding header is not
    # necessarily the right one -- it may belong to an earlier sibling helper
    # subprogram declared in the same declare section whose body closes
    # before match_line_idx is ever reached; in that case keep walking
    # backward for the real enclosing unit.
    unclosed_header = False
    try:
        headers = st.get("headers")
        if headers is None:
            headers = st["headers"] = [i for i in range(total)
                                       if _is_unit_header(masked_lines, i, limit)]
        lo_line = max(0, match_line_idx - BACKWARD_CAP + 1)
        hi_pos = bisect.bisect_right(headers, match_line_idx)
        lo_pos = bisect.bisect_left(headers, lo_line)
        for i in reversed(headers[lo_pos:hi_pos]):
            candidate_end = _find_matching_end(masked_lines, i, limit, memo)
            if candidate_end is not None and candidate_end >= reach:
                candidate_end = None
            if candidate_end is not None and candidate_end >= match_line_idx:
                return i, candidate_end, True
            if candidate_end is None:
                unclosed_header = True
    except RecursionError:
        unclosed_header = True   # pathological nesting: guess, and say so

    return max(0, match_line_idx - 60), min(total, match_line_idx + 60) - 1, not unclosed_header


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


# -- Statement spans ------------------------------------------------------------
_STMT_BOUNDARY_RE = re.compile(r";|(?m:^[ \t]*/[ \t]*$)")


def plsql_statement_spans(joined_fm: str) -> list[tuple[int, int]]:
    """(start, end) spans of the statements in the fully-masked joined text: from
    just after the previous ';' (or a line that is only '/', or the file start)
    to the next ';' inclusive (or a '/' line, exclusive, or the end of file).
    Strings and comments are blanked there, so a ';' inside either never splits."""
    spans: list[tuple[int, int]] = []
    start = 0
    for m in _STMT_BOUNDARY_RE.finditer(joined_fm):
        if m.group() == ";":
            spans.append((start, m.end()))
            start = m.end()
        else:
            if m.start() > start:
                spans.append((start, m.start()))
            start = m.end()
    if start < len(joined_fm):
        spans.append((start, len(joined_fm)))
    return spans


PLSQL = DialectProfile(
    name="plsql",
    mask=_mask_plsql,
    block_bounds=plsql_block_bounds,
    handler_block=extract_handler_block,
    chain_contains_variable=plsql_chain_contains_variable,
    concat_op="||",
    statement_spans=plsql_statement_spans,
)


# -- Per-file dialect classification -------------------------------------------
# Dialects with an analyzer. "ords" is a layer on top of "plsql": a file with ORDS calls is both.
ANALYZED_DIALECTS: frozenset[str] = frozenset({"plsql", "tsql", "ords"})

# Display names, for the coverage finding, and the order they are listed in.
DIALECT_NAMES: dict[str, str] = {"plsql": "Oracle PL/SQL", "tsql": "T-SQL", "ords": "ORDS"}
DIALECT_ORDER: tuple[str, ...] = ("plsql", "tsql", "ords")

# A dialect that is a layer on another one: it never makes a file "mixed" and is never inherited
# by the unmarked files of a repo.
LAYER_DIALECTS: frozenset[str] = frozenset({"ords"})

# ORDS calls. Matched on text with comments and string contents blanked, like the T-SQL markers.
_ORDS_MARKERS = re.compile(
    r"(?i)(?<![\w$#])(?:ORDS\s*\.\s*(?:DEFINE_|ENABLE_|CREATE_ROLE\b|CREATE_PRIVILEGE_MAPPING\b)|ORDS_SERVICES\s*\.)"
)

# Extensions that are Oracle-specific on their own (package spec/body,
# standalone function/procedure/trigger/type files), no content check needed.
_ORACLE_ONLY_EXTENSIONS = {".pls", ".pkb", ".pks", ".pck", ".fnc", ".prc", ".trg", ".typ"}

_PLSQL_MARKERS = re.compile(
    r"(?i)\b(?:EXECUTE\s+IMMEDIATE|AUTHID\s+(?:DEFINER|CURRENT_USER)"
    r"|CREATE\s+(?:OR\s+REPLACE\s+)?PACKAGE|DBMS_\w+\s*\.|UTL_\w+\s*\."
    r"|PRAGMA\s+AUTONOMOUS_TRANSACTION|RAISE_APPLICATION_ERROR)"
)

_ORACLE_EXTRA_MARKERS = re.compile(
    r"(?im)(?:ALTER\s+SYSTEM\b|\bNOAUDIT\b|DBMS_NETWORK_ACL_ADMIN"
    r"|CREATE\s+(?:OR\s+REPLACE\s+)?LIBRARY\b"
    r"|CREATE\s+(?:OR\s+REPLACE\s+)?(?:AND\s+(?:RESOLVE|COMPILE)\s+)?JAVA\b"
    r"|^[ \t]*CREATE\b[^\n]*\bWRAPPED[ \t]*\r?$"
    r"|(?:CREATE|ALTER)\s+PROFILE\b|ACCOUNT\s+UNLOCK\b|\bIDENTIFIED\s+BY\b"
    r"|DBMS_FGA\s*\.|DBMS_RLS\s*\.)"
)

# T-SQL markers. They are matched on text with comments AND string contents blanked
# (see _blank_strings), so a word in a string ("EXEC sp_executesql" inside an Oracle
# message) never marks a file; a marker that needs a string value (an sp_configure
# option) matches on the procedure name instead. Every pattern is one fixed word, or
# fixed words joined by \s+, so none can backtrack: a start position either fails at its
# first word or reads a run that ends at the next word. Oracle matching is unchanged
# (it keeps seeing string contents).
_TSQL_TYPES = (
    r"N?VARCHAR|N?CHAR|N?TEXT|INT|INTEGER|BIGINT|SMALLINT|TINYINT|BIT|SYSNAME"
    r"|DATETIME2|DATETIMEOFFSET|DATETIME|SMALLDATETIME|DATE|TIME|DECIMAL|NUMERIC"
    r"|MONEY|SMALLMONEY|FLOAT|REAL|VARBINARY|BINARY|UNIQUEIDENTIFIER|TABLE|XML"
    r"|SQL_VARIANT|CURSOR|ROWVERSION|TIMESTAMP"
)
# The system functions of SQL Server. @@name is limited to this list because SQL*Plus
# runs a script with a line that starts with @@file.
_TSQL_GLOBALS = (
    r"ROWCOUNT|ERROR|TRANCOUNT|IDENTITY|VERSION|SERVERNAME|SERVICENAME|SPID|FETCH_STATUS"
    r"|NESTLEVEL|CURSOR_ROWS|LANGUAGE|PROCID|LOCK_TIMEOUT|MAX_CONNECTIONS|DBTS|OPTIONS"
    r"|TEXTSIZE|DATEFIRST|TIMETICKS|TOTAL_ERRORS|TOTAL_READ|TOTAL_WRITE|CONNECTIONS"
    r"|CPU_BUSY|IDLE|IO_BUSY|PACK_RECEIVED|PACK_SENT|PACKET_ERRORS|MICROSOFTVERSION|REMSERVER"
)
_TSQL_PROCS = (
    r"executesql|sqlexec|cursoropen|cursorprepare|cursorprepexec|configure|OA\w+|addrolemember|addsrvrolemember|dropsrvrolemember|droprolemember"
    r"|addlogin|droplogin|password|change_users_login|send_dbmail|invoke_external_rest_endpoint"
    r"|execute_external_script|addlinkedserver|addlinkedsrvlogin|droplinkedsrvlogin|addextendedproc"
    r"|dropextendedproc|msforeachtable|msforeachdb|prepare|prepexec|unprepare|serveroption"
    r"|add_job\w*|update_job\w*|start_job|add_jobstep|update_jobstep|trace_\w+|setapprole"
    r"|grantdbaccess|revokedbaccess|dbfixedrolepermission|helpsrvrolemember|helprolemember"
)
_TSQL_MARKERS = re.compile(
    # Words are factored by their first word under one \b, so a position inside a word or a run
    # of blanks fails at once; only the start of a word tries the branches.
    r"(?im)(?:\b(?:"
    r"sp_(?:" + _TSQL_PROCS + r")\b|xp_\w+"
    r"|DECLARE\s+@"
    r"|SET\s+(?:@|TRUSTWORTHY\b|NOCOUNT\b|XACT_ABORT\b)"
    r"|BEGIN\s+(?:TRY|CATCH)\b"
    r"|WITH\s+(?:ENCRYPTION\b|\(\s*NOLOCK\b)"
    r"|CREATE\s+(?:OR\s+ALTER\b|LOGIN\b|ASSEMBLY\b|SYMMETRIC\s+KEY\b|ASYMMETRIC\s+KEY\b|CERTIFICATE\b"
    r"|MASTER\s+KEY\b|CREDENTIAL\b|ENDPOINT\b|SERVER\s+ROLE\b|USER\s+\S+\s+WITHOUT\s+LOGIN\b)"
    r"|ALTER\s+(?:LOGIN\b|ASSEMBLY\b|AUTHORIZATION\b|SERVER\s+(?:ROLE|CONFIGURATION)\b)"
    r"|EXECUTE\s+AS\b|SERVER\s+AUDIT\b"
    r"|ADD\s+MEMBER\b(?!\s+(?:FUNCTION|PROCEDURE|CONSTRUCTOR|MAP|ORDER)\b)"
    r"|NVARCHAR\s*\(\s*MAX\s*\)"
    # DISABLE TRIGGER name ON ..., not PostgreSQL's ALTER TABLE t DISABLE TRIGGER name (valid in both)
    r"|BULK\s+INSERT\b|DISABLE\s+TRIGGER\s+[\w\[\]\".#$]+\s+ON\b|NOCHECK\s+CONSTRAINT\b|OPEN\s+SYMMETRIC\s+KEY\b"
    r"|DATABASE\s+SCOPED\s+CREDENTIAL\b"
    r"|HASHBYTES\b|DB_CHAINING\b|OPENROWSET\b|OPENQUERY\b|OPENDATASOURCE\b|SETUSER\b|RAISERROR\b"
    r"|CONTEXT_INFO\b|CHECK_(?:POLICY|EXPIRATION)\b|PWD(?:ENCRYPT|COMPARE)\b"
    r"|(?:ENCRYPT|DECRYPT)BY(?:KEY|PASSPHRASE|CERT|ASYMKEY)\b"
    r"|(?:SUSER_S?NAME|ORIGINAL_LOGIN|APP_NAME|HOST_NAME|SESSION_CONTEXT"
    r"|ERROR_(?:MESSAGE|NUMBER|PROCEDURE|LINE|SEVERITY|STATE)|TRY_(?:CONVERT|CAST))\s*\("
    r")"
    r"|\[dbo\]\."
    r"|^[ \t]*GO(?:[ \t]+\d+)?[ \t]*(?:;[ \t]*)?\r?$"
    # @@name, limited to the system functions, and a variable followed by a type; a SQL*Plus
    # line "@script" and a link name "t@lnk" are not one
    r"|(?<![\w@])@@(?:" + _TSQL_GLOBALS + r")\b"
    r"|(?<!\w)@\w+[ \t]+(?:AS[ \t]+)?(?:" + _TSQL_TYPES + r")\b)"
)

# One linear pass, string-aware (a -- or /* inside a '...' literal is kept),
# so classifying a multi-megabyte dump stays fast.
_COMMENT_OR_STRING_RE = re.compile(
    r"""'(?:[^']|'')*'|"(?:[^"]|"")*"|--[^\n]*|/\*.*?(?:\*/|\Z)""", re.DOTALL)
# Foreign-dialect view of a text: the same pass, plus backtick names. Linear for the same
# reason: every alternative starts with its own character, and one that never closes
# can only be the last of its kind (a later quote of the same kind would close it).
_FOREIGN_STRIP_RE = re.compile(
    r"""'(?:[^']|'')*'|"(?:[^"]|"")*"|`[^`]*`|--[^\n]*|/\*.*?(?:\*/|\Z)""", re.DOTALL)
_STRING_RE = re.compile(r"""'(?:[^']|'')*'""")


def _strip_comments(text: str) -> str:
    """Blank comments, keep string literals and quoted identifiers; drop a
    leading UTF-8 BOM (read_text_safe leaves U+FEFF in place)."""
    text = text.lstrip("\ufeff")
    return _COMMENT_OR_STRING_RE.sub(
        lambda m: m.group() if m.group()[0] in "'\"" else " ", text)


def _blank_strings(text: str) -> str:
    """Blank the contents of '...' literals (the quotes stay) in text whose comments
    are already blanked. Used for the T-SQL markers only."""
    return _STRING_RE.sub(lambda m: "'" + " " * (len(m.group()) - 2) + "'", text)


def _markers_in(text: str, suffix: str) -> set[str]:
    """Markers are matched on comment-masked text so a word in a comment
    ("-- ported from Oracle EXECUTE IMMEDIATE") never classifies a file. The Oracle
    markers see string contents (as they always did); the T-SQL markers do not."""
    raw = text
    text = _strip_comments(text)
    found: set[str] = set()
    if (suffix in _ORACLE_ONLY_EXTENSIONS or _PLSQL_MARKERS.search(text)
            or _ORACLE_EXTRA_MARKERS.search(text)):
        found.add("plsql")
    blanked = _blank_strings(text)
    if _TSQL_MARKERS.search(blanked):
        found.add("tsql")
    # The ORDS lexer knows q'[..]' quotes, which the apostrophe blanking above does not: one with an
    # odd number of apostrophes would flip the parity and hide every later call. Cheap word test first.
    if "ords" in raw.lower() and _ORDS_MARKERS.search(ords_masked_text(raw.lstrip("\ufeff"))):
        found.update(("plsql", "ords"))     # an ORDS script is an Oracle script
    return found


# -- Foreign dialects (MySQL, PL/pgSQL) ----------------------------------------------------------
# A script written for another database may still hold a marker of ours (a MySQL dump
# says SET @x) or inherit a dialect from the repo. It is reported as not analysed
# whatever else it is. Matched on text with comments and string contents blanked.
_MYSQL_MARKERS = re.compile(
    r"(?im)(?:^[ \t]*DELIMITER[ \t]+\S|\bDEFINER\s*=|\bENGINE\s*=|\bAUTO_INCREMENT\b"
    r"|\bON\s+DUPLICATE\s+KEY\b|`|'[ ]*'[ \t]*@[ \t]*'[ ]*')"
)
# LANGUAGE plpgsql, or $$ / $tag$ quoting. $$ must not be followed by a word character
# (Oracle's $$PLSQL_UNIT) and neither may follow a word character or another $ (v$x$y).
_PGSQL_MARKERS = re.compile(
    r"(?i)(?:\bLANGUAGE\s+'?plpgsql\b|(?<![\w$])\$\$(?![\w$])|(?<![\w$])\$[A-Za-z_]\w*\$)"
)


def _foreign_blank(m: re.Match) -> str:
    t = m.group()
    c = t[0]
    if c == "'":
        if t[1:-1].strip().lower() == "plpgsql":
            return t                      # LANGUAGE 'plpgsql': the one string that matters
        return "'" + " " * (len(t) - 2) + "'"
    if c == '"':
        return '"' + " " * (len(t) - 2) + '"'
    if c == "`":
        return "`" + " " * (len(t) - 2) + "`"
    return " "


# Every foreign marker holds one of these words (or `, $ or '@' between two quotes) in the raw text,
# whatever is blanked. A large dump with none of them skips the blanking pass, which costs a
# callback per string.
_FOREIGN_WORDS = ("delimiter", "definer", "engine", "auto_increment", "duplicate", "plpgsql", "`", "$")
_ACCOUNT_RAW_RE = re.compile(r"'[ \t]*@[ \t]*'")


def _may_be_foreign(text: str) -> bool:
    low = text.lower()
    return any(w in low for w in _FOREIGN_WORDS) or ("@" in low and _ACCOUNT_RAW_RE.search(low) is not None)


def foreign_dialect(text: str) -> str | None:
    """"MySQL", "PL/pgSQL" or None: whether `text` is written for another database.
    Looks at the text with comments and string contents blanked, so a word of that
    dialect in a message or a comment is only a word. MySQL wins when both show."""
    if not _may_be_foreign(text):
        return None
    blanked = _FOREIGN_STRIP_RE.sub(_foreign_blank, text.lstrip("\ufeff"))
    if _MYSQL_MARKERS.search(blanked):
        return "MySQL"
    if _PGSQL_MARKERS.search(blanked):
        return "PL/pgSQL"
    return None


def inspect_text(text: str, suffix: str) -> tuple[set[str], str | None]:
    """(markers, foreign dialect) of the text of one file."""
    return _markers_in(text, suffix), foreign_dialect(text)


def inspect_file(path: Path) -> tuple[set[str], str | None]:
    """(markers, foreign dialect) of a file, read once. Raises OSError when it cannot be read."""
    return inspect_text(read_sql_text(path), path.suffix.lower())


def classify_file(path: Path) -> set[str]:
    """Dialects this file's own content or extension marks it as: a subset
    of {"plsql", "tsql", "ords"}. Empty when nothing marks it (it may still inherit
    a dialect from the rest of the repo, see classify_project)."""
    return _markers_in(read_sql_text(path), path.suffix.lower())


def sql_shaped(path: Path) -> bool:
    """True if the file has SQL content worth reporting when no analyzer
    covers it. A .txt must look like SQL; any other SQL file counts when it
    has anything but whitespace left after comments are masked (empty and
    comment-only files are not reported)."""
    if path.suffix.lower() == ".txt":
        return looks_like_sql(path)
    try:
        return bool(_strip_comments(read_sql_text(path)).strip())
    except OSError:
        return True   # cannot tell: report it rather than drop it


@dataclass(frozen=True)
class Classification:
    by_file: dict[Path, frozenset[str]]
    inferred: frozenset[Path]
    mixed: frozenset[Path]
    unknown: frozenset[Path]

    def files_for(self, dialect: str) -> list[Path]:
        if dialect not in ANALYZED_DIALECTS:
            return []
        return sorted(p for p, d in self.by_file.items() if dialect in d)

    def frameworks(self) -> list[str]:
        out = sorted({d for ds in self.by_file.values() for d in ds if d in ANALYZED_DIALECTS})
        if self.unknown:
            out.append("unsupported")
        return out


@lru_cache(maxsize=8)
def _classify(resolved_root: Path) -> tuple[dict, frozenset, frozenset, frozenset]:
    """Classification keyed by paths relative to the resolved root."""
    marked: dict[Path, set[str]] = {}
    unmarked: list[Path] = []
    unreadable: list[Path] = []
    foreign: set[Path] = set()
    for path in iter_sql_files(resolved_root):
        rel = path.relative_to(resolved_root)
        try:
            m, other = inspect_file(path)
        except OSError:
            unreadable.append(rel)
            continue
        if other:
            foreign.add(rel)
        if m:
            marked[rel] = m
        else:
            unmarked.append(rel)
    repo_dialects = (set().union(*marked.values()) if marked else set()) - LAYER_DIALECTS

    by_file: dict[Path, frozenset[str]] = {}
    inferred: set[Path] = set()
    mixed: set[Path] = set()
    unknown: set[Path] = set(foreign)   # a script from another database is always listed
    for rel, m in marked.items():
        by_file[rel] = frozenset(m)
        if len(m - LAYER_DIALECTS) > 1:
            mixed.add(rel)
        if m - ANALYZED_DIALECTS:
            # Recognised as SQL by its markers, but (part of) it has no
            # analyzer yet: report it. Analysed parts are still scanned.
            unknown.add(rel)
    for rel in unreadable:
        # Cannot be read, so cannot be scanned: list it, never drop it.
        by_file[rel] = frozenset()
        unknown.add(rel)
    for rel in unmarked:
        if repo_dialects:
            by_file[rel] = frozenset(repo_dialects)
            inferred.add(rel)
            if len(repo_dialects) > 1:
                mixed.add(rel)
            if (repo_dialects - ANALYZED_DIALECTS) and sql_shaped(resolved_root / rel):
                unknown.add(rel)
        else:
            by_file[rel] = frozenset()
            if rel in foreign or sql_shaped(resolved_root / rel):
                unknown.add(rel)
    return by_file, frozenset(inferred), frozenset(mixed), frozenset(unknown)


def classify_project(root: Path) -> Classification:
    """Per-file dialect classification of every SQL file under root, cached
    per resolved root. Unmarked files inherit the repo's single marked
    dialect (both, flagged mixed, if the repo has both). A script written for
    another database (see foreign_dialect) is always in `unknown`, besides
    being scanned by every dialect it has."""
    resolved = Path(root).resolve()
    by_file, inferred, mixed, unknown = _classify(resolved)
    return Classification(
        by_file={root / rel: d for rel, d in by_file.items()},
        inferred=frozenset(root / p for p in inferred),
        mixed=frozenset(root / p for p in mixed),
        unknown=frozenset(root / p for p in unknown),
    )


classify_project.cache_clear = _classify.cache_clear  # type: ignore[attr-defined]
