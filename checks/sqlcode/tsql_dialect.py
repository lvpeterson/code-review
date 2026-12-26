"""T-SQL masking, tokenising and statement splitting for the SQL engine.

mask_tsql()            length-preserving comment / string masker (same contract as the
                       Oracle masker, plus [..] and ".." identifiers that stay visible).
tsql_tokens()          the tokeniser over the fully-masked text, reused by the unit and
                       index code: yields (kind, UPPER text, start, end).
tsql_statement_spans() the statement splitter (T-SQL needs no semicolons).
GO_LINE_RE             a batch separator line.
tsql_block_bounds()    the module (or loose batch part) holding a line; tsql_handler_block()
                       and catch_spans() the CATCH bodies; TSQL is the DialectProfile.
"""
from __future__ import annotations

import bisect
import re
from typing import Iterator

from checks.sqlcode.engine import DialectProfile

# A line holding only GO, an optional count and an optional ';'. Run on masked text, so
# `GO -- note` counts and a GO inside a string or comment (blanked) does not. The
# whitespace quantifiers are separated by fixed text, so a long run cannot backtrack.
GO_LINE_RE = re.compile(r"^[ \t]*GO(?:[ \t]+\d+)?[ \t]*(?:;[ \t]*)?\r?$", re.I | re.M)

# Inside [..] and ".." each of these becomes '_' in both views, so an identifier can
# neither open a string or comment nor hide a separator from the splitter.
_IDENT_TABLE = {ord(c): "_" for c in "';(),+-/"}


def _close(text: str, i: int, q: str, end: int) -> int:
    """Index of the character closing the identifier opened at text[i] (`]` for `[`,
    otherwise the same quote), with a doubled closer as the escape, searching only
    before `end`; -1 when it does not close there."""
    j = i + 1
    while True:
        j = text.find(q, j, end)
        if j < 0:
            return -1
        if j + 1 < end and text[j + 1] == q:
            j += 2
            continue
        return j


def _dq_close(text: str, i: int, end: int) -> int:
    """Like _close for a `"` opener at text[i], where the escape is the opener itself.
    Only maximal runs of quotes matter: the quotes after the opener pair off, so the
    identifier closes at the last quote of the first run with an odd count left (the
    opener's own run counts only what follows the opener). Cost is the text scanned, and
    a failed scan implies the next opener (if any) closes inside its own run, so a line
    pays for at most one failed scan -- a per-line "failed" flag would be wrong here,
    because after three quotes fail at the first one, the second still opens an empty name."""
    k = i + 1
    while k < end and text[k] == '"':
        k += 1
    if (k - i - 1) & 1:
        return k - 1
    while True:
        j = text.find('"', k, end)
        if j < 0:
            return -1
        k = j
        while k < end and text[k] == '"':
            k += 1
        if (k - j) & 1:
            return k - 1


def mask_tsql(lines: list[str], mask_strings: bool) -> tuple[list[str], bool]:
    """Blank `--` comments and nesting `/* */` comments; with mask_strings also blank the
    contents of '...' strings (quotes kept, the '' escape blanked to two spaces; with
    mask_strings False the escape is kept). Strings span lines. [..] and ".." names
    (doubled closer as the escape) stay visible but have `' ; ( ) , + - /` replaced by
    `_`; one that does not close on its line is ordinary text. Lines keep their length.
    Returns (masked lines, unterminated): the text ends inside a string or comment."""
    out: list[str] = []
    depth = 0
    in_string = False
    for line in lines:
        n = len(line)
        res: list[str] = []
        i = 0
        bfail = False              # a `[` on this line already failed to close
        while i < n:
            ch = line[i]
            if depth:
                two = line[i:i + 2]
                if two == "*/":
                    res.append("  ")
                    depth -= 1
                    i += 2
                elif two == "/*":
                    res.append("  ")
                    depth += 1
                    i += 2
                else:
                    res.append(" ")
                    i += 1
                continue
            if in_string:
                if ch == "'":
                    if i + 1 < n and line[i + 1] == "'":
                        res.append("  " if mask_strings else "''")
                        i += 2
                    else:
                        res.append(ch)
                        i += 1
                        in_string = False
                else:
                    res.append(" " if mask_strings else ch)
                    i += 1
                continue
            if ch == "-" and line.startswith("--", i):
                res.append(" " * (n - i))
                i = n
            elif ch == "/" and line.startswith("/*", i):
                res.append("  ")
                depth = 1
                i += 2
            elif ch == "'":
                res.append(ch)
                in_string = True
                i += 1
            elif (ch == "[" and not bfail) or ch == '"':
                j = _close(line, i, "]", n) if ch == "[" else _dq_close(line, i, n)
                if j < 0:
                    # no `]` closes this `[`, so no later `[` on the line can either
                    # (the `]` runs after it are the same ones, all of even length)
                    if ch == "[":
                        bfail = True
                    res.append(ch)
                    i += 1
                else:
                    res.append(ch + line[i + 1:j].translate(_IDENT_TABLE) + line[j])
                    i = j + 1
            else:
                res.append(ch)
                i += 1
        out.append("".join(res))
    return out, (in_string or depth > 0)


# -- Tokeniser -------------------------------------------------------------------
# Kinds: "go" (a GO line), "word", "var" (@name, #name), "num", "ident" ([..] or ".."),
# "str" ('..'), "punct" (one of ; ( ) ,). Anything else (operators, '.', whitespace) is
# skipped. Meant for the fully-masked text: a string runs to the next quote (or the end of
# the text), and an identifier that does not close on its line is skipped as text.
_TOKEN_RE = re.compile(
    r"(?P<go>^[ \t]*GO(?:[ \t]+\d+)?[ \t]*(?:;[ \t]*)?\r?$)"
    r"|(?P<word>[^\W\d][\w$#@]*)"
    r"|(?P<var>[@#]+[\w$#@]*)"
    r"|(?P<num>\d[\w.]*)"
    r"|(?P<punct>[;(),])"
    r"|(?P<open>[\['\"])",
    re.I | re.M)


def tsql_tokens(fm: str) -> Iterator[tuple[str, str, int, int]]:
    """Yield (kind, upper-case text, start, end) for each token of the fully-masked text
    `fm` (the joined lines from mask_tsql with mask_strings=True), in order. Linear time."""
    n = len(fm)
    pos = 0
    bfail_eol = -1               # end of the line on which a `[` failed to close
    eol = -1                     # end of the line holding the current position
    search = _TOKEN_RE.search
    while True:
        m = search(fm, pos)
        if m is None:
            return
        kind = m.lastgroup
        s, e = m.span()
        if kind != "open":
            yield kind, m.group().upper(), s, e
            pos = e
            continue
        ch = fm[s]
        if ch == "'":
            j = fm.find("'", s + 1)
            end = n if j < 0 else j + 1
            yield "str", fm[s:end].upper(), s, end
            pos = end
            continue
        if s > eol:
            eol = fm.find("\n", s)
            if eol < 0:
                eol = n
        if ch == "[":
            if bfail_eol == eol:
                pos = e
                continue
            j = _close(fm, s, "]", eol)
            if j < 0:
                bfail_eol = eol
                pos = e
                continue
        else:
            j = _dq_close(fm, s, eol)
            if j < 0:
                pos = e
                continue
        yield "ident", fm[s:j + 1].upper(), s, j + 1
        pos = j + 1


# -- Statement splitting -----------------------------------------------------------
_OBJECT_TYPES = frozenset(
    "TABLE VIEW PROC PROCEDURE FUNCTION TRIGGER INDEX DATABASE SCHEMA LOGIN USER ROLE "
    "SERVER ASSEMBLY CERTIFICATE SYMMETRIC ASYMMETRIC MASTER CREDENTIAL TYPE SYNONYM "
    "SEQUENCE ENDPOINT STATISTICS EXTERNAL SECURITY QUEUE COLUMNSTORE AUTHORIZATION "
    "SERVICE CONTRACT MESSAGE ROUTE PARTITION FULLTEXT XML SPATIAL RULE DEFAULT "
    "AGGREGATE EVENT RESOURCE WORKLOAD AVAILABILITY APPLICATION CRYPTOGRAPHIC BROKER "
    "REMOTE SEARCH SELECTIVE PRIMARY".split())
_SESSION_OPTIONS = frozenset(
    "NOCOUNT XACT_ABORT IDENTITY_INSERT ROWCOUNT TEXTSIZE DEADLOCK_PRIORITY LOCK_TIMEOUT "
    "TRANSACTION LANGUAGE DATEFORMAT DATEFIRST CONTEXT_INFO NOEXEC FMTONLY PARSEONLY "
    "STATISTICS".split())
_DDL_NEXT = _OBJECT_TYPES | {"OR", "UNIQUE", "CLUSTERED", "NONCLUSTERED"}
_CREATE_NEXT = _DDL_NEXT | {"COLUMN"}
_ALWAYS = frozenset(
    "DECLARE PRINT RAISERROR THROW RETURN WHILE BREAK CONTINUE TRUNCATE USE COMMIT "
    "ROLLBACK WAITFOR GOTO BACKUP RESTORE DBCC RECONFIGURE CLOSE DEALLOCATE OPEN BULK "
    "DENY DISABLE ENABLE".split())
_DDL = frozenset(("CREATE", "ALTER", "DROP"))
_DML = frozenset(("INSERT", "UPDATE", "DELETE", "MERGE"))
# Keywords that cannot appear inside an expression: an open CASE at paren depth 0 ends at
# one of them (and `SET` followed by an @variable or a session-only option).
_CASE_ENDERS = frozenset(
    "EXEC EXECUTE DECLARE PRINT RAISERROR THROW RETURN WHILE BREAK CONTINUE TRUNCATE USE "
    "COMMIT ROLLBACK WAITFOR GOTO BACKUP RESTORE DBCC RECONFIGURE DEALLOCATE GRANT DENY "
    "REVOKE CREATE ALTER DROP INSERT DELETE MERGE BEGIN IF".split())
# Not reserved words: they can be column names, so they end a CASE only when what follows
# does not continue an expression.
_SOFT_ENDERS = frozenset(("THROW", "DECLARE", "DEALLOCATE"))
_EXPR_WORDS = frozenset("END WHEN THEN ELSE AND OR IS IN NOT LIKE BETWEEN COLLATE ASC DESC".split())
_EXPR_GAP = frozenset("=<>!+-*/%|&^.")
_STATEMENT_KEYWORDS = (_ALWAYS | _DDL | _DML
                       | {"REVERT", "GRANT", "REVOKE", "IF", "FETCH", "EXEC", "EXECUTE",
                          "SELECT", "SET"})
_GDR = frozenset(("GRANT", "DENY", "REVOKE"))
_BLOCK = frozenset(("BEGIN", "END", "ELSE"))
_BLOCK_FOLLOW = frozenset(("TRY", "CATCH", "TRAN", "TRANSACTION", "DISTRIBUTED", "DIALOG",
                           "CONVERSATION"))
_MODULE_TYPES = frozenset(("PROC", "PROCEDURE", "FUNCTION", "TRIGGER", "VIEW"))
_SELECT_PREV = frozenset(("UNION", "ALL", "EXCEPT", "INTERSECT", "FOR"))
_DML_PREV = frozenset(("THEN", "FOR", "AFTER", "OF", "BULK", ","))
_FK_ACTIONS = frozenset(("CASCADE", "NO", "SET"))
_INSERT_BODY = frozenset(("SELECT", "VALUES", "EXEC", "DEFAULT"))


def _starts(up: str, head: str, prev: str, body: bool, has_set: bool, nxt: str) -> bool:
    """Whether the depth-0 keyword `up` starts a new statement (the keyword table)."""
    gdr_open = head in _GDR and not body
    if up in _ALWAYS:
        if gdr_open:
            return False
        if up in ("DISABLE", "ENABLE"):
            return nxt == "TRIGGER" and head != "ALTER"
        return True
    if up == "REVERT":
        return prev != "NO"
    if up == "GRANT":
        return prev not in ("WITH", "REVOKE")
    if up == "REVOKE":
        return prev not in ("GRANT", "DENY")
    if up == "IF":
        return not (head in ("DROP", "ALTER")
                    and (prev in _OBJECT_TYPES or prev in ("COLUMN", "CONSTRAINT"))
                    and nxt == "EXISTS")
    if up == "FETCH":
        return prev not in ("ROW", "ROWS")
    if up in _DDL:
        return (not gdr_open and prev != "OR"
                and nxt in (_CREATE_NEXT if up == "CREATE" else _DDL_NEXT))
    if up in ("EXEC", "EXECUTE"):
        return not (gdr_open or prev in ("WITH", ","))
    if up == "SELECT":
        return not (prev in _SELECT_PREV
                    or (head in ("INSERT", "WITH") or head in _GDR) and not body)
    if up in _DML:
        if (prev in _DML_PREV or (prev == "ON" and nxt in _FK_ACTIONS)
                or (up == "UPDATE" and nxt == "(")):
            return False
        return not ((head == "WITH" or head in _GDR) and not body)
    if up == "SET":
        if nxt == "(":
            return False
        if prev in ("THEN", "UPDATE", "DELETE"):
            return False
        if head in ("UPDATE", "MERGE", "WITH"):
            return has_set
        if head == "ALTER" and not has_set:
            return nxt.startswith("@") or nxt in _SESSION_OPTIONS
        return True
    return False


def _used_as_name(toks: list, idx: int, fm: str) -> bool:
    """The non-reserved keyword at toks[idx] is followed by something that continues an
    expression (an operator, ')' or ',' or END / WHEN / ...), so it is a column name."""
    if idx + 1 >= len(toks):
        return False
    kind, up, s, _e = toks[idx + 1]
    if kind == "punct" and up in (")", ","):
        return True
    if kind == "word" and up in _EXPR_WORDS:
        return True
    return any(ch in _EXPR_GAP for ch in fm[toks[idx][3]:s])


def _unmatched_opens(toks: list) -> frozenset:
    """Token indexes of the '(' that no ')' closes before the next ';' or GO line, found
    in one pass with a stack (an extra ')' closes nothing). They do not count towards the
    paren depth of the splitter, so an unclosed `EXEC(` ends with its own statement."""
    out: set[int] = set()
    stack: list[int] = []
    for i, (kind, up, _s, _e) in enumerate(toks):
        if kind == "punct":
            if up == "(":
                stack.append(i)
            elif up == ")":
                if stack:
                    stack.pop()
            elif up == ";":
                out.update(stack)
                stack.clear()
        elif kind == "go":
            out.update(stack)
            stack.clear()
    out.update(stack)
    return frozenset(out)


def tsql_statement_spans(fm: str) -> list[tuple[int, int]]:
    """Statement spans of the fully-masked text (see _statement_spans); a '(' that no ')'
    closes before the next ';' or GO line does not hold the next statement in, and an
    unclosed CASE ends at a keyword that cannot be part of an expression."""
    return _statement_spans(fm, True, True)


def _statement_spans(fm: str, pair_parens: bool, end_case: bool = True) -> list[tuple[int, int]]:
    """(start, end) spans of the statements in the fully-masked joined text, in order,
    non-overlapping, covering every character except the GO lines. T-SQL does not
    require ';', so statements also start at the keywords in the table of the plan (see
    _starts); ';' ends a statement and belongs to it, a GO line ends one and belongs to
    none, BEGIN / END / ELSE (outside CASE) are statements of their own."""
    toks = list(tsql_tokens(fm))
    skip = _unmatched_opens(toks) if pair_parens else frozenset()
    n = len(fm)
    spans: list[tuple[int, int]] = []
    start = 0
    head = prev = ""
    body = has_set = header = False
    paren = case = ntok = 0
    solo = 0          # 2: just after BEGIN/END (may take one follow word), 1: next token splits
    count = len(toks)
    for idx in range(count):
        kind, up, s, e = toks[idx]
        if kind == "go":
            if s > start:
                spans.append((start, s))
            start = e
            head = prev = ""
            body = has_set = header = False
            paren = case = ntok = solo = 0
            continue
        if kind == "punct" and up == ";":
            spans.append((start, e))
            start = e
            head = prev = ""
            body = has_set = header = False
            paren = case = ntok = solo = 0
            continue
        is_word = kind == "word"
        if end_case and case and is_word and paren == 0 and fm[s - 1:s] != ".":
            # an unclosed CASE ends at a keyword that cannot be part of an expression, before
            # that keyword is handled (names in brackets, quotes or after @ are other kinds)
            if up in _CASE_ENDERS:
                if up not in _SOFT_ENDERS or not _used_as_name(toks, idx, fm):
                    case = 0
            elif up == "SET" and idx + 1 < count:
                nxt_up = toks[idx + 1][1]
                if nxt_up.startswith("@") or nxt_up in _SESSION_OPTIONS:
                    case = 0
        split = False
        new_solo = 0
        if solo == 2 and is_word and up in _BLOCK_FOLLOW:
            pass                # attached to the BEGIN / END / ELSE statement
        elif solo:
            split = True
            solo = 0
        if is_word and not split:
            if up in _BLOCK and case == 0:
                split = True
                new_solo = 2
            elif up == "END" and case:
                pass
            elif (paren == 0 and case == 0 and up in _STATEMENT_KEYWORDS
                  and ntok):
                nxt = toks[idx + 1][1] if idx + 1 < count else ""
                if header and prev == "AS":
                    split = True
                else:
                    split = _starts(up, head, prev, body, has_set, nxt)
        elif is_word and split and case == 0 and up in _BLOCK:
            new_solo = 2
        if split and ntok:
            spans.append((start, s))
            start = s
            head = prev = ""
            body = has_set = header = False
            paren = case = ntok = 0
        if new_solo:
            solo = new_solo
        # -- update the state with this token
        if ntok == 0:
            head = up if is_word else ""
        ntok += 1
        if kind == "punct":
            if up == "(":
                if idx not in skip:
                    paren += 1
            elif up == ")" and paren:
                paren -= 1
        elif is_word:
            if up == "CASE":
                case += 1
            elif up == "END" and case:
                case -= 1
            elif up == "SET":
                has_set = True
            elif up in _MODULE_TYPES and prev in ("CREATE", "ALTER") and head in ("CREATE", "ALTER"):
                header = True
            elif paren == 0 and case == 0:
                if up in _DML and head == "WITH" and not body and ntok > 1:
                    head = up
                    body = False
                elif ((head == "INSERT" and up in _INSERT_BODY)
                      or (head == "WITH" and up == "SELECT")
                      or (head in _GDR and up in ("TO", "FROM"))):
                    body = True
        prev = up
    if start < n:
        spans.append((start, n))
    return spans


# -- Units, batches and CATCH blocks -------------------------------------------------
# One table per file, built in a single pass over the tokens. Positions in the table are
# offsets in the joined text; the lookups the engine makes are by line, so the line starts
# are computed once and everything is found with bisect.
_OPENS_NOTHING = frozenset(("TRAN", "TRANSACTION", "DISTRIBUTED", "DIALOG", "CONVERSATION"))
# The longest CATCH body tsql_handler_block returns; a longer one is cut and not ok.
HANDLER_MAX_CHARS = 20_000
_NOT_HEADER_PREV = frozenset(("GRANT", "DENY", "REVOKE", ","))


class _Table:
    """Everything the lookups need for one file (see _build)."""
    __slots__ = ("lines", "count", "line_starts", "firsts", "lasts", "oks",
                 "catches", "catch_starts", "text_lines", "text")


def _plain(toks: list, i: int, nt: int) -> bool:
    """The BEGIN at toks[i] opens a block (it is not BEGIN TRAN / DISTRIBUTED / DIALOG ...)."""
    if i + 1 < nt:
        nk = toks[i + 1]
        return not (nk[0] == "word" and nk[1] in _OPENS_NOTHING)
    return True


def _body_begin(toks: list, i: int, nt: int) -> bool:
    """The BEGIN at toks[i] is a plain BEGIN (also BEGIN ATOMIC), the kind a module body
    can open with: not BEGIN TRY / CATCH / TRAN / DISTRIBUTED / DIALOG / CONVERSATION."""
    if i + 1 < nt:
        nk = toks[i + 1]
        return not (nk[0] == "word" and (nk[1] in _OPENS_NOTHING or nk[1] in ("TRY", "CATCH")))
    return True


def _build(lines: list[str]) -> _Table:
    fm = "\n".join(lines)
    n = len(fm)
    toks = list(tsql_tokens(fm))
    nt = len(toks)
    line_starts: list[int] = []
    off = 0
    for ln in lines:
        line_starts.append(off)
        off += len(ln) + 1

    units: list[tuple[int, int, bool]] = []   # (first token, end token exclusive, ok)
    catches: list[list] = []                  # [body start, body end, ok], by start
    go_idx: list[int] = []
    stack: list[int] = []                     # -1 plain block / CASE, else a catches index
    pending: list[int] = []                   # unclosed catches waiting for the batch end

    # state of the current unit
    cur = False
    u_start = u_paren = u_depth = 0
    u_close = -1
    u_func = u_pend = u_bad = False
    u_mode = 0            # 0 body not seen yet, 1 opens with BEGIN, 2 anything else

    def finish(limit: int) -> None:
        # A unit always runs to its limit (SQL Server makes everything up to GO part of the
        # module); opening with BEGIN only decides ok: the body must close, and a BEGIN or
        # CASE opened after its final END and never closed (u_depth > 0) is not ok either.
        units.append((u_start, limit,
                      not (u_mode == 1 and (u_close < 0 or u_bad or u_depth > 0))))

    def flush(batch_end: int) -> None:
        for c in stack:
            if c >= 0:
                pending.append(c)
        stack.clear()
        if batch_end >= 0:
            for c in pending:
                catches[c][1] = batch_end
                catches[c][2] = False
            pending.clear()

    prev_kind = prev_up = ""
    for i in range(nt):
        kind, up, s, e = toks[i]
        if kind == "go":
            if cur:
                finish(i)
                cur = False
            flush(s)
            go_idx.append(i)
            prev_kind, prev_up = "go", ""
            continue
        if kind == "word":
            if ((up == "CREATE" or up == "ALTER") and prev_up not in _NOT_HEADER_PREV
                    and not (up == "ALTER" and prev_up == "OR")):
                j = i + 1
                if up == "CREATE" and j + 1 < nt and toks[j][1] == "OR" and toks[j + 1][1] == "ALTER":
                    j += 2
                if j < nt and toks[j][0] == "word" and toks[j][1] in _MODULE_TYPES:
                    if cur:
                        finish(i)
                    flush(-1)
                    cur = True
                    u_start, u_paren, u_depth, u_close = i, 0, 0, -1
                    u_func, u_pend, u_bad, u_mode = toks[j][1] == "FUNCTION", False, False, 0
            # BEGIN / CASE / END for the CATCH stack
            if up == "BEGIN":
                nk = toks[i + 1] if i + 1 < nt else None
                nxt = nk[1] if nk is not None and nk[0] == "word" else ""
                if nxt == "CATCH":
                    catches.append([nk[3], -1, False])
                    stack.append(len(catches) - 1)
                elif nxt not in _OPENS_NOTHING:
                    stack.append(-1)
            elif up == "CASE":
                stack.append(-1)
            elif up == "END":
                nxt = toks[i + 1][1] if i + 1 < nt else ""
                if nxt != "CONVERSATION" and stack:
                    c = stack.pop()
                    if c >= 0:
                        catches[c][1] = s
                        catches[c][2] = True
        if cur:
            if u_pend:                         # the token after the header's AS
                u_pend = False
                u_mode = 1 if (up == "BEGIN" and kind == "word" and _body_begin(toks, i, nt)) else 2
            elif u_mode == 0:
                if kind == "punct":
                    if up == "(":
                        u_paren += 1
                    elif up == ")" and u_paren:
                        u_paren -= 1
                elif kind == "word":
                    if u_func:
                        if up == "RETURN":
                            u_mode = 2
                        elif up == "BEGIN" and _body_begin(toks, i, nt):
                            u_mode = 1
                    elif (up == "AS" and u_paren == 0 and prev_up not in ("EXEC", "EXECUTE")
                          and prev_kind != "var"):
                        u_pend = True
            if u_mode == 1 and kind == "word":
                if up == "BEGIN":
                    if _plain(toks, i, nt):
                        u_depth += 1
                elif up == "CASE":
                    u_depth += 1
                elif up == "END":
                    nxt = toks[i + 1][1] if i + 1 < nt else ""
                    if nxt != "CONVERSATION":
                        if u_depth:
                            u_depth -= 1
                            if u_depth == 0 and u_close < 0:
                                u_close = i
                        else:
                            u_bad = True        # an END with nothing open, after the unit closed
        prev_kind, prev_up = kind, up
    if cur:
        finish(nt)
    flush(-1)
    for c in pending:
        catches[c][1] = n
        catches[c][2] = False

    # -- tile every line with a unit or the loose code of its batch
    count = len(lines)
    firsts: list[int] = []
    lasts: list[int] = []
    oks: list[bool] = []
    go_starts = [toks[g][2] for g in go_idx]

    def line_of(offset: int) -> int:
        return bisect.bisect_right(line_starts, offset) - 1

    ui = 0
    nu = len(units)
    for k in range(len(go_idx) + 1):
        bt0 = go_idx[k - 1] + 1 if k else 0
        bt1 = go_idx[k] if k < len(go_idx) else nt
        bl0 = line_of(go_starts[k - 1]) + 1 if k else 0
        bl1 = line_of(go_starts[k]) - 1 if k < len(go_idx) else count - 1
        raw: list[tuple[int, int, bool]] = []
        cursor = bt0
        while ui < nu and units[ui][0] < bt1:
            st, en, ok = units[ui]
            ui += 1
            if st > cursor:
                raw.append((cursor, st, True))
            raw.append((st, en, ok))
            cursor = en
        if cursor < bt1:
            raw.append((cursor, bt1, True))
        pieces: list[list] = []
        prev_last = -1
        for a, b, ok in raw:
            f = line_of(toks[a][2])
            la = line_of(toks[b - 1][3] - 1)
            if f <= prev_last:
                # a line holding two pieces: the earlier owns it and neither is ok
                pieces[-1][2] = ok = False
                f = prev_last + 1
            if f > la:
                continue
            pieces.append([f, la, ok])
            prev_last = la
        if pieces:
            pieces[0][0] = bl0
            for x in range(len(pieces) - 1):
                pieces[x][1] = pieces[x + 1][0] - 1
            pieces[-1][1] = bl1
            for f, la, ok in pieces:
                firsts.append(f)
                lasts.append(la)
                oks.append(ok)
        elif bl0 <= bl1:
            firsts.append(bl0)
            lasts.append(bl1)
            oks.append(True)
        if k < len(go_idx):
            g = line_of(go_starts[k])
            firsts.append(g)
            lasts.append(g)
            oks.append(True)

    t = _Table()
    t.lines = lines
    t.count = count
    t.line_starts = line_starts
    t.firsts = firsts
    t.lasts = lasts
    t.oks = oks
    t.catches = [(a, b, ok) for a, b, ok in catches]
    t.catch_starts = [c[0] for c in t.catches]
    t.text_lines = None
    t.text = ""
    return t


_state: dict = {"table": None}


def _table_for(masked_lines: list[str]) -> _Table:
    """The table of the file whose fully-masked lines are `masked_lines`. One is kept, with
    a reference to the list it was built from (and its length), so a different list -- the
    next file -- rebuilds it and an answer for one file is never given for another."""
    t = _state["table"]
    if t is None or t.lines is not masked_lines or t.count != len(masked_lines):
        t = _state["table"] = _build(masked_lines)
    return t


def tsql_block_bounds(masked_lines: list[str], match_line_idx: int) -> tuple[int, int, bool]:
    """(first, last, ok) line numbers, inclusive, of the module (procedure, function,
    trigger or view) holding the line, or of the part of its GO batch that no module covers
    (ok True). Every line of a file is inside its own bounds, and two lines have the same
    bounds or bounds that do not overlap. A module runs to its limit (the next GO or module
    header, or the end of the file). A line that holds the end of one piece and the start of
    the next belongs to the earlier piece, and both pieces are not ok; a piece left with no
    line of its own is folded into the earlier one. A module that opens with BEGIN and has
    no matching END (or has an END left over) is not ok."""
    t = _table_for(masked_lines)
    k = bisect.bisect_right(t.firsts, match_line_idx) - 1
    if k < 0 or match_line_idx > t.lasts[k]:
        return match_line_idx, match_line_idx, True
    return t.firsts[k], t.lasts[k], t.oks[k]


def catch_spans(view) -> list[tuple[int, int, bool]]:
    """(body start, body end, ok) of every BEGIN CATCH block, as offsets in the joined
    fully-masked text, sorted by start: the body runs from the end of CATCH to the start of
    its matching END. An unclosed block runs to the end of its GO batch with ok False.
    The list is shared (built once per file); callers must not change it."""
    return _table_for(view.fully_masked).catches


def tsql_handler_block(masked_lines: list[str], text_lines: list[str],
                       match_line_idx: int) -> tuple[str, bool]:
    """(text, ok): the comment-masked text of the first CATCH body that starts on the line,
    cut at HANDLER_MAX_CHARS (then ok is False). When no CATCH body starts on the line,
    ("", False). The engine never suppresses on ok False, so it does not search the text."""
    t = _table_for(masked_lines)
    if not 0 <= match_line_idx < t.count:
        return "", False
    a = t.line_starts[match_line_idx]
    k = bisect.bisect_left(t.catch_starts, a)
    if k >= len(t.catches) or t.catch_starts[k] > a + len(masked_lines[match_line_idx]):
        return "", False
    if t.text_lines is not text_lines:
        t.text_lines = text_lines
        t.text = "\n".join(text_lines)
    start, end, ok = t.catches[k]
    if end - start > HANDLER_MAX_CHARS:
        return t.text[start:start + HANDLER_MAX_CHARS], False
    return t.text[start:end], ok


_CHAIN_STOP_WORDS = frozenset(("FROM", "WHERE", "GROUP", "ORDER", "UNION", "OPTION", "FOR"))
_CHAIN_WINDOW = 4000


def _literal_operand(toks: list) -> bool:
    """The operand is built only from '..' / N'..' strings, numbers, NULL and CHAR(n) / NCHAR(n)."""
    i = 0
    n = len(toks)
    while i < n:
        kind, up = toks[i][0], toks[i][1]
        if kind in ("str", "num") or (kind == "word" and up in ("N", "NULL")):
            i += 1
        elif (kind == "word" and up in ("CHAR", "NCHAR") and i + 3 < n and toks[i + 1][1] == "("
              and toks[i + 2][0] == "num" and toks[i + 3][1] == ")"):
            i += 4
        else:
            return False
    return True


def _tsql_chain_contains_variable(text: str, start_idx: int) -> bool:
    """True when the `+` chain that starts at start_idx of the comment-masked text holds an
    operand that is not a literal. The chain ends at a depth-0 ',' ';' or unmatched ')',
    a depth-0 FROM / WHERE / GROUP / ORDER / UNION / OPTION / FOR, or a GO line. A chain
    that is not balanced or runs past 4,000 characters counts as holding one. (The rules
    use the index in tsql_index.py, which also knows QUOTENAME and the variable itself.)"""
    window = text[start_idx:start_idx + _CHAIN_WINDOW + 1]
    paren = case = 0
    cur: list = []
    prev_e = 0
    ended = False
    for tok in tsql_tokens(window):
        kind, up, s, e = tok
        if paren == 0 and case == 0:
            if ((kind == "punct" and up in (",", ";", ")")) or kind == "go"
                    or (kind == "word" and up in _CHAIN_STOP_WORDS)):
                ended = True
                break
            if cur and "+" in window[prev_e:s]:
                if not _literal_operand(cur):
                    return True
                cur = []
        if kind == "punct":
            if up == "(":
                paren += 1
            elif up == ")" and paren:
                paren -= 1
        elif kind == "word":
            if up == "CASE":
                case += 1
            elif up == "END" and case:
                case -= 1
        cur.append(tok)
        prev_e = e
    if not ended and (paren or case or len(window) > _CHAIN_WINDOW):
        return True
    return bool(cur) and not _literal_operand(cur)


TSQL = DialectProfile(
    name="tsql",
    mask=mask_tsql,
    block_bounds=tsql_block_bounds,
    handler_block=tsql_handler_block,
    chain_contains_variable=_tsql_chain_contains_variable,
    concat_op="+",
    statement_spans=tsql_statement_spans,
    # NET-001 (SSRF: A10, API7) and CONSUME-001 (A08, API10) can share the line of a one-line
    # call; their tags differ, so both are reported rather than one hiding the other's tags.
    keep_apart=frozenset({frozenset({"TSQL-NET-001", "TSQL-CONSUME-001"})}),
)
