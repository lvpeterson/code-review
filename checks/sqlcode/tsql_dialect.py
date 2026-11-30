"""T-SQL masking, tokenising and statement splitting for the SQL engine.

mask_tsql()            length-preserving comment / string masker (same contract as the
                       Oracle masker, plus [..] and ".." identifiers that stay visible).
tsql_tokens()          the tokeniser over the fully-masked text, reused by the unit and
                       index code: yields (kind, UPPER text, start, end).
tsql_statement_spans() the statement splitter (T-SQL needs no semicolons).
GO_LINE_RE             a batch separator line.
"""
from __future__ import annotations

import re
from typing import Iterator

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


def tsql_statement_spans(fm: str) -> list[tuple[int, int]]:
    """(start, end) spans of the statements in the fully-masked joined text, in order,
    non-overlapping, covering every character except the GO lines. T-SQL does not
    require ';', so statements also start at the keywords in the table of the plan (see
    _starts); ';' ends a statement and belongs to it, a GO line ends one and belongs to
    none, BEGIN / END / ELSE (outside CASE) are statements of their own."""
    toks = list(tsql_tokens(fm))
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
