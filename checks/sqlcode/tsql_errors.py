"""T-SQL error handling (TSQL-EXC-001..004) and secrets in output (TSQL-LOG-003).

The rules' patterns match one short keyword (CATCH, BEGIN, ERROR_MESSAGE, PRINT ...); every
question is answered from tables built once per file in `view.cache` from the tokens of the
fully-masked text (so a word in a string or a comment never counts) and read with `bisect`:

  _Base      the tokens, the statements as token ranges, a lookup from a token to its statement
  _Catches   for every BEGIN CATCH block (catch_spans): is its body empty, does it re-raise or
             log. One sweep over the tokens with a stack of the open blocks; a token belongs to
             the innermost block only, so a nested block is judged on its own and the sweep
             never reads a body twice.
  _Tran      positions of BEGIN TRY and of SET XACT_ABORT (with its value), for BEGIN TRAN
  _Outs      the OUT / OUTPUT parameters of every procedure header
  _Stmt      one statement read by a small machine of frames (parentheses, CASE, the clause of
             a SELECT), made once per statement that holds a call of ERROR_MESSAGE() and the
             like or a secret-named operand. It says, for such a token, whether its value can
             reach the output of the statement ("flow"), may ("maybe": it passes through a
             function the machine does not know, a derived table or a CTE) or cannot ("no": a
             WHERE clause, a CASE condition, LEN(...)). A frame keeps what its parents say
             ("up", fixed when it opens), so asking about a token is constant work however
             deep the nesting.

Nothing reads a body, a statement or a unit per hit; every regex here is anchored on a fixed word
or a character class that excludes its neighbour, so each is linear (see the comments).
"""
from __future__ import annotations

import bisect
import re

from checks.sqlcode import common
from checks.sqlcode.common import SECRET_NAME_RE, is_log_table
from checks.sqlcode.engine import FileView, ProjectFacts, view_statement_spans
from checks.sqlcode.tsql_dialect import _BLOCK, _STATEMENT_KEYWORDS, catch_spans
from checks.sqlcode.tsql_index import index

# a verdict is one of these; the smaller one wins when two are combined
NO, MAYBE, FLOW = 0, 1, 2

EXC_003_NOTE = ("The error text passes through a function, a derived table or a CTE here; confirm whether "
                "it reaches the caller.")
LOG_003_NOTE = ("The secret passes through a function, a derived table or a name that is called here; "
                "confirm whether it is written to the output.")

_STMT_START = _STATEMENT_KEYWORDS | _BLOCK | {"WITH"}
_OPENS_NOTHING = frozenset(("TRAN", "TRANSACTION", "DISTRIBUTED", "DIALOG", "CONVERSATION"))
_LOG_WORDS = frozenset(("log", "error", "audit", "trace"))
_ERROR_CALLS = frozenset(("ERROR_MESSAGE", "ERROR_PROCEDURE", "ERROR_LINE"))
_COND_HEADS = frozenset(("IF", "ELSE", "WHILE"))
# a THROW after one of these words is a name (a column), not the statement
_NOT_BEFORE_THROW = frozenset(
    "SELECT AS DISTINCT TOP WHERE AND OR NOT ON BY FROM JOIN INTO VALUES WHEN THEN IN IS LIKE BETWEEN "
    "EXISTS CASE ANY SOME SET HAVING".split())
_NOT_AFTER_THROW = frozenset(
    "FROM INTO WHERE GROUP ORDER HAVING UNION EXCEPT INTERSECT AS JOIN ON AND OR IS IN LIKE".split())
_NOT_CHARS = ".,(=+-*/<>%&|^~!:"

# text between RETURN and the end of its operand: signs, parentheses and one number. The only star that
# can follow another one is the last one, which is inside the optional number group and starts after a
# character the stars before it cannot match (a digit and `[\w.]` come first), so a failed match gives
# back each character once: linear.
_RET_TEXT = re.compile(r"[\s()+-]*(?:\d[\w.]*[\s()+-]*)?")
_SIGNS = re.compile(r"[\s+-]*")
# words of a name: a run of capitals that ends before a capital + lowercase (LOGError: LOG, Error),
# one capital and lowercase letters, digits stick to the word before them (Log2 is one word)
_CAMEL = re.compile(r"[A-Z]+(?![a-z])\d*|[A-Z]?[a-z]+\d*|\d+")
_NON_ALNUM = re.compile(r"[^A-Za-z0-9]+")


# -- the tables of one file ------------------------------------------------------------------------
class _Base:
    __slots__ = ("idx", "toks", "starts", "nt", "fm", "st_ta", "st_tb")


def _base(view: FileView) -> _Base:
    b = view.cache.get("tsql_err_base")
    if b is not None:
        return b
    b = _Base()
    idx = b.idx = index(view)
    b.toks, b.starts = idx.toks, idx.starts
    b.nt = len(b.toks)
    b.fm = view.joined_fm
    b.st_ta, b.st_tb = [], []
    ptr = 0
    starts = b.starts
    for s, e in view_statement_spans(view):
        ptr = bisect.bisect_left(starts, s, ptr)
        tb = bisect.bisect_left(starts, e, ptr)
        if tb > ptr:
            b.st_ta.append(ptr)
            b.st_tb.append(tb)
            ptr = tb
    view.cache["tsql_err_base"] = b
    return b


def _tok_at(b: _Base, pos: int) -> int | None:
    """The index of the token that starts exactly at `pos`."""
    i = bisect.bisect_left(b.starts, pos)
    return i if i < b.nt and b.starts[i] == pos else None


def _stmt_of(b: _Base, i: int) -> int | None:
    """The statement (index into st_ta / st_tb) that holds token i."""
    k = bisect.bisect_right(b.st_ta, i) - 1
    return k if k >= 0 and i < b.st_tb[k] else None


def _head(b: _Base, k: int) -> str:
    t = b.toks[b.st_ta[k]]
    return t[1] if t[0] == "word" else ""


def _boundary(b: _Base, k: int, end: int) -> bool:
    """Token k (or the end of the block at offset `end`) starts a new statement or ends this one."""
    if k >= b.nt or b.starts[k] >= end:
        return True
    kind, up = b.toks[k][0], b.toks[k][1]
    return kind == "go" or (kind == "punct" and up == ";") or (kind == "word" and up in _STMT_START)


def _throw_ok(b: _Base, i: int) -> bool:
    """The THROW word at token i is the statement, not a column or an alias called throw (THROW is
    not a reserved word): it does not follow a word that continues an expression or an operator,
    and what follows it is not the rest of a select list."""
    toks = b.toks
    if i > 0:
        p = toks[i - 1]
        if p[0] == "word" and p[1] in _NOT_BEFORE_THROW:
            return False
        gap = b.fm[p[3]:toks[i][2]].rstrip()
        if gap and gap[-1] in _NOT_CHARS:
            return False
    if i + 1 < b.nt:
        n = toks[i + 1]
        if (n[0] == "punct" and n[1] in ",)") or (n[0] == "word" and n[1] in _NOT_AFTER_THROW):
            return False
    return True


# -- names -------------------------------------------------------------------------------------------
def _clean(text: str) -> str:
    return text[1:-1] if len(text) > 1 and text[0] in "[\"" and text[-1] in "]\"" else text


def _name_parts(b: _Base, j: int, limit: int) -> tuple[list[str], int]:
    """(parts of the name starting at token j, the token after it): up to four words or identifiers
    joined by dots (`master..xp_logevent`, `[srv].db.dbo.[p]`); a variable is a name of one part."""
    toks, fm = b.toks, b.fm
    parts: list[str] = []
    while j < limit and len(parts) < 4:
        t = toks[j]
        if t[0] not in ("word", "ident") and not (t[0] == "var" and (not parts or t[1][:1] == "#")):
            break                                        # (a variable only first; `tempdb..#log` ends in #log)
        parts.append(_clean(fm[t[2]:t[3]]))
        j += 1
        if j < limit and (toks[j][0] in ("word", "ident") or (toks[j][0] == "var" and toks[j][1][:1] == "#")):
            gap = fm[toks[j - 1][3]:toks[j][2]]
            if "." in gap and not gap.strip(" \t\r\n."):
                continue
        break
    return parts, j


def _words(name: str) -> list[str]:
    out: list[str] = []
    for piece in _NON_ALNUM.split(name):
        if piece:
            out.extend(m.group().lower() for m in _CAMEL.finditer(piece))
    return out


def _custom(view: FileView) -> list[re.Pattern]:
    """The compiled CUSTOM_LOG_CALLS, read when the scan runs (the key holds the list)."""
    key = ("tsql_err_custom", tuple(common.CUSTOM_LOG_CALLS))
    pats = view.cache.get(key)
    if pats is None:
        pats = []
        for p in common.CUSTOM_LOG_CALLS:
            try:
                pats.append(re.compile(r"(?i)(?<![\w$#])(?:" + p + r")(?![\w$#])"))
            except re.error:
                continue
        view.cache[key] = pats
    return pats


def _exec_name(b: _Base, i: int) -> list[str] | None:
    """The parts of the procedure called by the EXEC / EXECUTE at token i (`EXEC @rc = dbo.p`
    too); None for EXEC( ), EXEC @v, EXECUTE AS and when there is no name."""
    toks, fm = b.toks, b.fm
    j = i + 1
    if j >= b.nt:
        return None
    t = toks[j]
    if t[0] == "punct" or (t[0] == "word" and t[1] == "AS"):
        return None
    if t[0] == "var":
        if j + 1 >= b.nt:
            return None
        g = fm[t[3]:toks[j + 1][2]].lstrip()
        if g[:1] != "=" or g[1:2] == "=":
            return None                                  # EXEC @proc: the name is not known
        j += 1
    parts, _end = _name_parts(b, j, b.nt)
    if not parts or parts[0].startswith("@"):
        return None
    return parts


def _logs_call(view: FileView, b: _Base, parts: list[str]) -> bool:
    """The called procedure logs: xp_logevent, a name with log, error, audit or trace as a whole word
    (words split at `_`, at anything that is not a letter or digit, and at a capital: usp_LogError,
    sp_ErrorLog, [Log Error]; not catalog_sync, login, backlog, LOGERROR), or a CUSTOM_LOG_CALLS match."""
    last = parts[-1]
    if last.lower() == "xp_logevent":
        return True
    if any(w in _LOG_WORDS for w in _words(last)):
        return True
    full = ".".join(parts)
    return any(p.search(full) for p in _custom(view))


def _insert_name(b: _Base, i: int) -> list[str] | None:
    """The parts of the table of the INSERT at token i (`INSERT [TOP (n)] [INTO] name`), None when
    the target is not a plain name."""
    toks = b.toks
    j = i + 1
    if j < b.nt and toks[j][0] == "word" and toks[j][1] == "TOP":
        j += 1
        if j < b.nt and toks[j][0] == "punct" and toks[j][1] == "(":
            c = b.idx.paren_close(j)
            if c < 0:
                return None
            j = c + 1
        elif j < b.nt and toks[j][0] in ("num", "var"):
            j += 1
        if j < b.nt and toks[j][0] == "word" and toks[j][1] == "PERCENT":
            j += 1
    if j < b.nt and toks[j][0] == "word" and toks[j][1] == "INTO":
        j += 1
    parts, _end = _name_parts(b, j, b.nt)
    return parts or None


# a boundary inside a CamelCase name: ErrorLog, AuditTrail, LOGTable. Both alternatives are zero-width
# and look at one character on each side, so each string is scanned once.
_CAMEL_GAP = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")


def _log_table(parts: list[str] | None, temporary: bool = False) -> bool:
    """A permanent table that is a log table by is_log_table (LOG, LOGS, AUDIT or TRACE as a segment of its
    name) or by its CamelCase words (ErrorLog, AuditTrail: is_log_table alone reads them as one segment).
    A temporary table or a table variable keeps nothing, so it is not logging (EXC-002); it is still a log
    table for the secret rule (`temporary`: LOG-003 reads `#audit_log`, `tempdb..#log` and `@log` too)."""
    if not parts or (not temporary and parts[-1][:1] in "#@"):
        return False
    name = ".".join(parts)
    return is_log_table(name) or is_log_table(_CAMEL_GAP.sub("_", name))


# -- RAISERROR ------------------------------------------------------------------------------------------
def _literal_value(b: _Base, a: int, e: int) -> int | None:
    """The value of the integer literal in tokens [a, e) of a call's argument, through parentheses, signs,
    CAST / TRY_CAST and CONVERT / TRY_CONVERT; None when it is anything else (a variable, a function, an
    expression, a number that is not a whole number)."""
    toks, fm, idx = b.toks, b.fm, b.idx
    for _ in range(12):
        while a < e and toks[a][0] == "punct" and toks[a][1] == "(" and idx.paren_close(a) == e - 1:
            a, e = a + 1, e - 1
        if a >= e:
            return None
        t = toks[a]
        if t[0] == "word" and t[1] in ("CAST", "TRY_CAST", "CONVERT", "TRY_CONVERT") and a + 1 < e \
                and toks[a + 1][0] == "punct" and toks[a + 1][1] == "(" and idx.paren_close(a + 1) == e - 1:
            o = a + 1
            if t[1].endswith("CAST"):
                stop = idx.paren_as(o)
                if stop < 0:
                    return None
                a, e = o + 1, stop
            else:
                commas = idx.paren_commas(o)
                if not commas:
                    return None
                a, e = commas[0] + 1, (commas[1] if len(commas) > 1 else e - 1)
            continue
        break
    if e - a != 1 or toks[a][0] != "num":
        return None
    before = fm[toks[a - 1][3]:toks[a][2]] if a > 0 else ""
    after = fm[toks[a][3]:toks[e][2]] if e < b.nt else ""
    if not _SIGNS.fullmatch(before) or after.strip():
        return None
    text = toks[a][1]
    try:
        value = int(text, 16) if text.startswith("0X") else int(text) if text.isdigit() else None
    except ValueError:
        return None
    if value is None:
        return None
    return -value if before.count("-") % 2 else value


def _raiserror(b: _Base, i: int) -> tuple[bool, bool]:
    """(effective, logs) for the RAISERROR at token i. Effective: the severity (second argument) is read
    and is not a literal from 0 to 10 (a lower severity raises no error); an argument that cannot be read
    (no parentheses, never closed, no severity) is not effective. Logs: WITH LOG after the arguments."""
    toks, idx = b.toks, b.idx
    j = i + 1
    if j >= b.nt or toks[j][0] != "punct" or toks[j][1] != "(":
        return False, False
    close = idx.paren_close(j)
    if close < 0:
        return False, False
    commas = idx.paren_commas(j)
    # WITH LOG: options after the closing parenthesis, comma separated; `WITH log AS (` is a CTE
    logs = False
    k = close + 1
    if k < b.nt and toks[k][0] == "word" and toks[k][1] == "WITH":
        k += 1
        for _ in range(6):
            if k >= b.nt or toks[k][0] != "word" or toks[k][1] not in ("LOG", "NOWAIT", "SETERROR"):
                break
            nxt = toks[k + 1] if k + 1 < b.nt else None
            if nxt is not None and ((nxt[0] == "word" and nxt[1] == "AS") or (nxt[0] == "punct" and nxt[1] == "(")):
                break
            logs = logs or toks[k][1] == "LOG"
            k += 1
            if k < b.nt and toks[k][0] == "punct" and toks[k][1] == ",":
                k += 1
                continue
            break
    if not commas:
        return False, logs
    a, e = commas[0] + 1, (commas[1] if len(commas) > 1 else close)
    if a >= e:
        return False, logs
    value = _literal_value(b, a, e)
    return (value is None or value > 10), logs


# -- BEGIN CATCH blocks ----------------------------------------------------------------------------------
class _Catches:
    __slots__ = ("starts", "empty", "safe", "ok")


def _catches(view: FileView) -> _Catches:
    c = view.cache.get("tsql_err_catches")
    if c is not None:
        return c
    b = _base(view)
    toks, starts, nt, fm, idx = b.toks, b.starts, b.nt, b.fm, b.idx
    spans = catch_spans(view)
    nc = len(spans)
    own = [0] * nc          # tokens whose innermost block this is
    rem = [0] * nc          # of those, the ones that are nothing: `;`, SELECT NULL, RETURN [n]
    safe = [False] * nc
    depth = [0] * nc        # BEGIN / CASE blocks opened in the body and not closed
    tries = [0] * nc        # of those, BEGIN TRY blocks (a THROW there is caught by the nested CATCH)
    dead = [False] * nc     # a RETURN that always runs has been seen
    until = [0] * nc        # tokens before this index belong to a pattern already counted
    stack: list[int] = []
    ci = 0
    for t in range(nt):
        s = starts[t]
        while ci < nc and spans[ci][0] <= s:
            stack.append(ci)
            ci += 1
        while stack and spans[stack[-1]][1] <= s:
            stack.pop()
        if not stack:
            continue
        c = stack[-1]
        own[c] += 1
        if t < until[c]:
            rem[c] += 1
            continue
        kind, up = toks[t][0], toks[t][1]
        if kind == "punct":
            if up == ";":
                rem[c] += 1
            continue
        if kind != "word":
            continue
        end = spans[c][1]
        if up == "BEGIN":
            nx = toks[t + 1][1] if t + 1 < nt and toks[t + 1][0] == "word" else ""
            if nx not in _OPENS_NOTHING:
                depth[c] += 1
                if nx == "TRY":
                    tries[c] += 1
        elif up == "CASE":
            depth[c] += 1
        elif up == "END":
            nx = toks[t + 1][1] if t + 1 < nt and toks[t + 1][0] == "word" else ""
            if nx != "CONVERSATION":
                if depth[c]:
                    depth[c] -= 1
                if nx == "TRY" and tries[c]:
                    tries[c] -= 1
        elif up == "SELECT":
            if (t + 1 < nt and toks[t + 1][0] == "word" and toks[t + 1][1] == "NULL" and starts[t + 1] < end
                    and _boundary(b, t + 2, end)):
                rem[c] += 1
                until[c] = t + 2
        elif up == "RETURN":
            k = t + 1
            nums = parens = 0
            while k < nt and starts[k] < end:
                kk = toks[k]
                if kk[0] == "punct" and kk[1] in "()":
                    parens += 1 if kk[1] == "(" else -1
                elif kk[0] == "num" and not nums:
                    nums = 1
                else:
                    break
                k += 1
            last_end = toks[k - 1][3] if k - 1 > t else toks[t][3]
            if parens == 0 and _boundary(b, k, end) and _RET_TEXT.fullmatch(fm[toks[t][3]:last_end]):
                rem[c] += 1
                until[c] = k
            if depth[c] == 0 and not dead[c]:
                j = _stmt_of(b, t)
                if j is not None and b.st_ta[j] == t and j > 0 and _head(b, j - 1) not in _COND_HEADS:
                    dead[c] = True
        elif dead[c]:
            continue
        elif up == "THROW":
            if not tries[c] and _throw_ok(b, t):
                safe[c] = True
        elif up == "RAISERROR":
            eff, logs = _raiserror(b, t)
            if logs or (eff and not tries[c]):
                safe[c] = True
        elif up in ("EXEC", "EXECUTE"):
            parts = _exec_name(b, t)
            if parts is not None and _logs_call(view, b, parts):
                safe[c] = True
        elif up == "INSERT":
            if _log_table(_insert_name(b, t)):
                safe[c] = True
    out = _Catches()
    out.starts = [sp[0] for sp in spans]
    out.empty = [own[k] == rem[k] for k in range(nc)]
    out.safe = safe
    out.ok = [sp[2] for sp in spans]
    view.cache["tsql_err_catches"] = out
    return out


def _catch_for(view: FileView, line_idx: int, match: re.Match) -> int | None:
    """The block whose body starts right after the CATCH word of this match (BEGIN CATCH, not END CATCH)."""
    end = view.offsets[line_idx] + match.end()
    c = _catches(view)
    k = bisect.bisect_left(c.starts, end)
    return k if k < len(c.starts) and c.starts[k] == end else None


def post_catch_empty(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """TSQL-EXC-001: the CATCH body is nothing once comments, `;`, SELECT NULL and RETURN [n] are removed.
    A block that is not closed cannot be read: the hit is kept and the line marked."""
    k = _catch_for(view, line_idx, match)
    if k is None:
        return False
    c = _catches(view)
    if not c.ok[k]:
        view.unsound_lines.add(line_idx)
        return True
    return c.empty[k]


def post_catch_unsafe(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """TSQL-EXC-002: the CATCH body has no THROW, effective RAISERROR or logging that can run."""
    k = _catch_for(view, line_idx, match)
    if k is None:
        return False
    c = _catches(view)
    if not c.ok[k]:
        view.unsound_lines.add(line_idx)
        return True
    return not c.safe[k]


# -- BEGIN TRAN --------------------------------------------------------------------------------------------
class _Tran:
    __slots__ = ("tries", "xa_pos", "xa_on")


def _tran(view: FileView) -> _Tran:
    t = view.cache.get("tsql_err_tran")
    if t is not None:
        return t
    b = _base(view)
    toks, nt = b.toks, b.nt
    out = _Tran()
    out.tries, out.xa_pos, out.xa_on = [], [], []
    for i in range(nt):
        kind, up, s, _e = toks[i]
        if kind != "word":
            continue
        if up == "BEGIN":
            if i + 1 < nt and toks[i + 1][0] == "word" and toks[i + 1][1] == "TRY":
                out.tries.append(s)
        elif up == "SET":
            # SET opt [, opt ...] ON | OFF: the options are words, the list ends at ON or OFF
            seen = False
            j = i + 1
            for _ in range(64):
                if j >= nt:
                    break
                tk = toks[j]
                if tk[0] == "punct" and tk[1] == ",":
                    j += 1
                    continue
                if tk[0] != "word":
                    break
                if tk[1] in ("ON", "OFF"):
                    if seen:
                        out.xa_pos.append(s)
                        out.xa_on.append(tk[1] == "ON")
                    break
                if tk[1] in _STMT_START:
                    break
                seen = seen or tk[1] == "XACT_ABORT"
                j += 1
    view.cache["tsql_err_tran"] = out
    return out


def post_begin_tran(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """TSQL-EXC-004: BEGIN [DISTRIBUTED] TRAN[SACTION] in a unit with no BEGIN TRY and without SET
    XACT_ABORT ON before it (the last setting before it in the unit decides). A unit that cannot be read
    keeps the hit, marked."""
    b = _base(view)
    pos = view.offsets[line_idx] + match.start()
    i = _tok_at(b, pos)
    if i is None or b.toks[i][0] != "word":
        return False
    toks = b.toks
    j = i + 1
    if j < b.nt and toks[j][0] == "word" and toks[j][1] == "DISTRIBUTED":
        j += 1
    if j >= b.nt or toks[j][0] != "word" or toks[j][1] not in ("TRAN", "TRANSACTION"):
        return False
    first, last, ok = view.dialect.block_bounds(view.fully_masked, line_idx)
    if not ok:
        view.unsound_lines.add(line_idx)
        return True
    t = _tran(view)
    lo = view.offsets[first]
    hi = view.offsets[last] + len(view.fully_masked[last]) + 1
    k = bisect.bisect_left(t.tries, lo)
    if k < len(t.tries) and t.tries[k] < hi:
        return False
    k = bisect.bisect_left(t.xa_pos, pos) - 1
    return not (k >= 0 and t.xa_pos[k] >= lo and t.xa_on[k])


# -- OUT parameters ------------------------------------------------------------------------------------------
class _Outs:
    __slots__ = ("pos", "sets", "union")


_NOT_HEADER_PREV = frozenset(("GRANT", "DENY", "REVOKE", ","))


def _outs(view: FileView) -> _Outs:
    o = view.cache.get("tsql_err_outs")
    if o is not None:
        return o
    b = _base(view)
    toks, nt = b.toks, b.nt
    o = _Outs()
    o.pos, o.sets = [], []
    for k in range(len(b.st_ta)):
        ta, tb = b.st_ta[k], b.st_tb[k]
        t0 = toks[ta]
        if t0[0] != "word" or t0[1] not in ("CREATE", "ALTER"):
            continue
        j = ta + 1
        if t0[1] == "CREATE" and j + 1 < tb and toks[j][1] == "OR" and toks[j + 1][1] == "ALTER":
            j += 2
        if j >= tb or toks[j][0] != "word" or toks[j][1] not in ("PROC", "PROCEDURE"):
            continue
        _parts, j = _name_parts(b, j + 1, tb)
        if j < nt - 1 and toks[j][0] == "punct" and toks[j][1] == ";" and toks[j + 1][0] == "num":
            j += 2                              # a numbered procedure, `p;1`: the `;` split the header
            tb = min(nt, j + 4000)
        names: set[str] = set()
        paren = j < tb and toks[j][0] == "punct" and toks[j][1] == "("
        if paren:
            j += 1
        depth = 0
        cur = None
        while j < tb:
            tk = toks[j]
            if tk[0] == "punct":
                if tk[1] == "(":
                    depth += 1
                elif tk[1] == ")":
                    if depth == 0:
                        break
                    depth -= 1
                elif tk[1] == "," and depth == 0:
                    cur = None
            elif depth == 0 and tk[0] == "word":
                if tk[1] == "AS" and not (j > 0 and toks[j - 1][1] in ("EXEC", "EXECUTE")):
                    break
                if tk[1] in ("OUT", "OUTPUT") and cur is not None:
                    names.add(cur)
            elif tk[0] == "var" and depth == 0 and cur is None and tk[1][:1] == "@":
                cur = tk[1].lower()
            j += 1
        o.pos.append(t0[2])
        o.sets.append(frozenset(names))
    o.union = frozenset().union(*o.sets) if o.sets else frozenset()
    view.cache["tsql_err_outs"] = o
    return o


def _out_vars(view: FileView, line_idx: int) -> frozenset:
    """The OUT / OUTPUT parameters of the module that holds the line. When the unit cannot be read, the
    parameters of every module in the file (a superset, so nothing is dropped) and the line is marked."""
    o = _outs(view)
    first, last, ok = view.dialect.block_bounds(view.fully_masked, line_idx)
    if not ok:
        view.unsound_lines.add(line_idx)
        return o.union
    lo = view.offsets[first]
    hi = view.offsets[last] + len(view.fully_masked[last]) + 1
    i = bisect.bisect_left(o.pos, lo)
    j = bisect.bisect_left(o.pos, hi)
    if j - i == 1:
        return o.sets[i]
    return frozenset().union(*o.sets[i:j]) if j > i else frozenset()


# -- one statement: where can a value go ----------------------------------------------------------------
# What a function does with its arguments: the result carries them (FLOW), it does not (NO), or it is
# not known (MAYBE: a user function may mask)
_PASS = frozenset(
    "CAST TRY_CAST CONVERT TRY_CONVERT PARSE TRY_PARSE CONCAT CONCAT_WS ISNULL COALESCE NULLIF REPLACE LEFT "
    "RIGHT SUBSTRING LTRIM RTRIM TRIM UPPER LOWER STUFF REPLICATE REVERSE FORMAT FORMATMESSAGE MAX MIN "
    "STRING_AGG QUOTENAME TRANSLATE STR RAISERROR THROW PRINT".split())
_DROP = frozenset(
    "LEN DATALENGTH CHARINDEX PATINDEX ISNUMERIC ISDATE ISJSON COUNT COUNT_BIG CHECKSUM BINARY_CHECKSUM "
    "HASHBYTES PWDENCRYPT PWDCOMPARE ASCII UNICODE TOP".split())
# words before a parenthesis that are not function names
_NOT_FUNC = frozenset(
    "AS ON AND OR NOT WHEN THEN ELSE SELECT WHERE VALUES FROM JOIN SET BY HAVING RETURN IF WHILE CASE END UNION "
    "EXCEPT INTERSECT DISTINCT INTO LIKE IS BETWEEN APPLY WITH EXEC EXECUTE ALL".split())
_COND_WORDS = frozenset(("IN", "EXISTS", "ANY", "SOME"))
_SELECTISH = frozenset(("list", "from", "filter", "set", "dml", "into", "output"))
# the clause a token is in, and what that says about its value (a missing entry flows). A name directly in
# a FROM clause or before a CTE's body is a name, not a value; a parenthesis opened there is a derived
# table or a CTE, whose rows may reach the output.
_DIRECT_EFFECT = {"filter": NO, "into": NO, "other": NO, "target": NO, "dml": NO, "declare": NO,
                  "from": NO, "cte": NO, "output": MAYBE, "unknown": MAYBE}
_CHILD_EFFECT = dict(_DIRECT_EFFECT, **{"from": MAYBE, "cte": MAYBE})
_INIT_SEL = {"PRINT": "print", "RAISERROR": "msg", "THROW": "msg", "INSERT": "target", "UPDATE": "dml",
             "DELETE": "dml", "MERGE": "dml", "SET": "set", "WITH": "cte", "SELECT": None, "DECLARE": "declare"}
_MAIN_SEL = {"INSERT": "target", "UPDATE": "dml", "DELETE": "dml", "MERGE": "dml"}


class _F:
    __slots__ = ("kind", "fe", "sel", "cases", "ncond", "up", "item_new", "var", "top",
                 "head", "main", "main_i", "has_into", "insert_select")

    def __init__(self, kind: str):
        self.kind = kind
        self.fe = FLOW
        self.sel = None
        self.cases: list[bool] = []       # per open CASE: True while in its input or a WHEN condition
        self.ncond = 0
        self.up = FLOW
        self.item_new = False
        self.var = None
        self.top = False
        self.head = ""
        self.main = None
        self.main_i = -1
        self.has_into = False
        self.insert_select = False


def _local(f: _F, child: bool = False) -> int:
    """What the frame says about a token directly in it (or, with `child`, about a parenthesis opened in
    it), at its current position."""
    if f.ncond:
        return NO
    s = (_CHILD_EFFECT if child else _DIRECT_EFFECT).get(f.sel, FLOW)
    return f.fe if f.fe < s else s


class _Stmt:
    __slots__ = ("head", "main", "main_i", "has_into", "insert_select", "rec")


def _fn_effect(name: str, qualified: bool) -> int:
    if qualified:
        return MAYBE
    if name in _PASS:
        return FLOW
    return NO if name in _DROP else MAYBE


def _assign_gap(gap: str) -> bool:
    g = gap.lstrip()
    return (g[:1] == "=" and g[1:2] != "=") or (g[:2] in ("+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=") and g[2:3] != "=")


def _analyze(b: _Base, k: int, want: dict[int, str]) -> _Stmt:
    """Read statement k once. `want` maps the token indexes to follow to "e" (an error call) or "s" (a secret
    name); rec[i] = (verdict, clause of the statement, variable the current item assigns) for each one that
    can reach the output."""
    toks, fm = b.toks, b.fm
    ta, tb = b.st_ta[k], b.st_tb[k]
    head = toks[ta][1] if toks[ta][0] == "word" else ""
    root = _F("root")
    root.head = head
    root.sel = _INIT_SEL[head] if head in _INIT_SEL else ("other" if head in _STMT_START else "unknown")
    stack = [root]
    rec: dict[int, tuple[int, str | None, str | None]] = {}
    for i in range(ta, tb):
        kind, up, s, e = toks[i]
        f = stack[-1]
        if kind == "punct":
            if up == "(":
                if f.item_new and not f.top:
                    f.item_new = False
                    f.var = None
                f.top = False
                pv = toks[i - 1] if i > ta else None
                nx = toks[i + 1] if i + 1 < tb else None
                nk, fe, fn = "group", FLOW, ""
                if pv is not None and pv[0] == "word" and pv[1] in _COND_WORDS:
                    nk, fe = "cond", NO
                elif nx is not None and nx[0] == "word" and nx[1] in ("SELECT", "WITH"):
                    nk = "sub"
                elif f.kind == "root" and f.sel == "target" and pv is not None and pv[0] in ("word", "ident"):
                    nk, fe = "cols", NO
                elif (pv is not None and pv[0] in ("word", "ident") and not fm[pv[3]:s].strip()
                      and not (pv[0] == "word" and pv[1] in _NOT_FUNC)):
                    nk = "call"
                    qualified = i - 2 >= ta and "." in fm[toks[i - 2][3]:pv[2]]
                    fe = _fn_effect(pv[1] if pv[0] == "word" else "", qualified)
                n = _F(nk)
                n.fe = fe
                n.up = min(f.up, _local(f, True))
                stack.append(n)
            elif up == ")":
                if len(stack) > 1:
                    stack.pop()
            elif up == "," and f.sel in ("list", "set"):
                f.item_new = True
            continue
        if kind == "word":
            if f.kind in ("root", "sub"):
                if up == "SELECT":
                    f.sel = "list"
                    f.item_new = True
                    f.var = None
                    f.top = False
                    if f is root:
                        if (root.main or head) == "INSERT":      # INSERT ... SELECT, also after WITH cte AS (...)
                            root.insert_select = True
                        elif head == "WITH" and root.main is None:
                            root.main = "SELECT"
                            root.main_i = i
                    continue
                elif up in ("FROM", "JOIN", "APPLY"):
                    if f.sel in _SELECTISH:
                        f.sel = "from"
                elif up in ("WHERE", "HAVING", "ON", "GROUP", "ORDER", "PIVOT", "UNPIVOT"):
                    if f.sel in _SELECTISH:
                        f.sel = "filter"
                elif up == "INTO":
                    if f.sel in ("list", "output"):
                        f.sel = "into"
                        if f is root and f.sel == "into":
                            root.has_into = True
                elif up in ("UNION", "EXCEPT", "INTERSECT"):
                    if f.sel in _SELECTISH:
                        f.sel = "other"
                elif up in ("OPTION", "FOR", "OFFSET"):
                    if f.sel in ("list", "from", "filter"):
                        f.sel = "other"
                elif f is root:
                    top = root.main or head
                    if up == "VALUES" and top == "INSERT":
                        root.sel = "values"
                    elif up == "OUTPUT" and top in ("INSERT", "UPDATE", "DELETE", "MERGE"):
                        root.sel = "output"
                    elif up == "SET" and top in ("UPDATE", "SET"):
                        root.sel = "set"
                        root.item_new = True
                        root.var = None
                        continue
                    elif head == "WITH" and root.main is None and up in _MAIN_SEL:
                        root.main = up
                        root.main_i = i
                        root.sel = _MAIN_SEL[up]
            if up == "CASE":
                f.cases.append(True)
                f.ncond += 1
            elif f.cases:
                if up == "WHEN":
                    if not f.cases[-1]:
                        f.cases[-1] = True
                        f.ncond += 1
                elif up in ("THEN", "ELSE"):
                    if f.cases[-1]:
                        f.cases[-1] = False
                        f.ncond -= 1
                elif up == "END":
                    if f.cases.pop():
                        f.ncond -= 1
            if f.item_new:
                if up in ("ALL", "DISTINCT", "PERCENT", "WITH", "TIES"):
                    continue
                if up == "TOP":
                    f.top = True
                    continue
        if f.item_new and f.top:
            f.top = False                                    # the number or variable after TOP
            continue
        if f.item_new:
            f.item_new = False
            f.var = None
            if kind == "var" and up[:1] == "@" and i + 1 < tb and _assign_gap(fm[e:toks[i + 1][2]]):
                f.var = up.lower()
        w = want.get(i)
        if w is not None:
            v = min(f.up, _local(f))
            if w == "s":
                if i > ta and toks[i - 1][0] == "word" and toks[i - 1][1] == "AS":
                    v = NO                                   # an alias, not an operand
                elif i + 1 < tb and toks[i + 1][0] == "punct" and toks[i + 1][1] == "(":
                    v = min(v, MAYBE)                        # the name of a function that is called
            if v > NO:
                rec[i] = (v, root.sel, root.var)
    out = _Stmt()
    out.head, out.main, out.main_i = head, root.main, root.main_i
    out.has_into, out.insert_select = root.has_into, root.insert_select
    out.rec = rec
    return out


class _Interest:
    __slots__ = ("err", "sec")


def _interest(view: FileView) -> _Interest:
    """The indexes of the tokens the statement machine follows: calls of ERROR_MESSAGE() / ERROR_PROCEDURE()
    / ERROR_LINE() (a word, then `(` `)`, not after a dot) and secret-named variables, names and columns."""
    it = view.cache.get("tsql_err_interest")
    if it is not None:
        return it
    b = _base(view)
    toks, nt, fm = b.toks, b.nt, b.fm
    it = _Interest()
    it.err, it.sec = [], []
    for i in range(nt):
        kind, up = toks[i][0], toks[i][1]
        if kind == "word" and up in _ERROR_CALLS:
            if (i + 2 < nt and toks[i + 1][0] == "punct" and toks[i + 1][1] == "("
                    and toks[i + 2][0] == "punct" and toks[i + 2][1] == ")"
                    and not (i > 0 and "." in fm[toks[i - 1][3]:toks[i][2]])):
                it.err.append(i)
        elif kind in ("var", "word", "ident"):
            if ("PASSWORD" in up or "PASSWD" in up or "PWD" in up or "SECRET" in up or "TOKEN" in up
                    or "APIKEY" in up or "API_KEY" in up) and SECRET_NAME_RE.search(up):
                it.sec.append(i)
    view.cache["tsql_err_interest"] = it
    return it


def _statement(view: FileView, b: _Base, k: int) -> _Stmt:
    memo = view.cache.setdefault("tsql_err_stmt", {})
    out = memo.get(k)
    if out is None:
        it = _interest(view)
        ta, tb = b.st_ta[k], b.st_tb[k]
        want: dict[int, str] = {}
        for lst, tag in ((it.err, "e"), (it.sec, "s")):
            a = bisect.bisect_left(lst, ta)
            z = bisect.bisect_left(lst, tb)
            for x in lst[a:z]:
                want[x] = tag
        out = memo[k] = _analyze(b, k, want)
    return out


def post_error_text(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """TSQL-EXC-003: ERROR_MESSAGE(), ERROR_PROCEDURE() or ERROR_LINE() is returned: in a SELECT result
    column, in PRINT, or assigned to an OUT / OUTPUT parameter. An assignment to a local variable, an
    INSERT, SELECT ... INTO, a WHERE or ON clause, a CASE condition and LEN() do not return it. A value
    that passes through a function the scanner does not know, a derived table or a CTE keeps the hit as
    REVIEW."""
    b = _base(view)
    i = _tok_at(b, view.offsets[line_idx] + match.start())
    if i is None:
        return False
    it = _interest(view)
    n = bisect.bisect_left(it.err, i)
    if n >= len(it.err) or it.err[n] != i:
        return False
    k = _stmt_of(b, i)
    if k is None:
        view.review_note = EXC_003_NOTE
        return True
    info = _statement(view, b, k)
    r = info.rec.get(i)
    if r is None:
        return False
    state, sel, var = r
    head = info.head
    main = (info.main or "?") if head == "WITH" else head
    if head == "PRINT":
        pass
    elif main == "SELECT":
        if info.has_into:
            return False
        if var is not None and var not in _out_vars(view, line_idx):
            return False
    elif main in ("SET", "UPDATE"):
        if sel == "output":
            state = MAYBE
        elif var is None or var not in _out_vars(view, line_idx):
            return False
    elif main in ("INSERT", "DELETE", "MERGE"):
        if sel != "output":
            return False
        state = MAYBE
    elif main == "?" or head not in _STMT_START:
        state = MAYBE
    else:
        return False
    if state == MAYBE:
        view.review_note = EXC_003_NOTE
    return True


def post_secret_output(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """TSQL-LOG-003: a secret-named operand (SECRET_NAME_RE) is in PRINT, RAISERROR or THROW, or after
    VALUES / in the select list of an INSERT into a log table. A secret in a WHERE, ON or FROM clause, a CASE
    condition, LEN(), or the column list of the INSERT is not output. A function in between keeps it as REVIEW."""
    b = _base(view)
    i = _tok_at(b, view.offsets[line_idx] + match.start())
    if i is None or b.toks[i][0] != "word":
        return False
    k = _stmt_of(b, i)
    if k is None:
        return False
    head = b.toks[i][1]
    if b.st_ta[k] != i:
        # `WITH c AS (...) INSERT INTO log SELECT ...`: the INSERT of a WITH statement
        if head != "INSERT" or _head(b, k) != "WITH":
            return False
    if head == "THROW" and not _throw_ok(b, i):
        return False
    it = _interest(view)
    lo = bisect.bisect_left(it.sec, b.st_ta[k])
    hi = bisect.bisect_left(it.sec, b.st_tb[k])
    if lo >= hi:
        return False
    if head == "INSERT" and not _log_table(_insert_name(b, i), True):
        return False
    info = _statement(view, b, k)
    if b.st_ta[k] != i and info.main_i != i:
        return False
    best = NO
    for j in it.sec[lo:hi]:
        r = info.rec.get(j)
        if r is None:
            continue
        if head == "INSERT" and not (r[1] in ("values", "from", "cte") or (r[1] == "list" and info.insert_select)):
            continue
        if r[0] > best:
            best = r[0]
    if best == NO:
        return False
    if best == MAYBE:
        view.review_note = LOG_003_NOTE
    return True
