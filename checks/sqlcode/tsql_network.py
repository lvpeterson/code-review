"""T-SQL network, file and data exposure checks (TSQL-NET-001..003, TSQL-DATA-001).

Judges for the executed-text framework of tsql_settings.py: each reads one masked statement (`Text`: the statement of
the file, or the statement of a run text) and returns None, `HIT` or `review(note)`, as the judges of Tasks 8 and 9 do.
The drivers in tsql_rules.py find the keyword and decide the confidence from where it sits (code, a nested literal, a
comment, beside an unknown operand, after a cut):

* `openrowset(t, off, end, bulk)`: OPENROWSET( whose first argument is BULK (NET-003) or is not (NET-002).
* `bulk_insert`: BULK INSERT (NET-003).
* `openquery`: OPENQUERY( in the text of a tainted chain that is run (NET-002); in code it is never a hit.
* `oamethod`: sp_OAMethod with the method `open` or `send` in a unit where sp_OACreate makes an HTTP object (NET-001).
* `select_star`: the wildcard that follows SELECT (DATA-001), read from the token table of the file.

The ProgIDs of sp_OACreate (`progid_table`) are collected once for each file, in `view.cache`, as two sorted lists of
positions (a known HTTP ProgID; a ProgID that is not known), and a unit is asked with `bisect`.

Why the regexes are linear: `_BULK`, `_HTTP`, `_OACREATE` and `_METHOD_NAME` start at a fixed word or a fixed set of
words and have no nested quantifier; `_OACREATE` is run over the text of the file once (`finditer`), `_HTTP` over at most
`LOOK` characters after each name; every judge reads a bounded number of tokens or one argument (at most `ARG_CAP` or
`LIST_CAP` characters, as the judges of Task 8 do).
"""
from __future__ import annotations

import bisect
import re

from checks.sqlcode.common import in_string, unit_span
from checks.sqlcode.engine import FileView
from checks.sqlcode.tsql_index import index
from checks.sqlcode.tsql_settings import (
    ARG_NOTE, HIT, LIST_CAP, OPEN_NOTE, ZERO, Text, _after_name, _arguments, _first_arg, _LITERAL, _text, _unquote,
    loose_match, pwd_call, review,
)

LOOK = 160                       # characters after the name sp_OACreate that are searched for a ProgID

PROGID_NOTE = ("The ProgID of sp_OACreate in this unit is not a literal, or is made in text that is run; confirm that "
               "the object is not an HTTP client (MSXML2, Microsoft.XMLHTTP or WinHttp).")
CHAIN_NOTE = ("The text that is run is not fully known (it is made of several statements, is cut or can be extended); "
              "confirm whether OPENQUERY gets input here.")
NUMERIC_NOTE = ("Only numeric conversions are joined into the text that is run, which cannot carry a quote; confirm "
                "the declared types.")

# -- the call of a function --------------------------------------------------------------------------------------
call_follows = pwd_call          # `NAME(`: a call (REVIEW when the name is qualified or in brackets, as for PWDENCRYPT)


# -- OPENROWSET( ---------------------------------------------------------------------------------------------------
_BULK = re.compile(r"BULK(?![\w@$#])", re.I)
_WORD = re.compile(r"[\w@$#\x00]*")


def openrowset(t: Text, off: int, end: int, bulk: bool):
    """`OPENROWSET(` whose first argument starts with the word BULK (`bulk` True: NET-003) or does not (`bulk` False:
    NET-002). A first word that holds an unknown operand can be BULK, so it is REVIEW for both rules; a call with
    no `(` after the name is not a call."""
    r = _first_arg(t, end)
    if r[0] == "none":
        return None
    if r[0] == "end":
        return review(OPEN_NOTE) if t.open else None
    if r[0] == "unk":
        return review(ARG_NOTE)
    _tag, a, e, _ended = r
    text = _text(t, a, e)
    if not text:
        return None
    if _BULK.match(text):
        return HIT if bulk else None
    first = _WORD.match(text).group()
    if ZERO in first and (first == ZERO or loose_match(first.upper(), "BULK")):
        return review(ARG_NOTE)
    return None if bulk else HIT


# -- BULK INSERT -------------------------------------------------------------------------------------------------
def bulk_insert(t: Text, off: int, end: int):
    """BULK INSERT (the pair of words is the statement). A name in brackets or quotes (`[bulk insert]`) is not."""
    if off > t.lo and t.cm[off - 1] in "[\"":
        return None
    return HIT


# -- OPENQUERY( ------------------------------------------------------------------------------------------------------
def openquery(t: Text, off: int, end: int):
    """`OPENQUERY(` in the text of a chain that is run and has an operand that is not safe (NET-002). In code, and in
    the text of a chain made only of literals, it is not a hit. A text that is not fully known (a run text that no
    chain made, a cut, an open end) is REVIEW, and so is a chain whose only unsafe operands are numeric conversions."""
    if t.source in ("code", "plain"):
        return None
    got = call_follows(t, off, end)
    if got is None:
        return None
    if t.source == "tainted":
        return got
    return review(NUMERIC_NOTE if t.source == "numeric" else CHAIN_NOTE)


# -- sp_OAMethod and the ProgIDs of its unit ---------------------------------------------------------------------
_OACREATE = re.compile(r"(?<![\w@$#])sp_OACreate(?![\w@$#])", re.I)
_HTTP = re.compile(r"(?:MSXML2\.|Microsoft\.XMLHTTP|WinHttp\.)", re.I)
_TEXT_PROGID = re.compile(r"\s*N?(?:''|')([^'\s]{1,120})(?:''|')")      # the ProgID that follows the name in text (quotes doubled)
_METHODS = ("open", "send")
_UNIT = [None]            # set by the driver for the duration of one post-check: a function that gives the unit's state


def use_unit(fn) -> None:
    """`fn()` gives "http", "unknown" or "none" for the unit of the match that is being judged (or None: no unit)."""
    _UNIT[0] = fn


def progid_table(view: FileView):
    """(sorted positions of an sp_OACreate with an HTTP ProgID, sorted positions of one with a ProgID that is not
    known), made once for each file. In code the ProgID is the first argument (or @progid, or @clsid): a literal
    that starts with `MSXML2.`, `Microsoft.XMLHTTP` or `WinHttp.` is HTTP, another literal is not, anything else
    (a variable, an expression, a CLSID, a missing argument) is not known. A name that is not a call of the index
    (in a string, in an odd place) is read from the 160 characters after it: a quoted ProgID that follows the name is
    HTTP or not; without one, an HTTP ProgID in those characters is HTTP, and otherwise it is not known."""
    got = view.cache.get("tsql_net_progid")
    if got is not None:
        return got
    http: list[int] = []
    unknown: list[int] = []
    idx = index(view)
    cm = view.joined_cm
    for m in _OACREATE.finditer(cm):
        pos = m.start()
        call = idx.call_at(pos)
        if call is not None and call.name == "sp_oacreate" and call.pos <= pos < call.args_start and not in_string(view, pos):
            arg = idx.arg(call, "@progid", 0) or idx.arg(call, "@clsid", 0)
            if arg is None:
                unknown.append(pos)
                continue
            text = cm[arg.start:arg.end].strip()
            if _LITERAL.fullmatch(text):
                if _HTTP.match(_unquote(text).strip()):
                    http.append(pos)
                continue
            unknown.append(pos)
        else:
            lit = _TEXT_PROGID.match(cm, m.end(), min(len(cm), m.end() + LOOK))
            if lit is not None:
                if _HTTP.match(lit.group(1)):
                    http.append(pos)                  # a literal ProgID in text: known (not HTTP: nothing)
            elif _HTTP.search(cm, m.end(), min(len(cm), m.end() + LOOK)):
                http.append(pos)
            else:
                unknown.append(pos)
    got = view.cache["tsql_net_progid"] = (http, unknown)
    return got


def unit_state(view: FileView, line_idx: int) -> str:
    """"http" when the unit that holds the line has an sp_OACreate of an HTTP ProgID, "unknown" when it has one whose
    ProgID is not known (and none of HTTP), else "none"."""
    http, unknown = progid_table(view)
    lo, hi = unit_span(view, line_idx)
    for state, lst in (("http", http), ("unknown", unknown)):
        i = bisect.bisect_left(lst, lo)
        if i < len(lst) and lst[i] < hi:
            return state
    return "none"


def oamethod(t: Text, off: int, end: int):
    """sp_OAMethod with the method `open` or `send` (the second argument, or @methodname; any case, N'' too), in a
    unit where an sp_OACreate makes an HTTP object (NET-001). A method that is not a literal, or that holds an
    unknown operand, can be either, so it is REVIEW; a ProgID that is not known keeps the hit as REVIEW; another
    literal method (`Write`, `Close`) is nothing."""
    positional, named, _odd, complete = _arguments(t, _after_name(t, end))
    arg = named.get("@methodname")
    if arg is None and len(positional) > 1:
        arg = positional[1]
    maybe = False
    if arg is None:
        if t.cm.find(ZERO, end, t.hi) < 0 and not t.unsure(end) and complete:
            return None
        maybe = True
    else:
        text = _text(t, *arg)
        if _LITERAL.fullmatch(text):
            value = _unquote(text)
            if ZERO in value:
                maybe = True
            elif value.strip().lower() in _METHODS:
                maybe = False
            else:
                return None
        else:
            maybe = True
    state = _UNIT[0]() if _UNIT[0] is not None else "unknown"
    if state == "none":
        return None
    if state == "http" and not maybe:
        return HIT
    return review(ARG_NOTE if state == "http" else PROGID_NOTE)


# -- SELECT * ------------------------------------------------------------------------------------------------------
_NAME = re.compile(r"[A-Za-z_@#$][\w@#$]*|\[[^\]]{0,128}\]|\"[^\"]{0,128}\"")
_NUMBER = re.compile(r"[\w@#$.]+")
_BLANKS = " \t\r\n\f\v"
_PAREN_CAP = 200
_LIST_CAP = 400                     # tokens of a select list that are read


def _skip(fm: str, i: int) -> int:
    n = len(fm)
    while i < n and fm[i] in _BLANKS:
        i += 1
    return i


def _word(fm: str, i: int) -> str:
    m = _NAME.match(fm, i)
    return m.group().upper() if m is not None and fm[i] not in '["' else ""


def select_star(view: FileView, pos: int):
    """The SELECT at `pos` (in code) selects `*` or `name.*`, after the optional ALL or DISTINCT and TOP n, TOP (n),
    TOP @n, PERCENT, WITH TIES; and it is not the `SELECT *` of `EXISTS (SELECT * ...)` (the parentheses may be
    doubled, and comments may stand between the words). The text read is the fully masked text of the file, one word
    at a time with the blanks skipped by hand (a regex with several optional blank runs in a row is polynomial on a long
    run of blanks); at most four qualifying names and 200 characters of a TOP( ) are read. A `*` or `name.*` at the start of any
    item of the select list counts (the items are found by the commas at depth 0, up to FROM, INTO or `;`, at most 400
    tokens); `a * 2` and `COUNT(*)` are not at the start of an item."""
    fm = view.joined_fm
    n = len(fm)
    idx = index(view)
    toks, starts = idx.toks, idx.starts
    i = bisect.bisect_left(starts, pos)
    j = i - 1
    while j >= 0 and toks[j][0] == "punct" and toks[j][1] == "(":
        j -= 1
    if j < i - 1 and j >= 0 and toks[j][1] == "EXISTS":
        return False
    p = _skip(fm, pos + len("SELECT"))
    w = _word(fm, p)
    if w in ("ALL", "DISTINCT"):
        p = _skip(fm, p + len(w))
        w = _word(fm, p)
    if w == "TOP":
        p = _skip(fm, p + 3)
        if p < n and fm[p] == "(":
            depth, q, stop = 0, p, min(n, p + _PAREN_CAP)
            while q < stop:
                if fm[q] == "(":
                    depth += 1
                elif fm[q] == ")":
                    depth -= 1
                    if depth == 0:
                        break
                q += 1
            if depth != 0:
                return False
            p = _skip(fm, q + 1)
        else:
            m = _NUMBER.match(fm, p)
            if m is None:
                return False
            p = _skip(fm, m.end())
        w = _word(fm, p)
        if w == "PERCENT":
            p = _skip(fm, p + 7)
            w = _word(fm, p)
        if w == "WITH":
            q = _skip(fm, p + 4)
            if _word(fm, q) == "TIES":
                p = _skip(fm, q + 4)
    if _star_item(fm, p, n):
        return True
    # the other items of the select list: the text after each comma at depth 0, up to the first FROM, INTO or `;`
    # at depth 0 (the tokens carry the commas and the parentheses; `*` and `.` are not tokens)
    match = idx._match
    nt = len(toks)
    t = bisect.bisect_left(starts, p)
    stop = min(nt, t + _LIST_CAP)
    while t < stop:
        kind, up, _s, e = toks[t]
        if kind == "punct":
            if up == "(":
                t = match.get(t, nt)
            elif up == ";":
                return False
            elif up == "," and _star_item(fm, _skip(fm, e), n):
                return True
        elif kind == "word" and up in ("FROM", "INTO", "GO"):
            return False
        t += 1
    return False


def _star_item(fm: str, p: int, n: int) -> bool:
    """`*` or `name.*` (up to four names) at p, where an item of the select list starts."""
    for _ in range(4):
        if p >= n:
            return False
        if fm[p] == "*":
            return True
        m = _NAME.match(fm, p)
        if m is None:
            return False
        p = _skip(fm, m.end())
        if p >= n or fm[p] != ".":
            return False
        p = _skip(fm, p + 1)
    return False
