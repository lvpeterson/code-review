"""T-SQL server settings, auditing and cryptography (TSQL-CFG-001..003, TSQL-LOG-001..002,
TSQL-CRYPTO-001..004): what each rule decides about one masked statement.

Every rule fires in code and in executed text with the same condition, so there is one function per
rule and it reads a `Text`: one statement of masked text, with `cm` (comments blanked, literals kept)
and `fm` (comments and the content of literals blanked, so the structure is visible). In code the Text
is the file's joined text and the statement span of the engine; in executed text it is the run text of
Task 5 (`Run.cm`, `Run.fm`, `Run.statement`). The drivers that make the Text, find the keyword and set
the confidence for where the keyword sits are in tsql_rules.py. Nothing here reads past the end of the
statement, and nothing reads the statement again for each keyword: a head (ALTER DATABASE ...) starts
its statement and is read once, a call (HASHBYTES(, sp_configure ...) reads its first arguments up to
a cap, and the option list of sp_configure is a fixed table.

A function returns None (no finding), `HIT` (the condition holds) or `review(note)` (it may hold: an
argument is unknown, an unknown operand ("\\x00" in the text of a run) or the open end of the text could
decide it, or the form is one the scanner does not rely on). A value held in a variable (`@v`) is not
followed, in code or in a string: that is a documented limit. An unknown operand is not a variable.

Linear time: the tokens are found with one regex that has no nested quantifier, walked once; the two
loops that read arguments stop at a cap; every other regex is anchored on fixed words.
"""
from __future__ import annotations

import re

from checks.sqlcode.tsql_access import HASHED_NOTE, PLACEHOLDER, split_args, value_verdict

BLANKS = " \t\r\n"
HIT = (False, "")
ARG_CAP = 400                 # characters read for the first argument of a call
LIST_CAP = 1500               # characters read for the arguments of a procedure (split_args)

ARG_NOTE = ("An argument or option here is not fully known (an unknown operand, an expression or the end of the "
            "text) or the scanner cannot read it; confirm what is set.")
VALUE_NOTE = ("The value is not 0 or 1, or is written in a form the scanner does not rely on; confirm what "
              "SQL Server sets.")
AMBIGUOUS_NOTE = "The option name is only part of a name (SQL Server accepts any unique part); confirm which option it is."
QUALIFIED_NOTE = ("The name is qualified or bracketed, so it may not be the built-in; confirm that this is "
                  "the built-in function.")
PLACEHOLDER_NOTE = ("The passphrase is a SQLCMD placeholder, which is written into the module text when the "
                    "script is deployed; confirm where the value comes from.")
OPEN_NOTE = "The statement may be continued by text added elsewhere; confirm what is set."
SPACE_NOTE = "The algorithm name has blanks around it; confirm that SQL Server accepts it."


def review(note: str) -> tuple[bool, str]:
    return (True, note)


class Text:
    """One statement of masked text: `cm` and `fm` (same length; the statement is [lo, hi)), `open` (more
    text can be added after the statement), `cuts` (offsets of the unknown pieces that stand for text
    that was not read) and `comment_nul(a, b)`: an unknown operand sits in a comment in [a, b)."""
    __slots__ = ("cm", "fm", "lo", "hi", "open", "cuts", "comment_nul", "cache")

    def __init__(self, cm: str, fm: str, lo: int, hi: int, open_end: bool = False, cuts=frozenset(),
                 comment_nul=None, cache=None):
        self.cm, self.fm, self.lo, self.hi = cm, fm, lo, hi
        self.open = open_end
        self.cuts = cuts
        self.comment_nul = comment_nul or (lambda a, b: False)
        self.cache = cache if cache is not None else {}

    def unknown(self, a: int, b: int) -> bool:
        """An unknown operand is in [a, b) of the statement, also inside a comment."""
        return self.fm.find("\x00", a, b) >= 0 or self.comment_nul(a, b)

    def cut_in(self, a: int, b: int) -> bool:
        """Text that was not read (the cut at the length limit) stands in [a, b): it can hold anything, also the
        end of a literal that the text before it opens, so it is never inside a literal as far as this is
        concerned."""
        return any(a <= c < b for c in self.cuts)

    def unsure(self, end: int) -> bool:
        """What follows `end` in the statement may not be all there: the text is open, a comment holds an
        unknown operand, or text was not read."""
        return self.open or self.comment_nul(end, self.hi) or self.cut_in(end, self.hi)

    def last(self) -> int:
        """The end of the statement without the blanks (and comments, which are blank) that close it; found once
        for each statement."""
        key = ("set_last", self.lo, self.hi)
        got = self.cache.get(key)
        if got is None:
            i = self.hi
            while i > self.lo and self.cm[i - 1] in BLANKS:
                i -= 1
            got = self.cache[key] = i
        return got


# -- tokens ----------------------------------------------------------------------------------------------
# word, variable, number, identifier in [..] or "..", the quote of a literal, an unknown operand, punctuation.
# Why it is linear: the alternatives start with different characters, no group nests a quantifier, and an
# identifier is looked for only up to 128 characters (the longest name SQL Server accepts) on its own line, so
# a `[` that no `]` closes costs 128 steps and not the rest of the line (the masker already keeps a closed
# identifier whole; an unclosed one is text).
_TOK = re.compile(r"([^\W\d][\w$#@]*)|([@#]+[\w$#@]*)|(\d[\w.]*)|(\[[^\]\n]{0,128}\]|\"[^\"\n]{0,128}\")|(')|(\x00)|([;(),=])")
_KINDS = (None, "word", "var", "num", "ident", "str", "nul", "punct")


def tokens(fm: str, a: int, b: int) -> list[tuple[str, str, int, int]]:
    """(kind, UPPER text, start, end) of the tokens of fm[a:b]. A literal is one "str" token (its content is
    blank in fm); an operator other than `=` is skipped."""
    out = []
    pos = a
    search = _TOK.search
    while True:
        m = search(fm, pos, b)
        if m is None:
            return out
        k = m.lastindex
        s, e = m.span()
        if k == 5:
            j = fm.find("'", e, b)
            e = b if j < 0 else j + 1
            out.append(("str", "'", s, e))
        else:
            out.append((_KINDS[k], m.group().upper(), s, e))
        pos = e


def _skip(cm: str, i: int, hi: int) -> int:
    while i < hi and cm[i] in BLANKS:
        i += 1
    return i


def _name(up: str) -> str:
    return up.strip('[]"')


# -- the options of sp_configure: only the target options are known (no list of the others) ----------------------
# the value of each option that is the problem (TSQL-CFG-001, TSQL-LOG-002)
CFG1_BAD = {"xp_cmdshell": 1, "clr enabled": 1, "ole automation procedures": 1, "ad hoc distributed queries": 1,
            "external scripts enabled": 1, "cross db ownership chaining": 1, "remote admin connections": 1,
            "clr strict security": 0}
LOG2_BAD = {"default trace enabled": 0, "c2 audit mode": 0}

# Why these regexes are linear: each is used with fullmatch or match on one argument (at most LIST_CAP characters),
# and has no nested quantifier: a literal can only be left at a quote that is not doubled (one way to split it), a name,
# a number and a variable are one character class with a fixed start.
_LITERAL = re.compile(r"[Nn]?'(?:[^']|'')*'", re.S)
_BAREWORD = re.compile(r"[\[\"]?[A-Za-z_][\w$#@]*[\]\"]?")
_VAR = re.compile(r"@@?[\w$#@]+")
_INT = re.compile(r"[+-]?\d+")
_HEX = re.compile(r"0[xX][0-9A-Fa-f]+")
_DEC = re.compile(r"[+-]?(?:\d+\.\d*|\.\d+)(?:[eE][+-]?\d+)?|[+-]?\d+[eE][+-]?\d+")


def _unquote(lit: str) -> str:
    return lit[lit.index("'") + 1:-1].replace("''", "'")


def _int_value(s: str):
    """The value of a procedure argument that must be an int: ("int", n, plain), ("var",), ("missing",) (NULL or
    DEFAULT: the call shows the value), or ("unk",): an unknown operand, an expression, or a text that is not a
    number. `plain` is False for a form that is converted (hex, decimal, signed) rather than a whole number."""
    if not s:
        return ("missing",)
    if "\x00" in s:
        return ("unk",)
    if _VAR.fullmatch(s):
        return ("var",)
    if _LITERAL.fullmatch(s):
        inner = _unquote(s).strip(BLANKS)
        if _INT.fullmatch(inner):
            return ("int", int(inner), inner[:1] not in "+-")
        return ("unk",)
    if s.upper() in ("NULL", "DEFAULT"):
        return ("missing",)
    if _INT.fullmatch(s):
        return ("int", int(s), s[:1] not in "+-")
    if _HEX.fullmatch(s):
        return ("int", int(s, 16), False)
    if _DEC.fullmatch(s):
        return ("int", int(float(s)), False)
    return ("unk",)


def _option_name(s: str):
    """("name", lower-case text), ("var",) or ("unk",) for the argument that names an option."""
    if not s or "\x00" in s:
        return ("unk",)
    if _LITERAL.fullmatch(s):
        return ("name", _unquote(s).strip(BLANKS).lower())
    if s[0] == "@":
        return ("var",)
    if _BAREWORD.fullmatch(s):
        return ("name", s.strip('[]"').lower())
    return ("unk",)


def _arguments(t: Text, p: int):
    """(positional, named, odd, complete) of the arguments of the procedure call whose arguments start at p:
    positional is the list of (start, end) written without a name, named a dict name -> (start, end); odd: a
    positional argument after a named one, a duplicate or a name that is not a parameter (callers decide which
    names are)."""
    args, complete = split_args(t.fm, t.cm, p, max(p, t.last()), LIST_CAP)
    positional: list[tuple[int, int]] = []
    named: dict[str, tuple[int, int]] = {}
    odd = False
    for k, (name, a, e) in enumerate(args):
        if name is None:
            if k != len(positional):
                odd = True
            positional.append((a, e))
        else:
            if name in named:
                odd = True
            named[name] = (a, e)
    return positional, named, odd, complete


def _text(t: Text, a: int, e: int) -> str:
    return t.cm[a:e].strip(BLANKS)


def _after_name(t: Text, end: int) -> int:
    """Where the arguments start: just after the name of a call written as [name] or "name"."""
    return end + 1 if end < t.hi and t.cm[end] in "]\"" else end


def _extendable(t: Text, a: int, e: int) -> bool:
    """The argument fm[a:e] is the last text of an open statement and is not a closed literal: text added after
    it can extend it (`1` and `0` can become `10`)."""
    if not t.open:
        return False
    s = t.cm[a:e].strip(BLANKS)
    if s[-1:] == "'":
        return False
    return t.cm[e:t.hi].strip(BLANKS) == ""


def configure(t: Text, end: int, bad: dict[str, int]):
    """sp_configure `option`, `value` (also @configname and @configvalue, in any order, mixed with positional
    ones) for the options of `bad`. The full name of a target (case and the blanks around it do not count) is that
    option; any other non-empty text that is part of a target name may be that option (SQL Server accepts any
    unique part, and the other options are not known): REVIEW when a target that holds it is unsafe at the value.
    Value 1 (or 0 for `clr strict security`
    and the audit options) in the form of a whole number, quoted or not, is the hit; 0x1, 1.0 and a value
    that is neither 0 nor 1 are REVIEW. A call without a value shows it and is nothing."""
    p = _after_name(t, end)
    positional, named, odd, complete = _arguments(t, p)
    if not positional and not named:
        return review(OPEN_NOTE) if t.open or not complete else None
    name_arg = named.get("@configname")
    value_arg = named.get("@configvalue")
    if positional:
        if name_arg is None:
            name_arg = positional[0]
        else:
            odd = True
        if len(positional) > 1:
            if value_arg is None:
                value_arg = positional[1]
            else:
                odd = True
        if len(positional) > 2:
            odd = True
    if any(n not in ("@configname", "@configvalue") for n in named):
        odd = True
    if name_arg is None:
        return review(ARG_NOTE)
    kind = _option_name(_text(t, *name_arg))
    if kind[0] == "name":
        name = kind[1]
        if not name:
            return None                    # an empty name, or blanks: no option
        if name in bad:
            targets, partial = [name], False   # the full name wins, whatever else contains it
        else:
            # SQL Server takes any unique part of an option name; the other options are not known, so any text that is
            # part of a target name may be that target (or a newer option): REVIEW when one of them is unsafe
            targets, partial = [o for o in bad if name in o], True
            if not targets:
                return None
    elif kind[0] == "var":
        return None
    else:
        targets, partial = list(bad), True
    stop = value_arg[1] if value_arg is not None else t.hi
    if odd or not complete or t.comment_nul(end, stop):
        return review(ARG_NOTE)
    val = _int_value(_text(t, *value_arg)) if value_arg is not None else ("missing",)
    if val[0] == "var":
        return None
    if value_arg is not None and _extendable(t, *value_arg):
        return review(OPEN_NOTE)
    if val[0] == "missing":
        if t.cm.find("\x00", end, t.hi) >= 0 or t.comment_nul(end, t.hi):
            return review(ARG_NOTE)       # an unknown operand (or a cut) may hold the value
        return review(OPEN_NOTE) if t.open else None
    if val[0] == "unk":
        return review(ARG_NOTE)
    _tag, n, plain = val
    if any(bad[o] == n for o in targets):
        if partial:
            return review(ARG_NOTE if kind[0] == "unk" else AMBIGUOUS_NOTE)
        return HIT if plain else review(VALUE_NOTE)
    if n not in (0, 1):
        return review(VALUE_NOTE)
    return None


def trace_status(t: Text, end: int):
    """sp_trace_setstatus @traceid, @status: status 0 stops the trace and 2 closes it and deletes its
    definition. The documented order is (@traceid, @status); the status 1 starts a trace and is nothing."""
    p = _after_name(t, end)
    positional, named, odd, complete = _arguments(t, p)
    if not positional and not named:
        return review(OPEN_NOTE) if t.open or not complete else None
    status = named.get("@status")
    if status is not None:
        if len(positional) > 1:
            odd = True
    else:
        if "@traceid" in named:
            if positional:
                odd = True
        elif len(positional) >= 2:
            status = positional[1]
        if len(positional) > 2:
            odd = True
    if any(n not in ("@traceid", "@status") for n in named):
        odd = True
    if status is None:
        if odd or t.cm.find("\x00", end, t.hi) >= 0 or t.comment_nul(end, t.hi):
            return review(ARG_NOTE)
        return review(OPEN_NOTE) if t.open else None
    if odd or not complete or t.comment_nul(end, status[1]):
        return review(ARG_NOTE)
    val = _int_value(_text(t, *status))
    if val[0] == "var":
        return None
    if _extendable(t, *status):
        return review(OPEN_NOTE)
    if val[0] == "missing":
        return review(OPEN_NOTE) if t.open else None
    if val[0] == "unk":
        return review(ARG_NOTE)
    _tag, n, plain = val
    if n in (0, 2):
        return HIT if plain else review(VALUE_NOTE)
    if n == 1:
        return None
    return review(VALUE_NOTE)


# -- statements that start with the keyword ---------------------------------------------------------------------
def alter_database(t: Text, end: int):
    """ALTER DATABASE name SET ... with TRUSTWORTHY ON or DB_CHAINING ON in the option list (any position, any
    depth; an OFF entry does not hide an ON one). A name or an option that is an unknown operand, or an open
    end, is REVIEW when nothing decides it."""
    toks = tokens(t.fm, end, t.hi)
    seen_set = False
    maybe = False
    before = 0
    n = len(toks)
    i = 0
    while i < n:
        kind, up, s, _e = toks[i]
        i += 1
        if not seen_set:
            if kind == "punct" and up == ";":
                return None
            if kind == "word" and up == "SET":
                seen_set = True
                continue
            if kind == "nul" and not (before == 0 and n > 1):
                maybe = True              # more text than the name before SET
            before += 1
            if before > 12:
                return None
            continue
        if kind == "nul":
            maybe = True
        elif kind == "word" and up in ("TRUSTWORTHY", "DB_CHAINING"):
            j = i
            if j < n and toks[j][0] == "punct" and toks[j][1] == "=":
                j += 1
                if j < n and toks[j][0] == "word" and toks[j][1] == "ON":
                    return review(ARG_NOTE)       # `TRUSTWORTHY = ON` is not the syntax of the option
            if j < n and toks[j][0] == "word" and toks[j][1] == "ON" and j == i:
                return HIT
            if j < n and toks[j][0] == "nul":
                maybe = True
            elif j >= n and (t.unsure(end)):
                maybe = True
    if t.unsure(end):
        maybe = True
    return review(OPEN_NOTE if t.open else ARG_NOTE) if maybe else None


def alter_login(t: Text, end: int):
    """ALTER LOGIN sa (also [sa] and "sa", any case) with ENABLE or WITH PASSWORD (any value, a placeholder too:
    the rule is about the use of sa). DISABLE, DEFAULT_DATABASE and the like are not a hit. A name that is or
    holds an unknown operand may be sa."""
    toks = tokens(t.fm, end, t.hi)
    if not toks:
        return review(OPEN_NOTE) if t.open else None
    kind, up, s, e = toks[0]
    fm = t.fm
    glued = (e < t.hi and fm[e] == "\x00") or (s > t.lo and fm[s - 1] == "\x00")
    unknown_name = kind == "nul" or glued
    if not unknown_name:
        if kind not in ("word", "ident") or _name(up) != "SA":
            return None
    maybe = False
    for kind, up, s, e in toks[1:]:
        if kind == "nul":
            maybe = True
        elif kind == "word" and up in ("ENABLE", "PASSWORD"):
            return review(ARG_NOTE) if unknown_name else HIT
    if t.unsure(end):
        maybe = True
    return review(ARG_NOTE) if maybe else None


def audit(t: Text, off: int, end: int):
    """DROP or ALTER of SERVER AUDIT, SERVER AUDIT SPECIFICATION or DATABASE AUDIT SPECIFICATION: a DROP is the
    hit, an ALTER only with STATE = OFF anywhere in it (in a WITH list or beside other options). `STATE = ON`
    decides it the other way: a statement has one STATE."""
    if t.cm[off:off + 4].upper() == "DROP":
        return HIT
    toks = tokens(t.fm, end, t.hi)
    n = len(toks)
    maybe = saw_on = False
    for i in range(1, n):                 # the first token is the name of the audit
        kind, up, s, e = toks[i]
        if kind == "nul":
            maybe = True
        elif kind == "word" and up == "STATE":
            j = i + 1
            if j < n and toks[j][0] == "punct" and toks[j][1] == "=":
                j += 1
                if j < n and toks[j][0] == "word":
                    if toks[j][1] == "OFF":
                        return HIT
                    if toks[j][1] == "ON":
                        saw_on = True     # a later STATE = OFF is still the hit (the scan goes on)
                if j < n and toks[j][0] == "nul":
                    maybe = True
            elif j < n and toks[j][0] == "word" and toks[j][1] == "OFF":
                return review(ARG_NOTE)       # `STATE OFF` without `=` is not the syntax
    if saw_on:
        return None                       # a statement has one STATE: whatever else is unknown, it is ON
    if t.unsure(end):
        maybe = True
    return review(OPEN_NOTE if t.open else ARG_NOTE) if maybe else None


_WEAK_ALGORITHMS = frozenset(("DES", "DESX", "TRIPLE_DES", "TRIPLE_DES_3KEY", "RC2", "RC4", "RC4_128"))
_STRONG_ALGORITHMS = frozenset(("AES_128", "AES_192", "AES_256"))


def create_symmetric_key(t: Text, end: int):
    """CREATE SYMMETRIC KEY ... ALGORITHM = <weak algorithm> (the clause may come after KEY_SOURCE, IDENTITY_VALUE
    and the other options). A strong algorithm decides it the other way (a key has one). An algorithm that is
    neither (an unknown operand, a name the scanner does not know) is REVIEW; no ALGORITHM at all is nothing
    unless text may follow."""
    toks = tokens(t.fm, end, t.hi)
    n = len(toks)
    maybe = strong = False
    for i, (kind, up, s, e) in enumerate(toks):
        if kind == "nul":
            if not (i == 0 and n > 1):
                maybe = True              # the first token is the name of the key
        elif kind == "word" and up == "ALGORITHM":
            j = i + 1
            if j < n and toks[j][0] == "punct" and toks[j][1] == "=":
                j += 1
                if j >= n:
                    maybe = True
                    continue
                k2, u2 = toks[j][0], _name(toks[j][1])
                if k2 in ("word", "ident"):
                    if u2 in _WEAK_ALGORITHMS:
                        return review(QUALIFIED_NOTE) if k2 == "ident" else HIT
                    if u2 in _STRONG_ALGORITHMS:
                        strong = True     # a later weak ALGORITHM is still the hit (the scan goes on)
                    else:
                        maybe = True
                elif k2 == "nul":
                    maybe = True
                elif k2 == "var":
                    strong = True         # not followed
                else:
                    maybe = True
    if strong:
        return None                       # a key has one ALGORITHM
    if t.unsure(end):
        maybe = True
    return review(OPEN_NOTE if t.open else ARG_NOTE) if maybe else None


# -- calls -------------------------------------------------------------------------------------------------------
def _qualified(t: Text, off: int) -> bool:
    """The name at `off` follows a dot (`dbo.HASHBYTES(`), or is in brackets or quotes."""
    cm = t.cm
    if off > t.lo and cm[off - 1] in "[\"":
        return True
    i = off - 1
    while i >= t.lo and cm[i] in BLANKS:
        i -= 1
    return i >= t.lo and cm[i] == "."


def _first_arg(t: Text, end: int):
    """The first argument of the call whose name ends at `end`: ("none",) when no `(` follows, ("end",) at the end
    of the statement, ("unk",) when an unknown operand follows the name, else ("arg", start, end, ended): the
    text of the argument up to the first `,` or `)` outside parentheses and literals; ended is False when
    the argument was cut (cap, open literal or open end)."""
    cm, fm, hi = t.cm, t.fm, t.hi
    p = _skip(cm, _after_name(t, end), hi)
    if p >= hi:
        return ("end",)
    if cm[p] == "\x00":
        return ("unk",)
    if cm[p] != "(":
        return ("none",)
    a = p + 1
    depth = 0
    i = a
    stop = min(hi, a + ARG_CAP)
    while i < stop:
        ch = fm[i]
        if ch == "'":
            j = fm.find("'", i + 1, hi)
            if j < 0:
                return ("arg", a, hi, False)
            i = j + 1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            if depth == 0:
                return ("arg", a, i, True)
            depth -= 1
        elif ch == "," and depth == 0:
            return ("arg", a, i, True)
        i += 1
    return ("arg", a, stop, stop >= hi and not t.open and t.fm.find("\x00", a, stop) < 0)


def _strip_parens(t: Text, a: int, e: int) -> str:
    """The text of fm[a:e] without blanks and without the parentheses that enclose all of it."""
    cm = t.cm
    while True:
        while a < e and cm[a] in BLANKS:
            a += 1
        while e > a and cm[e - 1] in BLANKS:
            e -= 1
        if e - a >= 2 and cm[a] == "(" and _close(t.fm, a, e) == e - 1:
            a, e = a + 1, e - 1
        else:
            return cm[a:e]


_WEAK_HASHES = frozenset(("MD2", "MD4", "MD5", "SHA", "SHA1"))


def hashbytes(t: Text, off: int, end: int):
    """HASHBYTES(algorithm, ...) with exactly MD2, MD4, MD5, SHA or SHA1 as the first argument, in one literal
    (N'' and any case; blanks around the name are REVIEW). A first argument that holds text or an unknown operand
    but is not one literal is REVIEW; a variable or an expression with no text is not followed. A name after a
    dot or in brackets may be a function of the same name: REVIEW."""
    r = _first_arg(t, end)
    if r[0] == "none":
        return None
    if r[0] == "end":
        return review(OPEN_NOTE) if t.open else None
    if r[0] == "unk":
        return review(ARG_NOTE)
    _tag, a, e, ended = r
    text = _text(t, a, e)
    if not text:
        return None if ended else review(ARG_NOTE)
    inner = _strip_parens(t, a, e)
    if _LITERAL.fullmatch(inner):
        if not ended:
            return review(ARG_NOTE)
        value = _unquote(inner)
        if "\x00" in value:
            return review(ARG_NOTE)
        if value.strip(BLANKS).upper() in _WEAK_HASHES:
            if value != value.strip(BLANKS):
                return review(SPACE_NOTE)
            return review(QUALIFIED_NOTE) if _qualified(t, off) else HIT
        return None
    if _VAR.fullmatch(text):
        return None
    if "'" in text or "\x00" in text:
        return review(ARG_NOTE)
    return None


def pwd_call(t: Text, off: int, end: int):
    """PWDENCRYPT( or PWDCOMPARE(. A name after a dot or in brackets is REVIEW."""
    p = _skip(t.cm, _after_name(t, end), t.hi)
    if p >= t.hi:
        return review(OPEN_NOTE) if t.open else None
    if t.cm[p] == "\x00":
        return review(ARG_NOTE)
    if t.cm[p] != "(":
        return None
    return review(QUALIFIED_NOTE) if _qualified(t, off) else HIT


# -- the text of a passphrase ----------------------------------------------------------------------------------
# Why these regexes are linear: _NUMBER and _FUNC are anchored (fullmatch / match) and each part is a character
# class or fixed text with at most one run in a row; _COLLATE is looked for only in the last 160 characters
# of an operand (a type name or a collation is at most 128), so a long run of blanks inside the operand costs
# 160 steps and not its length squared.
_NUMBER = re.compile(r"[+-]?\d+(?:\.\d*)?|0[xX][0-9A-Fa-f]+")
_COLLATE = re.compile(r"\s+COLLATE\s+[\w.]+\Z", re.I)
_FUNC = re.compile(r"([A-Za-z_]\w*)\s*\(")
_FIRST = frozenset(("UPPER", "LOWER", "LTRIM", "RTRIM", "TRIM", "REVERSE", "LEFT", "RIGHT", "SUBSTRING",
                    "REPLACE", "NULLIF"))
_ALL = frozenset(("ISNULL", "COALESCE", "CONCAT"))
_MAX_DEPTH = 8


class _Acc:
    __slots__ = ("lits", "empty", "other", "unk", "cut", "placeholder")

    def __init__(self):
        self.lits = self.empty = self.other = self.unk = self.placeholder = 0
        self.cut = False


def _top(fm: str, a: int, e: int, sep: str):
    """(start, end) of the pieces of fm[a:e] split at `sep` outside parentheses and literals."""
    out = []
    depth = 0
    start = a
    i = a
    while i < e:
        ch = fm[i]
        if ch == "'":
            j = fm.find("'", i + 1, e)
            i = e if j < 0 else j + 1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        elif ch == sep and depth == 0:
            out.append((start, i))
            start = i + 1
        i += 1
    out.append((start, e))
    return out


def _close(fm: str, open_at: int, e: int) -> int:
    """The index of the `)` that closes the `(` at open_at (within e), or -1."""
    depth = 0
    i = open_at
    while i < e:
        ch = fm[i]
        if ch == "'":
            j = fm.find("'", i + 1, e)
            if j < 0:
                return -1
            i = j + 1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _cast_operand(fm: str, a: int, e: int) -> int:
    """The end of the value of CAST(value AS type): the depth-0 word AS."""
    depth = 0
    i = a
    while i < e:
        ch = fm[i]
        if ch == "'":
            j = fm.find("'", i + 1, e)
            i = e if j < 0 else j + 1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif depth == 0 and ch in "Aa" and fm[i + 1:i + 2] in ("S", "s") and (i == a or not (fm[i - 1].isalnum() or fm[i - 1] == "_")) \
                and not (fm[i + 2:i + 3].isalnum() or fm[i + 2:i + 3] == "_"):
            return i
        i += 1
    return e


def _walk(t: Text, a: int, e: int, depth: int, acc: _Acc) -> None:
    for s, x in _top(t.fm, a, e, "+"):
        _operand(t, s, x, depth, acc)


def _operand(t: Text, a: int, e: int, depth: int, acc: _Acc) -> None:
    cm, fm = t.cm, t.fm
    while a < e and cm[a] in BLANKS:
        a += 1
    while e > a and cm[e - 1] in BLANKS:
        e -= 1
    if a >= e:
        return
    text = cm[a:e]
    m = _COLLATE.search(text, max(0, len(text) - 160))
    if m is not None:
        e -= len(m.group())
        text = cm[a:e]
    if not text.strip("\x00"):
        acc.unk += 1
        i = cm.find("\x00", a, e)
        while i >= 0:
            if i in t.cuts:
                acc.cut = True
            i = cm.find("\x00", i + 1, e)
        return
    if _LITERAL.fullmatch(text):
        value = _unquote(text)
        if "\x00" in value:
            acc.unk += 1
            if value.replace("\x00", ""):
                acc.lits += 1
            i = cm.find("\x00", a, e)
            while i >= 0:
                if i in t.cuts:
                    acc.cut = True
                i = cm.find("\x00", i + 1, e)
        elif value == "":
            acc.empty += 1
        else:
            acc.lits += 1
            if PLACEHOLDER.fullmatch(value):
                acc.placeholder += 1
        return
    if _NUMBER.fullmatch(text):
        acc.lits += 1
        return
    if text.upper() == "NULL":
        return
    if depth >= _MAX_DEPTH:
        acc.other += 1
        return
    if text[0] == "(" and _close(fm, a, e) == e - 1:
        _walk(t, a + 1, e - 1, depth + 1, acc)
        return
    f = _FUNC.match(text)
    if f is not None:
        name = f.group(1).upper()
        open_at = a + f.end() - 1
        if _close(fm, open_at, e) == e - 1:
            inner = _top(fm, open_at + 1, e - 1, ",")
            if name in ("CAST", "TRY_CAST"):
                s0, x0 = inner[0]
                _walk(t, s0, _cast_operand(fm, s0, x0), depth + 1, acc)
                return
            if name in ("CONVERT", "TRY_CONVERT") and len(inner) > 1:
                _walk(t, inner[1][0], inner[1][1], depth + 1, acc)
                return
            if name in _ALL:
                for s0, x0 in inner:
                    _walk(t, s0, x0, depth + 1, acc)
                return
            if name == "CONCAT_WS" and len(inner) > 1:
                for s0, x0 in inner[1:]:
                    _walk(t, s0, x0, depth + 1, acc)
                return
            if name in _FIRST:
                _walk(t, inner[0][0], inner[0][1], depth + 1, acc)
                return
    acc.other += 1


def text_class(t: Text, a: int, e: int) -> str:
    """What an expression is made of: "lit" (literal text only: a literal, a concatenation of literals, a
    wrapper such as CAST, CONVERT, UPPER or parentheses around them), "empty" (only empty literals),
    "placeholder" (one `$(Name)`), "mixed" (literal text beside something that is not literal text: a variable,
    a column, a call, an unknown operand, a cut) or "none" (no literal text: a variable, a column, a call, an
    unknown operand)."""
    acc = _Acc()
    _walk(t, a, e, 0, acc)
    if acc.lits + acc.empty == 0:
        return "mixed" if acc.cut else "none"
    if acc.other or acc.unk or acc.cut:
        return "mixed"
    if acc.lits == 0:
        return "empty"
    if acc.lits == 1 and acc.placeholder == 1 and acc.empty == 0:
        return "placeholder"
    return "lit"


def passphrase(t: Text, off: int, end: int):
    """ENCRYPTBYPASSPHRASE( or DECRYPTBYPASSPHRASE( with a literal first argument (also in a wrapper or a
    concatenation of literals; an empty literal counts, a `$(Name)` placeholder is REVIEW). A first argument that
    mixes literal text and anything else is REVIEW. No literal text, or a literal in a later argument, is not a
    hit."""
    r = _first_arg(t, end)
    if r[0] == "none":
        return None
    if r[0] == "end":
        return review(OPEN_NOTE) if t.open else None
    if r[0] == "unk":
        return review(ARG_NOTE)
    _tag, a, e, ended = r
    cls = text_class(t, a, e)
    if not ended:
        return review(ARG_NOTE)
    if cls in ("lit", "empty"):
        return review(QUALIFIED_NOTE) if _qualified(t, off) else HIT
    if cls == "placeholder":
        return review(PLACEHOLDER_NOTE)
    if cls == "mixed":
        return review(ARG_NOTE)
    return None


# -- ENCRYPTION BY PASSWORD / DECRYPTION BY PASSWORD ---------------------------------------------------------------
# Why these are linear: _WITH_BEFORE is looked for in a window of _NEAR (80) characters before the keyword, and the
# two others are anchored at the start of the statement with fixed words and one `\s+` between them.
_WITH_BEFORE = re.compile(r"\bWITH\s*\Z", re.I)
_MASTER_DDL = re.compile(r"\s*(?:CREATE|ALTER)\s+MASTER\s+KEY\b", re.I)
_OPEN_SYMMETRIC = re.compile(r"\s*OPEN\s+SYMMETRIC\s+KEY\b", re.I)
_NEAR = 80


def _password_value(t: Text, end: int):
    """The value after PASSWORD (which ends at `end`): `= literal`. A literal that is not one `$(Name)` placeholder
    is the hit (an empty literal counts); a hash, a literal that mixes unknown operands, or a value that is cut
    is REVIEW; a variable is not followed."""
    cm, hi = t.cm, t.hi
    q = end
    while q < hi and cm[q] in "\t\r\n \x00":
        if cm[q] == "\x00" and q in t.cuts:
            return review(ARG_NOTE)          # text that was not read may hold the `=` and the value
        q += 1
    if q >= hi:
        return review(OPEN_NOTE) if t.open else None
    if cm[q] != "=" or cm[q + 1:q + 2] == "=":
        return None
    p = q + 1
    while p < hi and cm[p] in BLANKS:
        p += 1
    verdict = value_verdict(cm, p, hi, t.open, t.cuts, False)
    if verdict in ("secret", "empty", "hashed", "mixed", "open") and (t.unknown(end, q) or t.comment_nul(q + 1, p)):
        verdict = "mixed"
    if verdict in ("secret", "empty"):
        return HIT
    if verdict == "hashed":
        return review(HASHED_NOTE)
    if verdict in ("mixed", "open"):
        return review(ARG_NOTE)
    return None


_MECHANISM_WORDS = frozenset(("CERTIFICATE", "ASYMMETRIC", "SYMMETRIC", "SERVER", "SERVICE", "MASTER", "KEY", "PASSWORD"))
_NAME_KINDS = ("word", "ident", "var", "nul", "num")


def encryption_by(t: Text, off: int, end: int):
    """`ENCRYPTION BY <mechanism> [, ...n]` or `DECRYPTION BY <mechanism> [, ...n]` of a key or a certificate (`end` is
    the end of BY): CREATE, ALTER (ADD and DROP), OPEN, BACKUP and RESTORE. The mechanisms are `CERTIFICATE name`,
    `[ASYMMETRIC | SYMMETRIC] KEY name`, `SERVER CERTIFICATE name`, `SERVICE MASTER KEY` and `PASSWORD = value`, in any
    order, so a PASSWORD counts at any place of the list: the first literal one is the hit, a placeholder or a variable
    before it does not hide it. The list goes on after a `,` that a mechanism follows and ends at anything else (the
    next clause, `)`, `;`, the end of the statement), so a PASSWORD that belongs to another clause or statement
    (`WITH SUBJECT = 's', PASSWORD = 'x'`, `CREATE LOGIN ... WITH PASSWORD`) is not in it. An unknown operand where a
    mechanism would be, or text that may be added after the last item, is REVIEW when nothing decided. CREATE MASTER KEY
    and ALTER MASTER KEY belong to TSQL-CRED-001."""
    if _MASTER_DDL.match(t.fm, t.lo, off) is not None:
        return None
    # The list is read in windows (1,500 characters, then twice as many): a statement with many ENCRYPTION BY clauses
    # (WITH PRIVATE KEY (DECRYPTION BY ..., ENCRYPTION BY ...)) is not tokenised to its end for each one.
    window = 1500
    while True:
        limit = min(t.hi, end + window)
        got = _mechanism_list(t, end, limit)
        if got is not _MORE:
            return got
        window *= 2


_MORE = object()


def _mechanism_list(t: Text, end: int, limit: int):
    """The list that starts at `end`, read up to `limit`; _MORE when the window ends before the list does."""
    toks = tokens(t.fm, end, limit)
    n = len(toks)
    i = 0
    maybe = False
    found = None
    last = end
    while True:
        if limit < t.hi and i >= n - 1:
            return _MORE
        if i >= n:
            if t.unsure(last):
                maybe = True
            break
        kind, up, _s, _e = toks[i]
        if kind == "nul":
            maybe = True                   # an unknown operand is an item of unknown kind
            i += 1
        elif kind != "word" or up not in _MECHANISM_WORDS:
            break                          # the next clause
        elif up == "PASSWORD":
            v = _password_value(t, toks[i][3])
            if v == HIT:
                return HIT
            if v is not None and found is None:
                found = v
            i += 1
            if i < n and toks[i][0] == "punct" and toks[i][1] == "=":
                i += 1
                if i < n and toks[i][0] != "punct":
                    i += 1                 # the value: a literal, a variable, a number, an unknown operand
        else:
            plain_master = False
            while i < n and toks[i][0] == "word" and toks[i][1] in _MECHANISM_WORDS and toks[i][1] != "PASSWORD":
                plain_master = toks[i][1] == "KEY" and i > 0 and toks[i - 1][1] in ("MASTER",)
                i += 1
            if not plain_master and i < n and toks[i][0] in _NAME_KINDS:
                i += 1                     # the name
        last = toks[i - 1][3]
        if i < n and toks[i][0] == "punct" and toks[i][1] == ",":
            i += 1
            continue
        if i < n:
            break                          # something else follows: the list is over
    if found is not None:
        return found
    return review(OPEN_NOTE if t.open else ARG_NOTE) if maybe else None


def with_password(t: Text, off: int, end: int):
    """`WITH PASSWORD = value` of OPEN SYMMETRIC KEY ... DECRYPTION BY CERTIFICATE or ASYMMETRIC KEY (the password
    of the private key). Any other statement with WITH PASSWORD (CREATE LOGIN, CREATE USER) is TSQL-CRED-001's."""
    if _WITH_BEFORE.search(t.fm, max(t.lo, off - _NEAR), off) is None or _OPEN_SYMMETRIC.match(t.fm, t.lo, off) is None:
        return None
    return _password_value(t, end)
