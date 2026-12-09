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

import bisect
import re

from checks.sqlcode.tsql_access import HASHED_NOTE, PLACEHOLDER, split_args, value_verdict

BLANKS = " \t\r\n"
HIT = (False, "")
ZERO = chr(0)             # the unknown operand in a masked text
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
    __slots__ = ("cm", "fm", "lo", "hi", "open", "cuts", "comment_nul", "cache", "table_fn", "_table", "source")

    def __init__(self, cm: str, fm: str, lo: int, hi: int, open_end: bool = False, cuts=frozenset(),
                 comment_nul=None, cache=None, table_fn=None, source: str = "code"):
        self.cm, self.fm, self.lo, self.hi = cm, fm, lo, hi
        self.source = source           # "code", or what the run text is made of: plain, tainted, numeric or unknown
        self.table_fn = table_fn
        self._table = None
        self.open = open_end
        self.cuts = cuts
        self.comment_nul = comment_nul or (lambda a, b: False)
        self.cache = cache if cache is not None else {}

    def unknown(self, a: int, b: int) -> bool:
        """An unknown operand is in [a, b) of the statement, also inside a comment."""
        return self.fm.find("\x00", a, b) >= 0 or self.comment_nul(a, b)

    @property
    def table(self) -> Table:
        """The token Table of the text that holds the statement (made once by the driver)."""
        if self._table is None:
            self._table = self.table_fn()
        return self._table

    def tokens(self, a: int, b: int) -> _Slice:
        """The tokens that start in [a, b) (found with bisect; nothing is copied)."""
        tb = self.table
        i0 = bisect.bisect_left(tb.starts, a)
        head = None
        if i0 > 0 and tb.toks[i0 - 1][3] > a and ZERO in tb.toks[i0 - 1][1]:
            prev = tb.toks[i0 - 1]                             # an unknown operand touches the end of the keyword: what is of
            rest = prev[1][a - prev[2]:]                       # the glued token after it is the first token of the judge
            head = (("word" if rest.strip(ZERO) else "nul"), rest if rest.strip(ZERO) else ZERO, a, prev[3])
        return _Slice(tb.toks, i0, bisect.bisect_left(tb.starts, b) - i0, head)

    def secret_password_in(self, a: int, b: int) -> bool:
        """A `PASSWORD = '<secret literal>'` starts in [a, b)."""
        pw = self.table.pw
        i = bisect.bisect_left(pw, a)
        return i < len(pw) and pw[i] < b

    def previous_token(self, pos: int):
        """The token before the one that starts at `pos`, or None."""
        tb = self.table
        i = bisect.bisect_left(tb.starts, pos) - 1
        if i >= 0 and tb.toks[i][3] > pos:
            k, up, a, _b = tb.toks[i]      # a token that holds `pos` (the keyword is glued to an unknown operand): its part before
            return (k, up[:pos - a], a, pos)
        return tb.toks[i] if i >= 0 else None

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
# The tokens are those of tsql_tokens (the one lexer of the scanner: `[a]]b]` and `"a""b"` are one name, and no name is
# ever cut). It returns neither `=` nor the unknown operand (the NUL character of a run text), so a Table merges them in,
# in order: a `=` or a NUL of the fully masked text that is not inside a token, and the NUL of a comment (a comment
# that holds an unknown operand counts as one). A Table is made once for a file or for a run text; a statement is a
# range of it, found with bisect, so reading a statement never copies it and never re-reads the lexer.
_EXTRA = re.compile(r"[=\x00]")
_KINDS = {"word": "word", "var": "var", "num": "num", "ident": "ident", "str": "str", "punct": "punct", "go": "go"}


def wild_match(text: str, target: str) -> bool:
    """Some text can replace every unknown operand (NUL) of `text` so that it is `target`: an unknown operand stands for any
    text, also none. The known parts are compared in order: the first part is a prefix of the target, the last a suffix,
    each part between them is found after the one before (leftmost, which leaves the most room for the rest). Linear in
    the lengths (str.find); there is no pattern that can backtrack. `s<NUL>a` can be `sa`, a lone NUL can be anything,
    `sa<NUL>x` cannot be `sa`. Without an unknown operand it is plain equality."""
    if "\x00" not in text:
        return text == target
    parts = text.split("\x00")
    first, last = parts[0], parts[-1]
    if len(first) + len(last) > len(target) or not target.startswith(first) or not target.endswith(last):
        return False
    pos, stop = len(first), len(target) - len(last)
    for mid in parts[1:-1]:
        if mid:
            j = target.find(mid, pos, stop)
            if j < 0:
                return False
            pos = j + len(mid)
    return True


def loose_match(text: str, target: str) -> bool:
    """wild_match for a word outside quotes. There an unknown operand can also hold blanks, other words, a comment start and
    statement ends, so the word is also kept when its first known part starts the target or its last known part ends it
    (`sa<NUL>x`, which can be `sa ENABLE --x`, and `x<NUL>sa`, which can be `x; ALTER LOGIN sa`)."""
    if wild_match(text, target):
        return True
    parts = text.split("\x00")
    first, last = parts[0], parts[-1]
    if bool(first) and target.startswith(first) or bool(last) and target.endswith(last):
        return True
    return any(p and target in p for p in parts)       # the target is whole in a known part (`sa<NUL>ENABLE`)


def kw(tok, word: str) -> int:
    """2: the token is the word; 1: it holds an unknown operand and can be the word (loose_match); 0: it is not. Only a
    word counts (an identifier in brackets is a name, not a keyword); an unknown operand alone is a token of its own kind."""
    if tok[0] != "word":
        return 0
    if "\x00" not in tok[1]:
        return 2 if tok[1] == word else 0
    return 1 if loose_match(tok[1], word) else 0


def name_kw(tok, word: str) -> int:
    """The same for a name. A name in brackets or quotes is matched by wild_match (the operand does not close the quotes). A
    name outside quotes that holds an unknown operand, or touches one, may be the word: always 1."""
    if tok[0] not in ("word", "ident"):
        return 0
    text = tok[1].strip('[]"')
    if "\x00" not in text:
        return 2 if text == word else 0
    if tok[0] == "word":
        return 1
    return 1 if wild_match(text, word) else 0


def level(tok, words) -> int:
    """The best kw level of the token over `words`."""
    return max((kw(tok, w) for w in words), default=0)


class Table:
    """toks: (kind, UPPER text, start, end) of the tokens, with ("punct", "=") and ("nul", NUL) merged in; starts: the
    start of each; pw: the start of each PASSWORD token that is followed by `=` and a literal that is a secret (not
    empty and not a placeholder, or empty: see value_verdict), for the look ahead of a list that holds an unknown
    operand."""
    __slots__ = ("toks", "starts", "pw")


def build_table(fm: str, cm: str, base, comment_nuls=()) -> Table:
    """The Table of the fully masked text `fm` (cm: the comment-masked text) from its tokens `base`; `comment_nuls`
    are the offsets of the unknown operands inside comments."""
    marks = [(m.start(), fm[m.start()]) for m in _EXTRA.finditer(fm)]
    if comment_nuls:
        marks = sorted(marks + [(p, "\x00") for p in comment_nuls])
    out = []
    bi, nb = 0, len(base)
    for pos, ch in marks:
        while bi < nb and base[bi][3] <= pos:
            out.append(base[bi])
            bi += 1
        if bi < nb and base[bi][2] <= pos:
            continue                              # inside a token (a name that holds an unknown operand)
        out.append(("nul", "\x00", pos, pos + 1) if ch == "\x00" else ("punct", "=", pos, pos + 1))
    out.extend(base[bi:])
    if marks:
        out = _glue(out)
    tb = Table()
    tb.toks = out
    tb.starts = [x[2] for x in out]
    pw = []
    for k in range(len(out) - 2):
        x = out[k]
        if (x[0] == "nul" or (x[0] == "word" and "\x00" in x[1]) or kw(x, "PASSWORD")) and out[k + 1][1] == "=" and out[k + 2][0] == "str":
            if value_verdict(cm, out[k + 1][3], out[k + 2][3]) in ("secret", "empty"):
                pw.append(x[2])        # a PASSWORD, a word that can be one, or an unknown operand (it can be anything)
    tb.pw = pw
    return tb


def _glue(out):
    """A word or number and the unknown operands that touch it (no blank between them) are one token of kind "word" whose
    text holds the NULs (`CERT<NUL>IFICATE`, `s<NUL>a`); unknown operands that touch only each other are one "nul"
    token. A token without an unknown operand is not changed."""
    res = []
    k, n = 0, len(out)
    while k < n:
        x = out[k]
        if x[0] in ("word", "num", "nul"):
            j = k + 1
            while j < n and out[j][0] in ("word", "num", "nul") and out[j][2] == out[j - 1][3]:
                j += 1
            kinds = {o[0] for o in out[k:j]}
            if "nul" in kinds and len(kinds) > 1:
                res.append(("word", "".join(o[1] for o in out[k:j]), x[2], out[j - 1][3]))
            elif "nul" in kinds:
                res.append(("nul", "\x00", x[2], out[j - 1][3]))
            else:
                res.extend(out[k:j])
            k = j
        else:
            res.append(x)
            k += 1
    return res


class _Slice:
    """The tokens of a Table from index i0, n of them, as a sequence (no copy). `head` is a token put in front of them (an
    unknown operand that touches the end of the keyword: it is glued to the keyword in the table, so it starts before the
    range, and the judge must still see it)."""
    __slots__ = ("seq", "i0", "n", "head")

    def __init__(self, seq, i0: int, n: int, head=None):
        self.seq, self.i0, self.n, self.head = seq, i0, n, head

    def __len__(self) -> int:
        return self.n + (self.head is not None)

    def __getitem__(self, i):
        if isinstance(i, slice):
            return [self[k] for k in range(*i.indices(len(self)))]
        n = len(self)
        if i < 0:
            i += n
        if not 0 <= i < n:
            raise IndexError(i)
        if self.head is not None:
            if i == 0:
                return self.head
            i -= 1
        return self.seq[self.i0 + i]

    def __iter__(self):
        return (self[k] for k in range(len(self)))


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
    if not complete:
        return review(ARG_NOTE)          # more than LIST_CAP characters of arguments: what is past it is not read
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
    if not complete:
        return review(ARG_NOTE)          # more than LIST_CAP characters of arguments: what is past it is not read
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
        if odd or not complete or t.cm.find("\x00", end, t.hi) >= 0 or t.comment_nul(end, t.hi):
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


_OTHER_ALTERS = ("MODIFY", "ADD", "REMOVE", "COLLATE", "REBUILD")


# -- statements that start with the keyword ---------------------------------------------------------------------
def alter_database(t: Text, end: int):
    """ALTER DATABASE name SET ... with TRUSTWORTHY ON or DB_CHAINING ON in the option list (any position, any
    depth; an OFF entry does not hide an ON one). A name or an option that is an unknown operand, or an open
    end, is REVIEW when nothing decides it. A word that holds an unknown operand and can be SET, an option or ON is
    REVIEW (see wild_match)."""
    toks = t.tokens(end, t.hi)
    seen_set = wild_set = False
    maybe = False
    before = 0
    n = len(toks)
    i = 0
    while i < n:
        tok = toks[i]
        kind, up = tok[0], tok[1]
        i += 1
        if not seen_set:
            if kind == "punct" and up == ";":
                return None
            m = kw(tok, "SET")
            if m:
                seen_set = True
                wild_set = wild_set or m == 1     # a word that can be SET: what follows is read as the option list, and a hit is REVIEW
                maybe = maybe or m == 1
                continue
            if level(tok, _OTHER_ALTERS) == 2:
                return review(ARG_NOTE) if maybe else None     # MODIFY, ADD, REMOVE, COLLATE ...: not the SET form (unless the name hides it)
            if level(tok, _OTHER_ALTERS) == 1 or (kind == "nul" and not (before == 0 and n > 1)):
                maybe = True                  # may be one of them, or more text than the name before SET
            elif kind in ("word", "ident") and ZERO in up and (kind == "word" or before > 0 or ZERO in up[1:]):
                maybe = True                  # a name with an unknown operand after its first character (as a NUL after it was)
            before += 1
            continue
        if kind == "nul":
            maybe = True
            continue
        if ZERO in up and kind in ("word", "ident"):
            maybe = True                      # an unknown operand in a word may add anything beside it
        o = level(tok, ("TRUSTWORTHY", "DB_CHAINING"))
        if o:
            j = i
            if j < n and toks[j][0] == "punct" and toks[j][1] == "=":
                j += 1
                if j < n and kw(toks[j], "ON"):
                    return review(ARG_NOTE)       # `TRUSTWORTHY = ON` is not the syntax of the option
            if j == i and j < n and kw(toks[j], "ON"):
                if o == 2 and kw(toks[j], "ON") == 2:
                    return review(ARG_NOTE) if wild_set else HIT
                maybe = True                  # an unknown operand in the option or in ON
            elif j < n and toks[j][0] == "nul":
                maybe = True
            elif j >= n and (t.unsure(end)):
                maybe = True
    if not seen_set and any(x[0] == "nul" for x in toks):
        maybe = True                          # an operand where the name is may hold `d SET ...` (nothing was said of SET)
    if t.unsure(end):
        maybe = True
    return review(OPEN_NOTE if t.open else ARG_NOTE) if maybe else None


def alter_login(t: Text, end: int):
    """ALTER LOGIN sa (also [sa] and "sa", any case) with ENABLE or WITH PASSWORD (any value, a placeholder too:
    the rule is about the use of sa). DISABLE, DEFAULT_DATABASE and the like are not a hit. A name that is or
    holds an unknown operand (`[s<NUL>a]`, `<NUL>`) may be sa, and a word that holds one may be ENABLE or PASSWORD:
    REVIEW."""
    toks = t.tokens(end, t.hi)
    if not toks:
        return review(OPEN_NOTE) if t.open else None
    tok0 = toks[0]
    unknown_name = tok0[0] == "nul"
    fm = t.fm
    touch = (tok0[3] < t.hi and fm[tok0[3]] == ZERO) or (tok0[2] > t.lo and fm[tok0[2] - 1] == ZERO)   # an operand right beside the name
    if not unknown_name:
        m = name_kw(tok0, "SA")
        if not m:
            return review(ARG_NOTE) if touch else None      # outside quotes the operand may be `; ALTER LOGIN sa ENABLE --`
        unknown_name = m == 1 or touch
    maybe = touch or (tok0[0] == "word" and ZERO in tok0[1]) or (tok0[0] == "nul" and len(toks) == 1)   # outside quotes the operand may hold `sa ENABLE --` or a statement end
    for tok in toks[1:]:
        if tok[0] == "nul" or (ZERO in tok[1] and tok[0] in ("word", "ident")):
            maybe = True
        if tok[0] == "nul":
            continue
        m = level(tok, ("ENABLE", "PASSWORD"))
        if m == 2:
            return review(ARG_NOTE) if unknown_name else HIT
        if m == 1:
            maybe = True
    if t.unsure(end):
        maybe = True
    return review(ARG_NOTE) if maybe else None


def audit(t: Text, off: int, end: int):
    """DROP or ALTER of SERVER AUDIT, SERVER AUDIT SPECIFICATION or DATABASE AUDIT SPECIFICATION: a DROP is the
    hit, an ALTER only with STATE = OFF anywhere in it (in a WITH list or beside other options). `STATE = ON`
    decides it the other way: a statement has one STATE. A word that holds an unknown operand and can be STATE,
    OFF or ON is REVIEW."""
    if t.cm[off:off + 4].upper() == "DROP":
        return HIT
    toks = t.tokens(end, t.hi)
    n = len(toks)
    maybe = saw_on = False
    if n and toks[0][0] == "word" and ZERO in toks[0][1]:
        maybe = True                      # a name outside quotes with an operand in it or beside it may hold `STATE = OFF`
    for i in range(1, n):                 # the first token is the name of the audit
        tok = toks[i]
        if tok[0] == "nul" or (ZERO in tok[1] and tok[0] in ("word", "ident")):
            maybe = True
        if tok[0] == "nul":
            continue
        st = kw(tok, "STATE")
        if st:
            j = i + 1
            if j < n and toks[j][0] == "punct" and toks[j][1] == "=":
                j += 1
                if j < n and toks[j][0] == "word":
                    off_m, on_m = kw(toks[j], "OFF"), kw(toks[j], "ON")
                    if off_m == 2 and st == 2:
                        return HIT
                    if on_m == 2 and st == 2:
                        saw_on = True         # a later STATE = OFF is still the hit (the scan goes on)
                if j < n and toks[j][0] == "nul":
                    maybe = True
            elif j < n and kw(toks[j], "OFF"):
                return review(ARG_NOTE)       # `STATE OFF` without `=` is not the syntax
    if saw_on:
        return None                       # a statement has one STATE: whatever else is unknown, it is ON
    if t.unsure(end):
        maybe = True
    return review(OPEN_NOTE if t.open else ARG_NOTE) if maybe else None


_WEAK_ALGORITHMS = frozenset(("DES", "DESX", "TRIPLE_DES", "TRIPLE_DES_3KEY", "RC2", "RC4", "RC4_128"))
_STRONG_ALGORITHMS = frozenset(("AES_128", "AES_192", "AES_256"))


def _algorithm_level(name: str, algorithms, quoted: bool = False) -> int:
    """2: the name is one of the algorithms; 1: it holds an unknown operand and can be one (outside quotes: loose_match); 0."""
    if "\x00" not in name:
        return 2 if name in algorithms else 0
    match = wild_match if quoted else loose_match
    return 1 if any(match(name, a) for a in algorithms) else 0


def create_symmetric_key(t: Text, end: int):
    """CREATE SYMMETRIC KEY ... ALGORITHM = <weak algorithm> (the clause may come after KEY_SOURCE, IDENTITY_VALUE
    and the other options). A strong algorithm decides it the other way (a key has one). An algorithm that is
    neither (an unknown operand, a name the scanner does not know) is REVIEW; no ALGORITHM at all is nothing
    unless text may follow. A word that holds an unknown operand and can be ALGORITHM or a weak or a strong algorithm
    is REVIEW."""
    toks = t.tokens(end, t.hi)
    n = len(toks)
    maybe = strong = False
    for i, tok in enumerate(toks):
        kind = tok[0]
        if kind == "nul":
            if not (i == 0 and n > 1):
                maybe = True              # the first token is the name of the key
            continue
        if ZERO in tok[1] and kind in ("word", "ident") and (kind == "word" or i > 0 or ZERO in tok[1][1:]):
            maybe = True                  # an unknown operand in a word may add anything beside it
        alg = kw(tok, "ALGORITHM")
        if alg:
            j = i + 1
            if j < n and toks[j][0] == "punct" and toks[j][1] == "=":
                j += 1
                if j >= n:
                    maybe = True
                    continue
                k2, u2 = toks[j][0], _name(toks[j][1])
                if k2 in ("word", "ident"):
                    quoted = k2 == "ident"
                    weak, good = _algorithm_level(u2, _WEAK_ALGORITHMS, quoted), _algorithm_level(u2, _STRONG_ALGORITHMS, quoted)
                    if weak == 2 and alg == 2:
                        return review(QUALIFIED_NOTE) if k2 == "ident" else HIT
                    if good == 2 and alg == 2:
                        strong = True     # a later weak ALGORITHM is still the hit (the scan goes on)
                    elif good or not weak:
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
    if not ended:
        return review(ARG_NOTE)          # more than ARG_CAP characters (or an open end): what is past it is not read
    text = _text(t, a, e)
    if not text:
        return None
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
# class or fixed text with at most one run in a row; _COLLATE starts at the fixed word COLLATE (a blank run is
# read only after that word), so it has no per-position cost on blanks.
_NUMBER = re.compile(r"[+-]?\d+(?:\.\d*)?|0[xX][0-9A-Fa-f]+")
_COLLATE = re.compile(r"\bCOLLATE\s+[\w.]+\Z", re.I)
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
    m = _COLLATE.search(text)
    if m is not None:
        e = a + m.start()
        while e > a and cm[e - 1] in BLANKS:
            e -= 1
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
        acc.cut = True                    # nested deeper than is read: what is inside is not known, so it is REVIEW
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
# Why these are linear: both are anchored at the start of the statement with fixed words and one `\s+` between them.
_MASTER_DDL = re.compile(r"\s*(?:CREATE|ALTER)\s+MASTER\s+KEY\b", re.I)
_OPEN_SYMMETRIC = re.compile(r"\s*OPEN\s+SYMMETRIC\s+KEY\b", re.I)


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
    (`WITH SUBJECT = 's', PASSWORD = 'x'`, `CREATE LOGIN ... WITH PASSWORD`) is not in it. The list has no length limit:
    its tokens are read from the Table, each list once (the result is kept for the statement), and a list never goes
    past its own end, so any number of lists in a statement is read in time linear in the statement.
    An unknown operand in the list, right after an item, or where the clause could end (a text or a comment that
    holds one) makes what follows uncertain: a literal PASSWORD that follows in the list or later in the statement is
    REVIEW, never CONFIRM and never nothing. CREATE MASTER KEY and ALTER MASTER KEY belong to TSQL-CRED-001."""
    if _MASTER_DDL.match(t.fm, t.lo, off) is not None:
        return None
    key = ("set_list", end)
    got = t.cache.get(key, key)
    if got is key:
        got = t.cache[key] = _mechanism_list(t, end)
    return got


_MECH_ALL = tuple(sorted(_MECHANISM_WORDS))


def _mechanism_list(t: Text, end: int):
    toks = t.tokens(end, t.hi)
    n = len(toks)
    i = 0
    maybe = unc = False          # an item of unknown kind or text that may be added; an unknown operand was met
    unc_at = t.hi                # where the first of them starts (a PASSWORD word that holds one is looked for from there)
    found = None
    last = end
    while True:
        if i >= n:
            if t.unsure(last):
                maybe = True
            break
        tok = toks[i]
        kind, up, _s, _e = tok
        if kind == "nul":
            maybe = unc = True                 # an unknown operand is an item of unknown kind
            unc_at = min(unc_at, tok[2])
            i += 1
        elif "\x00" in up and kind in ("word", "ident"):
            # a word or name that holds an unknown operand: it may be a mechanism, or part of the list; it is not clearly
            # part of it, so it is an item of unknown kind (a literal password after it is REVIEW)
            if kind == "word" and level(tok, _MECH_ALL) == 0:
                break                          # it cannot be a mechanism: the next clause
            maybe = unc = True
            unc_at = min(unc_at, tok[2])
            i += 1
        elif kind != "word" or up not in _MECHANISM_WORDS:
            break                              # the next clause
        elif up == "PASSWORD":
            v = _password_value(t, toks[i][3])
            if v == HIT:
                if not unc:
                    return HIT
                if found is None:
                    found = review(ARG_NOTE)   # a literal after an unknown operand: REVIEW
            elif v is not None and found is None:
                found = v
            i += 1
            if i < n and toks[i][0] == "punct" and toks[i][1] == "=":
                i += 1
                if i < n and toks[i][0] != "punct":
                    if "\x00" in toks[i][1]:
                        unc = True
                        unc_at = min(unc_at, toks[i][2])
                    i += 1                     # the value: a literal, a variable, a number, an unknown operand
        else:
            plain_master = False
            while i < n and toks[i][0] == "word" and toks[i][1] in _MECHANISM_WORDS and toks[i][1] != "PASSWORD":
                plain_master = toks[i][1] == "KEY" and i > 0 and toks[i - 1][1] in ("MASTER",)
                i += 1
            if not plain_master and i < n and toks[i][0] in _NAME_KINDS:
                if "\x00" in toks[i][1]:
                    unc = True                 # a name that holds an unknown operand can end here
                    unc_at = min(unc_at, toks[i][2])
                i += 1                         # the name
        while i < n and toks[i][0] == "nul":
            unc = True                         # right after an item: the clause could end here, or go on
            unc_at = min(unc_at, toks[i][2])
            i += 1
        last = toks[i - 1][3] if i else end
        if i < n and toks[i][0] == "word" and "\x00" in toks[i][1]:
            unc = True                         # right after an item, a word that holds an operand: it may hold `, PASSWORD`
            unc_at = min(unc_at, toks[i][2])
        if i < n and toks[i][0] == "punct" and toks[i][1] == ",":
            i += 1
            continue
        if i < n:
            break                              # something else follows: the list is over
    if found is not None:
        return found
    if unc:
        if t.secret_password_in(unc_at, t.hi):
            return review(ARG_NOTE)            # a literal password follows an unknown operand: not known to be in the list
    return review(OPEN_NOTE if t.open else ARG_NOTE) if maybe else None


def with_password(t: Text, off: int, end: int):
    """`WITH PASSWORD = value` of OPEN SYMMETRIC KEY ... DECRYPTION BY CERTIFICATE or ASYMMETRIC KEY (the password
    of the private key). Any other statement with WITH PASSWORD (CREATE LOGIN, CREATE USER) is TSQL-CRED-001's."""
    prev = t.previous_token(off)
    w = kw(prev, "WITH") if prev is not None else 0
    if not w or _OPEN_SYMMETRIC.match(t.fm, t.lo, off) is None:
        return None
    got = _password_value(t, end)
    return review(ARG_NOTE) if w == 1 and got == HIT else got        # a word with an unknown operand that can be WITH
