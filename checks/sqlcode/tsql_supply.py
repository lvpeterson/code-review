"""T-SQL supply chain and code integrity (TSQL-SC-001..005, TSQL-INT-001..003).

Three kinds of check, all reading tables that are made once and looked up with `bisect`:

* Judges for the executed-text framework of tsql_settings.py (`assembly_permission`, `assembly_load`,
  `disable_check`, `old_raiserror`, `setuser`, `endpoint_soap`). Each reads one masked statement (`Text`: the
  statement of the file, or the statement of a run text) and returns None, `HIT` or `review(note)`, as the
  judges of Task 8 do. The drivers in tsql_rules.py find the keyword and decide the confidence from where it sits
  (code, a nested literal, a comment, beside an unknown operand, after a cut).
* The header options of a module (`encryption_option`, TSQL-INT-001): one pass over each statement that starts
  a module, made once and kept in `view.cache`.
* The project fact `signed_assemblies` (`Signed`): the lower-case names of the assemblies that are signed, from the
  tokens of code only (a word in a comment or a string is masked and never counts). A name is listed when the
  project has `ADD SIGNATURE TO ASSEMBLY::<name>`, or a certificate or asymmetric key made `FROM ASSEMBLY <name>`
  and a login made `FROM CERTIFICATE` or `FROM ASYMMETRIC KEY` of that same key (the kinds must agree).
  Limits: a signature or a key made in executed text, or dropped later, is not followed (the first is never
  counted, so the hit stays; the second is the one way this fact can be wrong, and a signed assembly that
  is later unsigned is not tracked); names are compared in lower case, as the plan says, though a case-sensitive
  database tells `Lib` and `lib` apart.

Linear time: the tokens come from tsql_errors._base (built once); the regexes find only the few words that start
a candidate (ASSEMBLY, FROM CERTIFICATE, FROM ASYMMETRIC) and each is a fixed word with at most one `\\s+`
between two fixed words, so none can backtrack; a header is read once for each statement that starts a module.
"""
from __future__ import annotations

import bisect
import re

from checks.sqlcode.engine import FileView
from checks.sqlcode.tsql_errors import _base, _clean, _stmt_of, _tok_at
from checks.sqlcode.tsql_settings import (
    ARG_NOTE, HIT, OPEN_NOTE, ZERO, Text, _name, _qualified, kw, level, review,
)

# -- the signed assemblies in the judges (set by the driver for the duration of one post-check) ---------------
_SIGNED: list = [None]


def use_signed(names) -> None:
    """The names that are signed in this project (a frozenset), or None when nothing may be suppressed."""
    _SIGNED[0] = names


# -- CREATE or ALTER of an assembly ------------------------------------------------------------------------------
_BAD_PERMISSION = ("UNSAFE", "EXTERNAL_ACCESS")


def assembly_permission(t: Text, end: int):
    """CREATE ASSEMBLY or ALTER ASSEMBLY with `PERMISSION_SET = UNSAFE` or `EXTERNAL_ACCESS` (TSQL-SC-001), anywhere in
    the statement. `SAFE` is the default and gives nothing. A value that is neither (an unknown operand, a bracketed or
    unknown name, a missing value) is REVIEW, and so is a word that holds an unknown operand and can be PERMISSION_SET
    or one of the two values."""
    toks = t.tokens(end, t.hi)
    n = len(toks)
    maybe = False
    for i, tok in enumerate(toks):
        kind = tok[0]
        if kind == "nul":
            if not (i == 0 and n > 1):
                maybe = True              # the first token is the name of the assembly
            continue
        if ZERO in tok[1] and kind in ("word", "ident") and (kind == "word" or i > 0 or ZERO in tok[1][1:]):
            maybe = True                  # an unknown operand in a word may add anything beside it
        p = kw(tok, "PERMISSION_SET")
        if not p:
            continue
        j = i + 1
        if j < n and toks[j][0] == "punct" and toks[j][1] == "=":
            j += 1
            if j >= n:
                maybe = True
                continue
            v = toks[j]
            if v[0] == "word" and p == 2:
                if level(v, _BAD_PERMISSION) == 2:
                    return HIT
                if kw(v, "SAFE") == 2:
                    continue
            maybe = True
        else:
            maybe = True                  # PERMISSION_SET without `=` is not the syntax
    if t.unsure(end):
        maybe = True
    return review(OPEN_NOTE if t.open else ARG_NOTE) if maybe else None


def assembly_load(t: Text, off: int, end: int):
    """CREATE ASSEMBLY (it always loads from `FROM 0x...`, a path or a variable), or ALTER ASSEMBLY with a FROM
    clause, unless the assembly is signed in this project (TSQL-INT-002). Only a name that is fully known and listed
    in the facts suppresses the hit, and only when nothing unknown can be added to the statement (an open end, a
    comment that holds an unknown operand, a cut). A name that holds an unknown operand is never listed."""
    alter = t.cm[off:off + 5].upper() == "ALTER"
    toks = t.tokens(end, t.hi)
    name = None
    if len(toks) and toks[0][0] in ("word", "ident") and ZERO not in toks[0][1]:
        name = _name(toks[0][1]).lower()
    has_from = maybe = False
    for tok in toks:
        if tok[0] == "nul" or (ZERO in tok[1] and tok[0] in ("word", "ident")):
            maybe = True
        elif kw(tok, "FROM") == 2:
            has_from = True
    signed = _SIGNED[0]
    if name is not None and signed is not None and name in signed and not t.unsure(end):
        return None
    if not alter or has_from:
        return HIT
    return review(OPEN_NOTE if t.open else ARG_NOTE) if (maybe or t.unsure(end)) else None


# -- DISABLE TRIGGER and NOCHECK CONSTRAINT -----------------------------------------------------------------------
def disable_check(t: Text, off: int, end: int):
    """DISABLE TRIGGER (also after ALTER TABLE) or NOCHECK CONSTRAINT (TSQL-INT-003): the pair of words is the hit.
    ENABLE TRIGGER, CHECK CONSTRAINT and `WITH NOCHECK ADD CONSTRAINT` are other words."""
    return HIT


# -- removed or deprecated statements (TSQL-SC-004) ------------------------------------------------------------
def setuser(t: Text, off: int, end: int):
    """SETUSER (a reserved word: a name written like it is in brackets or after a dot)."""
    return None if _qualified(t, off) else HIT


def _is_string(toks, i: int, n: int) -> int:
    """The token index of the literal that is at i (a string, or the N before it), or -1."""
    if i < n and toks[i][0] == "str":
        return i
    if i + 1 < n and toks[i][0] == "word" and toks[i][1] == "N" and toks[i + 1][0] == "str":
        return i + 1
    return -1


def old_raiserror(t: Text, off: int, end: int):
    """`RAISERROR <number> '<text>'` (the form without parentheses, removed in SQL Server 2012). The modern
    `RAISERROR (50001, 16, 1)` and `RAISERROR ('text', 16, 1)` have parentheses, so a `(` after the word is
    nothing. A number alone, a number and a comma, and a variable are not this form. An unknown operand after the
    word or after the number may be it: REVIEW."""
    if _qualified(t, off):
        return None
    toks = t.tokens(end, t.hi)
    n = len(toks)
    if n == 0:
        return review(OPEN_NOTE) if t.open else None
    a = toks[0]
    if a[0] == "nul" or (ZERO in a[1] and a[0] in ("word", "ident")):
        return review(ARG_NOTE)
    if a[0] != "num":
        return None
    if n == 1:
        return review(OPEN_NOTE) if t.open else None
    if _is_string(toks, 1, n) >= 0:
        return HIT
    b = toks[1]
    if b[0] == "nul" or (ZERO in b[1] and b[0] in ("word", "ident")):
        return review(ARG_NOTE)
    return None


def endpoint_soap(t: Text, off: int, end: int):
    """CREATE ENDPOINT or ALTER ENDPOINT with `FOR SOAP` (any place of the statement, at any depth). A FOR or a
    SOAP that holds an unknown operand, or an unknown operand between them, is REVIEW."""
    toks = t.tokens(end, t.hi)
    n = len(toks)
    maybe = False
    for i, tok in enumerate(toks):
        if tok[0] == "nul":
            if i > 0:
                maybe = True
            continue
        if ZERO in tok[1] and tok[0] in ("word", "ident") and (tok[0] == "word" or i > 0):
            maybe = True
        f = kw(tok, "FOR")
        if not f:
            continue
        j = i + 1
        if j >= n:
            maybe = True
            continue
        s = kw(toks[j], "SOAP")
        if s == 2 and f == 2:
            return HIT
        if s or toks[j][0] == "nul":
            maybe = True
    if t.unsure(end):
        maybe = True
    return review(OPEN_NOTE if t.open else ARG_NOTE) if maybe else None


# -- TSQL-INT-001: the ENCRYPTION option of a module header ----------------------------------------------------
_MODULE_WORDS = frozenset(("PROC", "PROCEDURE", "FUNCTION", "TRIGGER", "VIEW"))


def _header_options(view: FileView, b, k: int) -> frozenset:
    """The token indexes of the ENCRYPTION words that are options in the header of statement k, or empty when the
    statement does not start a module. The header is read up to the first AS outside parentheses that does not
    belong to EXECUTE AS; an option follows WITH or a comma. Made once for each statement."""
    cache = view.cache.setdefault("tsql_enc_headers", {})
    got = cache.get(k)
    if got is not None:
        return got
    toks = b.toks
    ta, tb = b.st_ta[k], b.st_tb[k]
    found: list[int] = []
    if toks[ta][0] == "word" and toks[ta][1] in ("CREATE", "ALTER"):
        j = ta + 1
        if toks[ta][1] == "CREATE" and j + 1 < tb and toks[j][1] == "OR" and toks[j + 1][1] == "ALTER":
            j += 2
        if j < tb and toks[j][0] == "word" and toks[j][1] in _MODULE_WORDS:
            depth = 0
            for i in range(j + 1, tb):
                kind, up = toks[i][0], toks[i][1]
                if kind == "punct":
                    if up == "(":
                        depth += 1
                    elif up == ")" and depth:
                        depth -= 1
                    continue
                if kind != "word" or depth:
                    continue
                if up == "AS":
                    if toks[i - 1][0] == "word" and toks[i - 1][1] in ("EXEC", "EXECUTE"):
                        continue
                    break
                if up == "ENCRYPTION":
                    p = toks[i - 1]
                    if (p[0] == "word" and p[1] == "WITH") or (p[0] == "punct" and p[1] == ","):
                        found.append(i)
    got = cache[k] = frozenset(found)
    return got


def encryption_option(view: FileView, pos: int) -> bool:
    """The ENCRYPTION word at `pos` (a source offset) is an option in the header of a module."""
    b = _base(view)
    i = _tok_at(b, pos)
    if i is None or b.toks[i][0] != "word" or b.toks[i][1] != "ENCRYPTION":
        return False
    k = _stmt_of(b, i)
    return k is not None and i in _header_options(view, b, k)


# -- the project fact: signed assemblies -----------------------------------------------------------------------
_ASSEMBLY_WORD = re.compile(r"(?<![\w@$#])ASSEMBLY(?![\w@$#])", re.I)
_FROM_KEY = re.compile(r"(?<![\w@$#])FROM\s+(?:CERTIFICATE|ASYMMETRIC)(?![\w@$#])", re.I)


_DROP_WORD = re.compile(r"(?<![\w@$#])DROP\s+(?:COUNTER\s+)?(?:SIGNATURE|CERTIFICATE|ASYMMETRIC|LOGIN)(?![\w@$#])", re.I)
_X_DROP = _DROP_WORD
_X_CREATE = re.compile(r"(?<![\w@$#])CREATE\s+ASSEMBLY\s+([\w@$#.\[\]\"]+)", re.I)
_X_USE = re.compile(r"(?<![\w@$#])USE(?![\w@$#])", re.I)
_UNKNOWN_DB = "\0?"                                    # a database that cannot be matched with any other


class Signed:
    """The signed assemblies of a project, built one file at a time (`add_file`) from the tokens of code, and from the
    text that is run (`add_text`). Files are not ordered, so a drop counts wherever it is in the project, and a
    drop that is not fully known (`unknown_text`) removes every name. An assembly is listed only when the project
    has one `CREATE ASSEMBLY` of that name (or none) and the database in force at the signature (the last `USE x` of the
    file before it, else None) is the one of that `CREATE ASSEMBLY`."""

    def __init__(self):
        self.sigs: list[tuple] = []                    # (database, assembly, ((kind, key), ...)) of ADD SIGNATURE
        self.created: dict[str, list] = {}             # assembly -> the databases of its CREATE ASSEMBLY
        self.keys: dict[tuple[str, str], list] = {}    # (kind, key name) -> [(database, assembly)] it is made from
        self.logins: dict[str, set] = {}               # login name -> {(kind, key name)} it is made from
        self.dropped_sig: set[str] = set()             # DROP SIGNATURE FROM ASSEMBLY::name
        self.dropped_keys: set[tuple[str, str]] = set()  # DROP CERTIFICATE k, DROP ASYMMETRIC KEY k
        self.dropped_logins: set[str] = set()          # DROP LOGIN l
        self.unknown = False                           # a drop or a text that is not fully known

    def unknown_text(self) -> None:
        self.unknown = True

    def _ok(self, name: str, db) -> bool:
        dbs = self.created.get(name)
        if not dbs:
            return True
        return len(dbs) == 1 and dbs[0] == db and db is not _UNKNOWN_DB

    def result(self) -> set[str]:
        if self.unknown:
            return set()
        names: set[str] = set()
        for db, name, refs in self.sigs:
            if name in self.dropped_sig or any(r in self.dropped_keys for r in refs) or not self._ok(name, db):
                continue
            names.add(name)
        live: set = set()
        for login, made in self.logins.items():
            if login not in self.dropped_logins:
                live |= made
        for key, entries in self.keys.items():
            if key in live and key not in self.dropped_keys:
                names |= {a for db, a in entries if a not in self.dropped_sig and self._ok(a, db)}
        return names

    @staticmethod
    def _uses(b, view: FileView) -> list:
        """[(token index, database name)] of the USE statements of the file."""
        uses = view.cache.get("tsql_supply_uses")
        if uses is None:
            uses = []
            toks = b.toks
            for i, t in enumerate(toks):
                if t[0] == "word" and t[1] == "USE":
                    k = _stmt_of(b, i)
                    if k is None or b.st_ta[k] != i:
                        continue
                    nxt = toks[i + 1] if i + 1 < b.nt else None
                    ok = nxt is not None and nxt[0] in ("word", "ident") and ZERO not in nxt[1]
                    uses.append((i, _clean(nxt[1]).lower() if ok else _UNKNOWN_DB))
            view.cache["tsql_supply_uses"] = uses
        return uses

    def _db(self, view: FileView, b, i: int):
        """The database in force at token i: the last USE statement before it, else None."""
        uses = self._uses(b, view)
        j = bisect.bisect_left(uses, (i,)) - 1
        return uses[j][1] if j >= 0 else None

    def add_text(self, view: FileView, pos: int, runtext: str) -> None:
        """A text that is run (known in full) at offset `pos` of the file."""
        if _X_DROP.search(runtext):
            self.unknown = True                        # a drop in text that is run counts, whatever it drops
        for m in _X_CREATE.finditer(runtext):
            b = _base(view)
            i = bisect.bisect_left(b.starts, pos)
            db = _UNKNOWN_DB if _X_USE.search(runtext) else self._db(view, b, i)
            self.created.setdefault(_clean(m.group(1)).lower(), []).append(db)

    def add_file(self, view: FileView) -> None:
        fm = view.joined_fm
        assemblies = [m.start() for m in _ASSEMBLY_WORD.finditer(fm)]
        logins = [m.start() for m in _FROM_KEY.finditer(fm)]
        drops = [m.start() for m in _DROP_WORD.finditer(fm)]
        if not assemblies and not logins and not drops:
            return
        b = _base(view)
        toks = b.toks
        for pos in drops:
            self._drop(b, pos)
        for pos in assemblies:
            i = _tok_at(b, pos)
            if i is None or toks[i][0] != "word" or toks[i][1] != "ASSEMBLY" or i + 1 >= b.nt:
                continue
            nxt = toks[i + 1]
            if nxt[0] not in ("word", "ident"):
                continue
            name = _clean(nxt[1]).lower()
            if (i >= 3 and all(toks[i - d][0] == "word" for d in (1, 2, 3))
                    and toks[i - 3][1] == "ADD" and toks[i - 2][1] == "SIGNATURE" and toks[i - 1][1] == "TO"):
                if fm[toks[i][3]:nxt[2]].strip() == "::":
                    self.sigs.append((self._db(view, b, i), name, self._key_refs(b, i)))
            elif i >= 1 and toks[i - 1][0] == "word" and toks[i - 1][1] == "FROM":
                self._key_from_assembly(view, b, i, name)
            elif i >= 1 and toks[i - 1][0] == "word" and toks[i - 1][1] == "CREATE":
                self.created.setdefault(name, []).append(self._db(view, b, i))
        for pos in logins:
            self._login_from_key(b, pos)

    def _key_refs(self, b, i: int) -> tuple:
        """The `CERTIFICATE c` and `ASYMMETRIC KEY k` after BY in the ADD SIGNATURE statement that holds token i."""
        k = _stmt_of(b, i)
        if k is None:
            return ()
        toks, refs = b.toks, []
        for j in range(i + 1, b.st_tb[k] - 1):
            t = toks[j]
            if t[0] != "word":
                continue
            if t[1] == "CERTIFICATE" and toks[j + 1][0] in ("word", "ident"):
                refs.append(("certificate", _clean(toks[j + 1][1]).lower()))
            elif (t[1] == "ASYMMETRIC" and toks[j + 1][1] == "KEY" and j + 2 < b.st_tb[k]
                  and toks[j + 2][0] in ("word", "ident")):
                refs.append(("asymmetric", _clean(toks[j + 2][1]).lower()))
        return tuple(refs)

    def _drop(self, b, pos: int) -> None:
        """`DROP SIGNATURE FROM ASSEMBLY::a`, `DROP CERTIFICATE k`, `DROP ASYMMETRIC KEY k`, `DROP LOGIN l` (also with
        IF EXISTS). A drop that cannot be read is unknown."""
        toks = b.toks
        i = _tok_at(b, pos)
        if i is None or toks[i][0] != "word" or toks[i][1] != "DROP":
            return
        j = i + 1
        if j < b.nt and toks[j][1] == "COUNTER":
            j += 1
        what = toks[j][1] if j < b.nt else ""
        if what == "SIGNATURE":
            j += 1
            if j + 1 < b.nt and toks[j][1] == "FROM" and toks[j + 1][1] == "ASSEMBLY":
                n = toks[j + 2] if j + 2 < b.nt else None
                if n is not None and n[0] in ("word", "ident") and b.fm[toks[j + 1][3]:n[2]].strip() == "::":
                    self.dropped_sig.add(_clean(n[1]).lower())
                else:
                    self.unknown = True
            elif j >= b.nt or toks[j][1] != "FROM":
                self.unknown = True
            return
        kind = {"CERTIFICATE": "certificate", "ASYMMETRIC": "asymmetric", "LOGIN": "login"}.get(what)
        if kind is None:
            return
        j += 1
        if kind == "asymmetric":
            if j < b.nt and toks[j][1] == "KEY":
                j += 1
            else:
                return
        if j + 1 < b.nt and toks[j][1] == "IF" and toks[j + 1][1] == "EXISTS":
            j += 2
        n = toks[j] if j < b.nt else None
        if n is None or n[0] not in ("word", "ident") or ZERO in n[1]:
            self.unknown = True
            return
        name = _clean(n[1]).lower()
        if kind == "login":
            self.dropped_logins.add(name)
        else:
            self.dropped_keys.add((kind, name))

    def _key_from_assembly(self, view: FileView, b, i: int, assembly: str) -> None:
        """`CREATE ASYMMETRIC KEY k ... FROM ASSEMBLY a` or `CREATE CERTIFICATE c FROM ASSEMBLY a`: the statement
        starts with CREATE and the name of the key; the FROM is in the same statement."""
        toks = b.toks
        k = _stmt_of(b, i)
        if k is None:
            return
        ta, tb = b.st_ta[k], b.st_tb[k]
        if toks[ta][0] != "word" or toks[ta][1] != "CREATE" or ta + 3 >= tb:
            return
        if toks[ta + 1][1] == "CERTIFICATE" and toks[ta + 2][0] in ("word", "ident"):
            self.keys.setdefault(("certificate", _clean(toks[ta + 2][1]).lower()), []).append(
                (self._db(view, b, i), assembly))
        elif (toks[ta + 1][1] == "ASYMMETRIC" and toks[ta + 2][1] == "KEY"
              and toks[ta + 3][0] in ("word", "ident")):
            self.keys.setdefault(("asymmetric", _clean(toks[ta + 3][1]).lower()), []).append(
                (self._db(view, b, i), assembly))

    def _login_from_key(self, b, pos: int) -> None:
        """`CREATE LOGIN l FROM CERTIFICATE c` or `... FROM ASYMMETRIC KEY k`, with `pos` at the FROM."""
        toks = b.toks
        i = _tok_at(b, pos)
        if i is None or toks[i][0] != "word" or toks[i][1] != "FROM" or i + 2 >= b.nt:
            return
        k = _stmt_of(b, i)
        if k is None:
            return
        ta = b.st_ta[k]
        if not (toks[ta][1] == "CREATE" and toks[ta + 1][1] == "LOGIN"):
            return
        what, nxt = toks[i + 1][1], toks[i + 2]
        lg = toks[ta + 2] if ta + 2 < b.nt and toks[ta + 2][0] in ("word", "ident") else None
        login = _clean(lg[1]).lower() if lg is not None else f"\0{pos}"      # a name that no DROP names
        if what == "CERTIFICATE" and nxt[0] in ("word", "ident"):
            self.logins.setdefault(login, set()).add(("certificate", _clean(nxt[1]).lower()))
        elif what == "ASYMMETRIC" and nxt[1] == "KEY" and i + 3 < b.nt and toks[i + 3][0] in ("word", "ident"):
            self.logins.setdefault(login, set()).add(("asymmetric", _clean(toks[i + 3][1]).lower()))
