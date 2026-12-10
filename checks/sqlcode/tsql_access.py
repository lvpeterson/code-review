"""T-SQL access control and credentials (TSQL-AUTHZ-001..005, TSQL-CRED-001..003) read from code.

The rules' patterns match one short word (EXECUTE AS, GRANT, MEMBER, APP_NAME, CHECK_POLICY, a
secret-named variable ...); every question is answered from tables built once per file in
`view.cache` from the tokens of the fully-masked text (so a word in a string or a comment never
counts) and read with `bisect`. The tokens and statements are those of tsql_errors._base, which come
from the one index of the file (tsql_index) and the one statement splitter (tsql_dialect):

  _names     the token indexes of the names this module looks for (sp_addrolemember ...)
  _reverts   the starts of the REVERT statements (one that is a column name is not one)
  _params    the parameters of every module header with the default value of each
  _named     the named arguments of every call the index has (name token -> argument)
  _assigns   the assignments of each variable, the parameters and the other writes of a variable
  _conds     for a statement that holds APP_NAME() and the like: which of them sit in a condition
             (one pass over the statement with a stack of the parentheses and CASE blocks)

Nothing reads a statement, a unit or the rest of a file per hit; each regex here is anchored on fixed
words or a character class that excludes its neighbour (see the comments), so each is linear.

The executed-text half of TSQL-CRED-001 and the strings of the project facts are in tsql_rules.py
(they need the run text of Task 5); this module gives them `value_verdict` and `split_args`, which
read a masked text and do not care whether it is a file or a run text.
"""
from __future__ import annotations

import bisect
import re

from checks.sqlcode.common import SECRET_NAME_RE, unit_span
from checks.sqlcode.engine import FileView, ProjectFacts
from checks.sqlcode.tsql_errors import _base, _clean, _stmt_of, _tok_at
from checks.sqlcode.tsql_index import RUNNERS, Assignment, index, parse_chain

# -- notes ---------------------------------------------------------------------------------------------
ROLE_VARIABLE_NOTE = ("The role is passed in a variable that is not one literal in this unit; confirm that it "
                      "cannot be sysadmin, securityadmin, db_owner or db_securityadmin.")
ROLE_MANY_NOTE = ("The role variable gets several literals in this unit, and one of them is a privileged role; "
                  "confirm which one reaches the call.")
UNIT_NOTE = "The unit around this statement could not be found, so a REVERT is not looked for."
HASHED_NOTE = "A password hash is written in the code; it can be used to create the same login. Confirm."
UNRESOLVED_VALUE_NOTE = "The value is not one literal the scanner can read; confirm that it is not a hardcoded secret."

_PRIVILEGED = frozenset(("sysadmin", "securityadmin", "db_owner", "db_securityadmin"))
_PRIVILEGES = frozenset(("CONTROL SERVER", "IMPERSONATE ANY LOGIN", "ALTER ANY LOGIN"))
_MODULES = frozenset(("PROC", "PROCEDURE", "FUNCTION", "TRIGGER", "QUEUE"))
_GDR = frozenset(("GRANT", "DENY", "REVOKE"))

PLACEHOLDER = re.compile(r"\$\([A-Za-z0-9_]+\)")      # one SQLCMD variable and nothing else
_NAMES = frozenset(("sp_addrolemember", "sp_addsrvrolemember", "sp_addlinkedsrvlogin", "sp_set_session_context"))


# -- tokens and statements -------------------------------------------------------------------------------
def _cover(b, pos: int) -> int | None:
    """The index of the token that covers `pos` (a `[name]` is covered from its bracket)."""
    i = bisect.bisect_right(b.starts, pos) - 1
    return i if i >= 0 and b.toks[i][3] > pos else None


def _name(b, i: int) -> str:
    """Lower-case name of the word or identifier token i, without brackets or quotes."""
    return _clean(b.toks[i][1]).lower()


def _stmt_end(b, k: int) -> int:
    """The offset where statement k ends (just after its last token)."""
    return b.toks[b.st_tb[k] - 1][3]


def _gap(b, i: int) -> str:
    """The text between token i and token i+1 (to the end of the text after the last token)."""
    e = b.toks[i][3]
    return b.fm[e:b.toks[i + 1][2]] if i + 1 < b.nt else b.fm[e:]


def _names(view: FileView) -> dict[str, list[int]]:
    t = view.cache.get("tsql_acc_names")
    if t is None:
        b = _base(view)
        t = {}
        for i, (kind, up, _s, _e) in enumerate(b.toks):
            if kind in ("word", "ident"):
                n = _clean(up).lower()
                if n in _NAMES:
                    t.setdefault(n, []).append(i)
        view.cache["tsql_acc_names"] = t
    return t


def _qualified_start(b, i: int) -> int:
    """The first token of the name (up to four parts joined by dots) whose last part is token i."""
    toks = b.toks
    j = i
    for _ in range(3):
        if j > 0 and toks[j - 1][0] in ("word", "ident"):
            g = _gap(b, j - 1)
            if "." in g and not g.strip(" \t\r\n."):
                j -= 1
                continue
        break
    return j


def _call_position(b, i: int, k: int) -> bool:
    """The name at token i is called: it starts its statement (or follows a label), follows EXEC /
    EXECUTE, or follows `EXEC @rc =`. A name in a GRANT, DENY or REVOKE, or passed to another procedure,
    is not a call."""
    toks = b.toks
    j = _qualified_start(b, i)
    if j == b.st_ta[k]:
        return True
    p = toks[j - 1]
    if p[0] == "word" and p[1] in ("EXEC", "EXECUTE"):
        return True
    if p[0] == "var" and j >= 2 and toks[j - 2][0] == "word" and toks[j - 2][1] in ("EXEC", "EXECUTE") \
            and _gap(b, j - 1).strip() == "=":
        return True
    return ":" in _gap(b, j - 1)                      # a label: `lbl: sp_addrolemember ...`


class _Arg:
    __slots__ = ("name", "a", "e")

    def __init__(self, name, a, e):
        self.name, self.a, self.e = name, a, e


def _arg_list(b, j: int, tb: int) -> list[_Arg]:
    """The arguments (token ranges, `name` lower case with its @ when named) of a call whose arguments
    start at token j: split at the commas outside parentheses, up to `;`, `WITH` or the end of the
    statement."""
    toks = b.toks
    out: list[_Arg] = []
    depth = 0
    a = j
    i = j
    while i < tb:
        kind, up = toks[i][0], toks[i][1]
        if kind == "punct":
            if up == "(":
                depth += 1
            elif up == ")":
                if depth == 0:
                    break
                depth -= 1
            elif up == "," and depth == 0:
                out.append(_mk_arg(b, a, i))
                a = i + 1
            elif up == ";":
                break
        elif kind == "word" and up == "WITH" and depth == 0:
            break
        i += 1
    out.append(_mk_arg(b, a, i))
    return [x for x in out if x.e > x.a]


def _mk_arg(b, a: int, e: int) -> _Arg:
    toks = b.toks
    if e - a >= 2 and toks[a][0] == "var" and toks[a][1][:1] == "@" and _gap(b, a).strip() == "=":
        return _Arg(toks[a][1].lower(), a + 1, e)
    return _Arg(None, a, e)


def _pick(args: list[_Arg], name: str, position: int) -> _Arg | None:
    """The argument called `name`, or the `position`-th argument written without a name."""
    for x in args:
        if x.name == name:
            return x
    plain = [x for x in args if x.name is None]
    return plain[position] if position < len(plain) else None


# -- literals ---------------------------------------------------------------------------------------------
_LIT = r"N?'(?:[^']|'')*'"
_TYPE = r"[A-Za-z_]\w*(?:\s*\(\s*(?:\d+|MAX)\s*(?:,\s*\d+\s*)?\))?"
# one literal, then optionally COLLATE name. `(?:[^']|'')*` is unambiguous: a quote can only be doubled.
_OP_LITERAL = re.compile(r"(" + _LIT + r")(?:\s+COLLATE\s+[\w.]+)?", re.I | re.S)
_OP_CAST = re.compile(r"(?:TRY_)?CAST\s*\(\s*(" + _LIT + r")\s+AS\s+" + _TYPE + r"\s*\)", re.I | re.S)
_OP_CONVERT = re.compile(r"(?:TRY_)?CONVERT\s*\(\s*" + _TYPE + r"\s*,\s*(" + _LIT + r")\s*(?:,\s*\d+\s*)?\)",
                         re.I | re.S)


def _unquote(lit: str) -> str:
    """The text of the literal `N'it''s'`."""
    return lit[lit.index("'") + 1:-1].replace("''", "'")


def operand_text(op: str) -> str | None:
    """The text of one operand that is a literal: `N'x'`, a literal with COLLATE, or a CAST / CONVERT of
    one. None for anything else."""
    op = op.strip()
    for rx in (_OP_LITERAL, _OP_CAST, _OP_CONVERT):
        m = rx.fullmatch(op)
        if m is not None:
            return _unquote(m.group(1))
    return None


def chain_text(chain) -> str | None:
    """The text of a chain whose operands are all literals (see operand_text), else None."""
    if not chain.operands:
        return None
    parts = []
    for op in chain.operands:
        t = operand_text(op)
        if t is None:
            return None
        parts.append(t)
    return "".join(parts)


def _range_text(view: FileView, b, a: int, e: int) -> str | None:
    """The text of the expression in tokens [a, e) when it is made of literals only."""
    if e <= a:
        return None
    return chain_text(parse_chain(view, b.toks[a][2], b.toks[e - 1][3]))


def is_secret(text: str | None) -> bool:
    """A literal that counts as a hardcoded secret: not empty and not one `$(Name)` placeholder."""
    return bool(text) and PLACEHOLDER.fullmatch(text) is None


# -- AUTHZ-001 and AUTHZ-005: EXECUTE AS ------------------------------------------------------------------
def _exec_as(view: FileView, line_idx: int, match: re.Match):
    """(b, token index of EXEC, statement) when the match is `EXEC[UTE] AS` at the start of a token."""
    b = _base(view)
    i = _tok_at(b, view.offsets[line_idx] + match.start())
    if i is None or b.toks[i][0] != "word" or b.toks[i][1] not in ("EXEC", "EXECUTE"):
        return None
    if i + 1 >= b.nt or b.toks[i + 1][0] != "word" or b.toks[i + 1][1] != "AS":
        return None
    k = _stmt_of(b, i)
    return None if k is None else (b, i, k)


def _module_header(b, k: int) -> bool:
    """Statement k is CREATE, ALTER or CREATE OR ALTER of a procedure, function, trigger or queue."""
    toks = b.toks
    ta, tb = b.st_ta[k], b.st_tb[k]
    if toks[ta][0] != "word" or toks[ta][1] not in ("CREATE", "ALTER"):
        return False
    j = ta + 1
    if toks[ta][1] == "CREATE" and j + 1 < tb and toks[j][1] == "OR" and toks[j + 1][1] == "ALTER":
        j += 2
    return j < tb and toks[j][0] == "word" and toks[j][1] in _MODULES


def post_exec_as_header(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """TSQL-AUTHZ-001: `EXECUTE AS` inside the header of a procedure, function, trigger or queue
    (WITH ..., ACTIVATION (...)), with anything but CALLER. A statement that starts with EXECUTE AS is
    not a header (that is TSQL-AUTHZ-005)."""
    got = _exec_as(view, line_idx, match)
    if got is None:
        return False
    b, i, k = got
    if i == b.st_ta[k] or not _module_header(b, k):
        return False
    if i + 2 < b.st_tb[k]:
        v = b.toks[i + 2]
        if v[0] == "word" and v[1] == "CALLER":
            return False
    return True


def _reverts(view: FileView) -> list[int]:
    """Start offsets of the REVERT statements. REVERT is a reserved word, so a name written that way is a
    bracketed identifier (another token); the checks of the token before it and of what follows keep a
    mis-split statement (`SELECT x AS revert`, `t.revert`) from counting."""
    got = view.cache.get("tsql_acc_reverts")
    if got is None:
        b = _base(view)
        toks = b.toks
        got = []
        for k in range(len(b.st_ta)):
            ta, tb = b.st_ta[k], b.st_tb[k]
            if toks[ta][0] != "word" or toks[ta][1] != "REVERT":
                continue
            if ta > 0:
                p = toks[ta - 1]
                if (p[0] == "word" and p[1] == "AS") or (p[0] == "punct" and p[1] in (",", "(")):
                    continue
                if any(ch in ".=+-*/<>%&|^!~" for ch in _gap(b, ta - 1)):
                    continue
            rest = [t for t in toks[ta + 1:tb] if not (t[0] == "punct" and t[1] == ";")]
            if rest and not (rest[0][0] == "word" and rest[0][1] == "WITH"):
                continue
            got.append(toks[ta][2])
        view.cache["tsql_acc_reverts"] = got
    return got


def post_exec_as_statement(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """TSQL-AUTHZ-005: the statement `EXECUTE AS USER|LOGIN ...` that has WITH NO REVERT, or no REVERT
    statement after it in its unit. A REVERT anywhere after it in the unit counts for every earlier
    EXECUTE AS (the scanner does not pair them or follow the paths between them). A unit that cannot be
    found keeps the hit (REVIEW, by the engine)."""
    got = _exec_as(view, line_idx, match)
    if got is None:
        return False
    b, i, k = got
    toks = b.toks
    tb = b.st_tb[k]
    if i != b.st_ta[k] or i + 2 >= tb or toks[i + 2][0] != "word" or toks[i + 2][1] not in ("USER", "LOGIN"):
        return False
    for j in range(i + 3, tb - 1):
        if toks[j][0] == "word" and toks[j][1] == "NO" and toks[j + 1][0] == "word" and toks[j + 1][1] == "REVERT":
            return True
    lo, hi = unit_span(view, line_idx)
    if line_idx in view.unsound_lines:
        view.review_note = UNIT_NOTE
        return True
    rv = _reverts(view)
    n = bisect.bisect_left(rv, _stmt_end(b, k))
    return not (n < len(rv) and rv[n] < hi)


# -- AUTHZ-002 and AUTHZ-003: grants and role membership --------------------------------------------------
def _grant(view: FileView, line_idx: int, match: re.Match):
    """(b, token index of GRANT, statement) when the match is the GRANT that starts its statement (not
    WITH GRANT OPTION, not REVOKE GRANT OPTION FOR)."""
    b = _base(view)
    i = _tok_at(b, view.offsets[line_idx] + match.start())
    if i is None or b.toks[i][0] != "word" or b.toks[i][1] != "GRANT":
        return None
    k = _stmt_of(b, i)
    if k is None or b.st_ta[k] != i:
        return None
    return b, i, k


def _to_index(b, i: int, tb: int) -> int:
    """Token index of the first TO outside parentheses after the GRANT at token i (the permission list
    and `ON class::name` come before it; a column list is in parentheses), or -1."""
    toks = b.toks
    depth = 0
    for j in range(i + 1, tb):
        kind, up = toks[j][0], toks[j][1]
        if kind == "punct":
            if up == "(":
                depth += 1
            elif up == ")" and depth:
                depth -= 1
        elif depth == 0 and kind == "word" and up == "TO":
            return j
    return -1


def post_grant_public(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """TSQL-AUTHZ-002: a GRANT whose TO list names public or guest. The list is the principals after TO,
    separated by commas, up to WITH or AS (`AS public` names the grantor) or the end of the statement."""
    got = _grant(view, line_idx, match)
    if got is None:
        return False
    b, i, k = got
    toks = b.toks
    tb = b.st_tb[k]
    j = _to_index(b, i, tb)
    if j < 0:
        return False
    j += 1
    while True:
        # one item: the tokens up to the next comma or the end of the list
        item: list[int] = []
        while j < tb:
            kind, up = toks[j][0], toks[j][1]
            if kind == "punct" and up in (",", ";", "(", ")"):
                break
            if kind == "word" and up in ("WITH", "AS") and not item:
                return False
            if kind == "word" and up in ("WITH", "AS"):
                break
            if kind in ("word", "ident"):
                item.append(j)
            j += 1
        # `domain\user` is one principal that the tokens split in two: its text has a backslash
        if item and "\\" not in b.fm[toks[item[0]][2]:toks[item[-1]][3]]:
            if any(_name(b, t) in ("public", "guest") for t in item):
                return True
        if j < tb and toks[j][0] == "punct" and toks[j][1] == ",":
            j += 1
            continue
        return False


def _privileged(text: str) -> bool:
    """A role name that is one of the four (case-insensitive, blanks and one pair of brackets or quotes
    around it ignored)."""
    t = text.strip()
    if len(t) > 1 and t[0] in "[\"" and t[-1] in "]\"":
        t = t[1:-1].strip()
    return t.lower() in _PRIVILEGED


def _permissions(b, i: int, tb: int) -> list[str]:
    """The permissions of the GRANT at token i, as upper-case words joined by a blank, one per comma
    outside parentheses, up to ON or TO (`CONTROL SERVER`, `VIEW SERVER STATE`; a column list is skipped)."""
    toks = b.toks
    out: list[str] = []
    cur: list[str] = []
    depth = 0
    for j in range(i + 1, tb):
        kind, up = toks[j][0], toks[j][1]
        if kind == "punct":
            if up == "(":
                depth += 1
            elif up == ")" and depth:
                depth -= 1
            elif up == "," and depth == 0:
                out.append(" ".join(cur))
                cur = []
        elif depth == 0 and kind == "word":
            if up in ("ON", "TO"):
                break
            cur.append(up)
    out.append(" ".join(cur))
    return out


def _var_state(view: FileView, b, var: str, line_idx: int) -> tuple[str, str | None]:
    """What a variable holds in the unit of the line: ("one", text) for a single literal assignment that
    nothing else changes, ("many", None) for several literal assignments (the caller looks at the texts
    through `_var_texts`), ("unknown", None) otherwise (a parameter, a FETCH, an OUTPUT argument, an
    assignment that is not a literal, no assignment)."""
    lo, hi = unit_span(view, line_idx)
    if line_idx in view.unsound_lines:
        return "unknown", None
    ps = _param_vars(view).get(var)
    if ps and _has(ps, lo, hi):
        return "unknown", None
    ws = _writes(view).get(var)
    if ws and _has(ws, lo, hi):
        return "unknown", None
    ent = _assigns(view).get(var)
    if not ent:
        return "unknown", None
    positions, _assign_list, texts, nonlit, priv, _known = ent
    a0 = bisect.bisect_left(positions, lo)
    a1 = bisect.bisect_left(positions, hi)
    if a0 == a1 or nonlit[a1] - nonlit[a0]:
        return "unknown", None
    if a1 - a0 == 1:
        return "one", texts[a0]
    # several literals: only whether one is a privileged role matters (prefix counts, no loop over them)
    return "many", ("db_owner" if priv[a1] - priv[a0] else "-")


def _has(positions: list[int], lo: int, hi: int) -> bool:
    n = bisect.bisect_left(positions, lo)
    return n < len(positions) and positions[n] < hi


def _assigns(view: FileView) -> dict[str, tuple]:
    """var -> (positions, assignments, literal text or None of each, prefix counts of the assignments that are
    not literals, prefix counts of the ones that give a privileged role): a range of them is answered by two
    bisects and a subtraction."""
    got = view.cache.get("tsql_acc_assigns")
    if got is None:
        got = {}
        for a in sorted(_base(view).idx.assignments, key=lambda x: x.pos):
            ent = got.setdefault(a.var, ([], [], [], [0], [0], [0]))
            t = chain_text(a.chain)
            ent[0].append(a.pos)
            ent[1].append(a)
            ent[2].append(t)
            ent[3].append(ent[3][-1] + (t is None))
            ent[4].append(ent[4][-1] + (t is not None and _privileged(t)))
            ent[5].append(ent[5][-1] + _chain_known(a.chain))
        view.cache["tsql_acc_assigns"] = got
    return got


def _writes(view: FileView) -> dict[str, list[int]]:
    """Where a variable is written other than by an assignment: FETCH ... INTO, an OUTPUT argument,
    `EXEC @v = proc`."""
    got = view.cache.get("tsql_acc_writes")
    if got is None:
        b = _base(view)
        toks = b.toks
        got = {}
        fetch = [(b.st_ta[k], b.st_tb[k]) for k in range(len(b.st_ta))
                 if toks[b.st_ta[k]][0] == "word" and toks[b.st_ta[k]][1] == "FETCH"]
        for ta, tb in fetch:
            for j in range(ta, tb):
                if toks[j][0] == "var":
                    got.setdefault(toks[j][1].lower(), []).append(toks[j][2])
        for j, t in enumerate(toks):
            if t[0] != "var":
                continue
            nxt = toks[j + 1] if j + 1 < b.nt else None
            prv = toks[j - 1] if j > 0 else None
            if (nxt is not None and nxt[0] == "word" and nxt[1] in ("OUT", "OUTPUT")) or \
                    (prv is not None and prv[0] == "word" and prv[1] in ("EXEC", "EXECUTE")
                     and nxt is not None and _gap(b, j).strip() == "="):    # EXEC @rc = proc (not EXEC @proc)
                got.setdefault(t[1].lower(), []).append(t[2])
        for ps in got.values():
            ps.sort()
        view.cache["tsql_acc_writes"] = got
    return got


def _header_params(b, k: int, out_pos: dict, out_vars: dict) -> None:
    """The parameters of the module header k: `out_pos` var token start -> (first, last) token of the
    default value or None; `out_vars` var name -> starts."""
    toks = b.toks
    tb = b.st_tb[k]
    ta = b.st_ta[k]
    j = ta + 1
    if toks[ta][1] == "CREATE" and j + 1 < tb and toks[j][1] == "OR" and toks[j + 1][1] == "ALTER":
        j += 2
    if j >= tb or toks[j][0] != "word" or toks[j][1] not in ("PROC", "PROCEDURE", "FUNCTION"):
        return
    _n, j = b.idx._parse_name(j + 1, tb)
    if j < tb and toks[j][0] == "punct" and toks[j][1] == "(":
        j += 1
    while j < tb and toks[j][0] == "var" and toks[j][1][:1] == "@":
        vt = toks[j]
        j += 1
        if j < tb and toks[j][0] == "word" and toks[j][1] == "AS":
            j += 1
        _kind, j, _tn = b.idx._parse_type(j, tb)
        default = None
        if j < tb and "=" in _gap(b, j - 1) and _gap(b, j - 1).strip().startswith("="):
            a = j
            depth = 0
            while j < tb:
                kind, up = toks[j][0], toks[j][1]
                if kind == "punct":
                    if up == "(":
                        depth += 1
                    elif up == ")":
                        if depth == 0:
                            break
                        depth -= 1
                    elif up == "," and depth == 0:
                        break
                elif depth == 0 and kind == "word" and up in ("AS", "OUTPUT", "OUT", "READONLY", "WITH", "RETURNS"):
                    break
                j += 1
            default = (a, j)
        out_pos[vt[2]] = default
        out_vars.setdefault(vt[1].lower(), []).append(vt[2])
        # skip to the next parameter
        depth = 0
        while j < tb:
            kind, up = toks[j][0], toks[j][1]
            if kind == "punct":
                if up == "(":
                    depth += 1
                elif up == ")":
                    if depth == 0:
                        j = tb
                        break
                    depth -= 1
                elif up == "," and depth == 0:
                    j += 1
                    break
            elif depth == 0 and kind == "word" and up == "AS":
                j = tb
                break
            j += 1


def _params(view: FileView) -> tuple[dict, dict]:
    """(var token start -> default range or None, var -> sorted starts) for the parameters of every
    procedure and function header of the file."""
    got = view.cache.get("tsql_acc_params")
    if got is None:
        b = _base(view)
        pos: dict = {}
        by_var: dict = {}
        for k in range(len(b.st_ta)):
            t = b.toks[b.st_ta[k]]
            if t[0] == "word" and t[1] in ("CREATE", "ALTER"):
                _header_params(b, k, pos, by_var)
        for ps in by_var.values():
            ps.sort()
        got = view.cache["tsql_acc_params"] = (pos, by_var)
    return got


def _param_vars(view: FileView) -> dict[str, list[int]]:
    return _params(view)[1]


def _call_site(view: FileView, b, i: int, line_idx: int):
    """(arguments, statement) of the call whose name is token i, or None when it is not a call."""
    k = _stmt_of(b, i)
    if k is None:
        return None
    if b.toks[b.st_ta[k]][0] == "word" and b.toks[b.st_ta[k]][1] in _GDR:
        return None
    if not _call_position(b, i, k):
        return None
    return _arg_list(b, i + 1, b.st_tb[k]), k


def _role_verdict(view: FileView, b, arg: _Arg | None, line_idx: int) -> str:
    """"yes" (a privileged role), "maybe" (it could be one) or "no" for the role argument."""
    if arg is None:
        return "no"
    text = _range_text(view, b, arg.a, arg.e)
    if text is not None:
        return "yes" if _privileged(text) else "no"
    toks = b.toks
    if arg.e - arg.a == 1 and toks[arg.a][0] in ("word", "ident"):
        # a bare name is passed as that text (`EXEC sp_addrolemember db_owner, app`)
        word = _clean(toks[arg.a][1])
        if toks[arg.a][0] == "word" and word in ("NULL", "DEFAULT"):
            return "no"
        return "yes" if _privileged(word) else "no"
    if arg.e - arg.a == 1 and toks[arg.a][0] == "var" and toks[arg.a][1][:2] != "@@":
        state, texts = _var_state(view, b, toks[arg.a][1].lower(), line_idx)
        if state == "one":
            return "yes" if _privileged(texts) else "no"
        if state == "many":
            if any(_privileged(t) for t in texts.split("\x00")):
                view.review_note = ROLE_MANY_NOTE
                return "maybe"
            return "no"
        view.review_note = ROLE_VARIABLE_NOTE
        return "maybe"
    view.review_note = ROLE_VARIABLE_NOTE
    return "maybe"


def post_privileged_grant(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """TSQL-AUTHZ-003: a member added to sysadmin, securityadmin, db_owner or db_securityadmin
    (ALTER [SERVER] ROLE r ADD MEMBER, sp_addrolemember (role, member), sp_addsrvrolemember (login,
    role)), or CONTROL SERVER, IMPERSONATE ANY LOGIN or ALTER ANY LOGIN granted (in a list too).
    The role in a variable is followed as far as _var_state says; anything else that could be a
    privileged role is REVIEW."""
    b = _base(view)
    pos = view.offsets[line_idx] + match.start()
    i = _cover(b, pos)
    if i is None:
        return False
    toks = b.toks
    kind, up = toks[i][0], toks[i][1]
    k = _stmt_of(b, i)
    if k is None:
        return False
    ta, tb = b.st_ta[k], b.st_tb[k]
    if kind == "word" and up == "GRANT":
        if ta != i:
            return False
        return any(p in _PRIVILEGES for p in _permissions(b, i, tb))
    if kind == "word" and up == "MEMBER":
        if toks[ta][0] != "word" or toks[ta][1] != "ALTER" or i < 1 or toks[i - 1][1] != "ADD" or toks[i - 1][0] != "word":
            return False
        r = ta + 1
        if r < tb and toks[r][1] == "SERVER":
            r += 1
        if r + 3 != i or toks[r][1] != "ROLE" or toks[r][0] != "word":
            return False
        return toks[r + 1][0] in ("word", "ident") and _privileged(_clean(toks[r + 1][1]))
    if kind in ("word", "ident"):
        name = _name(b, i)
        if name not in ("sp_addrolemember", "sp_addsrvrolemember") or pos != toks[i][2] + (1 if kind == "ident" else 0):
            return False
        site = _call_site(view, b, i, line_idx)
        if site is None:
            return False
        args, _k = site
        arg = _pick(args, "@rolename", 0 if name == "sp_addrolemember" else 1)
        return _role_verdict(view, b, arg, line_idx) != "no"
    return False


# -- AUTHZ-004: client-controlled identity in a condition -----------------------------------------------
_CONTEXT_FUNCS = frozenset(("APP_NAME", "HOST_NAME", "CONTEXT_INFO", "SESSION_CONTEXT"))
# a name after one of these defines or names an object; it is not a call
_DEFINES = frozenset(("FUNCTION", "PROC", "PROCEDURE", "TABLE", "VIEW", "TRIGGER", "SYNONYM", "TYPE", "INDEX",
                      "SCHEMA", "SEQUENCE", "JOIN", "INTO"))
# these end the clause of a WHERE, HAVING or ON at their own level (a condition ends before them)
_CLAUSE_END = frozenset(("GROUP", "ORDER", "UNION", "EXCEPT", "INTERSECT", "OPTION", "FOR", "FROM", "SELECT",
                         "SET", "INTO", "VALUES", "OFFSET", "INSERT", "UPDATE", "DELETE", "MERGE", "OUTPUT",
                         "CROSS", "OUTER", "LEFT", "RIGHT", "INNER", "FULL", "NATURAL", "APPLY", "JOIN"))


def _conds(view: FileView, b, k: int) -> dict[int, bool]:
    """For statement k: token index -> whether it sits in a condition, for each APP_NAME, HOST_NAME,
    CONTEXT_INFO and SESSION_CONTEXT token. One pass over the statement, made once.

    A condition is: the whole of an IF or WHILE (and of a security policy); the text after WHERE,
    HAVING, ON (of a JOIN or MERGE USING) up to the next clause; WHEN up to THEN; the tested value of
    a simple CASE (after CASE, up to the first WHEN); the first argument of IIF; both arguments of NULLIF;
    the parentheses of CHECK. What is inside a condition's parentheses, function calls or subqueries
    is in the condition too. A frame is [inherited, own, joins, kind, comma seen]."""
    cache = view.cache.setdefault("tsql_acc_conds", {})
    got = cache.get(k)
    if got is not None:
        return got
    toks = b.toks
    ta, tb = b.st_ta[k], b.st_tb[k]
    head = toks[ta][1] if toks[ta][0] == "word" else ""
    base = head in ("IF", "WHILE")
    if head in ("CREATE", "ALTER") and ta + 2 < tb and toks[ta + 1][1] == "SECURITY" and toks[ta + 2][1] == "POLICY":
        base = True
    merge = head == "MERGE"
    stack = [[base, False, 0, "root", False]]
    got = {}
    for j in range(ta, tb):
        kind, up = toks[j][0], toks[j][1]
        top = stack[-1]
        if kind == "punct":
            if up == "(":
                prev = toks[j - 1][1] if j > ta and toks[j - 1][0] == "word" else ""
                inherit = top[0] or top[1]
                fkind = {"IIF": "iif", "NULLIF": "nullif", "CHECK": "check"}.get(prev, "paren")
                stack.append([inherit, fkind != "paren", 0, fkind, False])
            elif up == ")":
                while len(stack) > 1 and stack[-1][3] == "case":
                    stack.pop()                        # a CASE the parentheses close
                if len(stack) > 1:
                    stack.pop()
            elif up == ",":
                if top[3] == "iif":
                    if not top[4]:
                        top[1] = False                 # the first argument is the condition
                        top[4] = True
                elif top[3] not in ("nullif", "check", "case"):
                    top[1] = False                     # a comma ends a WHERE, HAVING or ON clause
            continue
        if kind == "word":
            if up in ("WHERE", "HAVING", "WHEN"):
                top[1] = True
            elif up == "THEN" or (up == "ELSE" and top[3] == "case"):
                top[1] = False
            elif up == "JOIN" or (up == "USING" and merge):
                top[1] = False
                top[2] += 1
            elif up == "ON":
                if top[2] > 0:
                    top[2] -= 1
                    top[1] = True
            elif up == "CASE":
                stack.append([top[0] or top[1], True, 0, "case", False])
            elif up == "END" and top[3] == "case":
                stack.pop()
            elif up in _CLAUSE_END:
                nxt = toks[j + 1] if j + 1 < tb else None
                if not (nxt is not None and nxt[0] == "punct" and nxt[1] == "(" and up in ("LEFT", "RIGHT")):
                    top[1] = False
        if kind in ("word", "ident"):
            n = _clean(up).upper()
            if n in _CONTEXT_FUNCS:
                top = stack[-1]
                got[j] = top[0] or top[1]
    cache[k] = got
    return got


def _context_call(b, j: int) -> bool:
    """The token j is APP_NAME, HOST_NAME, CONTEXT_INFO or SESSION_CONTEXT used as a function call:
    followed by `(`, not written with a schema or table before it (`dbo.APP_NAME()`), not the name in
    the definition of an object, and not `SET CONTEXT_INFO`."""
    toks = b.toks
    if j + 1 >= b.nt or toks[j + 1][0] != "punct" or toks[j + 1][1] != "(":
        return False
    if j > 0:
        p = toks[j - 1]
        if "." in _gap(b, j - 1) or (p[0] == "word" and p[1] in _DEFINES):
            return False
        if p[0] == "word" and p[1] == "SET" and _clean(toks[j][1]).upper() == "CONTEXT_INFO":
            return False
    return True


def _session_key(view: FileView, b, j: int) -> str | None:
    """The key of SESSION_CONTEXT(N'key') at token j when the argument is exactly one literal."""
    toks = b.toks
    a = j + 2
    if a < b.nt and toks[a][0] == "word" and toks[a][1] == "N" and a + 1 < b.nt and toks[a + 1][0] == "str" \
            and _gap(b, a).strip() == "":
        a += 1
    if a + 1 >= b.nt or toks[a][0] != "str" or toks[a + 1][0] != "punct" or toks[a + 1][1] != ")":
        return None
    s, e = toks[a][2], toks[a][3]
    if e - s < 2 or view.joined_fm[e - 1] != "'":
        return None
    return view.joined_cm[s + 1:e - 1].replace("''", "'")


def post_context_call(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """TSQL-AUTHZ-004: APP_NAME(), HOST_NAME(), CONTEXT_INFO() or SESSION_CONTEXT(...) in a condition
    (see _conds), unless it is a SESSION_CONTEXT call with one literal key that the project sets only
    with @read_only = 1 (facts: readonly_context_keys; nothing is suppressed while `incomplete` is set).
    Only this call is suppressed: another call in the same condition is looked at on its own."""
    b = _base(view)
    j = _cover(b, view.offsets[line_idx] + match.start())
    if j is None or b.toks[j][0] not in ("word", "ident") or _clean(b.toks[j][1]).upper() not in _CONTEXT_FUNCS:
        return False
    if not _context_call(b, j):
        return False
    k = _stmt_of(b, j)
    if k is None or not _conds(view, b, k).get(j, False):
        return False
    if _clean(b.toks[j][1]).upper() == "SESSION_CONTEXT" and not facts.values.get("incomplete"):
        keys = facts.values.get("readonly_context_keys")
        if keys:
            key = _session_key(view, b, j)
            if key is not None and key in keys:
                return False
    return True


# -- CRED-003: CHECK_POLICY = OFF ----------------------------------------------------------------------
def post_check_policy_off(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """TSQL-CRED-003: CHECK_POLICY or CHECK_EXPIRATION set to OFF in CREATE LOGIN or ALTER LOGIN."""
    b = _base(view)
    i = _tok_at(b, view.offsets[line_idx] + match.start())
    if i is None or b.toks[i][0] != "word" or b.toks[i][1] not in ("CHECK_POLICY", "CHECK_EXPIRATION"):
        return False
    k = _stmt_of(b, i)
    if k is None:
        return False
    ta, tb = b.st_ta[k], b.st_tb[k]
    toks = b.toks
    if toks[ta][1] not in ("CREATE", "ALTER") or ta + 1 >= tb or toks[ta + 1][1] != "LOGIN":
        return False
    if i + 1 >= tb or toks[i + 1][0] != "word" or toks[i + 1][1] != "OFF":
        return False
    return _gap(b, i).strip() == "="


# -- CRED-002: a literal assigned to a secret-named variable --------------------------------------------
def _named_args(view: FileView) -> dict[int, object]:
    """Name token start -> the Arg of every named argument of every call the index has."""
    got = view.cache.get("tsql_acc_named")
    if got is None:
        b = _base(view)
        idx = b.idx
        got = {}
        for call in idx.calls:
            for arg in idx.args(call):
                if arg.name is not None:
                    n = bisect.bisect_left(b.starts, arg.start) - 1
                    if n >= 0:
                        got[b.starts[n]] = arg
        view.cache["tsql_acc_named"] = got
    return got


def _assign_by_pos(view: FileView) -> dict[int, Assignment]:
    got = view.cache.get("tsql_acc_assign_pos")
    if got is None:
        got = {a.pos: a for a in _base(view).idx.assignments}
        view.cache["tsql_acc_assign_pos"] = got
    return got


def post_secret_literal(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """TSQL-CRED-002: the secret-named @variable at the match is the target of an assignment (DECLARE,
    SET, `+=`, SELECT @v =, UPDATE ... SET @v =), a parameter with a default, or a named argument, and
    the value is a non-empty literal (see operand_text) that is not a `$(Name)` placeholder. The
    variable on the right of a comparison, in a WHERE, an IF or a CASE, is none of these."""
    b = _base(view)
    j = _cover(b, view.offsets[line_idx] + match.start())
    if j is None or b.toks[j][0] != "var" or b.toks[j][1][:1] != "@" or b.toks[j][1][:2] == "@@":
        return False
    if SECRET_NAME_RE.search(b.toks[j][1][1:]) is None:
        return False
    pos = b.toks[j][2]
    chain = None
    a = _assign_by_pos(view).get(pos)
    if a is not None:
        chain = a.chain
    else:
        d = _params(view)[0].get(pos)
        if d is not None and d[1] > d[0]:
            chain = parse_chain(view, b.toks[d[0]][2], b.toks[d[1] - 1][3])
        else:
            arg = _named_args(view).get(pos)
            if arg is not None:
                chain = parse_chain(view, arg.start, arg.end)
                n0 = bisect.bisect_left(b.starts, arg.start)
                if n0 < b.nt and b.toks[n0][3] >= arg.end and b.toks[n0][0] == "word" \
                        and b.toks[n0][1] not in ("NULL", "DEFAULT"):
                    # `@password = hunter2`: an unquoted word is the string it spells, but it may be
                    # a flag (ON, OFF) too
                    view.review_note = UNRESOLVED_VALUE_NOTE
                    return True
    if chain is None:
        return False
    text = chain_text(chain)
    if text is None and any(_opens_literal(op) for op in chain.operands):
        view.review_note = UNRESOLVED_VALUE_NOTE      # a literal that never closes (cut-off code)
        return True
    return is_secret(text)


_QUOTE_START = re.compile(r"[Nn]?'")


def _opens_literal(op: str) -> bool:
    """The operand starts with a quote but is not one whole literal (a string that never closes)."""
    return _QUOTE_START.match(op.lstrip()) is not None and operand_text(op) is None


# -- CRED-001 in code ----------------------------------------------------------------------------------
_VALUE_CAP = 600          # characters of a value that are read
_BLANKS = " \t\r\n"
_HEX = re.compile(r"0x[0-9A-Fa-f]*")
_HASHED = re.compile(r"\s*HASHED\b", re.I)
_BARE = re.compile(r"[^\s,;)']+")                 # an unquoted argument: one run of characters, linear
_ARG_NAME = re.compile(r"\s*(@[\w$#@]+)\s*=(?!=)")


def value_verdict(cm: str, p: int, hi: int, open_end: bool = False, cuts=(), bare: bool = False) -> str:
    """What the value that starts at `p` (blanks first) in the comment-masked text `cm` is, reading no
    further than `hi`:
      "secret"       one literal, not empty, not one `$(Name)` placeholder, with nothing unknown in it
      "empty"        the literal `''` (or N'')
      "placeholder"  one `$(Name)` literal
      "hashed"       a hex value (0x...), or a literal followed by HASHED: a password hash
      "mixed"        a literal that holds known text and an unknown operand (a NUL), a literal that does
                     not close, or an unquoted word with known text and an unknown operand
      "open"         nothing is there and the text has an open end, or an unknown piece that stands for text
                     that was not read (a cut) is there: the value may be added elsewhere
      "none"         anything else: only unknown operands, a variable, a number, a function call, nothing
    `bare`: the value is a procedure argument, so a word that is not quoted (`@rmtpassword = pw1`) is the
    string it spells: "secret" unless it is NULL, DEFAULT, a variable, or one `$(Name)` placeholder.
    No loop reads more than _VALUE_CAP characters of the value."""
    while p < hi and cm[p] in _BLANKS:
        p += 1
    if p >= hi:
        return "open" if open_end else "none"
    c = cm[p]
    if c == "\x00":
        if p in cuts:
            return "open"
        j = p
        known = False
        while j < hi and j < p + _VALUE_CAP and cm[j] not in " \t\r\n,;)":
            if cm[j] != "\x00":
                known = True
            j += 1
        return "mixed" if known else "none"
    if c in "Nn" and p + 1 < hi and cm[p + 1] == "'":
        p += 1
        c = "'"
    if c == "'":
        limit = min(hi, p + 1 + _VALUE_CAP)
        j = p + 1
        closed = -1
        while True:
            q = cm.find("'", j, limit)
            if q < 0:
                break
            if q + 1 < hi and cm[q + 1] == "'":
                j = q + 2                       # a doubled quote belongs to the literal
                continue
            closed = q
            break
        if closed < 0:
            content = cm[p + 1:limit].replace("''", "'")
            known = content.replace("\x00", "")
            return "secret" if (limit < hi and len(content) >= _VALUE_CAP and known) else "mixed"
        content = cm[p + 1:closed].replace("''", "'")
        if "\x00" in content:
            return "mixed" if content.replace("\x00", "") else "none"
        if content == "":
            return "empty"
        if PLACEHOLDER.fullmatch(content):
            return "placeholder"
        if _HASHED.match(cm, closed + 1, min(hi, closed + 40)):
            return "hashed"
        return "secret"
    if c == "0" and cm[p + 1:p + 2] in ("x", "X") and _HEX.match(cm, p, hi):
        return "hashed"
    if bare and c != "@":
        m = _BARE.match(cm, p, min(hi, p + _VALUE_CAP))
        if m is not None:
            word = m.group()
            if "\x00" in word:
                return "mixed" if word.replace("\x00", "") else "none"
            if word.upper() in ("NULL", "DEFAULT"):
                return "none"
            return "placeholder" if PLACEHOLDER.fullmatch(word) else "secret"
    return "none"


def split_args(fm: str, cm: str, p: int, hi: int, cap: int = 1500) -> tuple[list[tuple[str | None, int, int]], bool]:
    """The arguments of a call whose argument list starts at `p`, in the masked text (`fm` shows the
    structure, `cm` the names): ([(name or None, value start, end)], complete). The list ends at a `;`, an
    unmatched `)` or `hi`; at most `cap` characters are read (complete is False when that stopped it).
    A literal is skipped as one piece (its content is blank in fm, so the quotes are the only `'`)."""
    out: list[tuple[str | None, int, int]] = []
    end = min(hi, p + cap)
    depth = 0
    start = p
    i = p
    done = True

    def close(a: int, e: int) -> None:
        m = _ARG_NAME.match(cm, a, e)
        if m is not None:
            out.append((m.group(1).lower(), m.end(), e))
        elif cm[a:e].strip(_BLANKS):
            out.append((None, a, e))

    while i < end:
        ch = fm[i]
        if ch == "'":
            j = fm.find("'", i + 1, hi)
            i = hi if j < 0 else j + 1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            if depth == 0:
                break
            depth -= 1
        elif ch == "," and depth == 0:
            close(start, i)
            start = i + 1
        elif ch == ";" and depth == 0:
            break
        i += 1
    else:
        done = i >= hi
    close(start, min(i, hi))
    return out, done


def _linked_password(view: FileView, b, i: int, k: int) -> str:
    """The verdict (see value_verdict) of the @rmtpassword argument of the sp_addlinkedsrvlogin call whose
    name is token i: named, or the fifth argument written without a name (the documented order is
    @rmtsrvname, @useself, @locallogin, @rmtuser, @rmtpassword). "none" when it is not a call."""
    if not _call_position(b, i, k):
        return "none"
    fm, cm = view.joined_fm, view.joined_cm
    hi = _stmt_end(b, k)
    args, complete = split_args(fm, cm, b.toks[i][3], hi)
    plain = 0
    for name, a, e in args:
        if name == "@rmtpassword" or (name is None and plain == 4):
            return value_verdict(cm, a, e, bare=True)
        if name is None:
            plain += 1
    return "none" if complete else "mixed"


def cred_code(view: FileView, line_idx: int, pos: int) -> bool:
    """TSQL-CRED-001 for a trigger in code: PASSWORD, OLD_PASSWORD or SECRET followed by `=` and a literal
    in CREATE or ALTER of a LOGIN, USER, APPLICATION ROLE, [DATABASE SCOPED] CREDENTIAL or MASTER KEY
    (ENCRYPTION BY PASSWORD, with ADD, DROP or REGENERATE too); @rmtpassword (named, or the fifth
    argument) of sp_addlinkedsrvlogin. The value is a non-empty literal that is not a `$(Name)`
    placeholder; an empty literal counts; a hex value or a literal with HASHED is a password hash and is
    kept as REVIEW. Sets view.review_note when the hit is REVIEW."""
    b = _base(view)
    i = _cover(b, pos)
    if i is None:
        return False
    toks = b.toks
    kind, up = toks[i][0], toks[i][1]
    k = _stmt_of(b, i)
    if k is None:
        return False
    ta, tb = b.st_ta[k], b.st_tb[k]
    cm = view.joined_cm
    if kind in ("word", "ident") and _clean(up).lower() == "sp_addlinkedsrvlogin":
        verdict = _linked_password(view, b, i, k)
    elif kind == "var" and up == "@RMTPASSWORD":
        names = _names(view).get("sp_addlinkedsrvlogin", [])
        n = bisect.bisect_left(names, ta)
        if not (n < len(names) and names[n] < i) or _gap(b, i).strip() != "=":
            return False
        verdict = value_verdict(cm, toks[i][3] + _gap(b, i).index("=") + 1, _stmt_end(b, k), bare=True)
    elif kind == "word" and up in ("PASSWORD", "OLD_PASSWORD", "SECRET"):
        if not _ddl_head(b, k) or _gap(b, i).strip() != "=":
            return False
        verdict = value_verdict(cm, toks[i][3] + _gap(b, i).index("=") + 1, _stmt_end(b, k))
    else:
        return False
    if verdict in ("secret", "empty"):
        return True
    if verdict in ("hashed", "mixed", "open"):
        if kind == "word" and _statement_confirms(view, b, k):
            return True            # another keyword of this statement is a literal secret: CONFIRM
        view.review_note = HASHED_NOTE if verdict == "hashed" else UNRESOLVED_VALUE_NOTE
        return True
    return False


def _statement_confirms(view: FileView, b, k: int) -> bool:
    """Statement k (DDL for a login, user, credential, ...) has a PASSWORD, OLD_PASSWORD or SECRET whose
    value is a literal secret. The engine reports the first keyword of a statement that passes, so a hash
    before a secret must not hide it: made once per statement."""
    cache = view.cache.setdefault("tsql_acc_cred_stmt", {})
    got = cache.get(k)
    if got is None:
        got = False
        toks = b.toks
        cm = view.joined_cm
        end = _stmt_end(b, k)
        for i in range(b.st_ta[k], b.st_tb[k]):
            if toks[i][0] == "word" and toks[i][1] in ("PASSWORD", "OLD_PASSWORD", "SECRET") \
                    and _gap(b, i).strip() == "=":
                if value_verdict(cm, toks[i][3] + _gap(b, i).index("=") + 1, end) in ("secret", "empty"):
                    got = True
                    break
        cache[k] = got
    return got


_DDL_OBJECTS = (("LOGIN",), ("USER",), ("APPLICATION", "ROLE"), ("CREDENTIAL",), ("DATABASE", "SCOPED", "CREDENTIAL"),
                ("MASTER", "KEY"))


def _ddl_head(b, k: int) -> bool:
    """Statement k is CREATE or ALTER of a LOGIN, USER, APPLICATION ROLE, [DATABASE SCOPED] CREDENTIAL or
    MASTER KEY."""
    toks = b.toks
    ta, tb = b.st_ta[k], b.st_tb[k]
    if toks[ta][0] != "word" or toks[ta][1] not in ("CREATE", "ALTER"):
        return False
    for o in _DDL_OBJECTS:
        if ta + len(o) < tb and all(toks[ta + 1 + n][0] == "word" and toks[ta + 1 + n][1] == w
                                    for n, w in enumerate(o)):
            return True
    return False


# -- project facts: sp_set_session_context calls in code ----------------------------------------------
def session_calls(view: FileView) -> list[tuple[str | None, bool]]:
    """(key, read_only is exactly 1) for each use of sp_set_session_context in code, called with a schema
    or database prefix or not, bracketed, with `EXEC @rc =` or as the first statement of a batch; key is
    None when it is not one literal (see chain_text) or cannot be read. A mention that is not a call
    (passed to another procedure) is (None, False), which no key can survive; a mention in GRANT, DENY or
    REVOKE is not a use. The documented arguments are @key, @value, @read_only, in that order."""
    b = _base(view)
    out: list[tuple[str | None, bool]] = []
    for i in _names(view).get("sp_set_session_context", []):
        k = _stmt_of(b, i)
        if k is None:
            out.append((None, False))
            continue
        if _securable(b, i, k):
            continue                              # GRANT EXECUTE ON sys.sp_set_session_context TO x
        if not _call_position(b, i, k):
            out.append((None, False))
            continue
        args = _arg_list(b, i + 1, b.st_tb[k])
        key_arg = _pick(args, "@key", 0)
        ro_arg = _pick(args, "@read_only", 2)
        key = plain_key(view, b, key_arg.a, key_arg.e) if key_arg is not None else None
        ro = ro_arg is not None and ro_arg.e - ro_arg.a == 1 and b.toks[ro_arg.a][0] == "num" \
            and b.toks[ro_arg.a][1] == "1"
        out.append((key, bool(ro)))
    return out


def procedure_variables(view: FileView) -> list[str]:
    """The variables run as a procedure name (`EXEC @proc`), lower case."""
    return sorted({c.name for c in _base(view).idx.calls if c.name.startswith("@")})


def variable_texts(view: FileView, var: str) -> list[str] | None:
    """The texts that every assignment of the variable in the file gives it, when there is at least one
    and each is made of literals only and nothing else writes the variable or passes it in as a
    parameter; None when it can hold anything else."""
    ent = _assigns(view).get(var)
    if not ent or var in _param_vars(view) or var in _writes(view):
        return None
    if ent[3][-1]:
        return None
    return ent[2]


# -- executed text that is fully known (the project facts) --------------------------------------------------
def _utf16(text: str) -> int:
    """The length of the text in UTF-16 code units, which is what NVARCHAR counts (a character outside the BMP
    is two)."""
    return len(text) + sum(1 for ch in text if ord(ch) > 0xFFFF)


# A CR that no LF follows, and the other characters that Python's splitlines ends a line at (VT, FF, FS, GS, RS,
# NEL, LS, PS). In the source the scan splits lines at all of them, so a `--` comment ends there at the latest and
# nothing can hide in it. A run text is split at LF only (Run), so a `--` comment in it goes on past them, while we
# cannot confirm that SQL Server does the same: a text that has one is not fully known (a call could be hiding
# after it). CR followed by LF is an ordinary line end, also when the CR ends one literal and the LF starts the next.
_ODD_EOL = re.compile(r"\r(?!\n)|[\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029]")
_CONCAT_LIMIT = 4000        # a concatenation of literals that is not MAX is cut here (8,000 for varchar; we use the lower)


def _chain_known(chain) -> bool:
    """One conclusive chain, not cut at the length limit, whose run text has no unknown operand (a NUL): only
    literals, CHAR(n) / NCHAR(n) with a literal number, literal CONCAT arguments and NULL. Not known: a text with
    a line end that is not LF (see _ODD_EOL), and a concatenation of two or more operands that is over 4,000
    characters (SQL Server cuts a concatenation that is not MAX there)."""
    text = chain.runtext
    if not chain.operands or not chain.conclusive or chain.cut >= 0 or "\x00" in text:
        return False
    if _ODD_EOL.search(text) is not None:
        return False
    return not (len(chain.operands) >= 2 and _utf16(text) > _CONCAT_LIMIT)


def _read_type(b, j: int, tb: int):
    """(token after the type, (name in lower case, length)) of the type that starts at token j (after an optional AS).
    The length is an int, "max" or None (not written); a name with a schema, a length that is not one number or MAX,
    or anything else is ("?", ...)."""
    toks = b.toks
    if j < tb and toks[j][0] == "word" and toks[j][1] == "AS":
        j += 1
    if j >= tb or toks[j][0] not in ("word", "ident"):
        return j, ("?", None)
    name = _clean(toks[j][1]).lower()
    k = j + 1
    while k < tb and toks[k][0] in ("word", "ident") and "." in _gap(b, k - 1) \
            and not _gap(b, k - 1).strip(" \t\r\n."):
        name = "?"                                   # a type with a schema is a user-defined type
        k += 1
    length: object = None
    if k < tb and toks[k][0] == "punct" and toks[k][1] == "(":
        close = b.idx.paren_close(k)
        if close < 0:
            return tb, ("?", None)
        inner = toks[k + 1:close]
        if len(inner) == 1 and inner[0][0] == "word" and inner[0][1] == "MAX":
            length = "max"
        elif len(inner) == 1 and inner[0][0] == "num" and inner[0][1].isdigit():
            length = int(inner[0][1])
        else:
            length = "?"
        k = close + 1
    return k, (name, length)


def _declared_types(view: FileView) -> dict:
    """var -> (token starts, [(type name, length)]) of its DECLARE statements (see _read_type). One pass over the
    DECLARE statements, made once. The parameters of a module are not here: a variable that is a parameter in its
    unit is never known."""
    got = view.cache.get("tsql_acc_decl")
    if got is None:
        b = _base(view)
        toks = b.toks
        got = {}
        for k in range(len(b.st_ta)):
            ta, tb = b.st_ta[k], b.st_tb[k]
            if toks[ta][0] != "word" or toks[ta][1] != "DECLARE":
                continue
            depth = 0
            expect = True                          # a variable that starts a declaration may come here
            j = ta + 1
            while j < tb:
                t = toks[j]
                if t[0] == "var" and depth == 0 and expect and t[1][:1] == "@":
                    j, info = _read_type(b, j + 1, tb)
                    ent = got.setdefault(t[1].lower(), ([], []))
                    ent[0].append(t[2])
                    ent[1].append(info)
                    expect = False
                    continue
                if t[0] == "punct":
                    if t[1] == "(":
                        depth += 1
                    elif t[1] == ")" and depth:
                        depth -= 1
                    elif t[1] == "," and depth == 0:
                        expect = True
                j += 1
        view.cache["tsql_acc_decl"] = got
    return got


def _holds(info, need: int, ascii_only: bool) -> bool:
    """The declared type can hold a text of `need` UTF-16 code units: nvarchar, nchar and sysname (nvarchar(128)); varchar
    and char only for plain ASCII text (other characters can change). A name with no length is 1 character. Any other
    type (a user-defined type, xml, text, ntext, sql_variant ...) cannot be shown to."""
    name, length = info
    if name == "sysname":
        name, length = "nvarchar", 128
    if name in ("nvarchar", "nchar"):
        pass
    elif name in ("varchar", "char"):
        if not ascii_only:
            return False
    else:
        return False
    if length == "?":
        return False
    if length == "max":
        return name in ("nvarchar", "varchar")
    return need <= (1 if length is None else length)


def _need(view: FileView, chain) -> tuple[int, bool]:
    """(UTF-16 length, plain ASCII) of the run text of a chain, once for each chain."""
    memo = view.cache.setdefault("tsql_acc_need", {})
    got = memo.get(id(chain))
    if got is None:
        got = memo[id(chain)] = (_utf16(chain.runtext), chain.runtext.isascii())
    return got


def known_chain(view: FileView, start: int, end: int):
    """The chain of the SQL text that the expression [start, end) of an EXEC( ) or a runner runs, when that text is
    fully known, else None. Fully known: the expression is one chain of literals (_chain_known), or it is one
    variable whose only assignment in the unit of the statement is such a chain and nothing else can change it:
    no second assignment (`+=`, SET, SELECT @v = col, UPDATE ... SET @v, a loop), no parameter of the module (with or
    without a default), no OUTPUT argument, FETCH INTO or `EXEC @v =`, and an assignment in another unit does not
    count. A declaration with no value has no assignment and is not known. The variable must be declared once in the
    unit with a type that can hold the whole text (`MAX`, or a length at least as long: _holds), because it cuts the
    text at its length. A unit that cannot be found is not known."""
    b = _base(view)
    chain = parse_chain(view, start, end)
    if _chain_known(chain):
        return chain
    var = b.idx.sole_var(start, end)
    if var is None:
        return None
    line_idx = max(bisect.bisect_right(view.offsets, start) - 1, 0)
    lo, hi = unit_span(view, line_idx)
    if line_idx in view.unsound_lines:
        return None
    ps = _param_vars(view).get(var)
    ws = _writes(view).get(var)
    ent = _assigns(view).get(var)
    if (ps and _has(ps, lo, hi)) or (ws and _has(ws, lo, hi)) or not ent:
        return None
    a0 = bisect.bisect_left(ent[0], lo)
    a1 = bisect.bisect_left(ent[0], hi)
    if a1 - a0 != 1 or ent[5][a1] - ent[5][a0] != 1:
        return None
    decl = _declared_types(view).get(var)
    if not decl:
        return None
    d0 = bisect.bisect_left(decl[0], lo)
    d1 = bisect.bisect_left(decl[0], hi)
    if d1 - d0 != 1:
        return None
    need, plain = _need(view, ent[1][a0].chain)
    return ent[1][a0].chain if _holds(decl[1][d0], need, plain) else None


_PLAIN_LITERAL = re.compile(r"N?'(?:[^']|'')*'", re.I)
KEY_MAX = 128


def literal_key(seg: str) -> str | None:
    """The key in `seg` (comment-masked source text) when it is one plain literal (`N'k'` or `'k'`, nothing else)
    of at most 128 characters; None for a concatenation, CAST, COLLATE, a longer literal or anything else."""
    seg = seg.strip()
    if _PLAIN_LITERAL.fullmatch(seg) is None:
        return None
    key = seg[seg.index("'") + 1:-1].replace("''", "'")
    return key if len(key) <= KEY_MAX else None


def plain_key(view: FileView, b, a: int, e: int) -> str | None:
    """literal_key of the tokens [a, e) of an argument."""
    if e <= a:
        return None
    return literal_key(view.joined_cm[b.toks[a][2]:b.toks[e - 1][3]])


def _securable(b, i: int, k: int) -> bool:
    """The name at token i is the securable of a GRANT, DENY or REVOKE (`ON name`, `ON OBJECT::name`): a permission,
    not a call. A name after TO or FROM (a principal) is not."""
    toks = b.toks
    if toks[b.st_ta[k]][0] != "word" or toks[b.st_ta[k]][1] not in _GDR:
        return False
    q = _qualified_start(b, i)
    if q >= 1 and toks[q - 1][0] == "word" and toks[q - 1][1] == "ON":
        return True
    return q >= 2 and toks[q - 1][0] == "word" and toks[q - 1][1] == "OBJECT" and toks[q - 2][1] == "ON"


def unread_runner(view: FileView) -> bool:
    """A runner (RUNNERS) or sp_set_session_context appears in code and the index does not read it as a call, for
    example `CREATE PROC p @q NVARCHAR(MAX) AS sp_executesql @q`, after IF, ELSE, a label or BEGIN, in an unclosed
    parenthesis or CASE, bracketed (`[sp_executesql]`), quoted or qualified: the text it runs was not looked at.
    A name that is only a permission in a GRANT, DENY or REVOKE (the securable) is not a call. A name in a string or
    comment is not a token. A column, alias or table that has the name is counted too, which is safe. One pass."""
    b = _base(view)
    called = {c.args_start for c in b.idx.calls}      # where the name of each call the index has ends
    for i, (kind, up, _s, e) in enumerate(b.toks):
        if kind not in ("word", "ident"):
            continue
        name = _clean(up).lower()
        if name not in RUNNERS and name != "sp_set_session_context":
            continue
        if e in called:
            continue
        k = _stmt_of(b, i)
        if k is not None and _securable(b, i, k):
            continue
        return True
    return False


def stray_exec(view: FileView) -> bool:
    """An EXEC or EXECUTE that is not the start of its statement, is not `EXECUTE AS` (a module header) and is not
    in a GRANT, DENY or REVOKE (a permission): the index did not read what it runs."""
    b = _base(view)
    toks = b.toks
    for i, (kind, up, _s, _e) in enumerate(toks):
        if kind != "word" or up not in ("EXEC", "EXECUTE"):
            continue
        k = _stmt_of(b, i)
        if k is None:
            return True
        if b.st_ta[k] == i or (i + 1 < b.nt and toks[i + 1][0] == "word" and toks[i + 1][1] == "AS"):
            continue
        if toks[b.st_ta[k]][0] == "word" and toks[b.st_ta[k]][1] in _GDR:
            continue
        return True
    return False
