"""T-SQL index: assignments, concatenation chains, procedure calls, executed SQL text.

`index(view)` builds one table per file (kept in `view.cache`) in a single pass over
`tsql_tokens(view.joined_fm)` and the statement spans; every lookup is a `bisect`.
All positions are offsets in `view.joined_fm` (and `joined_cm`: masking keeps lengths);
variable names are lower case with their `@`.

    parse_chain(view, start, end, ...) -> Chain     operands of one concatenation
    index(view).tainted_assignment(var, lo, hi)     an assignment that builds `var` from
                                                    a non-literal
    index(view).call_at(pos) / args(call) / arg(call, name, position)
    index(view).exec_parens(pos)                    the span of an EXEC( ... ) argument
    index(view).is_executed(var, lo, hi), is_passed(var, lo, hi)
    index(view).declared_kind(var, lo, hi)

Missing a real injection is the worst outcome, so anything that cannot be parsed is
`tainted` with `conclusive=False`. Only a literal, the variable itself and exactly one
balanced QUOTENAME(...) call are safe operands.
"""
from __future__ import annotations

import bisect
from dataclasses import dataclass
import dataclasses
from typing import Callable, Literal

from checks.sqlcode.engine import FileView, view_statement_spans
from checks.sqlcode.tsql_dialect import tsql_block_bounds, tsql_tokens

# Procedures a variable can be passed to without it being used as SQL, a path or a command.
INERT_PROCS = frozenset({"sp_configure", "sp_addextendedproperty", "sp_addmessage",
                         "sp_send_dbmail", "xp_logevent", "sp_set_session_context"})

# A chain longer than this is tainted and inconclusive.
MAX_CHAIN_CHARS = 4000

_CHAIN_END = frozenset(("FROM", "WHERE", "GROUP", "ORDER", "UNION", "OPTION", "FOR"))
_STRING_TYPES = frozenset(("VARCHAR", "NVARCHAR", "CHAR", "NCHAR", "TEXT", "NTEXT", "SYSNAME"))
_NUMERIC_TYPES = frozenset(("INT", "INTEGER", "BIGINT", "SMALLINT", "TINYINT", "DECIMAL", "DEC",
                            "NUMERIC", "FLOAT", "REAL", "MONEY", "SMALLMONEY", "BIT", "DOUBLE"))
_NUMONLY_TYPES = frozenset(("INT", "INTEGER", "BIGINT", "SMALLINT", "TINYINT", "BIT", "DECIMAL", "DEC",
                            "NUMERIC", "FLOAT", "REAL", "MONEY", "SMALLMONEY", "UNIQUEIDENTIFIER"))
_CONV_WORDS = frozenset(("CAST", "TRY_CAST", "CONVERT", "TRY_CONVERT"))
_UNWRAP_ARGS = frozenset(("ISNULL", "COALESCE"))
# name -> (named arguments that hold SQL text, positions of that text). sp_executesql
# also takes its first argument whatever it is called when there is no @stmt.
RUNNERS = {
    "sp_executesql": (("@stmt",), (0,)),
    "sp_prepare": (("@stmt",), (2,)),         # position 0 is always the output handle
    "sp_prepexec": (("@stmt",), (2,)),
    "sp_msforeachdb": (("@command1", "@command2", "@command3", "@precommand", "@postcommand"), (0,)),
    "sp_msforeachtable": (("@command1", "@command2", "@command3", "@precommand", "@postcommand"), (0,)),
    # @job_id or @job_name may come first, so the command is at position 4 or 5
    "sp_add_jobstep": (("@command",), (4, 5)),
    "sp_update_jobstep": (("@command",), (4, 5)),
}
_MODULE_WORDS = frozenset(("PROC", "PROCEDURE", "FUNCTION"))
_MAX_CONCAT_DEPTH = 10      # nested CONCAT( CONCAT( ...
_MAX_WRAP_DEPTH = 8         # nested CAST( ISNULL( ... ) ) wrappers looked into for a concatenation


@dataclass(frozen=True)
class Chain:
    """One concatenation: `operands` (after expanding CONCAT arguments), `shape`, whether a
    non-safe operand is joined in (`tainted`), whether the parse was complete
    (`conclusive`) and the text of its literals (`literals`, `''` changed to `'`).
    `safe[i]` says operand i is a literal, the variable itself or one QUOTENAME(...) call."""
    start: int
    end: int
    operands: tuple[str, ...]
    shape: Literal["string", "numeric", "ambiguous"]
    tainted: bool
    conclusive: bool
    literals: str
    safe: tuple[bool, ...] = ()
    # tainted, but every operand that is not safe is one CAST / TRY_CAST / CONVERT /
    # TRY_CONVERT of a single variable declared (everywhere in its unit) as a whole number,
    # BIT, DECIMAL, NUMERIC, FLOAT, REAL, MONEY, SMALLMONEY or UNIQUEIDENTIFIER
    numeric_only: bool = False


@dataclass(frozen=True)
class Assignment:
    var: str
    pos: int          # offset of the variable being assigned
    chain: Chain


@dataclass(frozen=True)
class Arg:
    name: str | None  # lower case with its '@' for `@name = value`
    start: int        # first and last character of the value expression
    end: int


@dataclass(frozen=True)
class Call:
    name: str         # last part of the name, lower case, no brackets ("@v" for EXEC @v)
    pos: int          # the EXEC keyword, or the name when there is none
    args_start: int   # just after the name
    end: int          # the end of the statement


_KINDS: dict[str, Callable[[Assignment], bool]] = {}


def register_kind(kind: str, predicate: Callable[[Assignment], bool]) -> None:
    """Name a class of assignments for `TsqlIndex.assignment_matching`. The table for a
    kind is built on its first use in each file."""
    _KINDS[kind] = predicate


def _is_var(tok) -> bool:
    return tok[0] == "var" and tok[1][:1] == "@"


def _assign_op(gap: str) -> str | None:
    """'=' or '+=' when the text between a variable and the next token starts with one."""
    g = gap.lstrip()
    if g.startswith("+="):
        return "+="
    if g.startswith("=") and not g.startswith("=="):
        return "="
    return None


class TsqlIndex:
    def __init__(self, view: FileView):
        self.view = view
        fm = self.fm = view.joined_fm
        self.cm = view.joined_cm
        self.toks = toks = list(tsql_tokens(fm))
        self.starts = [t[2] for t in toks]
        self.assignments: list[Assignment] = []
        self._rhs_starts: list[int] = []
        self._t_strong: dict[str, tuple[list[int], list[Assignment]]] = {}
        self._t_any: dict[str, tuple[list[int], list[Assignment]]] = {}
        self._t_num: dict[str, tuple[list[int], list[Assignment]]] = {}
        self._conv: dict[int, tuple[tuple[str, ...], int, int]] = {}
        self._last_conv: tuple[tuple[str, ...], int, int] | None = None
        self._wrap_over = False
        self._wrap_unknown = False
        self._alt: set[int] = set()
        self._stmt_starts: list[int] = []
        self._stmt_heads: list[str] = []
        self._match: dict[int, int] = {}
        self._commas: dict[int, list[int]] = {}
        self._as: dict[int, int] = {}
        self._decl_bad: dict[str, list[int]] = {}
        self._call_exec: dict[int, list[Arg]] = {}
        self._kind_tables: dict[str, tuple] = {}
        self._decls: dict[str, tuple[list[int], list[str | None]]] = {}
        self._dk: dict[str, dict[str, list[int]]] = {"string": {}, "numeric": {}}
        self.calls: list[Call] = []
        self._call_pos: list[int] = []
        self._call_args: dict[int, list[Arg]] = {}
        self._call_named: dict[int, dict[str, Arg]] = {}
        self._ex_pos: list[int] = []
        self._ex_span: list[tuple[int, int]] = []
        self._executed: dict[str, list[int]] = {}
        self._passed: dict[str, list[int]] = {}
        self._memo: dict[tuple, Chain] = {}
        self._qn = [t[2] for t in toks if t[0] == "word" and t[1] == "QUOTENAME"]
        n = len(toks)
        ptr = 0
        starts = self.starts
        for a, b in view_statement_spans(view):
            while ptr < n and starts[ptr] < a:
                ptr += 1
            ta = ptr
            while ptr < n and starts[ptr] < b:
                ptr += 1
            if ptr > ta:
                self._stmt_starts.append(a)
                self._stmt_heads.append(self.toks[ta][1] if self.toks[ta][0] == "word" else "")
                self._paren_tables(ta, ptr)
                self._statement(ta, ptr, b)
        self._finalize()

    def _paren_tables(self, ta: int, tb: int) -> None:
        """Matching parenthesis, depth-1 commas and the last depth-1 AS of every '(' in the
        statement, so unwrapping any number of wrappers is constant work per level."""
        toks = self.toks
        match, commas, asd = self._match, self._commas, self._as
        stack: list[int] = []
        for j in range(ta, tb):
            kind, up = toks[j][0], toks[j][1]
            if kind == "punct":
                if up == "(":
                    stack.append(j)
                elif up == ")":
                    if stack:
                        match[stack.pop()] = j
                elif up == "," and stack:
                    commas.setdefault(stack[-1], []).append(j)
            elif kind == "word" and up == "AS" and stack:
                asd[stack[-1]] = j

    def _finalize(self) -> None:
        """Decide numeric_only with every declaration known, then fill the taint tables."""
        for i, (vars_, lo, hi) in self._conv.items():
            a = self.assignments[i]
            ok = all(self._all_numonly(v, lo, hi) for v in vars_)
            if ok != a.chain.numeric_only:
                self.assignments[i] = Assignment(a.var, a.pos, dataclasses.replace(a.chain, numeric_only=ok))
        for a in self.assignments:
            c = a.chain
            if not c.tainted or (c.shape == "numeric" and c.conclusive):
                continue                  # a sum of numbers must not hide a later unsafe assignment
            if c.numeric_only:
                tabs = [self._t_num]
            else:
                tabs = [self._t_any] + ([self._t_strong] if c.conclusive and c.shape == "string" else [])
            for tab in tabs:
                ps, xs = tab.setdefault(a.var, ([], []))
                ps.append(a.pos)
                xs.append(a)

    def _all_numonly(self, var: str, lo: int, hi: int) -> bool:
        """The variable has at least one declaration in [lo, hi) and all of them are of a
        numeric-only type (two bisects)."""
        ent = self._decls.get(var)
        return bool(ent) and _has(ent[0], lo, hi) and not _has(self._decl_bad.get(var), lo, hi)

    # -- statements -------------------------------------------------------------------
    def _statement(self, ta: int, tb: int, b: int) -> None:
        toks = self.toks
        if toks[tb - 1][0] == "punct" and toks[tb - 1][1] == ";":
            tb -= 1                      # the terminating ';' is not part of any expression
            if tb == ta:
                return
        head = toks[ta]
        kind, up = head[0], head[1]
        if kind == "word":
            if up == "SET":
                self._set(ta, tb, b)
            elif up == "SELECT":
                self._items(ta + 1, tb, b, True)
            elif up == "WITH":
                self._with(ta, tb, b)
            elif up == "UPDATE":
                self._update(ta, tb, b)
            elif up == "DECLARE":
                self._declare(ta, tb, b)
            elif up in ("EXEC", "EXECUTE"):
                self._exec(ta, tb, b)
            elif up in ("CREATE", "ALTER"):
                self._header(ta, tb)
            else:
                self._bare_call(ta, tb, b)
        elif kind == "ident":
            self._bare_call(ta, tb, b)

    def _gap_op(self, i: int, tb: int, b: int):
        """(operator, offset just after it) for the text after the variable at token i."""
        toks = self.toks
        nxt = toks[i + 1][2] if i + 1 < tb else b
        gap = self.fm[toks[i][3]:nxt]
        op = _assign_op(gap)
        if op is None:
            return None, 0
        return op, toks[i][3] + gap.index("=") + 1

    def _record(self, ti: int, tb: int, b: int, var_tok, op: str, expr_off: int) -> int:
        """Parse the right side of an assignment starting at token ti; returns the token
        index where the chain ended."""
        var = var_tok[1].lower()
        self._last_conv = None
        chain, end_ti = self._chain(ti, b, expr_off, var, op == "+=", False)
        if self._last_conv is not None:
            self._conv[len(self.assignments)] = self._last_conv
        self.assignments.append(Assignment(var, var_tok[2], chain))
        self._rhs_starts.append(chain.start)
        return end_ti

    def _set(self, ta: int, tb: int, b: int) -> None:
        toks = self.toks
        if ta + 1 >= tb or not _is_var(toks[ta + 1]):
            return
        op, off = self._gap_op(ta + 1, tb, b)
        if op:
            self._record(ta + 2, tb, b, toks[ta + 1], op, off)

    def _with(self, ta: int, tb: int, b: int) -> None:
        """WITH cte AS (...) SELECT @v = ...: the SELECT at depth 0."""
        toks = self.toks
        depth = 0
        for j in range(ta + 1, tb):
            t = toks[j]
            if t[0] == "punct":
                if t[1] == "(":
                    depth += 1
                elif t[1] == ")" and depth:
                    depth -= 1
            elif depth == 0 and t[0] == "word" and t[1] == "SELECT":
                self._items(j + 1, tb, b, True)
                return

    def _update(self, ta: int, tb: int, b: int) -> None:
        toks = self.toks
        depth = 0
        for j in range(ta + 1, tb):
            t = toks[j]
            if t[0] == "punct":
                if t[1] == "(":
                    depth += 1
                elif t[1] == ")" and depth:
                    depth -= 1
            elif depth == 0 and t[0] == "word":
                if t[1] == "SET":
                    self._items(j + 1, tb, b, False)
                    return
                if t[1] in ("FROM", "WHERE"):
                    return

    def _items(self, j: int, tb: int, b: int, select: bool) -> None:
        """The items of a SELECT list or an UPDATE ... SET list: `@v = e` and `@v += e`
        count, each ending at its depth-0 comma; a depth-0 FROM or WHERE ends the list."""
        toks = self.toks
        if select:
            while j < tb and toks[j][0] == "word" and toks[j][1] in ("ALL", "DISTINCT", "TOP"):
                if toks[j][1] == "TOP":
                    j += 1
                    if j < tb and toks[j][0] == "punct" and toks[j][1] == "(":
                        j = self._after_paren(j, tb)
                    else:
                        j += 1
                    if j < tb and toks[j][0] == "word" and toks[j][1] == "PERCENT":
                        j += 1
                    if (j + 1 < tb and toks[j][1] == "WITH" and toks[j + 1][1] == "TIES"):
                        j += 2
                else:
                    j += 1
        while j < tb:
            t = toks[j]
            if _is_var(t):
                op, off = self._gap_op(j, tb, b)
                if op:
                    j = self._record(j + 1, tb, b, t, op, off)
                else:
                    j = self._extent(j, b, t[2], False, False)[0]
            else:
                j = self._extent(j, b, t[2], False, False)[0]
            if j < tb and toks[j][0] == "punct" and toks[j][1] == ",":
                j += 1
                continue
            return

    def _paren_close(self, j: int, tb: int) -> int:
        """Index of the ')' closing the '(' at token j, or -1 when it is not closed in [j, tb)."""
        c = self._match.get(j, -1)
        return c if c < tb else -1

    def _after_paren(self, j: int, tb: int) -> int:
        """Index just after the parenthesis group opened at token j (tb when unclosed)."""
        c = self._paren_close(j, tb)
        return tb if c < 0 else c + 1

    # -- declarations -----------------------------------------------------------------
    def _add_decl(self, var: str, pos: int, kind: str | None, tname: str = "") -> None:
        ps, ks = self._decls.setdefault(var, ([], []))
        ps.append(pos)
        ks.append(kind)
        if tname not in _NUMONLY_TYPES:
            self._decl_bad.setdefault(var, []).append(pos)
        if kind:
            self._dk[kind].setdefault(var, []).append(pos)

    def _parse_type(self, j: int, tb: int) -> tuple[str | None, int, str]:
        """(kind, token index after the type, type name) for the type name at token j."""
        toks = self.toks
        if j >= tb or toks[j][0] not in ("word", "ident"):
            return None, j, ""
        name = toks[j][1]
        k = j + 1
        while (k < tb and toks[k][0] in ("word", "ident") and len(name) < 200
               and "." in self.fm[toks[k - 1][3]:toks[k][2]]):
            name = toks[k][1]
            k += 1
        if k < tb and toks[k][0] == "punct" and toks[k][1] == "(":
            k = self._after_paren(k, tb)
        name = name.strip('[]"')
        kind = "string" if name in _STRING_TYPES else "numeric" if name in _NUMERIC_TYPES else None
        # a dotted name is an alias type, whatever its last part is called
        return kind, k, ("" if name != toks[j][1].strip('[]"') else name)

    def _declare(self, ta: int, tb: int, b: int) -> None:
        toks = self.toks
        fm = self.fm
        j = ta + 1
        while j < tb and _is_var(toks[j]):
            vt = toks[j]
            j += 1
            if j < tb and toks[j][0] == "word" and toks[j][1] == "AS":
                j += 1
            kind, j, tname = self._parse_type(j, tb)
            self._add_decl(vt[1].lower(), vt[2], kind, tname)
            nxt = toks[j][2] if j < tb else b
            gap = fm[toks[j - 1][3]:nxt]
            if gap.lstrip().startswith("=") and not gap.lstrip().startswith("=="):
                off = toks[j - 1][3] + gap.index("=") + 1
                j = self._record(j, tb, b, vt, "=", off)
            if j < tb and toks[j][0] == "punct" and toks[j][1] == ",":
                j += 1
                continue
            return

    def _header(self, ta: int, tb: int) -> None:
        """Parameters of CREATE|ALTER [OR ALTER] PROC|PROCEDURE|FUNCTION name ..."""
        toks = self.toks
        j = ta + 1
        if toks[ta][1] == "CREATE" and j + 1 < tb and toks[j][1] == "OR" and toks[j + 1][1] == "ALTER":
            j += 2
        if j >= tb or toks[j][0] != "word" or toks[j][1] not in _MODULE_WORDS:
            return
        _name, j = self._parse_name(j + 1, tb)
        paren = j < tb and toks[j][0] == "punct" and toks[j][1] == "("
        if paren:
            j += 1
        while j < tb and _is_var(toks[j]):
            vt = toks[j]
            j += 1
            if j < tb and toks[j][0] == "word" and toks[j][1] == "AS":
                j += 1
            kind, j, tname = self._parse_type(j, tb)
            self._add_decl(vt[1].lower(), vt[2], kind, tname)
            depth = 0
            while j < tb:                  # skip the default value and OUTPUT to the next comma
                t = toks[j]
                if t[0] == "punct":
                    if t[1] == "(":
                        depth += 1
                    elif t[1] == ")":
                        if depth == 0:
                            j = tb
                            break
                        depth -= 1
                    elif t[1] == "," and depth == 0:
                        j += 1
                        break
                elif depth == 0 and t[0] == "word" and t[1] == "AS":
                    j = tb
                    break
                j += 1

    # -- calls ------------------------------------------------------------------------
    def _parse_name(self, i: int, tb: int) -> tuple[str | None, int]:
        """(last name part, token index after the name) for a name of up to four parts at
        token i (`[master]..[xp_cmdshell]`), or a variable."""
        toks = self.toks
        if i >= tb:
            return None, i
        t = toks[i]
        if _is_var(t):
            return t[1].lower(), i + 1
        if t[0] not in ("word", "ident"):
            return None, i
        last = t
        j = i + 1
        parts = 1
        while parts < 4 and j < tb and toks[j][0] in ("word", "ident"):
            gap = self.fm[toks[j - 1][3]:toks[j][2]]
            if "." in gap and not gap.strip(" \t\r\n."):
                last = toks[j]
                j += 1
                parts += 1
            else:
                break
        return last[1].lower().strip('[]"'), j

    def _exec(self, ta: int, tb: int, b: int) -> None:
        toks = self.toks
        if ta + 1 >= tb:
            return
        nk = toks[ta + 1]
        pos = toks[ta][2]
        if nk[0] == "punct" and nk[1] == "(":
            close_i = self._paren_close(ta + 1, tb)
            inner_end = close_i if close_i >= 0 else tb
            self._ex_pos.append(pos)
            self._ex_span.append((nk[3], toks[close_i][2] if close_i >= 0 else toks[tb - 1][3]))
            for j in range(ta + 2, inner_end):
                t = toks[j]
                if _is_var(t):
                    self._executed.setdefault(t[1].lower(), []).append(t[2])
            return
        if nk[0] == "word" and nk[1] == "AS":
            return                                   # EXECUTE AS
        j = ta + 1
        if _is_var(nk) and j + 1 < tb:
            op, _off = self._gap_op(j, tb, b)
            if op == "=":                             # EXEC @rc = name
                j += 1
        name, j = self._parse_name(j, tb)
        if name is None:
            return
        self._call(pos, name, j, tb, b)

    def _bare_call(self, ta: int, tb: int, b: int) -> None:
        name, j = self._parse_name(ta, tb)
        if name and (name.startswith("sp_") or name.startswith("xp_")):
            self._call(self.toks[ta][2], name, j, tb, b)

    def _call(self, pos: int, name: str, j: int, tb: int, b: int) -> None:
        toks = self.toks
        fm = self.fm
        self.calls.append(Call(name, pos, toks[j - 1][3], b))
        self._call_pos.append(pos)
        args: list[Arg] = []
        passed = name not in INERT_PROCS and name != "sp_executesql"
        cur = j
        while cur < tb:
            t = toks[cur]
            if t[0] == "punct" and t[1] == ",":
                cur += 1
                continue
            if t[0] == "word" and t[1] == "WITH":
                break
            aname = None
            vstart = cur
            if _is_var(t) and cur + 1 < tb:
                gap = fm[t[3]:toks[cur + 1][2]]
                if _assign_op(gap) == "=":
                    aname = t[1].lower()
                    vstart = cur + 1
            depth = 0
            e = vstart
            while e < tb:
                x = toks[e]
                if x[0] == "punct":
                    if x[1] == "(":
                        depth += 1
                    elif x[1] == ")" and depth:
                        depth -= 1
                    elif x[1] == "," and depth == 0:
                        break
                elif depth == 0 and x[0] == "word" and x[1] == "WITH":
                    break
                e += 1
            last = e
            if (last - vstart > 1 and toks[last - 1][0] == "word"
                    and toks[last - 1][1] in ("OUTPUT", "OUT")):
                last -= 1
            if last > vstart:
                args.append(Arg(aname, toks[vstart][2], toks[last - 1][3]))
                if passed:
                    for x in range(vstart, last):
                        if _is_var(toks[x]):
                            self._passed.setdefault(toks[x][1].lower(), []).append(toks[x][2])
            cur = e
            if cur < tb and toks[cur][0] == "word":
                break                                # WITH
        self._call_args[pos] = args
        spec = RUNNERS.get(name)
        if spec is not None:
            if name == "sp_executesql":
                sel = [a for a in args if a.name == "@stmt"][:1] or args[:1]
            else:
                sel = [a for i, a in enumerate(args)
                       if (a.name in spec[0]) or (a.name is None and i in spec[1])]
            self._call_exec[pos] = sel
            for a in sel:
                lo_t = bisect.bisect_left(self.starts, a.start)
                hi_t = bisect.bisect_left(self.starts, a.end)
                for x in range(lo_t, hi_t):
                    if _is_var(toks[x]):
                        self._executed.setdefault(toks[x][1].lower(), []).append(toks[x][2])
        named: dict[str, Arg] = {}
        for a in args:
            if a.name is not None and a.name not in named:
                named[a.name] = a
        self._call_named[pos] = named

    # -- chains -----------------------------------------------------------------------
    def _extent(self, ti: int, limit: int, start_off: int, stop_at_cap: bool,
                first_only: bool) -> tuple[int, bool, int]:
        """Walk the chain that starts at token ti, up to offset `limit`. Returns
        (index of the first token past the chain, balanced and ended by a terminator, index
        of the first token past MAX_CHAIN_CHARS or -1). With stop_at_cap the walk stops
        there; with first_only it stops at the first depth-0 '+' (one operand)."""
        toks = self.toks
        fm = self.fm
        n = len(toks)
        cap = start_off + MAX_CHAIN_CHARS
        cap_ti = -1
        paren = case = 0
        i = ti
        prev_e = toks[ti - 1][3] if ti else 0
        while i < n:
            kind, up, s, e = toks[i]
            if s >= limit:
                break
            if cap_ti < 0 and s > cap:
                cap_ti = i
                if stop_at_cap:
                    return i, False, i
            if kind == "punct":
                if up == "(":
                    paren += 1
                elif up == ")":
                    if paren == 0:
                        break
                    paren -= 1
                elif up == ";":
                    break
                elif up == "," and paren == 0:
                    break
            elif kind == "go":
                break
            elif kind == "word":
                if up == "CASE":
                    case += 1
                elif up == "END" and case:
                    case -= 1
                elif paren == 0 and case == 0 and up in _CHAIN_END:
                    break
            if first_only and i > ti and paren == 0 and case == 0 and "+" in fm[prev_e:s]:
                break
            prev_e = e
            i += 1
        return i, paren == 0 and case == 0 and cap_ti < 0, cap_ti

    def _closes_at(self, open_i: int, close_i: int) -> bool:
        """The parenthesis at token open_i is closed by the one at token close_i."""
        return self._match.get(open_i) == close_i

    def _strip_parens(self, a: int, b: int) -> tuple[int, int]:
        toks = self.toks
        match = self._match
        while (b - a >= 2 and toks[a][0] == "punct" and toks[a][1] == "("
               and match.get(a) == b - 1):
            a += 1
            b -= 1
        return a, b

    def _split(self, a: int, b: int, comma: bool = False) -> list[tuple[int, int]]:
        """Token ranges of the operands in [a, b): split at depth-0 '+' (or ',')."""
        toks = self.toks
        fm = self.fm
        out: list[tuple[int, int]] = []
        start = a
        paren = case = 0
        for i in range(a, b):
            kind, up, s, e = toks[i]
            if paren == 0 and case == 0:
                if comma and kind == "punct" and up == ",":
                    out.append((start, i))
                    start = i + 1
                    continue
                if not comma and i > start and "+" in fm[toks[i - 1][3]:s]:
                    out.append((start, i))
                    start = i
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
        if start < b or comma:
            out.append((start, b))
        return out

    def _has_plus(self, a: int, b: int) -> bool:
        toks = self.toks
        fm = self.fm
        for i in range(a + 1, b):
            if "+" in fm[toks[i - 1][3]:toks[i][2]]:
                return True
        return False

    def _is_char_cast(self, a: int, b: int) -> bool:
        """CAST(x AS <character type>) or CONVERT(<character type>, x) over tokens [a, b)."""
        toks = self.toks
        if toks[a][1] == "CAST":
            depth = 0
            for i in range(a + 1, b):
                t = toks[i]
                if t[0] == "punct":
                    depth += t[1] == "("
                    depth -= t[1] == ")"
                elif depth == 1 and t[0] == "word" and t[1] == "AS" and i + 1 < b:
                    return toks[i + 1][1].strip('[]"') in _STRING_TYPES
            return False
        return a + 2 < b and toks[a + 2][1].strip('[]"') in _STRING_TYPES

    def _classify(self, a: int, b: int, self_var: str | None) -> str:
        """lit_s, lit_n, null, self, var, quote, concat, cast_s or other, for tokens [a, b).
        A trailing `COLLATE <name>` keeps the operand's shape but never makes it safer: a
        string-shaped call becomes "cast_s" (a string, unsafe), anything else "other"."""
        toks = self.toks
        if b - a >= 4 and toks[b - 2][0] == "word" and toks[b - 2][1] == "COLLATE":
            inner = self._classify_bare(a, b - 2, self_var)
            return "cast_s" if inner in ("cast_s", "quote", "concat") else "other"
        return self._classify_bare(a, b, self_var)

    def _classify_bare(self, a: int, b: int, self_var: str | None) -> str:
        toks = self.toks
        n = b - a
        if n <= 0:
            return "other"
        k0, u0, s0, e0 = toks[a]
        if n == 1:
            if k0 == "str":
                return "lit_s"
            if k0 == "num":
                return "lit_n"
            if _is_var(toks[a]):
                return "self" if u0.lower() == self_var else "var"
            if k0 == "word" and u0 == "NULL":
                return "null"
            return "other"
        if n == 2 and k0 == "word" and u0 == "N" and toks[a + 1][0] == "str" and toks[a + 1][2] == e0:
            return "lit_s"
        if (k0 == "word" and toks[a + 1][0] == "punct" and toks[a + 1][1] == "("
                and toks[b - 1][0] == "punct" and toks[b - 1][1] == ")"
                and self._closes_at(a + 1, b - 1)):
            if u0 in ("CHAR", "NCHAR") and n == 4 and toks[a + 2][0] == "num":
                return "lit_s"
            if u0 == "QUOTENAME":
                return "quote"
            if u0 in ("CONCAT", "CONCAT_WS"):
                return "concat"
            if u0 in ("CAST", "CONVERT") and self._is_char_cast(a, b):
                return "cast_s"
        return "other"

    def _wrapper_info(self, a: int, b: int) -> tuple[str, list[tuple[int, int]]] | None:
        """(kind, value ranges) when tokens [a, b) are exactly one CAST, TRY_CAST, CONVERT,
        TRY_CONVERT, ISNULL or COALESCE call (with only a COLLATE after it): kind "conv"
        (the target is a character type; the value is the one range, style and length are
        never values), "nonchar" (any other target: no values) or "alt" (ISNULL /
        COALESCE: every value is an alternative); None otherwise."""
        toks = self.toks
        if b - a >= 3 and toks[b - 2][0] == "word" and toks[b - 2][1] == "COLLATE":
            b -= 2
        if (b - a < 4 or toks[a][0] != "word" or toks[a + 1][1] != "("
                or toks[a + 1][0] != "punct" or self._match.get(a + 1) != b - 1):
            return None
        o = a + 1
        w = toks[a][1]
        if w in ("CAST", "TRY_CAST"):
            ai = self._as.get(o)
            if ai is None or ai <= o + 1 or ai + 1 >= b - 1:
                return None
            if toks[ai + 1][1].strip('[]"') not in _STRING_TYPES:
                return ("nonchar", [])
            return ("conv", [(o + 1, ai)])
        if w in ("CONVERT", "TRY_CONVERT"):
            cs = self._commas.get(o)
            if not cs:
                return None
            if toks[o + 1][1].strip('[]"') not in _STRING_TYPES:
                return ("nonchar", [])
            return ("conv", [(cs[0] + 1, cs[1] if len(cs) > 1 else b - 1)])
        if w in _UNWRAP_ARGS:
            return ("alt", self._arg_ranges(o))
        return None

    def _string_or_numeric(self, ops: list[tuple[int, int]], self_var: str | None) -> str:
        """"string", "numeric" or "unknown" for the operands of a concatenation inside a wrapper."""
        toks = self.toks
        lo = hi = None
        numeric = True
        for x, y in ops:
            tag = self._classify(x, y, self_var)
            if tag in ("lit_s", "quote", "cast_s", "concat"):
                return "string"
            if tag in ("var", "self"):
                if lo is None:
                    lo, hi = self._unit(toks[x][2])
                kind = self._kind_at(toks[x][1].lower(), lo, hi, toks[x][2])
                if kind == "string":
                    return "string"
                if kind != "numeric":
                    numeric = False
            elif tag not in ("lit_n", "null"):
                numeric = False
        return "numeric" if numeric else "unknown"

    def _unpack(self, a: int, b: int, self_var: str | None) -> list[tuple[int, int, bool]] | None:
        """For an operand that is exactly one wrapper call: its leaf operands, as
        (start, end, alternative) token ranges, when some value inside it (at any nesting
        depth up to _MAX_WRAP_DEPTH) is a string concatenation; None otherwise. The
        operands of such a concatenation replace it; the other values of an ISNULL /
        COALESCE are kept as alternatives (alternative=True). Two passes over a node
        list (expand, then collect from the children up): no recursion. Arithmetic over
        types that cannot be told apart from a concatenation sets _wrap_unknown; going
        past the depth limit sets _wrap_over (the wrapper then stays one unsafe operand)."""
        if self._wrapper_info(a, b) is None:
            return None
        # node: [x, y, depth, kind ("concat" | "wrap" | "plain"), children, leaves, found, altkind]
        nodes: list[list] = [[a, b, 0, None, [], None, False, False]]
        i = 0
        while i < len(nodes):
            node = nodes[i]
            i += 1
            x, y, d = node[0], node[1], node[2]
            x, y = self._strip_parens(x, y)
            node[0], node[1] = x, y
            ops = self._split(x, y) if y > x else []
            if len(ops) >= 2:
                kind = self._string_or_numeric(ops, self_var)
                if kind == "string":
                    node[3], node[5], node[6] = "concat", [(p, q, False) for p, q in ops], True
                    continue
                if kind == "unknown":
                    self._wrap_unknown = True
            else:
                info = self._wrapper_info(x, y) if y > x else None
                if info is not None and info[0] != "nonchar":
                    if d >= _MAX_WRAP_DEPTH:
                        self._wrap_over = True
                    else:
                        node[3], node[7] = "wrap", info[0] == "alt"
                        for p, q in info[1]:
                            nodes.append([p, q, d + 1, None, [], None, False, False])
                            node[4].append(len(nodes) - 1)
                        continue
            node[3], node[5] = "plain", [(x, y, False)]
        for k in range(len(nodes) - 1, -1, -1):
            node = nodes[k]
            if node[3] != "wrap":
                continue
            kids = [nodes[c] for c in node[4]]
            if not any(c[6] for c in kids):
                node[5] = [(node[0], node[1], False)]
                continue
            node[6] = True
            out: list[tuple[int, int, bool]] = []
            for c in kids:
                if c[6]:
                    out.extend(c[5])
                else:
                    out.extend((p, q, True) for p, q, _alt in c[5])      # an alternative value
            node[5] = out
        root = nodes[0]
        return root[5] if root[6] else None

    def _flatten(self, a: int, b: int, self_var: str | None, out: list, depth: int) -> None:
        tag = self._classify(a, b, self_var)
        if tag in ("other", "cast_s"):
            leaves = self._unpack(a, b, self_var)
            if leaves:
                for x, y, alt in leaves:
                    t = self._classify(x, y, self_var)
                    out.append((t if t != "concat" else "other", x, y))
                    if alt:
                        self._alt.add(x)
                return
        if tag == "concat" and depth < _MAX_CONCAT_DEPTH:
            out.append(("concat", a, b))
            for x, y in self._split(a + 2, b - 1, comma=True):
                for p, q in self._split(x, y):
                    self._flatten(p, q, self_var, out, depth + 1)
            return
        out.append((tag if tag != "concat" else "other", a, b))

    def _unit(self, pos: int) -> tuple[int, int]:
        view = self.view
        ln = bisect.bisect_right(view.offsets, pos) - 1
        first, last, ok = tsql_block_bounds(view.fully_masked, max(ln, 0))
        if not ok:
            return 0, len(self.fm)
        return view.offsets[first], view.offsets[last] + len(view.fully_masked[last])

    def _kind_at(self, var: str, lo: int, hi: int, pos: int) -> str | None:
        ent = self._decls.get(var)
        if not ent:
            return None
        ps, ks = ent
        i = bisect.bisect_left(ps, pos)
        if i and ps[i - 1] >= lo:
            return ks[i - 1]
        j = bisect.bisect_left(ps, lo)
        if j < len(ps) and ps[j] < hi:
            return ks[j]
        return None

    def _chain(self, ti: int, limit: int, start_off: int, self_var: str | None,
               appended: bool, stop_at_cap: bool) -> tuple[Chain, int]:
        """Parse the chain starting at token ti. Returns (chain, token index past it)."""
        toks = self.toks
        end_ti, ok, cap_ti = self._extent(ti, limit, start_off, stop_at_cap, False)
        hi_ti = cap_ti if cap_ti >= 0 else end_ti
        inconclusive = not ok or cap_ti >= 0
        self._wrap_over = self._wrap_unknown = False
        self._alt = set()
        flat: list[tuple[str, int, int]] = []
        subquery_plus = False
        if hi_ti > ti:
            a, b = self._strip_parens(ti, hi_ti)
            if toks[a][0] == "word" and toks[a][1] == "SELECT" and b - a > 1:
                k = a + 1
                while k < b and toks[k][0] == "word" and toks[k][1] in ("ALL", "DISTINCT"):
                    k += 1
                if k < b and toks[k][0] == "word" and toks[k][1] == "TOP":
                    k += 1
                    k = self._after_paren(k, b) if (k < b and toks[k][1] == "(") else k + 1
                list_end = (self._extent(k, toks[b - 1][3] + 1, toks[k][2], True, False)[0]
                            if k < b else k)
                subquery_plus = self._has_plus(k, list_end)
                flat.append(("other", a, b))
            else:
                for x, y in self._split(a, b):
                    self._flatten(x, y, self_var, flat, 0)
        ops = [e for e in flat if e[0] != "concat"]
        uses_concat = len(ops) != len(flat)
        lo = hi = None
        any_str = uses_concat
        all_num = True
        texts: list[str] = []
        lits: list[str] = []
        safe: list[bool] = []
        conv_vars: list[str] = []
        all_conv = True
        cm = self.cm
        for tag, a, b in ops:
            s = toks[a][2]
            e = toks[b - 1][3]
            texts.append(cm[s:e].strip())
            if tag in ("lit_s", "lit_n", "null", "self", "quote"):
                safe.append(True)
            else:
                safe.append(False)
                cv = self._conv_var(a, b) if tag in ("cast_s", "other") else None
                if cv is None:
                    all_conv = False
                else:
                    conv_vars.append(cv)
            if tag == "lit_s":
                any_str = True
                st = toks[b - 1]
                if st[0] == "str":
                    lits.append(cm[st[2] + 1:st[3] - 1].replace("''", "'"))
            elif tag in ("cast_s", "quote"):
                any_str = True
            elif tag in ("var", "self"):
                if lo is None:
                    lo, hi = self._unit(start_off)
                kind = self._kind_at(toks[a][1].lower(), lo, hi, start_off)
                if kind == "string":
                    any_str = True
                elif kind != "numeric":
                    all_num = False
            elif tag == "other":
                all_num = False
        if appended and self_var and not any_str:
            if lo is None:
                lo, hi = self._unit(start_off)
            if self._kind_at(self_var, lo, hi, start_off) == "string":
                any_str = True           # `@s += x` on a string variable concatenates
        n_ops = len(ops)
        tainted = (n_ops >= 2 or appended or uses_concat) and not all(safe)
        if self._wrap_over:
            tainted = True
            inconclusive = True                 # nested too deep to look into: unsafe
        if not tainted and n_ops == 1 and ops[0][0] in ("other", "cast_s"):
            a, b = ops[0][1], ops[0][2]
            if self._wrapper_info(a, b) is not None:
                # a conversion / ISNULL / COALESCE: only arithmetic over types we cannot
                # tell apart from a concatenation is unresolved
                if self._wrap_unknown:
                    tainted = True
                    inconclusive = True
            elif subquery_plus or (not (toks[a][0] == "word" and toks[a][1] == "SELECT")
                                   and self._has_plus(a, b)):
                tainted = True
                inconclusive = True
        if inconclusive:
            tainted = True
        shape = "string" if any_str else ("numeric" if all_num and n_ops else "ambiguous")
        end_i = cap_ti if (cap_ti >= 0 and stop_at_cap) else end_ti
        end_off = toks[end_i - 1][3] if end_i > ti else start_off
        base_inconclusive = inconclusive
        # the only unsafe operands are ISNULL / COALESCE alternatives: not conclusive
        if tainted and self._alt and not inconclusive:
            bad = [o for o, sf in zip(ops, safe) if not sf]
            if bad and all(o[1] in self._alt for o in bad):
                inconclusive = True
        numeric_only = False
        if tainted and not base_inconclusive and all_conv and conv_vars:
            if lo is None:
                lo, hi = self._unit(start_off)
            names = tuple(sorted(set(conv_vars)))
            numeric_only = all(self._all_numonly(v, lo, hi) for v in names)
            self._last_conv = (names, lo, hi)
        chain = Chain(start_off, max(end_off, start_off), tuple(texts), shape, tainted,
                      not inconclusive, " ".join(lits), tuple(safe), numeric_only)
        return chain, end_ti

    def _conv_var(self, a: int, b: int) -> str | None:
        """The variable when tokens [a, b) are exactly one CAST / TRY_CAST / CONVERT /
        TRY_CONVERT call whose value is a single variable (nothing after the call)."""
        toks = self.toks
        if (b - a < 4 or toks[a][0] != "word" or toks[a][1] not in _CONV_WORDS
                or toks[a + 1][1] != "(" or self._match.get(a + 1) != b - 1):
            return None
        o = a + 1
        if toks[a][1].endswith("CAST"):
            ai = self._as.get(o)
            lo_t, hi_t = o + 1, (ai if ai is not None else o + 1)
        else:
            cs = self._commas.get(o)
            if not cs:
                return None
            lo_t, hi_t = cs[0] + 1, (cs[1] if len(cs) > 1 else b - 1)
        if hi_t - lo_t == 1 and _is_var(toks[lo_t]):
            return toks[lo_t][1].lower()
        return None

    # -- public lookups ---------------------------------------------------------------
    def chain(self, start: int, end: int, self_var: str | None, appended: bool) -> Chain:
        key = (start, end, self_var, appended)
        c = self._memo.get(key)
        if c is None:
            ti = bisect.bisect_left(self.starts, start)
            c = self._memo[key] = self._chain(ti, end, start, self_var, appended, True)[0]
        return c

    def operand_after(self, pos: int) -> str:
        """The class of the first operand at or after `pos` (a depth-0 '+' ends it):
        "literal", "quote", "unknown" (nothing there) or "other"."""
        ti = bisect.bisect_left(self.starts, pos)
        end_ti = self._extent(ti, len(self.fm) + 1, pos, True, True)[0]
        if end_ti <= ti:
            return "unknown"
        tag = self._classify(ti, end_ti, None)
        if tag in ("lit_s", "lit_n", "null"):
            return "literal"
        return "quote" if tag == "quote" else "other"

    def statement_head(self, pos: int) -> str:
        """The first word (upper case) of the statement holding `pos`, or "" ."""
        i = bisect.bisect_right(self._stmt_starts, pos) - 1
        return self._stmt_heads[i] if i >= 0 else ""

    def executed_args(self, call: Call) -> list[Arg]:
        """The arguments of a runner call that hold SQL text (see RUNNERS); empty for any
        other call."""
        return self._call_exec.get(call.pos, [])

    def _arg_ranges(self, open_i: int) -> list[tuple[int, int]]:
        close = self._match[open_i]
        cuts = self._commas.get(open_i, [])
        out = []
        lo = open_i + 1
        for c in cuts:
            out.append((lo, c))
            lo = c + 1
        out.append((lo, close))
        return out

    def executed_vars(self, start: int, end: int) -> list[str]:
        """The variables that are the whole text of the expression in [start, end), seen
        through any number of parentheses and CAST / TRY_CAST / CONVERT / TRY_CONVERT /
        ISNULL / COALESCE / COLLATE wrappers. Iterative: depth costs a constant per level."""
        toks = self.toks
        match = self._match
        work = [(bisect.bisect_left(self.starts, start), bisect.bisect_left(self.starts, end))]
        out: list[str] = []
        while work:
            a, b = work.pop()
            while True:
                a, b = self._strip_parens(a, b)
                if b - a > 1 and toks[a][0] == "punct" and toks[a][1] == "(" and a not in match:
                    a += 1                # truncated code: an opening parenthesis never closed
                else:
                    break
            if b <= a:
                continue
            if b - a == 1:
                if _is_var(toks[a]):
                    out.append(toks[a][1].lower())
                continue
            t = toks[a]
            if (t[0] == "word" and toks[a + 1][1] == "(" and toks[a + 1][0] == "punct"
                    and match.get(a + 1) == b - 1):
                o = a + 1
                if t[1] in ("CAST", "TRY_CAST"):
                    ai = self._as.get(o)
                    if ai is not None and ai > o + 1:
                        work.append((o + 1, ai))
                elif t[1] in ("CONVERT", "TRY_CONVERT"):
                    cs = self._commas.get(o)
                    if cs:
                        work.append((cs[0] + 1, cs[1] if len(cs) > 1 else b - 1))
                elif t[1] in _UNWRAP_ARGS:
                    work.extend(self._arg_ranges(o))
            elif b - a >= 3 and toks[b - 2][0] == "word" and toks[b - 2][1] == "COLLATE":
                work.append((a, b - 2))
        return out

    def sole_operand(self, start: int, end: int) -> str | None:
        """The class of the expression in [start, end) when it is a single operand (after
        removing outer parentheses): lit_s, lit_n, null, var, quote, concat, cast_s or other,
        or "unparsed" when it is unbalanced or cut short; None when it has several operands
        or none."""
        a = bisect.bisect_left(self.starts, start)
        b = bisect.bisect_left(self.starts, end)
        if b <= a:
            return None
        end_ti, ok, _cap = self._extent(a, end, end, False, False)   # no length cap here
        if not ok or end_ti < b or "+" in self.fm[self.toks[b - 1][3]:end]:
            return "unparsed"
        a, b = self._strip_parens(a, b)
        if b <= a:
            return None
        ops = self._split(a, b)
        if len(ops) != 1:
            return None
        return self._classify(ops[0][0], ops[0][1], None)

    def sole_var(self, start: int, end: int) -> str | None:
        """The variable when the expression in [start, end) is exactly one variable."""
        a = bisect.bisect_left(self.starts, start)
        b = bisect.bisect_left(self.starts, end)
        a, b = self._strip_parens(a, b)
        if b - a == 1 and _is_var(self.toks[a]):
            return self.toks[a][1].lower()
        return None

    def tainted_assignment(self, var: str, lo: int, hi: int) -> Assignment | None:
        for tab in (self._t_strong, self._t_any, self._t_num):
            ent = tab.get(var)
            if ent:
                i = bisect.bisect_left(ent[0], lo)
                if i < len(ent[0]) and ent[0][i] < hi:
                    return ent[1][i]
        return None

    def assignment_matching(self, var: str, lo: int, hi: int, kind: str) -> Assignment | None:
        """The first assignment of `var` in [lo, hi) that the registered predicate accepts.
        A conclusive numeric chain (a sum of numbers) comes back only when no other
        assignment matches, so it cannot hide a later one."""
        pred = _KINDS[kind]
        tab = self._kind_tables.get(kind)
        if tab is None or tab[0] is not pred:
            norm: dict[str, tuple[list[int], list[Assignment]]] = {}
            num: dict[str, tuple[list[int], list[Assignment]]] = {}
            for a in self.assignments:
                if pred(a):
                    c = a.chain
                    d = num if (c.tainted and c.shape == "numeric" and c.conclusive) else norm
                    ps, xs = d.setdefault(a.var, ([], []))
                    ps.append(a.pos)
                    xs.append(a)
            tab = self._kind_tables[kind] = (pred, norm, num)
        for d in (tab[1], tab[2]):
            ent = d.get(var)
            if ent:
                i = bisect.bisect_left(ent[0], lo)
                if i < len(ent[0]) and ent[0][i] < hi:
                    return ent[1][i]
        return None

    def assignment_at(self, pos: int) -> Assignment | None:
        i = bisect.bisect_right(self._rhs_starts, pos) - 1
        if i >= 0:
            a = self.assignments[i]
            if a.chain.start <= pos < max(a.chain.end, a.chain.start + 1):
                return a
        return None

    def is_executed(self, var: str, lo: int, hi: int) -> bool:
        return _has(self._executed.get(var), lo, hi)

    def is_passed(self, var: str, lo: int, hi: int) -> bool:
        return _has(self._passed.get(var), lo, hi)

    def call_at(self, pos: int) -> Call | None:
        i = bisect.bisect_right(self._call_pos, pos) - 1
        if i >= 0 and pos < self.calls[i].end:
            return self.calls[i]
        return None

    def args(self, call: Call) -> list[Arg]:
        return self._call_args.get(call.pos, [])

    def arg(self, call: Call, name: str, position: int | None) -> Arg | None:
        args = self._call_args.get(call.pos, [])
        want = name.lower() if name.startswith("@") else "@" + name.lower()
        found = self._call_named.get(call.pos, {}).get(want)
        if found is not None:
            return found
        if position is not None and 0 <= position < len(args) and args[position].name is None:
            return args[position]
        return None

    def exec_parens(self, pos: int) -> tuple[int, int] | None:
        i = bisect.bisect_right(self._ex_pos, pos) - 1
        if i >= 0 and pos <= self._ex_span[i][1]:
            return self._ex_span[i]
        return None

    def declared_kind(self, var: str, lo: int, hi: int) -> Literal["string", "numeric"] | None:
        for kind in ("string", "numeric"):
            if _has(self._dk[kind].get(var), lo, hi):
                return kind  # type: ignore[return-value]
        return None

    def has_quotename(self, lo: int, hi: int) -> bool:
        return _has(self._qn, lo, hi)


def _has(lst: list[int] | None, lo: int, hi: int) -> bool:
    if not lst:
        return False
    i = bisect.bisect_left(lst, lo)
    return i < len(lst) and lst[i] < hi


def index(view: FileView) -> TsqlIndex:
    """The index of the file, built on first use and kept in view.cache."""
    idx = view.cache.get("tsql_index")
    if idx is None:
        idx = view.cache["tsql_index"] = TsqlIndex(view)
    return idx


def parse_chain(view: FileView, start: int, end: int, *, self_var: str | None = None,
                appended: bool = False) -> Chain:
    """The concatenation chain in [start, end) of view.joined_fm. `self_var` is the variable
    being assigned (its own value is a safe operand); `appended` is a `+=`."""
    return index(view).chain(start, end, self_var, appended)
