"""Dialect-neutral helpers shared by every SQL rule module (plsql_rules.py today,
tsql_rules.py next): statement lookup, string parity, unit spans, operand
splitting, secret and log-table names, and the response-to-sink flow index behind
PLSQL-CONSUME-001. Everything dialect-specific comes from `view.dialect` (see
dialect.py) or a parameter object (`FlowSpec`).

This module may import from engine.py; engine.py never imports it.
"""
from __future__ import annotations

import bisect
import re
from dataclasses import dataclass

from checks.sqlcode.engine import FileView, view_statement_spans

# -- User-configurable "this counts as error logging" identifiers --------------
# Add any project-specific error-logging procedure/package names here so the
# exception-handler rules (PLSQL-EXC-002, TSQL-EXC-002) stop flagging handlers
# that call an in-house logger they don't already recognise. Matched
# case-insensitively as a whole word/qualified call -- a raw name like "msg_log"
# matches any MSG_LOG.<anything> call; a qualified entry like "etl_log.fail"
# only matches that specific call. Regex-special characters must be escaped.
CUSTOM_LOG_CALLS: list[str] = [
    r"etl_log\.fail",
    r"msg_log",
]

# A secret-named operand (password, token, ...), excluding derived values whose
# name also has a whole underscore-delimited segment hash, mask or length
# (v_pwd_hash, token_len; v_selenium_token still counts). Shared by PLSQL-LOG-004
# and SECRET_NAME_RE.
SECRET_OPERAND = (r"\b(?!(?:\w*_)?(?:hash|hashed|mask|masked|len|length)(?:_\w*)?\b)\w*"
                  r"(?:password|passwd|pwd|secret|token|api_?key)\w*\b")
SECRET_NAME_RE = re.compile("(?i)" + SECRET_OPERAND)

# Column names that hold PII or financial data (the PLSQL-DATA-002 alternation).
PII_COLUMNS = (r"SSN|SOCIAL_SECURITY_NUM|CREDIT_CARD_NUM|CARD_NUMBER|CVV2?|CCV"
               r"|DATE_OF_BIRTH|DOB|BANK_ACCOUNT|ACCOUNT_NUMBER|TAX_ID"
               r"|NI_NUMBER|PASSPORT_NUM")

_LOG_TABLE_SEGMENTS = {"LOG", "LOGS", "AUDIT", "TRACE"}


def is_log_table(name: str) -> bool:
    """LOG, LOGS, AUDIT or TRACE as a whole segment of the table name (segments
    split on anything but letters and digits: app.error_logs, audit_trail, log$;
    not user_logins or catalog_items)."""
    return any(seg in _LOG_TABLE_SEGMENTS for seg in re.split(r"[^A-Za-z0-9]+", name.upper()))


# -- Statements ----------------------------------------------------------------
_SLASH_LINE_RE = re.compile(r"(?m)^[ \t]*/[ \t]*$")


def statement_spans(view: FileView) -> list[tuple[int, int]]:
    """Sorted, non-overlapping statement spans of the file, from the dialect's
    splitter run once on the fully-masked joined text and cached in view.cache."""
    return view_statement_spans(view)


def _statement_starts(view: FileView) -> list[int]:
    starts = view.cache.get("statement_starts")
    if starts is None:
        starts = view.cache["statement_starts"] = [s for s, _ in statement_spans(view)]
    return starts


def _statement_text_scan(view: FileView, pos: int, max_scan: int) -> tuple[int, str]:
    """Windowed scan for a position that lies in no span (on a '/' line)."""
    fm = view.joined_fm
    lo = max(0, pos - max_scan)
    back = fm[lo:pos]
    start = lo
    semi = back.rfind(";")
    if semi >= 0:
        start = lo + semi + 1
    slash = None
    for slash in _SLASH_LINE_RE.finditer(back):
        pass
    if slash is not None:
        start = max(start, lo + slash.end())
    hi = min(len(fm), pos + max_scan)
    end = hi
    semi = fm.find(";", pos, hi)
    if semi >= 0:
        end = semi + 1
    m = _SLASH_LINE_RE.search(fm, pos, end)
    if m is not None:
        end = m.start()
    return start, fm[start:end]


def statement_text(view: FileView, line_idx: int, max_scan: int = 4000,
                   *, col: int | None = None) -> tuple[int, str]:
    """
    The statement containing offset `view.offsets[line_idx] + col` (the start of
    line `line_idx` when `col` is None; pass `match.start()` to pick the statement
    holding the match, not the first one touching the line):
    returns (start offset in view.joined_fm, fully-masked statement text), cut to
    `max_scan` characters each way from that offset. The span comes from the
    dialect's statement splitter, found with bisect, so the cost does not depend
    on how far into a long statement the position is. Strings and comments are
    blanked, so a ';' inside either never splits a statement.
    """
    pos = view.offsets[line_idx] + (col or 0)
    spans = statement_spans(view)
    i = bisect.bisect_right(_statement_starts(view), pos) - 1
    if i < 0 or pos >= spans[i][1]:
        return _statement_text_scan(view, pos, max_scan)
    s, e = spans[i]
    start = max(s, pos - max_scan)
    end = min(e, pos + max_scan)
    return start, view.joined_fm[start:end]


def _quote_offsets(view: FileView) -> list[int]:
    q = view.cache.get("quote_offsets")
    if q is None:
        q = []
        fm = view.joined_fm
        i = fm.find("'")
        while i >= 0:
            q.append(i)
            i = fm.find("'", i + 1)
        view.cache["quote_offsets"] = q
    return q


def in_string(view: FileView, pos: int) -> bool:
    """True when offset `pos` of view.joined_fm lies inside a string literal.
    Strings are blanked but their quotes kept (and an escaped quote is blanked),
    so the parity of the quotes before `pos` says it; one sorted list of quote
    offsets per file answers every query with a binary search."""
    return bisect.bisect_left(_quote_offsets(view), pos) % 2 == 1


def string_prefix(view: FileView, line_idx: int, col: int) -> tuple[bool, str]:
    """(inside a string literal?, fully-masked statement text before the match)."""
    start, text = statement_text(view, line_idx, col=col)
    pos = view.offsets[line_idx] + col
    return in_string(view, pos), text[:pos - start]


def unit_span(view: FileView, line_idx: int) -> tuple[int, int]:
    """(start, end) offsets in view.joined_fm of the unit around the line, from the
    dialect's block bounds. When the lookup is not ok the whole file is returned
    (a superset, so nothing is dropped that the real unit would have kept) and the
    line is added to view.unsound_lines."""
    first, last, ok = view.dialect.block_bounds(view.fully_masked, line_idx)
    if not ok:
        view.unsound_lines.add(line_idx)
        first, last = 0, len(view.fully_masked) - 1
    return view.offsets[first], view.offsets[last] + len(view.fully_masked[last])


# -- Operands ------------------------------------------------------------------
def top_level_operands(view: FileView, start: int, max_scan: int = 4000,
                       limit: int | None = None) -> list[str] | None:
    """
    Split the expression starting at `start` into its top-level operands (split
    on `view.dialect.concat_op`), stopping at the first depth-0 ';', ',' or
    unmatched ')' -- i.e. the end of an assignment's right-hand side or of a
    call's first argument. Parens are depth-tracked, so `HTF.ESCAPE_SC(a || b)`
    stays one operand. Returns None when the end isn't found within max_scan
    characters: inconclusive. `limit` (an absolute offset) ends the expression
    there: reaching it adds the last operand and returns the list, unless it falls
    inside a string or an open parenthesis (None); running out of max_scan before
    `limit` is None.
    """
    fm, cm = view.joined_fm, view.joined_cm
    op = view.dialect.concat_op
    end = min(len(fm), start + max_scan)
    at_limit = limit is not None and limit <= end
    if at_limit:
        end = limit
    parts: list[str] = []
    depth = 0
    in_str = False
    seg = start
    i = start
    while i < end:
        ch = fm[i]
        if ch == "'":
            in_str = not in_str
        elif in_str:
            pass
        elif ch == '(':
            depth += 1
        elif ch == ')' and depth > 0:
            depth -= 1
        elif depth == 0 and (ch in ');,'):
            parts.append(cm[seg:i])
            return parts
        elif depth == 0 and fm.startswith(op, i):
            parts.append(cm[seg:i])
            i += len(op)
            seg = i
            continue
        i += 1
    if at_limit and not in_str and depth == 0:
        parts.append(cm[seg:limit])
        return parts
    return None


def call_args_end(fm: str, open_end: int, limit: int) -> int:
    """Offset of the ')' closing a call whose '(' ends at open_end (strings are
    blanked in fm, so their parens never count); `limit` when it is not found."""
    depth = 1
    for i in range(open_end, limit):
        ch = fm[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
    return limit


# -- Response-to-sink flow (PLSQL-CONSUME-001) ----------------------------------
@dataclass(frozen=True)
class FlowSpec:
    """The regexes that make `reaches_unvalidated_sink` dialect-specific.
    `key` names the spec and is part of every cache key."""
    key: str
    sink_re: re.Pattern          # starts of a statement that uses its data as SQL, HTML or a table write
    validator_re: re.Pattern     # a validator call, ending at its opening '('
    guard_after_re: re.Pattern   # text right after a variable that validates it (`IS JSON`)
    ident_re: re.Pattern         # one identifier token
    lead_re: re.Pattern | None = None   # a statement opening that is not its head (`WITH`, `;WITH`): the head is a sink
                                        # when sink_re matches anywhere in such a statement, uses in the CTE included


def _occurrences(view: FileView, spec: FlowSpec) -> dict[str, list[int]]:
    """Whole-word identifier (lower case) -> its sorted offsets in the file, built once per file and spec.
    A hit outside any found unit gets a window of its own, so reading the names per window would read
    each line again for every hit near it. Units start and end at line ends, which no identifier crosses,
    so a slice of these offsets is what reading the unit alone would give."""
    key = ("flow_occ", spec.key)
    occ = view.cache.get(key)
    if occ is None:
        occ = view.cache[key] = {}
        for m in spec.ident_re.finditer(view.joined_fm):
            occ.setdefault(m.group().lower(), []).append(m.start())
    return occ


class _UnitIndex:
    """Per-unit tables for one FlowSpec, built once and shared by every hit in
    the unit: each validator call with the identifiers inside its balanced
    argument parentheses, and a memo of which positions sit inside a sink
    statement. The memo and the identifier offsets are per file (and spec), not
    per unit, so overlapping fallback windows share them."""

    def __init__(self, view: FileView, spec: FlowSpec, unit_start: int, unit_end: int):
        fm = view.joined_fm
        self.view = view
        self.spec = spec
        self.start, self.end = unit_start, unit_end
        self._sink: dict[int, bool] = view.cache.setdefault(("sink_memo", spec.key), {})
        self.vars: dict[str, _VarIndex] = {}
        # ident -> [(token offset, validator start, args start, args end, is_guard)]
        self.in_args: dict[str, list[tuple[int, int, int, int, bool]]] = {}
        for vm in spec.validator_re.finditer(fm, unit_start, unit_end):
            args_end = call_args_end(fm, vm.end(), unit_end)
            guard = not self.in_sink(vm.start())
            for t in spec.ident_re.finditer(fm, vm.end(), args_end):
                self.in_args.setdefault(t.group().lower(), []).append(
                    (t.start(), vm.start(), vm.end(), args_end, guard))
        for lst in self.in_args.values():
            lst.sort()

    def uses(self, key: str) -> list[int]:
        """Sorted offsets of the identifier `key` (lower case) in the unit."""
        found = _occurrences(self.view, self.spec).get(key, [])
        return found[bisect.bisect_left(found, self.start):bisect.bisect_left(found, self.end)]

    def in_sink(self, pos: int) -> bool:
        hit = self._sink.get(pos)
        if hit is None:
            view = self.view
            ln = bisect.bisect_right(view.offsets, pos) - 1
            start, text = statement_text(view, ln, col=pos - view.offsets[ln])
            hit = self.spec.sink_re.search(text, 0, pos - start) is not None
            if not hit and self.spec.lead_re is not None:
                hit = self._lead_sink(pos)
            self._sink[pos] = hit
        return hit

    def _lead_sink(self, pos: int) -> bool:
        """The statement holding `pos` opens with the spec's lead (WITH) and has a sink anywhere (memo per statement)."""
        view = self.view
        spans = statement_spans(view)
        i = bisect.bisect_right(_statement_starts(view), pos) - 1
        if i < 0 or pos >= spans[i][1]:
            return False
        s, e = spans[i]
        memo = view.cache.setdefault(("lead_memo", self.spec.key), {})
        r = memo.get(s)
        if r is None:
            r = memo[s] = (self.spec.lead_re.match(view.joined_fm, s, e) is not None
                           and self.spec.sink_re.search(view.joined_fm, s, e) is not None)
        return r


class _VarIndex:
    """Per (unit, variable): sorted sink-use offsets, the latest start of any
    validator call covering each sink use (-1 when none), the sorted guard
    offsets (validator calls outside a sink, `IS JSON` checks) and a sparse table
    for range minima, so a hit is a few binary searches."""

    def __init__(self, index: _UnitIndex, key: str, var_len: int, fm: str):
        uses = index.uses(key)
        cover: dict[int, int] = {}
        guards: set[int] = set()
        for tok, vstart, _a, _b, guard in index.in_args.get(key, []):
            if vstart > cover.get(tok, -1):
                cover[tok] = vstart
            if guard:
                guards.add(vstart)
        for o in uses:
            if index.spec.guard_after_re.match(fm, o + var_len):
                guards.add(o)
        self.guards = sorted(guards)
        self.sinks = [o for o in uses if index.in_sink(o)]
        row = [cover.get(o, -1) for o in self.sinks]
        self.table = [row]
        step = 1
        while 2 * step <= len(row):
            prev = self.table[-1]
            self.table.append([min(prev[i], prev[i + step]) for i in range(len(prev) - step)])
            step *= 2

    def range_min(self, lo: int, hi: int) -> int:
        k = (hi - lo).bit_length() - 1
        t = self.table[k]
        return min(t[lo], t[hi - (1 << k)])


def _unit_index(view: FileView, spec: FlowSpec, unit_start: int, unit_end: int) -> _UnitIndex:
    key = ("flow_unit", spec.key, unit_start, unit_end)
    idx = view.cache.get(key)
    if idx is None:
        idx = view.cache[key] = _UnitIndex(view, spec, unit_start, unit_end)
    return idx


def reaches_unvalidated_sink(view: FileView, line_idx: int, hit_end: int,
                             var: str, spec: FlowSpec) -> bool:
    """True when `var`, which receives an external response ending at offset
    `hit_end`, is used by a later sink statement in the same unit without being
    validated. Per-unit and per-variable indexes are built once and cached on the
    view, so a hit is a few binary searches (the scaling tests cover the shapes
    they time, not a proof of linearity). Every sink use is evaluated; the hit is
    kept if any one is unvalidated. A use is validated when it sits inside the
    balanced argument parentheses of a validator call or when an earlier guard
    validated the variable -- a validator call that is not itself inside a sink
    (an IF header, or a reassignment such as v := DBMS_ASSERT...(v)), or a
    `guard_after_re` match such as `v IS JSON`. A guard anywhere between the read
    and the sink counts, even when the sink sits in a branch the guard does not
    protect (dominance is not checked). A validator wrapped around the variable
    inside one sink (HTP.P(HTF.ESCAPE_SC(v))) covers only that use."""
    unit_start, unit_end = unit_span(view, line_idx)
    index = _unit_index(view, spec, unit_start, unit_end)
    key = var.lower()
    vi = index.vars.get(key)
    if vi is None:
        vi = index.vars[key] = _VarIndex(index, key, len(var), view.joined_fm)
    # Sink uses after the hit that no validator starting after the hit covers and
    # that no guard in [hit, use) precedes. The nearest guard at or after the hit
    # bounds the candidate uses from above (a use at or before it has no earlier
    # guard); a range-minimum over each use's latest covering validator start says
    # whether one of them is uncovered for this hit.
    i0 = bisect.bisect_left(vi.sinks, hit_end)
    g = bisect.bisect_left(vi.guards, hit_end)
    i1 = len(vi.sinks) if g == len(vi.guards) else bisect.bisect_right(vi.sinks, vi.guards[g])
    return i0 < i1 and vi.range_min(i0, i1) < hit_end
