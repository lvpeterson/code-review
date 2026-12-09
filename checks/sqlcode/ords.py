"""ORDS (Oracle REST Data Services) definition parser.

Reads `ORDS.DEFINE_MODULE`, `DEFINE_TEMPLATE`, `DEFINE_HANDLER`, `DEFINE_SERVICE`, `DEFINE_PRIVILEGE`,
`CREATE_ROLE`, `ENABLE_SCHEMA` and `ENABLE_OBJECT` calls (named, positional or mixed arguments) from an
Oracle script, and the one-to-one `ORDS_SERVICES.*` names of the same procedures.

Text and offsets: the file is read with `files.read_sql_text` and its lines are rejoined with "\\n"
(`"\\n".join(text.splitlines())`), the same text `engine.build_file_view` scans. Every span in this module is
an offset into that text, and `line` / `end_line` are 1-based lines of it, so they agree with the engine's
hit lines.

Masking: a call is only read where it is code. The module masks comments, strings, `q'X..X'` literals
(any delimiter, `[ { ( <` close with their counterpart) and "quoted identifiers" with its own single pass
instead of `dialect.PLSQL`'s masker, because that masker does not know the `q'[..]'` form: an apostrophe inside
a `q'[..]'` source would end its string early and expose the rest of the source as code. Values are read from
the original text.

Regex linearity: every pattern below is either a fixed alternation of short literals (`_TOKEN`, `_CALL`), or a
character class with one unbounded repeat and a fixed tail (`_NAMED`, `_NUMBER`, `_CONST`). Each search moves
forward from the end of the previous match, string and comment ends are found with `str.find` from the token
start, and call spans are disjoint (a call that starts inside another call's arguments is not read twice), so
the whole parse is one pass over the text plus one pass over the parentheses. An unclosed call ends where the
next call starts, never at the end of the file, so thousands of unclosed calls stay linear.
"""
from __future__ import annotations

import re
from bisect import bisect_right
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from checks.sqlcode.files import read_sql_text

# Parameter order of each procedure, for positional arguments. NOT re-checked online (no web access when this
# was written): written from the ORDS PL/SQL package reference as remembered. Least certain: `define_service`
# (the position of p_source) and `define_module` (the tail after p_status). A consumer that depends on a
# position beyond the first three of those two should treat it as a REVIEW at most.
POSITIONAL: dict[str, tuple[str, ...]] = {
    "define_module": ("module_name", "base_path", "items_per_page", "status", "comments", "origins_allowed"),
    "define_template": ("module_name", "pattern", "priority", "etag_type", "etag_query", "comments"),
    # p_source follows p_source_type (ORDS package: module_name, pattern, method, source_type, source,
    # items_per_page, mimes_allowed, comments).
    "define_handler": ("module_name", "pattern", "method", "source_type", "source", "items_per_page",
                       "mimes_allowed", "comments"),
    "define_service": ("module_name", "base_path", "pattern", "method", "source_type", "source",
                       "items_per_page", "status", "etag_type", "etag_query", "mimes_allowed", "comments"),
    "define_privilege": ("privilege_name", "roles", "patterns", "modules", "label", "description", "comments"),
    "create_role": ("role_name",),
    "enable_schema": ("enabled", "schema", "url_mapping_type", "url_mapping_pattern", "auto_rest_auth"),
    "enable_object": ("enabled", "schema", "object", "object_type", "object_alias", "auto_rest_auth"),
}

# ORDS_SERVICES.* is the older package. Only names that are the same procedure as in ORDS.* are read
# (user-approved cut); the set is the same eight names. Not re-checked online.
_SERVICES_NAMES = frozenset(POSITIONAL)

_MODULE_PROCS = ("define_module",)
_TEMPLATE_PROCS = ("define_template",)
_HANDLER_PROCS = ("define_handler",)
_SERVICE_PROCS = ("define_service",)
_PRIVILEGE_PROCS = ("define_privilege",)
_ROLE_PROCS = ("create_role",)
_ENABLE_PROCS = ("enable_schema", "enable_object")


@dataclass(frozen=True)
class OrdsValue:
    """One argument. `text` is the unescaped literal (`''` -> `'`, q-quote delimiters removed) and `span` the
    span of the literal's contents. A bare number, TRUE/FALSE/NULL or `ORDS.<constant>` is not dynamic: `text`
    is that token (no spaces) and `span` is None. Anything else (a variable, a function call, a `||` chain, a
    parenthesised expression, an unterminated literal) is `text=None`, `dynamic=True`: never guessed."""
    text: str | None
    dynamic: bool
    span: tuple[int, int] | None


@dataclass
class OrdsCall:
    proc: str                      # lower-case short name, e.g. "define_handler"
    args: dict[str, OrdsValue]     # lower-case parameter name without "p_"; the last of a repeated name wins
    line: int                      # 1-based line of the ORDS keyword
    end_line: int                  # 1-based line of the closing parenthesis (or of the last text read)
    text: str                      # the call, from the ORDS keyword to the closing parenthesis


@dataclass
class OrdsFile:
    calls: list[OrdsCall] = field(default_factory=list)

    def _of(self, procs: tuple[str, ...]) -> list[OrdsCall]:
        return [c for c in self.calls if c.proc in procs]

    def modules(self) -> list[OrdsCall]:
        return self._of(_MODULE_PROCS)

    def templates(self) -> list[OrdsCall]:
        return self._of(_TEMPLATE_PROCS)

    def handlers(self) -> list[OrdsCall]:
        """`define_handler` calls only; `define_service` (module, template and handler in one) is `services()`."""
        return self._of(_HANDLER_PROCS)

    def services(self) -> list[OrdsCall]:
        return self._of(_SERVICE_PROCS)

    def privileges(self) -> list[OrdsCall]:
        return self._of(_PRIVILEGE_PROCS)

    def roles(self) -> list[OrdsCall]:
        return self._of(_ROLE_PROCS)

    def enables(self) -> list[OrdsCall]:
        return self._of(_ENABLE_PROCS)


@dataclass(frozen=True)
class _Lit:
    start: int      # first character of the token (a leading N / NQ prefix included)
    cs: int         # contents
    ce: int
    end: int        # one past the token
    text: str
    closed: bool


# Fixed alternatives only. A q-form needs a non-space, non-quote delimiter after `q'`.
# SQL*Plus PROMPT / REM lines are comments for the script: a line that starts with the word (unless it is
# followed by something that makes it an identifier in code).
_TOKEN = re.compile(r"--|/\*|\"|[nN]?[qQ]'(?=[^\s'])|'|^[ \t]*(?:PROMPT|REM(?:ARK)?)(?![\w$#])(?!\s*(?::=|[=(.;,]))",
                    re.IGNORECASE | re.MULTILINE)
_WORD = re.compile(r"[\w$#]")
_Q_CLOSE = {"[": "]", "{": "}", "(": ")", "<": ">"}


def _lex(t: str) -> tuple[str, dict[int, _Lit]]:
    """(masked text, literals by token start). Same length as `t`. Comments and quoted identifiers become
    spaces; a string or q-quote keeps only its opening and closing apostrophe, its contents are spaces."""
    n = len(t)
    out: list[str] = []
    lits: dict[int, _Lit] = {}
    last = 0
    pos = 0
    search = _TOKEN.search
    while True:
        m = search(t, pos)
        if m is None:
            break
        s = m.start()
        g = m.group()
        lit: _Lit | None = None
        if g == "--" or g[-1].isalpha():          # `--` or a SQL*Plus PROMPT / REM line: to the line end
            e = t.find("\n", s)
            e = n if e < 0 else e
        elif g == "/*":
            e = t.find("*/", s + 2)
            e = n if e < 0 else e + 2
        elif g == '"':
            e = t.find('"', s + 1)
            e = n if e < 0 else e + 1
        else:
            qform = len(g) >= 2 and g[-2] in "qQ"
            if qform and s > 0 and _WORD.match(t[s - 1]):
                qform = False                     # `seq'..'` is an identifier then a plain string
            if qform:
                open_q = m.end() - 1
                d = t[m.end()]
                close = _Q_CLOSE.get(d, d) + "'"
                cs = m.end() + 1
                ce = t.find(close, cs)
                if ce < 0:
                    lit = _Lit(s, cs, n, n, "", False)
                else:
                    lit = _Lit(s, cs, ce, ce + 2, t[cs:ce], True)
            else:
                q = m.end() - 1
                open_q = q
                if g != "'":                       # a failed q-form: just the apostrophe
                    s = q
                if s > 0 and t[s - 1] in "nN" and (s < 2 or not _WORD.match(t[s - 2])):
                    s -= 1                         # N'..'
                cs = q + 1
                p = cs
                while True:
                    j = t.find("'", p)
                    if j < 0:
                        lit = _Lit(s, cs, n, n, "", False)
                        break
                    if t.startswith("''", j):
                        p = j + 2
                        continue
                    lit = _Lit(s, cs, j, j + 1, t[cs:j].replace("''", "'"), True)
                    break
            e = lit.end
        if s < last:                               # N prefix already copied: cannot happen, kept as a guard
            s = last
        out.append(t[last:s])
        if lit is not None:
            lits[lit.start] = lit
            body = [" "] * (e - s)
            body[:open_q - s] = t[s:open_q]            # keep the N / Q prefix: the value starts at the token
            body[open_q - s] = "'"
            if lit.closed:
                body[e - 1 - s] = "'"
            out.append("".join(body))
        else:
            out.append(" " * (e - s))
        last = e
        pos = e if e > m.start() else m.end()
    out.append(t[last:])
    return "".join(out), lits


def masked_text(text: str) -> str:
    """`text` with comments, quoted identifiers and string / q-quote contents blanked (same length)."""
    return _lex(text)[0]


# `ORDS.name(` / `ORDS_SERVICES.name(`, case-insensitive; not preceded by a word character, so
# `MY_ORDS.define_handler(` is not read. Whitespace runs between tokens are disjoint, so a start costs
# only its own run.
_CALL = re.compile(r"(?<![\w$#])(ORDS(?:_SERVICES)?)\s*\.\s*([A-Za-z_]\w*)\s*\(", re.IGNORECASE)
_NAMED = re.compile(r"\s*([A-Za-z_][\w$#]*)\s*=>")
_NUMBER = re.compile(r"[+-]?\d+(?:\.\d+)?")
_CONST = re.compile(r"(?:TRUE|FALSE|NULL|ORDS\s*\.\s*[A-Za-z_]\w*)", re.IGNORECASE)
_PAREN = re.compile(r"[()]")
_ARGSEP = re.compile(r"[(),]")


def _paren_map(masked: str) -> dict[int, int]:
    """Opening parenthesis -> its closing one, for the balanced ones (one pass, stack)."""
    pairs: dict[int, int] = {}
    stack: list[int] = []
    for m in _PAREN.finditer(masked):
        if m.group() == "(":
            stack.append(m.start())
        elif stack:
            pairs[stack.pop()] = m.start()
    return pairs


def _split_args(masked: str, a: int, b: int, raw: str | None = None) -> list[tuple[int, int]]:
    """Top-level comma-separated pieces of masked[a:b], as spans with blanks trimmed. A piece that is
    blank only because it is a "quoted identifier" (the raw text has a double quote there) is kept, as a
    dynamic value: it is an argument, and dropping it would shift every later positional one."""
    out: list[tuple[int, int]] = []
    depth = 0
    start = a
    for m in _ARGSEP.finditer(masked, a, b):
        c = m.group()
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        elif depth == 0:
            out.append((start, m.start()))
            start = m.end()
    out.append((start, b))
    trimmed = []
    for x, y in out:
        x0, y0 = x, y
        while x < y and masked[x].isspace():
            x += 1
        while y > x and masked[y - 1].isspace():
            y -= 1
        if y > x:
            trimmed.append((x, y))
        elif raw is not None and '"' in raw[x0:y0]:
            trimmed.append((x0, y0))
    return trimmed


def _value(masked: str, lits: dict[int, _Lit], a: int, b: int) -> OrdsValue:
    lit = lits.get(a)
    if lit is not None and lit.end == b:
        if lit.closed:
            return OrdsValue(lit.text, False, (lit.cs, lit.ce))
        return OrdsValue(None, True, None)
    raw = masked[a:b]
    if _NUMBER.fullmatch(raw) or _CONST.fullmatch(raw):
        return OrdsValue(re.sub(r"\s+", "", raw), False, None)
    return OrdsValue(None, True, None)


def _parse_text(text: str) -> OrdsFile:
    masked, lits = _lex(text)
    pairs = _paren_map(masked)
    nl = [i for i, ch in enumerate(text) if ch == "\n"] if "\n" in text else []
    n = len(text)
    matches = list(_CALL.finditer(masked))
    calls: list[OrdsCall] = []
    covered = 0
    for k, m in enumerate(matches):
        if m.start() < covered:
            continue                               # inside an earlier call's arguments
        pkg = m.group(1).upper()
        proc = m.group(2).lower()
        if proc not in POSITIONAL or (pkg == "ORDS_SERVICES" and proc not in _SERVICES_NAMES):
            continue
        open_p = m.end() - 1
        close_p = pairs.get(open_p)
        if close_p is None:                        # unclosed: ends where the next call starts
            stop = matches[k + 1].start() if k + 1 < len(matches) else n
            stop = max(stop, m.end())
            body_end = stop
            call_end = stop
        else:
            body_end = close_p
            call_end = close_p + 1
        covered = call_end
        order = POSITIONAL[proc]
        args: dict[str, OrdsValue] = {}
        index = 0
        for a, b in _split_args(masked, open_p + 1, body_end, text):
            nm = _NAMED.match(masked, a, b)
            if nm:
                key = nm.group(1).lower()
                if key.startswith("p_"):
                    key = key[2:]
                va = nm.end()
                while va < b and masked[va].isspace():
                    va += 1
                if va >= b:                        # `p_x => "name"`: given, but not readable
                    args[key] = OrdsValue(None, True, None)
                    continue
                args[key] = _value(masked, lits, va, b)
            else:
                if index < len(order):
                    args[order[index]] = _value(masked, lits, a, b)
                index += 1
        last_char = max(call_end - 1, m.start())
        calls.append(OrdsCall(
            proc=proc, args=args,
            line=bisect_right(nl, m.start()) + 1,
            end_line=bisect_right(nl, last_char) + 1,
            text=text[m.start():call_end],
        ))
    return OrdsFile(calls)


@lru_cache(maxsize=256)
def _parse_cached(path: str, mtime_ns: int, size: int) -> OrdsFile:
    return _parse_text("\n".join(read_sql_text(Path(path)).splitlines()))


def parse_ords(path: Path) -> OrdsFile:
    """Parse the file's ORDS calls, cached by (path, mtime, size). An unreadable file raises OSError; the
    caller turns it into a note. The result is shared between callers: do not change it."""
    st = Path(path).stat()
    return _parse_cached(str(path), st.st_mtime_ns, st.st_size)


def parse_ords_text(text: str) -> OrdsFile:
    """Parse text already in memory (same normalisation as the file form)."""
    return _parse_text("\n".join(text.splitlines()))


def source_spans(path: Path) -> list[tuple[int, int]]:
    """Spans of every literal `p_source` of a call in the file, in file order."""
    return [v.span for c in parse_ords(path).calls
            if (v := c.args.get("source")) is not None and not v.dynamic and v.span is not None]


@lru_cache(maxsize=256)
def _newlines_cached(path: str, mtime_ns: int, size: int) -> tuple[int, ...]:
    text = "\n".join(read_sql_text(Path(path)).splitlines())
    return tuple(i for i, ch in enumerate(text) if ch == "\n")


def span_lines(path: Path, span: tuple[int, int]) -> tuple[int, int]:
    """(first, last) 1-based line of a span (an offset pair into the parser's text) in the file. The last
    line is the one holding the span's final character (the line of `start` for an empty span)."""
    st = Path(path).stat()
    nl = _newlines_cached(str(path), st.st_mtime_ns, st.st_size)
    a, b = span
    return bisect_right(nl, a - 1) + 1, bisect_right(nl, max(a, b - 1) - 1) + 1


def source_line_spans(path: Path) -> list[tuple[int, int]]:
    """The (first, last) line of every literal `p_source` of the file."""
    return [span_lines(path, s) for s in source_spans(path)]
