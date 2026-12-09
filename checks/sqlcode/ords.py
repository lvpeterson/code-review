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
from bisect import bisect_left, bisect_right
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from checks.sqlcode.files import read_sql_text

# Parameter order of each procedure, for positional arguments; checked against the ORDS 24.4 PL/SQL package
# reference. `define_privilege` has three overloads: the order below is the longest one, and
# `positional_order` picks the right one by the number of positional arguments.
POSITIONAL: dict[str, tuple[str, ...]] = {
    "define_module": ("module_name", "base_path", "items_per_page", "status", "comments"),
    "define_template": ("module_name", "pattern", "priority", "etag_type", "etag_query", "comments"),
    "define_handler": ("module_name", "pattern", "method", "source_type", "source", "items_per_page",
                       "mimes_allowed", "comments"),
    "define_service": ("module_name", "base_path", "pattern", "method", "source_type", "source",
                       "items_per_page", "status", "etag_type", "etag_query", "mimes_allowed",
                       "module_comments", "template_comments", "handler_comments"),
    "define_privilege": ("privilege_name", "roles", "patterns", "modules", "label", "description", "comments"),
    "create_role": ("role_name",),
    "enable_schema": ("enabled", "schema", "url_mapping_type", "url_mapping_pattern", "auto_rest_auth"),
    "enable_object": ("enabled", "schema", "object", "object_type", "object_alias", "auto_rest_auth"),
}

# DEFINE_PRIVILEGE overloads (ORDS 24.4): (name, roles, patterns, modules, label, description, comments),
# (name, roles, patterns, label, description, comments), (name, roles, label, description, comments).
AMBIGUOUS = "ambiguous"


def positional_order(proc: str, n_positional: int, has_named: bool = False) -> tuple[str, ...]:
    """The parameter order for `n_positional` positional arguments. Only `define_privilege` depends on the
    count. Trailing parameters have defaults, so the count alone settles the overload only for 7 positional
    arguments (and no named one). With 6, the 4th could be `modules` (overload 1) or `label` (overload 2);
    with 3 to 5, or with a named argument after 3 or more, the 3rd could be `patterns` or `label`. That
    position is `ambiguous` (the caller treats the call as not understood, so it never covers a route)."""
    if proc != "define_privilege":
        return POSITIONAL[proc]
    if n_positional >= 7 and not has_named:
        return POSITIONAL[proc]
    if n_positional == 6 and not has_named:
        return POSITIONAL[proc][:3] + (AMBIGUOUS,)
    if n_positional >= 3:
        return POSITIONAL[proc][:2] + (AMBIGUOUS,)
    return POSITIONAL[proc]


# ORDS_SERVICES.* is the older package. Only names that are the same procedure as in ORDS.* are read
# (user-approved cut); the set is the same eight names.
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
        pieces = _split_args(masked, open_p + 1, body_end, text)
        n_named = sum(1 for a, b in pieces if _NAMED.match(masked, a, b))
        order = positional_order(proc, len(pieces) - n_named, n_named > 0)
        args: dict[str, OrdsValue] = {}
        index = 0
        for a, b in pieces:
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
        if AMBIGUOUS in args:                      # keep that it was given, never what it was read as
            args[AMBIGUOUS] = OrdsValue(None, True, None)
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


# -- Rules --------------------------------------------------------------------------------------------
# Each rule returns (rule_id, confidence, line, message). The handler rules (AUTH, AUTHZ, RES) belong to a
# route; the file-level rules (CFG, EXPOSE) belong to an ORDS.ENABLE_* call and have no route.
#
# Linearity: the only regexes below are `_BIND` (one `:` and an identifier, a fixed tail), `_WHERE` /
# `_OWA` (a fixed word between two one-character lookarounds), `_SYS_CTX` (fixed words and short
# literals) and `_ZERO` (a sign, digits, an optional fraction). None nests an unbounded repeat inside
# another; each is run once over the (masked) text of one handler source.
SEVERITY = {
    "ORDS-AUTH-001": "high",
    "ORDS-AUTHZ-001": "medium",
    "ORDS-CFG-001": "high",
    "ORDS-EXPOSE-001": "medium",
    "ORDS-RES-001": "medium",
}
TITLES = {
    "ORDS-AUTH-001": "ORDS handler with no privilege protecting it",
    "ORDS-AUTHZ-001": "ORDS path parameter used in a WHERE clause with no caller identity check",
    "ORDS-CFG-001": "ORDS AutoREST enabled with authorization turned off",
    "ORDS-EXPOSE-001": "ORDS AutoREST exposes a table or view",
    "ORDS-RES-001": "ORDS collection handler with pagination turned off",
}

_PATH_BIND = re.compile(r"(?<![\w$#]):([A-Za-z_][\w$#]*)|\{([A-Za-z_][\w$#]*)\}")
_BIND = re.compile(r"(?<![\w$#:]):([A-Za-z_][\w$#]*)")
_WHERE = re.compile(r"(?<![\w$#.])WHERE(?![\w$#])", re.IGNORECASE)
_OWA = re.compile(r"(?<![\w$#.])OWA_UTIL(?![\w$#])", re.IGNORECASE)
_SYS_CTX = re.compile(r"(?<![\w$#])SYS_CONTEXT\s*\(\s*'APEX\$SESSION'\s*,\s*'APP_USER'\s*\)", re.IGNORECASE)
_ZERO = re.compile(r"[+-]?0+(?:\.0*)?")
_COLLECTION_CONSTS = frozenset({"ords.source_type_collection_feed", "ords.source_type_collection_query",
                                "ords.source_type_query"})
_COLLECTION_LITERALS = frozenset({"json/collection", "json/query"})
CONFIRM, REVIEW = "CONFIRM", "REVIEW"


def _calls_in_order(ofile: OrdsFile) -> list[OrdsCall]:
    """The calls that make one route each, in the order `ords_analyzer.routes` lists them."""
    return sorted(ofile.handlers() + ofile.services(), key=lambda c: c.line)


def _named(call: OrdsCall, key: str) -> bool:
    """True when the call spells the argument as `p_<key> =>` (code, not a comment or string)."""
    masked, _ = _lex(call.text)
    return re.search(r"(?<![\w$#])p_" + re.escape(key) + r"\s*=>", masked, re.IGNORECASE) is not None


def _tri(v: OrdsValue | None) -> str:
    """true | false | omitted | dynamic | str_true | str_false | other for a boolean argument."""
    if v is None:
        return "omitted"
    if v.dynamic or v.text is None:
        return "dynamic"
    t = v.text.strip().upper()
    if v.span is None:
        return {"TRUE": "true", "FALSE": "false"}.get(t, "other")
    return {"TRUE": "str_true", "FALSE": "str_false"}.get(t, "other")


def _code(text: str, keep_strings: bool = False) -> str:
    """The text with comments and quoted identifiers blanked; string contents blanked too unless asked."""
    masked, lits = _lex(text)
    if not keep_strings:
        return masked
    chars = list(masked)
    for lit in lits.values():
        chars[lit.start:lit.end] = text[lit.start:lit.end]
    return "".join(chars)


def _auth_confidence(facts, route) -> str:
    """CONFIRM only when the project defines privileges, every one of them was read, and the route is fully
    known. A privilege mapping (ORDS.CREATE_PRIVILEGE_MAPPING) adds a pattern to a privilege by name; when
    no ORDS.DEFINE_PRIVILEGE of that name is in the scanned files, the privilege (and so its module list)
    is defined elsewhere: the route may be protected by it, so the hit is REVIEW."""
    if route.meta.get("dynamic") or not facts.privileges or facts.any_unknown:
        return REVIEW
    if route.meta.get("slash_only_privileges"):
        return REVIEW                    # a pattern differs from the route only by a trailing `/`
    if any(p.unknown for p in facts.privileges):
        return REVIEW
    defined = {p.name for p in facts.privileges if not getattr(p, "mapping", False)}
    if any(getattr(p, "mapping", False) and p.name not in defined for p in facts.privileges):
        return REVIEW
    return CONFIRM


def _auth_hits(facts, routes) -> list[tuple]:
    out = []
    for r in routes:
        if r.auth_decorators:
            continue
        conf = _auth_confidence(facts, r)
        method = r.methods[0] if r.methods else "?"
        slash = r.meta.get("slash_only_privileges") or []
        why = ("no privilege defined in the scanned files covers it" if conf == CONFIRM else
               "no privilege covers it, but a privilege (or this route) could not be fully read, or none is "
               "defined in the scanned files, so one defined elsewhere may protect it")
        if slash:
            why = ("a pattern of privilege " + ", ".join(f"'{n}'" for n in slash) + " differs from the "
                   "route only by a trailing `/`, which ORDS may or may not treat as the same path")
        out.append(("ORDS-AUTH-001", conf, r.line,
                    f"ORDS handler {method} {r.path} has no protecting privilege: {why}. Define a "
                    "privilege (ORDS.DEFINE_PRIVILEGE with p_patterns or p_modules) that covers it.", r))
    return out


def _authz_hits(calls: list[OrdsCall], by_call: dict) -> list[tuple]:
    out = []
    for call in calls:
        src, pat = call.args.get("source"), call.args.get("pattern")
        if src is None or src.dynamic or src.text is None or pat is None or pat.dynamic or not pat.text:
            continue                                 # not readable: the route is already a dynamic note
        names = {(a or b).lower() for a, b in _PATH_BIND.findall(pat.text)}
        if not names:
            continue
        code = _code(src.text)
        if re.search(r"(?<![\w$#:]):current_user(?![\w$#])", code, re.IGNORECASE) or _OWA.search(code) \
                or _SYS_CTX.search(_code(src.text, keep_strings=True)):
            continue
        wheres = [m.start() for m in _WHERE.finditer(code)]
        if not wheres:
            continue
        semis = [i for i, ch in enumerate(code) if ch == ";"]
        used = None
        for m in _BIND.finditer(code):
            if m.group(1).lower() not in names:
                continue
            k = bisect_right(wheres, m.start()) - 1
            if k < 0:
                continue
            w = wheres[k]
            j = bisect_left(semis, w)
            if j < len(semis) and semis[j] < m.start():
                continue                             # a statement ended between the WHERE and the bind
            used = m.group(1)
            break
        if used is None:
            continue
        out.append(("ORDS-AUTHZ-001", REVIEW, call.line,
                    f"ORDS handler source filters on the path parameter :{used} in a WHERE clause and has no "
                    "predicate on the caller (:current_user, SYS_CONTEXT('APEX$SESSION','APP_USER') or "
                    "OWA_UTIL) in the same source: any caller who can reach the route may read another "
                    "user's row (BOLA). Limit of this check: an identity check inside a package the source "
                    "calls is not seen, so this is a guess to review, not a finding to trust.",
                    by_call.get(id(call))))
    return out


def _cfg_expose_hits(ofile: OrdsFile) -> list[tuple]:
    out = []
    for call in ofile.enables():
        enabled = _tri(call.args.get("enabled"))
        if enabled == "false":
            continue                                 # this call switches REST off
        unsure = enabled not in ("omitted", "true")
        what = "ORDS.ENABLE_OBJECT" if call.proc == "enable_object" else "ORDS.ENABLE_SCHEMA"
        auth = _tri(call.args.get("auto_rest_auth"))
        if auth in ("false", "str_false"):
            conf = CONFIRM if auth == "false" and not unsure else REVIEW
            out.append(("ORDS-CFG-001", conf, call.line,
                        f"{what} with p_auto_rest_auth => FALSE: AutoREST requests need no authentication. "
                        "Leave it TRUE (or omit it) and protect the objects with a privilege.", None))
        if call.proc == "enable_object":
            ot = call.args.get("object_type")
            kind = None if ot is None else ("?" if ot.dynamic or ot.text is None else ot.text.strip().upper())
            if kind is None or kind in ("TABLE", "VIEW", "?", "NULL"):
                shown = "the default TABLE" if kind is None else ("an object type that could not be read"
                                                                  if kind in ("?", "NULL") else kind)
                out.append(("ORDS-EXPOSE-001", REVIEW, call.line,
                            f"ORDS.ENABLE_OBJECT exposes a table or view ({shown}): AutoREST serves every "
                            "column and the full set of CRUD methods. Expose a defined handler or a view "
                            "with only the needed columns, and protect it with a privilege.", None))
    return out


def _res_hits(calls: list[OrdsCall], by_call: dict) -> list[tuple]:
    out = []
    for call in calls:
        st, ipp = call.args.get("source_type"), call.args.get("items_per_page")
        if st is None or st.dynamic or st.text is None or ipp is None or ipp.dynamic or ipp.text is None:
            continue
        t = st.text.strip().lower()
        if not (t in _COLLECTION_LITERALS if st.span is not None else t in _COLLECTION_CONSTS):
            continue
        if not _ZERO.fullmatch(ipp.text.strip()):
            continue
        # A positional define_service is kept as REVIEW (its order was once unverified; now checked, the
        # downgrade is only conservative): only a named source_type and items_per_page are CONFIRM.
        uncertain = call.proc == "define_service" and not (_named(call, "source_type") and _named(call, "items_per_page"))
        conf = REVIEW if uncertain or ipp.span is not None else CONFIRM
        out.append(("ORDS-RES-001", conf, call.line,
                    "ORDS collection handler with p_items_per_page => 0: one request returns every row (no "
                    "pagination). Set a limit (for example 25) so a caller cannot pull the whole table.",
                    by_call.get(id(call))))
    return out


def check_rules_routed(ofile: OrdsFile, facts, routes) -> list[tuple]:
    """(rule_id, confidence, line, message, route or None) for every ORDS rule hit of one file. `routes` are
    the file's routes in `ords_analyzer.routes` order (one per define_handler / define_service call);
    `facts` is the project's `OrdsFacts`. Handler rules carry their route, the ENABLE_* rules do not."""
    calls = _calls_in_order(ofile)
    by_call = {id(c): r for c, r in zip(calls, routes)} if len(calls) == len(routes) else {}
    hits = _auth_hits(facts, routes) + _authz_hits(calls, by_call) + _cfg_expose_hits(ofile) \
        + _res_hits(calls, by_call)
    return sorted(hits, key=lambda h: (h[2], h[0]))


def check_rules(ofile: OrdsFile, facts, routes) -> list[tuple[str, str, int, str]]:
    """(rule_id, confidence, line, message) for every ORDS rule hit of one file (see check_rules_routed)."""
    return [h[:4] for h in check_rules_routed(ofile, facts, routes)]
