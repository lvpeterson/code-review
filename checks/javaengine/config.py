"""Spring / Quarkus application configuration loader.

Reads `application.*`, `application-<profile>.*` and `bootstrap.*` (properties,
yml, yaml) from a module and answers "what is the effective production value of
key K" plus "which values exist anywhere, dev profiles included".

Nothing is executed or resolved: placeholders (`${...}`) stay as written. Values
are strings. YAML is an indentation-based subset; a document using anchors,
aliases, tags or multi-line flow collections is skipped and a note says so.

Precedence for `Config.get` (later wins):
  1. layer: base values (no profile, or a profile other than prod/production)
     first, then values of the `prod`/`production` profile (profile files,
     profile documents and Quarkus `%prod.` keys). Other profiles never apply.
  2. bootstrap files before application files.
  3. location, low to high: `src/main/resources/`, `src/main/resources/config/`,
     `<module>/`, `<module>/config/` (Spring's classpath < file, root < config/).
  4. within one location: `.yml` < `.yaml` < `.properties` (a `.properties`
     file wins over YAML for the same key, as in Spring).
  5. file name, then document and line order inside the file.

`src/main/resources/META-INF/microprofile-config.properties` is read too, below every
`application*` and `bootstrap*` file of the same layer. A quoted key segment
(`a."b.c".d`) is one segment and is kept as written.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from core.fsutil import read_text_safe

_PROD = {"prod", "production"}
_FILE_RE = re.compile(r"^(application|bootstrap)(?:-(.+))?\.(properties|yml|yaml)$", re.I)
_LOCATIONS = ("src/main/resources", "src/main/resources/config", "", "config")
_EXT_RANK = {"yml": 0, "yaml": 1, "properties": 2}
_ACTIVATE_KEYS = ("spring.config.activate.onprofile", "spring.profiles")
_MICROPROFILE = "src/main/resources/META-INF/microprofile-config.properties"
_KEY_SEGMENT = re.compile(r'"[^"]*"(?:\[\d+\])?|[^."]+|\.|"')


@dataclass
class ConfigValue:
    value: str
    file: str
    line: int
    profile: str | None
    raw_key: str = ""  # as written (after YAML flattening), with any `%profile.` prefix


@dataclass
class Config:
    notes: list[str] = field(default_factory=list)
    # (normalized key, value, applies in production, source document id), in precedence order
    _entries: list[tuple[str, ConfigValue, bool, int]] = field(default_factory=list, repr=False)

    def entries(self) -> list[ConfigValue]:
        """Every entry of every file and profile, in precedence order."""
        return [cv for _nk, cv, _ap, _src in self._entries]

    def get(self, key: str) -> ConfigValue | None:
        """Effective production value, or None (dev-only keys give None)."""
        norm = normalize_key(key)
        found = None
        for nk, cv, applies, _src in self._entries:  # already ordered, later wins
            if nk == norm and applies:
                found = cv
        return found

    def get_list(self, key: str, *, plain: bool = False) -> list[ConfigValue] | None:
        """Effective production items of a list setting, or None when absent.

        Works for YAML block/flow lists (`key[0]`, `key[1]`...) and for comma-separated
        scalars; an item that is a mapping gives its first scalar. As in Spring, the highest-precedence source replaces the whole list.
        `plain` leaves out every value that belongs to a profile."""
        norm = normalize_key(key)
        item = re.compile(re.escape(norm) + r"\[(\d+)\](?:[.\[].*)?")
        winner = None
        for nk, cv, applies, src in self._entries:
            if applies and not (plain and cv.profile is not None) and (nk == norm or item.fullmatch(nk)):
                winner = (nk, cv, src)
        if winner is None:
            return None
        nk, cv, src = winner
        if nk == norm:
            return [ConfigValue(part.strip(), cv.file, cv.line, cv.profile)
                    for part in cv.value.split(",") if part.strip()]
        indexed: dict[int, ConfigValue] = {}
        for k, v, ap, sid in self._entries:  # document order: the first scalar of each item
            match = item.fullmatch(k) if ap and sid == src else None
            if match:
                indexed.setdefault(int(match.group(1)), v)
        return [indexed[i] for i in sorted(indexed)]

    def all_values(self, key: str) -> list[ConfigValue]:
        """Every value of the key, in every file and profile, in precedence order."""
        norm = normalize_key(key)
        return [cv for nk, cv, _ap, _src in self._entries if nk == norm]

    def keys(self, prefix: str = "") -> list[str]:
        """Normalized keys (any profile) equal to or nested under `prefix`."""
        p = normalize_key(prefix)
        out = {nk for nk, _, _, _ in self._entries
               if not p or nk == p or nk.startswith((p + ".", p + "["))}
        return sorted(out)


def normalize_key(key: str) -> str:
    """Spring relaxed binding: lowercase, drop `_` and `-` inside each segment.
    A quoted segment is a map key: it stays as written, dots included."""
    key = key.strip()
    if '"' not in key:
        return ".".join(re.sub(r"[_\-]", "", seg) for seg in key.lower().split("."))
    return "".join(t if t.startswith('"') and len(t) > 1 else re.sub(r"[_\-]", "", t.lower())
                   for t in _KEY_SEGMENT.findall(key))


_PROFILE_TOKEN = re.compile(r"\s*([,|&!()]|[^\s,|&!()]+)")


def _profile_matches(expr: str | None) -> bool:
    """Evaluate a profile expression against the active set {prod, production}.

    `,` and `|` are any-of, `&` all-of, `!` negation, parentheses group; a name is
    true iff it is a production profile. None means "no profile" and applies. An
    expression that cannot be parsed is treated as applying (never hides a value)."""
    if expr is None:
        return True
    tokens = _PROFILE_TOKEN.findall(expr)
    pos = 0

    def peek() -> str | None:
        return tokens[pos] if pos < len(tokens) else None

    def take() -> str | None:
        nonlocal pos
        tok = peek()
        pos += 1
        return tok

    def or_expr() -> bool:
        val = and_expr()
        while peek() in (",", "|"):
            take()
            rhs = and_expr()
            val = val or rhs
        return val

    def and_expr() -> bool:
        val = unary()
        while peek() == "&":
            take()
            rhs = unary()
            val = val and rhs
        return val

    def unary() -> bool:
        tok = take()
        if tok == "!":
            return not unary()
        if tok == "(":
            val = or_expr()
            if take() != ")":
                raise ValueError("unbalanced")
            return val
        if tok is None or tok in ",|&)":
            raise ValueError("unexpected token")
        return tok.lower() in _PROD

    try:
        result = or_expr()
        if pos != len(tokens):
            raise ValueError("trailing tokens")
        return result
    except ValueError:
        return True


def _split_quarkus(key: str) -> tuple[str | None, str]:
    """`%prod.a.b` -> ("prod", "a.b"); keys without a `%` prefix pass through."""
    if key.startswith("%") and "." in key:
        prof, _, rest = key[1:].partition(".")
        return prof, rest
    return None, key


# -- properties ------------------------------------------------------------

def _unescape_prop(text: str) -> str:
    out: list[str] = []
    i = 0
    while i < len(text):
        c = text[i]
        if c == "\\" and i + 1 < len(text):
            n = text[i + 1]
            if n == "u" and re.fullmatch(r"[0-9a-fA-F]{4}", text[i + 2:i + 6]):
                out.append(chr(int(text[i + 2:i + 6], 16)))
                i += 6
                continue
            out.append({"n": "\n", "t": "\t", "r": "\r", "f": "\f"}.get(n, n))
            i += 2
            continue
        out.append(c)
        i += 1
    return "".join(out)


def _parse_properties(text: str, first_line: int = 1) -> list[tuple[str, str, int]]:
    """(key, value, 1-based line of the logical line's first physical line)."""
    entries: list[tuple[str, str, int]] = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        start = i
        line = lines[i].lstrip(" \t\f")
        i += 1
        if not line or line[0] in "#!":
            continue
        logical = line
        while _ends_with_odd_backslash(logical) and i < len(lines):
            logical = logical[:-1] + lines[i].lstrip(" \t\f")
            i += 1
        if _ends_with_odd_backslash(logical):
            logical = logical[:-1]
        j = 0
        while j < len(logical):
            if logical[j] == "\\":
                j += 2
                continue
            if logical[j] in "=: \t\f":
                break
            j += 1
        key = _unescape_prop(logical[:j])
        rest = logical[j:].lstrip(" \t\f")
        if rest[:1] in ("=", ":"):
            rest = rest[1:].lstrip(" \t\f")
        entries.append((key, _unescape_prop(rest), start + first_line))
    return entries


def _ends_with_odd_backslash(s: str) -> bool:
    n = len(s) - len(s.rstrip("\\"))
    return n % 2 == 1


# -- YAML subset -----------------------------------------------------------

class _Unsupported(Exception):
    def __init__(self, line: int, why: str) -> None:
        super().__init__(why)
        self.line = line
        self.why = why


@dataclass
class _Line:
    no: int
    indent: int
    content: str  # comment-stripped, stripped of surrounding whitespace
    raw: str


def _strip_comment(raw: str) -> str:
    quote = ""
    for i, c in enumerate(raw):
        if quote:
            if c == quote:
                quote = ""
        elif c in "\"'" and (i == 0 or raw[i - 1] in " \t[{,"):
            quote = c
        elif c == "#" and (i == 0 or raw[i - 1] in " \t"):
            return raw[:i]
    return raw


def _unquote(v: str) -> str:
    """Strip one level of quotes; `v` starts with the opening quote."""
    q = v[0]
    out: list[str] = []
    i = 1
    while i < len(v):
        c = v[i]
        if q == "'":
            if c == "'":
                if v[i + 1:i + 2] == "'":
                    out.append("'")
                    i += 2
                    continue
                break
            out.append(c)
        else:
            if c == "\\" and i + 1 < len(v):
                n = v[i + 1]
                out.append({"n": "\n", "t": "\t", '"': '"', "\\": "\\", "/": "/"}.get(n, "\\" + n))
                i += 2
                continue
            if c == '"':
                break
            out.append(c)
        i += 1
    return "".join(out)


def _split_key(content: str) -> tuple[str, str] | None:
    """Split `key: rest` into (key, rest); None when the line is not a mapping entry."""
    if content[:1] in ("'", '"'):
        q = content[0]
        i = 1
        while i < len(content):
            if content[i] == "\\" and q == '"':
                i += 2
                continue
            if content[i] == q:
                if q == "'" and content[i + 1:i + 2] == "'":
                    i += 2
                    continue
                break
            i += 1
        after = content[i + 1:].lstrip()
        if i < len(content) and after.startswith(":") and (len(after) == 1 or after[1] in " \t"):
            return _unquote(content[:i + 1]), after[1:].strip()
        return None
    m = re.search(r":(?:\s|$)", content)
    if not m:
        return None
    return content[:m.start()].strip(), content[m.end():].strip()


def _split_flow(body: str, line: int) -> list[str]:
    parts: list[str] = []
    cur: list[str] = []
    quote = ""
    for i, c in enumerate(body):
        if quote:
            cur.append(c)
            if c == quote:
                quote = ""
        elif c in "\"'" and (i == 0 or body[i - 1] in " \t,"):
            quote = c
            cur.append(c)
        elif c in "[]{}":
            raise _Unsupported(line, "nested flow collection")
        elif c == ",":
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(c)
    last = "".join(cur).strip()
    if last or parts:
        parts.append(last)
    return [p for p in parts if p != ""]


def _flow_balanced(v: str) -> bool:
    depth = 0
    quote = ""
    for i, c in enumerate(v):
        if quote:
            if c == quote:
                quote = ""
        elif c in "\"'" and (i == 0 or v[i - 1] in " \t[{,"):
            quote = c
        elif c in "[{":
            depth += 1
        elif c in "]}":
            depth -= 1
    return depth == 0 and not quote


def _scalar(v: str) -> str:
    return _unquote(v) if v[:1] in ("'", '"') else v


class _YamlDoc:
    """Flattens one YAML document into (key, value, line) entries."""

    def __init__(self, lines: list[_Line]) -> None:
        self.lines = lines
        self.out: list[tuple[str, str, int]] = []

    def run(self) -> list[tuple[str, str, int]]:
        self._block(0, -1, "")
        return self.out

    def _skip(self, i: int) -> int:
        while i < len(self.lines) and not self.lines[i].content:
            i += 1
        return i

    def _emit(self, prefix: str, key: str, value: str, line: int) -> None:
        full = f"{prefix}.{key}" if prefix and key else (key or prefix)
        self.out.append((full, value, line))

    def _block(self, i: int, parent: int, prefix: str) -> int:
        i = self._skip(i)
        if i >= len(self.lines) or self.lines[i].indent <= parent:
            return i
        ind = self.lines[i].indent
        first = self.lines[i].content
        if first == "-" or first.startswith("- "):
            return self._sequence(i, ind, prefix)
        return self._mapping(i, ind, prefix)

    def _mapping(self, i: int, ind: int, prefix: str) -> int:
        while True:
            i = self._skip(i)
            if i >= len(self.lines) or self.lines[i].indent < ind:
                return i
            ln = self.lines[i]
            if ln.indent > ind:
                raise _Unsupported(ln.no, "unexpected indentation or multi-line scalar")
            if ln.content[:1] in "&*!?" or ln.content.startswith("<<"):
                raise _Unsupported(ln.no, "anchor, alias, tag or merge key")
            split = _split_key(ln.content)
            if split is None:
                raise _Unsupported(ln.no, "line is not a key/value entry")
            key, rest = split
            if key == "<<":
                raise _Unsupported(ln.no, "merge key")
            if rest == "":
                j = self._skip(i + 1)
                nxt = self.lines[j] if j < len(self.lines) else None
                if nxt and nxt.indent > ind:
                    i = self._block(j, ind, f"{prefix}.{key}" if prefix else key)
                elif nxt and nxt.indent == ind and (nxt.content == "-" or nxt.content.startswith("- ")):
                    i = self._sequence(j, ind, f"{prefix}.{key}" if prefix else key)
                else:
                    self._emit(prefix, key, "", ln.no)
                    i += 1
                continue
            i = self._value(i, ind, prefix, key, rest)

    def _sequence(self, i: int, ind: int, prefix: str) -> int:
        idx = 0
        while True:
            i = self._skip(i)
            if i >= len(self.lines) or self.lines[i].indent != ind:
                if i < len(self.lines) and self.lines[i].indent > ind:
                    raise _Unsupported(self.lines[i].no, "unexpected indentation in list")
                return i
            ln = self.lines[i]
            if not (ln.content == "-" or ln.content.startswith("- ")):
                return i
            rest = ln.content[1:].lstrip()
            item = f"{prefix}[{idx}]"
            idx += 1
            if rest == "":
                j = self._skip(i + 1)
                if j < len(self.lines) and self.lines[j].indent > ind:
                    i = self._block(j, ind, item)
                else:
                    self.out.append((item, "", ln.no))
                    i += 1
                continue
            if rest[:1] in "&*!?":
                raise _Unsupported(ln.no, "anchor, alias, tag or complex key")
            offset = len(ln.content) - len(rest)
            if rest.startswith("- ") or _split_key(rest) is not None:
                # `- key: v` / `- - x`: re-read the item body as a nested block
                self.lines[i] = _Line(ln.no, ind + offset, rest, ln.raw)
                i = self._block(i, ind, item)
            else:
                i = self._value(i, ind, item, "", rest)

    def _value(self, i: int, ind: int, prefix: str, key: str, rest: str) -> int:
        ln = self.lines[i]
        if rest[0] in "&*!":
            raise _Unsupported(ln.no, "anchor, alias or tag")
        if rest[0] in "|>":
            return self._block_scalar(i, ind, prefix, key, rest)
        if rest[0] in "[{":
            if not _flow_balanced(rest):
                raise _Unsupported(ln.no, "multi-line flow collection")
            self._flow(prefix, key, rest, ln.no)
            return i + 1
        self._emit(prefix, key, _scalar(rest), ln.no)
        return i + 1

    def _flow(self, prefix: str, key: str, rest: str, line: int) -> None:
        close = "]" if rest[0] == "[" else "}"
        if not rest.endswith(close):
            raise _Unsupported(line, "unsupported flow collection")
        base = f"{prefix}.{key}" if prefix and key else (key or prefix)
        parts = _split_flow(rest[1:-1], line)
        if rest[0] == "[":
            for n, part in enumerate(parts):
                self.out.append((f"{base}[{n}]", _scalar(part), line))
        else:
            if not parts and not key and prefix.endswith("]"):
                self.out.append((prefix, "", line))  # `- {}` is still an item of the list
            for part in parts:
                kv = _split_key(part) if ":" in part else None
                if kv is None:
                    raise _Unsupported(line, "unsupported flow mapping")
                self.out.append((f"{base}.{kv[0]}", _scalar(kv[1]), line))

    def _block_scalar(self, i: int, ind: int, prefix: str, key: str, header: str) -> int:
        ln = self.lines[i]
        folded = header[0] == ">"
        j = i + 1
        body: list[str] = []
        base_indent: int | None = None
        while j < len(self.lines):
            cur = self.lines[j]
            if cur.raw.strip() == "":
                body.append("")
                j += 1
                continue
            cur_indent = len(cur.raw) - len(cur.raw.lstrip(" "))
            if cur_indent <= ind:
                break
            if base_indent is None:
                base_indent = cur_indent
            body.append(cur.raw[min(base_indent, cur_indent):].rstrip())
            j += 1
        while body and body[-1] == "":
            body.pop()
        text = (" " if folded else "\n").join(body)
        self._emit(prefix, key, text, ln.no)
        return j


def _yaml_documents(text: str) -> list[list[_Line]]:
    docs: list[list[_Line]] = [[]]
    for no, raw in enumerate(text.splitlines(), 1):
        stripped = raw.rstrip()
        if stripped == "---" or stripped.startswith("--- ") or stripped == "...":
            docs.append([])
            continue
        content = _strip_comment(raw).strip()
        indent = len(raw) - len(raw.lstrip(" "))
        docs[-1].append(_Line(no, indent, content, raw))
    return [d for d in docs if any(ln.content for ln in d)]


# -- loading ---------------------------------------------------------------

def _candidate_files(module_dir: Path) -> list[tuple[tuple, Path, str | None]]:
    """(sort key, path, profile-from-file-name) for every config file of the module."""
    found: list[tuple[tuple, Path, str | None]] = []
    for loc, sub in enumerate(_LOCATIONS):
        base = module_dir / sub if sub else module_dir
        try:
            names = sorted(os.listdir(base))
        except OSError:
            continue
        for name in names:
            m = _FILE_RE.match(name)
            path = base / name
            if not m or not path.is_file():
                continue
            kind, profile, ext = m.group(1).lower(), m.group(2), m.group(3).lower()
            key = (0 if kind == "bootstrap" else 1, loc, _EXT_RANK[ext], name.lower())
            found.append((key, path, profile))
    path = module_dir / _MICROPROFILE
    if path.is_file():
        found.append(((-1, 0, 0, path.name), path, None))
    found.sort(key=lambda t: t[0])
    return found


def _rel(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


_ACTIVATE_RE = re.compile(r"(?:%s)(?:\[\d+\])?" % "|".join(re.escape(k) for k in _ACTIVATE_KEYS))


def _doc_profile(entries: list[tuple[str, str, int]]) -> str | None:
    """Raw activation expression of a document; list forms are joined with `,`."""
    parts = [value for key, value, _line in entries
             if value and _ACTIVATE_RE.fullmatch(normalize_key(key))]
    return ",".join(parts) if parts else None


def _properties_sections(text: str) -> list[tuple[int, str]]:
    """Split on lines that are exactly `#---` or `!---`: (first line number, text)."""
    sections: list[tuple[int, list[str]]] = [(1, [])]
    for no, line in enumerate(text.splitlines(), 1):
        if line.strip() in ("#---", "!---"):
            sections.append((no + 1, []))
        else:
            sections[-1][1].append(line)
    return [(first, "\n".join(lines)) for first, lines in sections]


def load_config(module_dir: Path, root: Path) -> Config:
    config = Config()
    seq = 0
    staged: list[tuple[int, int, int, str, ConfigValue, bool, int]] = []
    doc_id = 0
    for order, (_key, path, file_profile) in enumerate(_candidate_files(module_dir)):
        rel = _rel(path, root)
        text = read_text_safe(path).lstrip("\ufeff")
        docs: list[tuple[str | None, list[tuple[str, str, int]]]] = []
        if path.suffix.lower() == ".properties":
            for first, section in _properties_sections(text):
                entries = _parse_properties(section, first)
                docs.append((_doc_profile(entries) or file_profile, entries))
        else:
            skipped: list[_Unsupported] = []
            for lines in _yaml_documents(text):
                try:
                    entries = _YamlDoc(lines).run()
                except _Unsupported as exc:
                    skipped.append(exc)
                    continue
                docs.append((_doc_profile(entries) or file_profile, entries))
            if skipped:
                first = skipped[0]
                more = f" (+{len(skipped) - 1} more documents)" if len(skipped) > 1 else ""
                config.notes.append(
                    f"{rel}:{first.line}: unsupported YAML ({first.why}); "
                    f"document skipped, its keys are not analyzed{more}")
        for doc_profile, entries in docs:
            doc_id += 1
            for key, value, line in entries:
                q_profile, bare = _split_quarkus(key)
                profile = q_profile if q_profile is not None else doc_profile
                applies = _profile_matches(profile)
                layer = 1 if profile is not None and applies else 0
                staged.append((layer, order, seq, normalize_key(bare),
                               ConfigValue(value, rel, line, profile, key), applies, doc_id))
                seq += 1
    staged.sort(key=lambda t: t[:3])
    config._entries = [(nk, cv, ap, sid) for _l, _o, _s, nk, cv, ap, sid in staged]
    return config
