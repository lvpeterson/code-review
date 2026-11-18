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


@dataclass
class ConfigValue:
    value: str
    file: str
    line: int
    profile: str | None


@dataclass
class Config:
    notes: list[str] = field(default_factory=list)
    _entries: list[tuple[str, ConfigValue, int]] = field(default_factory=list, repr=False)

    def get(self, key: str) -> ConfigValue | None:
        """Effective production value, or None (dev-only keys give None)."""
        norm = normalize_key(key)
        found = None
        for nk, cv, _layer in self._entries:  # already ordered, later wins
            if nk == norm and _applies_to_prod(cv.profile):
                found = cv
        return found

    def all_values(self, key: str) -> list[ConfigValue]:
        """Every value of the key, in every file and profile, in precedence order."""
        norm = normalize_key(key)
        return [cv for nk, cv, _ in self._entries if nk == norm]

    def keys(self, prefix: str = "") -> list[str]:
        """Normalized keys (any profile) equal to or nested under `prefix`."""
        p = normalize_key(prefix)
        out = {nk for nk, _, _ in self._entries
               if not p or nk == p or nk.startswith((p + ".", p + "["))}
        return sorted(out)


def normalize_key(key: str) -> str:
    """Spring relaxed binding: lowercase, drop `_` and `-` inside each segment."""
    return ".".join(re.sub(r"[_\-]", "", seg) for seg in key.strip().lower().split("."))


def _profile_names(profile: str | None) -> list[str]:
    if not profile:
        return []
    return [n.strip().lower() for n in profile.split(",") if n.strip()]


def _is_prod(profile: str | None) -> bool:
    return any(n in _PROD for n in _profile_names(profile))


def _applies_to_prod(profile: str | None) -> bool:
    return profile is None or _is_prod(profile)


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


def _parse_properties(text: str) -> list[tuple[str, str, int]]:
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
        entries.append((key, _unescape_prop(rest), start + 1))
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
    found.sort(key=lambda t: t[0])
    return found


def _rel(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def _doc_profile(entries: list[tuple[str, str, int]]) -> str | None:
    for key, value, _line in entries:
        if normalize_key(key) in _ACTIVATE_KEYS and value:
            return value
    return None


def load_config(module_dir: Path, root: Path) -> Config:
    config = Config()
    seq = 0
    staged: list[tuple[int, int, int, str, ConfigValue]] = []  # layer, file order, seq
    for order, (_key, path, file_profile) in enumerate(_candidate_files(module_dir)):
        rel = _rel(path, root)
        text = read_text_safe(path)
        docs: list[tuple[str | None, list[tuple[str, str, int]]]] = []
        if path.suffix.lower() == ".properties":
            docs.append((file_profile, _parse_properties(text)))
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
            for key, value, line in entries:
                q_profile, bare = _split_quarkus(key)
                profile = q_profile if q_profile is not None else doc_profile
                layer = 1 if _is_prod(profile) else 0
                staged.append((layer, order, seq, normalize_key(bare),
                               ConfigValue(value, rel, line, profile)))
                seq += 1
    staged.sort(key=lambda t: t[:3])
    config._entries = [(nk, cv, layer) for layer, _o, _s, nk, cv in staged]
    return config
