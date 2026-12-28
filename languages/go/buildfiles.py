"""GO-SCA-005: module checksum protection switched off in build and CI files.

Text only: the files are read, never run and never followed. Every regex here is linear in the input (no nested
quantifiers over overlapping classes, no unbounded lookahead), because the scanned files are untrusted.

Only a scan that has a Go module (``files.iter_go_mods`` yields something) reports anything. A value the file does not
settle (``$VAR``, ``${{ ... }}``, a command substitution) is a low REVIEW finding, never silence.
"""
from __future__ import annotations

import bisect
import re
from pathlib import Path
from typing import Iterator

from core.fsutil import walk
from core.models import Finding
from languages.go.files import iter_go_mods
from languages.go.gomod import _inside

REVIEW = "REVIEW"
RULE = "GO-SCA-005"
MAX_BYTES = 1024 * 1024

_NEVER = {"vendor", "node_modules", "testdata", ".git", ".hg", ".svn"}
_CI_DIRS = {".github", ".circleci", ".gitlab", ".azure-pipelines", ".buildkite", ".drone"}
_PUBLIC_HOSTS = ("github.com", "gitlab.com", "bitbucket.org", "golang.org", "google.golang.org", "gopkg.in")
_PATTERN_NAMES = ("GONOSUMDB", "GONOSUMCHECK", "GOPRIVATE", "GOINSECURE")
_WATCHED = frozenset(("GOSUMDB", "GOFLAGS") + _PATTERN_NAMES)


# -- discovery ---------------------------------------------------------------------------------------------------------
def _is_build_name(name: str) -> bool:
    n = name.lower()
    return (n in ("dockerfile", "containerfile", "makefile", "gnumakefile", "jenkinsfile", "go.env", "taskfile.yml", "taskfile.yaml")
            or n.startswith(("dockerfile.", "containerfile.", ".env"))
            or n.endswith((".dockerfile", ".mk", ".sh")))


def iter_build_files(root: Path) -> Iterator[Path]:
    """Build and CI files under root, sorted. Directories that start with a dot are walked (``.github``), except
    ``.git``; ``vendor``, ``node_modules`` and ``testdata`` never are. Symlinks are not followed."""
    root = Path(root)
    for dirpath, dirnames, filenames in walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _NEVER)
        parts = Path(dirpath).relative_to(root).parts
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            if p.is_symlink():
                continue
            low = fn.lower()
            if _is_build_name(fn) or (low.endswith((".yml", ".yaml")) and (not parts or parts[0] in _CI_DIRS)):
                yield p


# -- parsing -----------------------------------------------------------------------------------------------------------
_INLINE = re.compile(r"""(?<![\w.\-$])([A-Za-z_]\w*)=("(?:[^"\\]|\\.)*"|'[^']*'|["']?[^\s;&|<>)"']*)""")
_MAKE = re.compile(r"^\s*(?:(?:export|override)\s+)?([A-Za-z_]\w*)\s*(:{1,2}=|\?=|\+=|=)\s*(.*)$")
_DOCKER_ENV = re.compile(r"^\s*ENV\s+([A-Za-z_]\w*)\s+(\S.*)$", re.I)
_YAML = re.compile(r"^\s*(?:-\s+)?([A-Za-z_]\w*)\s*:(?:\s+(.*))?$")
_TOKEN = re.compile(r"[^\s;&|]+|[;&|]+")
_NEWLINE = re.compile(r"\r\n|\n|\r")


def _unquote(v: str) -> str:
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        return v[1:-1]
    if v[:1] in ("'", '"'):
        return v[1:]
    return v


def _strip_comment(s: str) -> str:
    """Cut at the first `#` that starts a word outside quotes."""
    q = ""
    prev = " "
    for i, c in enumerate(s):
        if q:
            if c == q:
                q = ""
        elif c in "\"'":
            q = c
        elif c == "#" and prev.isspace():
            return s[:i]
        prev = c
    return s


def _logical_lines(text: str) -> list[tuple[str, list[tuple[int, int]]]]:
    """Join `\\` continuations. Each item is (joined text, [(offset in joined text, physical line number)])."""
    out: list[tuple[str, list[tuple[int, int]]]] = []
    buf: list[str] = []
    marks: list[tuple[int, int]] = []
    size = 0
    for no, raw in enumerate(_NEWLINE.split(text), 1):
        stripped = _strip_comment(raw)
        if not stripped.strip() and raw.lstrip().startswith("#"):
            continue                                            # a whole-line comment, even inside a continuation
        body = stripped.rstrip()
        cont = body.endswith("\\")
        if cont:
            body = body[:-1]
        if not buf:
            marks = []
            size = 0
        marks.append((size, no))
        buf.append(body)
        size += len(body) + 1
        if not cont:
            out.append((" ".join(buf), marks))
            buf = []
    if buf:
        out.append((" ".join(buf), marks))
    return out


def _line_at(marks: list[tuple[int, int]], offset: int) -> int:
    """Physical line of an offset in a joined line; marks are sorted by offset, so a binary search keeps a file of
    many continuation lines linear."""
    i = bisect.bisect_right(marks, (offset, float("inf"))) - 1
    return marks[max(i, 0)][1]


def _settings(text: str) -> list[tuple[str, str, int, int]]:
    """(name, value, line, order) for every assignment found, first one kept per (name, line)."""
    found: dict[tuple[str, int], tuple[str, int]] = {}
    order = 0
    for joined, marks in _logical_lines(text):
        cands: list[tuple[int, str, str]] = []
        m = _MAKE.match(joined)
        if m and (m.group(2) != "=" or joined[m.start(2) - 1].isspace() or joined[m.end(2):m.end(2) + 1].isspace()):
            cands.append((m.start(1), m.group(1), _unquote(m.group(3))))
        m = _DOCKER_ENV.match(joined)
        if m:
            cands.append((m.start(1), m.group(1), _unquote(m.group(2))))
        m = _YAML.match(joined)
        if m:
            cands.append((m.start(1), m.group(1), _unquote(m.group(2) or "")))
        for m in _INLINE.finditer(joined):
            cands.append((m.start(1), m.group(1), _unquote(m.group(2))))
        for pos, name, value in sorted(cands, key=lambda c: c[0]):
            key = (name, _line_at(marks, pos))
            if key not in found:
                found[key] = (value, order)
                order += 1
    return [(n, v, ln, o) for (n, ln), (v, o) in found.items()]


def env_settings(text: str) -> list[tuple[str, str, int]]:
    """Assignments `(name, value, line)` in file order: `NAME=value`, `export`, `ENV NAME value`, `ENV A=1 B=2`,
    `go env -w NAME=value`, Makefile `NAME := value`, and YAML `NAME: value` or `- NAME=value`. Quotes are removed,
    whole-line comments skipped, `\\` continuations joined (the line is the one the name is on)."""
    return [(n, v, ln) for n, v, ln, _ in sorted(_settings(text), key=lambda s: (s[2], s[3]))]


_NAMES = "|".join(sorted(_WATCHED))
_PLAIN = re.compile(r"^\s*(?:-\s+)?(?:(?:export|override)\s+)?(" + _NAMES + r")=(.*)$")
_PLAIN_ITEM = re.compile(r"^\s*-\s+(" + _NAMES + r")=(.*)$")
_FLOW = re.compile(r"[{,]\s*(" + _NAMES + r")\s*:\s*(\"[^\"]*\"|'[^']*'|[^,}]*)")


def _kind(name: str) -> str:
    n = name.lower()
    if n.startswith(".env") or n == "go.env":
        return "env"
    if n in ("makefile", "gnumakefile") or n.endswith(".mk"):
        return "make"
    return "yaml" if n.endswith((".yml", ".yaml")) else ""


def _extra_values(text: str, kind: str) -> list[tuple[str, str, int]]:
    """Values `_settings` cannot see. In a `.env`, a Makefile assignment or a YAML list item `- NAME=a b` the whole rest of the
    line is the value (the first-word reading is right for a shell line only); a YAML flow map `{NAME: value}` is read too."""
    out: list[tuple[str, str, int]] = []
    for joined, marks in _logical_lines(text):
        if kind in ("env", "make") and not joined.startswith("\t"):
            m = _PLAIN.match(joined)
        elif kind == "yaml":
            m = _PLAIN_ITEM.match(joined)
        else:
            m = None
        if m:
            out.append((m.group(1), _unquote(m.group(2)), _line_at(marks, m.start(1))))
        if kind == "yaml" and "{" in joined:
            for f in _FLOW.finditer(joined):
                out.append((f.group(1), _unquote(f.group(2)), _line_at(marks, f.start(1))))
    return out


def _go_get_insecure(text: str) -> list[int]:
    lines: list[int] = []
    for joined, marks in _logical_lines(text):
        prev2 = prev1 = ""
        armed = False
        for m in _TOKEN.finditer(joined):
            t = m.group(0).strip("\"'")
            if not t:
                continue                                        # `""` or `''` is a word, not a separator
            if t[0] in ";&|":
                prev2 = prev1 = ""
                armed = False
                continue
            if prev1 == "get" and prev2 == "go":
                armed = True
            if armed and re.fullmatch(r"--?insecure(?:=.*)?", t):
                lines.append(_line_at(marks, m.start()))
            prev2, prev1 = prev1, t
    return lines


# -- judging a value ---------------------------------------------------------------------------------------------------
def _unsettled(v: str) -> bool:
    return "$" in v or "{{" in v or "`" in v


def _glob(pat: str, s: str) -> bool:
    """`*` and `?` against s, iterative, O(len(pat) * len(s))."""
    p = i = 0
    star = mark = -1
    while i < len(s):
        if p < len(pat) and (pat[p] == "?" or pat[p] == s[i]) and pat[p] != "*":
            p += 1
            i += 1
        elif p < len(pat) and pat[p] == "*":
            star, mark = p, i
            p += 1
        elif star >= 0:
            p = star + 1
            mark += 1
            i = mark
        else:
            return False
    while p < len(pat) and pat[p] == "*":
        p += 1
    return p == len(pat)


def _covers_public(elem: str) -> bool:
    parts = elem.split("/")
    host, rest = parts[0], parts[1:]
    if not any(seg.strip("*") for seg in rest):
        return any(_glob(host, h) for h in _PUBLIC_HOSTS)
    # a host that only serves public modules: whatever follows is a public module too
    return host == "google.golang.org" or (host == "golang.org" and rest[0] == "x")


def _judge(name: str, value: str) -> str | None:
    """"definite", "review" or None."""
    v = value.strip()
    if name == "GOSUMDB":
        if _unsettled(v):
            return "review"
        return "definite" if v.casefold() == "off" else None
    if name == "GOFLAGS":
        toks = [t for t in v.split() if t.strip("\"'") not in ("$GOFLAGS", "${GOFLAGS}", "$(GOFLAGS)")]
        if any(re.fullmatch(r"--?insecure(?:=.*)?", t.strip("\"'")) for t in toks):
            return "definite"
        return "review" if any(_unsettled(t) for t in toks) else None
    result = None
    for elem in (e.strip() for e in v.split(",")):
        if not elem:
            continue
        if _unsettled(elem) or "[" in elem or len(elem) > 253:
            result = result or "review"
        elif _covers_public(elem):
            return "definite"
        elif name == "GOINSECURE":
            result = result or "review"                         # plain HTTP is allowed for it
    return result


# -- the rule ----------------------------------------------------------------------------------------------------------
def _finding(rel: str, line: int, how: str, evidence: str) -> Finding:
    ev = "`" + evidence.strip()[:100] + "`"
    if how == "definite":
        return Finding(
            check_id=RULE, severity="medium", title="Go module checksum protection is switched off",
            description=(f"{ev} in a build file switches off or narrows the Go checksum database check (or allows an insecure fetch) for public "
                         "modules, so a tampered or substituted module is accepted without a failure. Keep `GOSUMDB` at its default and limit "
                         "`GOPRIVATE`, `GONOSUMDB` and `GOINSECURE` to your own host or organisation path, for example "
                         "`github.com/your-org/*`."),
            file=rel, line=line, route=None, confidence=None)
    return Finding(
        check_id=RULE, severity="low", title="Go module checksum setting the scanner cannot settle",
        description=(f"{ev} sets a Go module checksum or private-module option to a value the scanner cannot read from the file (a variable, "
                     "an expression, or `GOINSECURE`, which allows plain HTTP). If it covers public modules the checksum database check is "
                     "skipped for them, or the fetch can be tampered with in transit. It is REVIEW because the value is not known here. "
                     "Limit the pattern to your own host or organisation path."),
        file=rel, line=line, route=None, confidence=REVIEW)


def check(root: Path) -> tuple[list[Finding], list[str]]:
    """GO-SCA-005 findings and notes for files that could not be read. Nothing without a Go module in the scan."""
    root = Path(root)
    if next(iter_go_mods(root), None) is None:
        return [], []
    findings: list[Finding] = []
    notes: list[str] = []
    real_root = root.resolve()
    for p in iter_build_files(root):
        rel = p.relative_to(root).as_posix()
        try:
            if not _inside(real_root, p):                       # a junction or a link inside the tree may lead out of it
                notes.append(f"{rel}: is a link to a place outside the scan root; not read for GO-SCA-005")
                continue
            if p.stat().st_size > MAX_BYTES:
                notes.append(f"{rel}: not read for GO-SCA-005, larger than 1 MB")
                continue
            data = p.read_bytes()
        except OSError as e:
            notes.append(f"{rel}: not read for GO-SCA-005 ({type(e).__name__})")
            continue
        text = data.decode("utf-8-sig", errors="replace")
        hits: list[tuple[int, int, Finding]] = []
        seen: dict[tuple[str, int], tuple[int, list[str]]] = {}
        for name, value, line, order in _settings(text):
            if name in _WATCHED:
                seen.setdefault((name, line), (order, []))[1].append(value)
        for name, value, line in _extra_values(text, _kind(p.name)):
            seen.setdefault((name, line), (10**8, []))[1].append(value)
        for (name, line), (order, values) in seen.items():
            best = None
            for value in values:                                # the strongest reading of the line wins
                how = _judge(name, value)
                if how == "definite" or (how and best is None):
                    best = (how, value)
                    if how == "definite":
                        break
            if best:
                hits.append((line, order, _finding(rel, line, best[0], f"{name}={best[1]}")))
        for line in dict.fromkeys(_go_get_insecure(text)):
            hits.append((line, 10**9, _finding(rel, line, "definite", "go get -insecure")))
        findings.extend(f for _, _, f in sorted(hits, key=lambda h: (h[0], h[1])))
    return findings, notes
