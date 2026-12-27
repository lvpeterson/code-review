"""Module inventory for Go: go.mod, go.sum, go.work, go.work.sum, vendor/modules.txt.

Text only. Nothing here runs the Go toolchain or any scanned file, and nothing
is fetched. A file or line that cannot be read or parsed gives a note, never
silence. Discovery follows files.iter_go_mods, so a go.mod under testdata,
vendor, node_modules or a dot directory is not a module of the scan.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

from core.fsutil import names_other_root
from core.links import drive_is_network, exact, folders

from .files import _walk, iter_go_mods

_DRIVE = re.compile(r"^[A-Za-z]:")


@dataclass(frozen=True)
class Require:
    path: str
    version: str
    line: int
    indirect: bool


@dataclass(frozen=True)
class Replace:
    old: str
    old_version: str | None
    new: str
    new_version: str | None
    line: int
    file: str = ""   # posix path from the scan root of the go.mod or go.work that wrote it

    @property
    def is_local(self) -> bool:
        n = self.new
        return (n in (".", "..") or n.startswith(("./", "../", "/", ".\\", "..\\"))
                or bool(_DRIVE.match(n)))


@dataclass(frozen=True)
class GoModule:
    rel: str
    path: str
    go: tuple[str, int] | None
    toolchain: tuple[str, int] | None
    requires: tuple[Require, ...]
    replaces: tuple[Replace, ...]
    sums: dict[tuple[str, str], bool] | None
    vendored: dict[str, str] | None
    in_workspace: bool
    has_sum_file: bool = False   # a go.sum exists next to go.mod (readable or not); `sums` may also hold go.work.sum rows


class _BadLine(ValueError):
    pass


def _read(path: Path, rel: str, notes: list[str]) -> str | None:
    try:
        raw = path.read_bytes()
    except OSError as ex:
        notes.append(f"{rel}: cannot read ({type(ex).__name__}); not inventoried")
        return None
    return raw.decode("utf-8-sig", errors="replace")


def _tokens(line: str) -> tuple[list[str], str]:
    """Split one line into tokens and the trailing // comment (text after //)."""
    toks: list[str] = []
    i, n = 0, len(line)
    while i < n:
        c = line[i]
        if c.isspace():
            i += 1
        elif line.startswith("//", i):
            return toks, line[i + 2:]
        elif c == '"':
            j, buf = i + 1, []
            while j < n and line[j] != '"':
                if line[j] == "\\" and j + 1 < n:
                    j += 1
                buf.append(line[j])
                j += 1
            if j >= n:
                raise _BadLine("unterminated quote")
            toks.append("".join(buf))
            i = j + 1
        elif c == "`":
            j = line.find("`", i + 1)
            if j < 0:
                raise _BadLine("unterminated quote")
            toks.append(line[i + 1:j])
            i = j + 1
        else:
            j = i
            while j < n and not line[j].isspace() and not line.startswith("//", j):
                j += 1
            toks.append(line[i:j])
            i = j
    return toks, ""


def _directives(text: str, rel: str, notes: list[str]):
    """Yield (line_no, verb, tokens, comment); block lines carry the block verb."""
    block: str | None = None
    for no, raw in enumerate(text.split("\n"), 1):
        try:
            toks, comment = _tokens(raw)
        except _BadLine as ex:
            notes.append(f"{rel}:{no}: {ex}; line skipped")
            continue
        if not toks:
            continue
        if block is not None:
            if toks == [")"]:
                block = None
            else:
                yield no, block, toks, comment
            continue
        if len(toks[0]) > 1 and toks[0].endswith("(") and toks[0][:-1].isalpha():
            toks = [toks[0][:-1], "(", *toks[1:]]      # `require(` with no space is valid Go
        if len(toks) == 2 and toks[1] == "(":
            block = toks[0]
            continue
        yield no, toks[0], toks[1:], comment


def _is_ver(tok: str) -> bool:
    return len(tok) > 1 and tok[0] == "v" and tok[1].isdigit()


def _parse_replace(no: int, args: list[str], file: str) -> Replace:
    if "=>" not in args:
        raise _BadLine("replace without =>")
    k = args.index("=>")
    lhs, rhs = args[:k], args[k + 1:]
    if len(lhs) not in (1, 2) or len(rhs) not in (1, 2):
        raise _BadLine("replace not understood")
    return Replace(lhs[0], lhs[1] if len(lhs) == 2 else None,
                   rhs[0], rhs[1] if len(rhs) == 2 else None, no, file)


def _parse_mod(text: str, rel: str, notes: list[str]):
    path, go, tool = "", None, None
    reqs: list[Require] = []
    reps: list[Replace] = []
    for no, verb, args, comment in _directives(text, rel, notes):
        try:
            if verb == "module":
                if args and not path:
                    path = args[0]
            elif verb == "go":
                if args and go is None:
                    go = (args[0], no)
            elif verb == "toolchain":
                if args and tool is None and args[0] != "default":
                    tool = (args[0][2:] if args[0].startswith("go") else args[0], no)
            elif verb == "require":
                if len(args) != 2:
                    raise _BadLine("require not understood")
                indirect = re.search(r"(?:^|\s)indirect(?:\s|$|;)", comment) is not None
                reqs.append(Require(args[0], args[1], no, indirect))
            elif verb == "replace":
                reps.append(_parse_replace(no, args, rel))
        except _BadLine as ex:
            notes.append(f"{rel}:{no}: {ex}; line skipped")
    return path, go, tool, tuple(reqs), reps


def _parse_sum(text: str, rel: str, notes: list[str], into: dict[tuple[str, str], bool]) -> None:
    for no, raw in enumerate(text.split("\n"), 1):
        parts = raw.split()
        if not parts:
            continue
        if len(parts) != 3 or not _is_ver(parts[1].removesuffix("/go.mod")):
            notes.append(f"{rel}:{no}: line not understood; skipped")
            continue
        mod, ver = parts[0], parts[1]
        if ver.endswith("/go.mod"):
            into.setdefault((mod, ver[:-7]), False)
        else:
            into[(mod, ver)] = True


def _parse_vendor(text: str, rel: str, notes: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for no, raw in enumerate(text.split("\n"), 1):
        if not raw.startswith("# "):
            continue
        parts = raw[2:].split()
        if "=>" in parts:
            k = parts.index("=>")
            lhs, rhs = parts[:k], parts[k + 1:]
            if not lhs or not rhs:
                notes.append(f"{rel}:{no}: line not understood; skipped")
                continue
            # the replacement's version is the one built; a local path keeps the required one
            ver = rhs[1] if len(rhs) > 1 else (lhs[1] if len(lhs) > 1 else "")
            out[lhs[0]] = ver
        elif len(parts) == 2 and _is_ver(parts[1]):
            out[parts[0]] = parts[1]
        else:
            notes.append(f"{rel}:{no}: line not understood; skipped")
    return out


def _within(root: Path, p: Path) -> bool:
    try:
        p.relative_to(root)
        return True
    except ValueError:
        return False


def _inside(root: Path, p: Path) -> bool:
    """True when the file really lives under the scan root (a link may point elsewhere)."""
    try:
        return _within(root, p.resolve())
    except (OSError, RuntimeError, ValueError):
        return False


def _rel(root: Path, p: Path) -> str:
    return p.relative_to(root).as_posix()


def _read_inside(root: Path, path: Path, rel: str, notes: list[str]) -> str | None:
    if not _inside(root, path):
        notes.append(f"{rel}: is a link to a place outside the scan root; not read")
        return None
    return _read(path, rel, notes)


_LINE_NOTE = re.compile(r"^(.*):\d+: .*skipped$")
_MAX_LINE_NOTES = 5


def _capped(notes: list[str]) -> list[str]:
    """At most five skipped-line notes per file, then one with the count: a broken file must not flood the report."""
    out: list[str] = []
    seen: dict[str, int] = {}
    for n in notes:
        m = _LINE_NOTE.match(n)
        if m:
            seen[m.group(1)] = seen.get(m.group(1), 0) + 1
            if seen[m.group(1)] > _MAX_LINE_NOTES:
                continue
        out.append(n)
    return out + [f"{f}: {c - _MAX_LINE_NOTES} more lines not understood; skipped"
                  for f, c in seen.items() if c > _MAX_LINE_NOTES]


_ESCAPE = re.compile(r'"(?:[^"\\]|\\[\\"])*\\[^\\"]')
_HOST = re.compile(r"[\\/]{2}|[\\/]\?\?")


def network_paths(root: Path) -> list[str]:
    """`file:line` of each go.mod / go.work line that may name a network host. The Go toolchain opens the folders in
    `use` and `replace` itself, so it must not be started on such a project. Every line of every such file counts,
    whatever its verb, and so does a quoted text with character escapes, which could spell a slash. A file or folder
    that cannot be read counts too: Go may be able to."""
    out: list[str] = []
    top = os.path.realpath(root)
    unlisted: dict[str, str] = {}
    for folder, names in folders(Path(top), unlisted):
        for name in names:
            if name.lower() not in ("go.mod", "go.work"):   # Windows opens GO.WORK as go.work
                continue
            path = os.path.join(folder, name)
            rel = (path[len(top):] if path.startswith(top) else path).replace(os.sep, "/").lstrip("/")
            try:
                with open(exact(path), "rb") as fh:
                    text = fh.read().decode("utf-8-sig", errors="replace")
            except OSError:
                out.append(f"{rel} (cannot be read)")
                continue
            for no, raw in enumerate(text.split("\n"), 1):
                try:
                    toks, _comment = _tokens(raw)
                except _BadLine:
                    continue    # Go refuses the whole file
                if _ESCAPE.search(raw) or any(
                        _HOST.search(t) or any(map(drive_is_network, re.findall(r"([A-Za-z]):", t))) for t in toks):
                    out.append(f"{rel}:{no}")
    return sorted(out) + sorted(f"{p} (cannot be read)" for p in unlisted)


def read_modules(root: Path) -> tuple[list[GoModule], list[str]]:
    root = Path(root).resolve()
    notes: list[str] = []
    parsed: dict[str, dict] = {}
    for mod_file in iter_go_mods(root):
        rel = _rel(root, mod_file)
        text = _read_inside(root, mod_file, rel, notes)
        if text is None:
            continue
        path, go, tool, reqs, reps = _parse_mod(text, rel, notes)
        d = mod_file.parent
        base = rel[:-len("go.mod")]
        sums = None
        sp = d / "go.sum"
        has_sum = sp.is_file()      # true also when it cannot be read: a note says so, and it is not "absent"
        if has_sum:
            st = _read_inside(root, sp, base + "go.sum", notes)
            if st is not None:
                sums = {}
                _parse_sum(st, base + "go.sum", notes, sums)
        vendored = None
        vp = d / "vendor" / "modules.txt"
        if vp.is_file():
            vt = _read_inside(root, vp, base + "vendor/modules.txt", notes)
            if vt is not None:
                vendored = _parse_vendor(vt, base + "vendor/modules.txt", notes)
        key = _rel(root, d) if d != root else "."
        parsed[key] = dict(
            rel=rel, path=path, go=go, toolchain=tool, requires=reqs,
            replaces=list(reps), sums=sums, vendored=vendored, in_workspace=False, has_sum_file=has_sum)

    for work in _walk(root, None, "go.work"):
        wdir = work.parent
        wrel = _rel(root, work)
        text = _read_inside(root, work, wrel, notes)
        if text is None:
            continue
        uses: list[tuple[int, str]] = []
        wreps: list[Replace] = []
        for no, verb, args, _c in _directives(text, wrel, notes):
            try:
                if verb == "use":
                    if len(args) != 1:
                        raise _BadLine("use not understood")
                    uses.append((no, args[0]))
                elif verb == "replace":
                    wreps.append(_parse_replace(no, args, wrel))
            except _BadLine as ex:
                notes.append(f"{wrel}:{no}: {ex}; line skipped")
        wsum: dict[tuple[str, str], bool] | None = None
        wsp = wdir / "go.work.sum"
        if wsp.is_file():
            wsrel = _rel(root, wsp)
            wst = _read_inside(root, wsp, wsrel, notes)
            if wst is not None:
                wsum = {}
                _parse_sum(wst, wsrel, notes, wsum)
        for no, u in uses:
            if names_other_root(u):     # judged as text: on Windows resolve() alone would contact a host
                notes.append(f"{wrel}:{no}: use {u} is an absolute or network path; not followed")
                continue
            try:
                target = (wdir / u).resolve()
            except (OSError, RuntimeError, ValueError):
                notes.append(f"{wrel}:{no}: use {u} cannot be resolved; not followed")
                continue
            if not _within(root, target):
                notes.append(f"{wrel}:{no}: use {u} is outside the scan root; not followed")
                continue
            key = target.relative_to(root).as_posix() if target != root else "."
            m = parsed.get(key)
            if m is None:
                notes.append(f"{wrel}:{no}: use {u} has no go.mod in the scan; not inventoried")
                continue
            m["in_workspace"] = True
            if wsum is not None:
                merged = dict(m["sums"] or {})
                for k, v in wsum.items():
                    merged[k] = merged.get(k, False) or v
                m["sums"] = merged
            for w in wreps:
                m["replaces"] = [r for r in m["replaces"]
                                 if not (r.old == w.old and w.old_version in (None, r.old_version))]
            m["replaces"].extend(wreps)

    mods = [GoModule(rel=m["rel"], path=m["path"], go=m["go"], toolchain=m["toolchain"],
                     requires=m["requires"], replaces=tuple(m["replaces"]), sums=m["sums"],
                     vendored=m["vendored"], in_workspace=m["in_workspace"], has_sum_file=m["has_sum_file"])
            for m in parsed.values()]
    mods.sort(key=lambda m: m.rel)
    return mods, _capped(notes)
