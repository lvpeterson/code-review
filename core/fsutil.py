"""Small filesystem helpers shared by detectors and analyzers."""
from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Callable, Container, Iterator

# Directories not worth walking into -- keeps detection/analysis fast on
# real-world repos with vendored deps, build output, VCS metadata, etc.
_SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "venv", ".venv",
    "__pycache__", "dist", "build", "target", ".mypy_cache", ".pytest_cache",
    "bin", "obj",
}


def _is_junction(entry: os.DirEntry) -> bool:
    """A folder link that is not a symlink: Windows only. os.walk and rglob take one for an ordinary folder."""
    try:
        return not entry.is_symlink() and is_link(entry.stat(follow_symlinks=False))
    except OSError:
        return False


def walk(root: Path | str, not_read: list[tuple[str, str | None]] | None = None,
         onerror: Callable[[OSError], None] | None = None,
         dropped: list[tuple[str, str]] | None = None) -> Iterator[tuple[str, list[str], list[str]]]:
    """Use this, not os.walk or rglob, on a scanned project: npm and pnpm link the packages of a workspace to each
    other with junctions, and those two follow every round trip.

    Like os.walk (change the folder list in place to leave folders out; symlinks to folders are never entered), but
    each real folder comes once. Junctions are entered last, and only where that shows a folder not seen so far. One
    not entered goes to not_read as (link, its real folder), with None when that cannot be told. A folder that
    cannot be listed goes to onerror, as with os.walk. A plain folder left out because its real folder came already
    (it was reached through a link before) goes to dropped, when given, as (folder, real folder)."""
    not_read = [] if not_read is None else not_read
    top = os.fspath(root)
    real_top = os.path.realpath(top)
    seen: set[str] = set()
    links: list[str] = []
    starts = [(top, real_top)]
    while starts:
        todo = [starts.pop()]
        while todo:
            folder, real = todo.pop()
            if real in seen:
                if dropped is not None:
                    dropped.append((folder, real))
                continue
            try:
                with os.scandir(folder) as it:
                    entries = list(it)
            except OSError as ex:
                if onerror is not None:
                    onerror(ex)
                continue
            seen.add(real)
            dirs: list[str] = []
            names: list[str] = []
            symlinks: set[str] = set()
            junctions: set[str] = set()
            for entry in entries:
                try:
                    is_dir = entry.is_dir()
                except OSError:
                    is_dir = False
                (dirs if is_dir else names).append(entry.name)
                if is_dir and entry.is_symlink():
                    symlinks.add(entry.name)
                elif is_dir and _is_junction(entry):
                    junctions.add(entry.name)
            yield folder, dirs, names
            links += [os.path.join(folder, d) for d in dirs if d in junctions]
            todo += [(os.path.join(folder, d), os.path.join(real, d)) for d in reversed(dirs)
                     if d not in junctions and d not in symlinks]
        while links and not starts:
            link = links.pop(0)
            try:
                real = os.path.realpath(link, strict=True)
            except OSError:
                not_read.append((link, None))     # it could lead back to where it is
                continue
            if real in seen:
                not_read.append((link, real))
            else:
                starts.append((link, real))


def walk_files(root: Path, skip: Container[str]) -> Iterator[Path]:
    """Every file under root, each once, except below a folder named in skip."""
    for folder, dirs, names in walk(root):
        dirs[:] = sorted(d for d in dirs if d not in skip)
        for name in sorted(names):
            yield Path(folder) / name


def iter_files(root: Path, extensions: tuple[str, ...]) -> Iterator[Path]:
    """Yield files under root matching any of extensions, skipping noise dirs."""
    for path in walk_files(root, _SKIP_DIRS):
        if not path.is_file():
            continue
        if any(part in _SKIP_DIRS for part in path.parts):
            continue
        if path.suffix in extensions:
            yield path


def iter_named_files(root: Path, names: tuple[str, ...]) -> Iterator[Path]:
    """Yield files under root whose exact filename matches one of `names`,
    skipping the same noise dirs as iter_files. Build files (pom.xml,
    build.gradle, ...) don't have a useful extension to filter on."""
    for path in walk_files(root, _SKIP_DIRS):
        if not path.is_file():
            continue
        if any(part in _SKIP_DIRS for part in path.parts):
            continue
        if path.name in names:
            yield path


def read_text_safe(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def any_file_exists(root: Path, *names: str) -> bool:
    return any((root / name).exists() for name in names)


# Windows reparse points that lead to another path: symlinks and junctions. (OneDrive files are reparse points
# too, but not links.) A WSL symlink is left out: Windows itself cannot follow one.
_NAME_SURROGATE = 0x20000000
_WSL_SYMLINK = 0xA000001D


def is_link(st: os.stat_result) -> bool:
    """True for a symlink or junction, given its own stat (os.lstat / follow_symlinks=False)."""
    tag = getattr(st, "st_reparse_tag", 0)
    return stat.S_ISLNK(st.st_mode) or bool(tag & _NAME_SURROGATE and tag != _WSL_SYMLINK)


def names_other_root(ref: str) -> bool:
    """True when a path written in a scanned file would replace the folder it is joined to: `\\\\host\\share`,
    `//host/share`, `\\\\?\\UNC\\..`, `/x`, `C:\\x` or `C:x`. Decided from the text alone, for both path styles on
    every platform. Check it BEFORE any resolve() / stat / is_file: on Windows those calls alone make the
    machine log in to the named host."""
    return ref[:1] in ("/", "\\") or ref[1:2] == ":"
