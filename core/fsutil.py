"""Small filesystem helpers shared by detectors and analyzers."""
from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Iterator

# Directories not worth walking into -- keeps detection/analysis fast on
# real-world repos with vendored deps, build output, VCS metadata, etc.
_SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "venv", ".venv",
    "__pycache__", "dist", "build", "target", ".mypy_cache", ".pytest_cache",
    "bin", "obj",
}


def iter_files(root: Path, extensions: tuple[str, ...]) -> Iterator[Path]:
    """Yield files under root matching any of extensions, skipping noise dirs."""
    for path in root.rglob("*"):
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
    for path in root.rglob("*"):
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
