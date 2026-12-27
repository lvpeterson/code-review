"""Go file discovery shared by the detector and later analysis stages.

Skip decisions use the path RELATIVE to the scan root, so the location of the
target itself (e.g. a checkout under a directory named build/) never hides
files, and package directories such as internal/build are still scanned.
"""
from __future__ import annotations

from pathlib import Path
from typing import Iterator

from core.fsutil import walk

_SKIP_NAMES = {"vendor", "testdata", "node_modules"}


def _skip_part(name: str) -> bool:
    return name in _SKIP_NAMES or name.startswith(".")


def is_skipped(rel: Path) -> bool:
    """True if any directory part of the relative path is skipped."""
    return any(_skip_part(p) for p in rel.parts[:-1])


def _walk(root: Path, suffix: str | None, name: str | None) -> Iterator[Path]:
    for dirpath, dirnames, filenames in walk(root):
        dirnames[:] = sorted(d for d in dirnames if not _skip_part(d))
        for fn in sorted(filenames):
            if (name is not None and fn == name) or (suffix and fn.endswith(suffix)):
                yield Path(dirpath) / fn


def iter_go_files(root: Path) -> Iterator[Path]:
    """.go files under root; generated files are NOT excluded here."""
    yield from _walk(root, ".go", None)


def iter_go_mods(root: Path) -> Iterator[Path]:
    yield from _walk(root, None, "go.mod")
