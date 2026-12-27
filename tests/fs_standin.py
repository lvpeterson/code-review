"""A stand-in for the filesystem calls: any path outside the allowed folders is recorded and refused.

A test of network and device paths must never hand one to the operating system, so every call is judged on the
text of its path and a bad one is never passed on."""
from __future__ import annotations

import builtins
import io
import os
import pathlib
import re
import sys
from pathlib import Path

_REPO = Path(__file__).resolve().parent.parent
_NETWORK = re.compile(r"[\\/]{2}|[\\/]\?\?[\\/]")
_DRIVE_RELATIVE = re.compile(r"[A-Za-z]:(?![\\/])")
_EXACT_LOCAL = re.compile(r"\\\\\?\\(?=[A-Za-z]:\\)")       # \\?\ before a drive: core.links opens local paths so
_OS_CALLS = ("stat", "lstat", "scandir", "listdir", "open", "readlink", "access", "walk")
_PATH_CALLS = ("realpath", "isfile", "isdir", "exists", "lexists", "islink", "isjunction")
_METHODS = ("stat", "lstat", "open", "resolve", "is_file", "is_dir", "exists", "iterdir", "read_text",
            "read_bytes", "glob", "rglob", "samefile", "is_symlink", "readlink", "walk")


def _local(path) -> str:
    """The text to judge. The exact form of a path on a drive is that path, unless a ".." could fold it away."""
    text = os.fsdecode(os.fspath(path))
    exact = _EXACT_LOCAL.match(text)
    return text[exact.end():] if exact and ".." not in text else text


class Standin:
    def __init__(self, monkeypatch, tmp_path: Path):
        roots = [tmp_path, _REPO, Path(sys.prefix), Path(sys.base_prefix)]
        self.allowed = [os.path.normcase(os.path.abspath(r)) for r in roots]
        # realpath on POSIX, and core.links everywhere, call lstat on every folder above the scan root. Only that
        # call, and only on the folders that lead to the allowed ones, is let through; "/" or a drive itself is not.
        self.above = {os.path.normcase(p) for r in self.allowed for p in list(Path(r).parents)[:-1]}
        self.calls: list[tuple[str, str]] = []
        for module, names in ((os, _OS_CALLS), (os.path, _PATH_CALLS)):
            for name in names:
                if hasattr(module, name):
                    self._patch(monkeypatch, module, name, 0)
        for name in _METHODS:
            if hasattr(pathlib.Path, name):
                self._patch(monkeypatch, pathlib.Path, name, 0)
        self._patch(monkeypatch, builtins, "open", 0)
        monkeypatch.setattr(io, "open", builtins.open)

    def outside(self, path) -> bool:
        if path is None or isinstance(path, int):
            return False
        text = _local(path)
        if "\0" in text or _NETWORK.match(text) or _DRIVE_RELATIVE.match(text) or ":" in text[2:]:
            return True
        full = os.path.normcase(os.path.abspath(text))              # text only, no filesystem contact
        return not any(full == a or full.startswith(a.rstrip(os.sep) + os.sep) for a in self.allowed)

    def _patch(self, monkeypatch, owner, name: str, position: int) -> None:
        real = getattr(owner, name)

        def guarded(*args, **kwargs):
            path = args[position] if len(args) > position else kwargs.get("path", kwargs.get("file", "."))
            if self.outside(path) and not (name == "lstat" and os.path.normcase(_local(path)) in self.above):
                self.calls.append((name, os.fsdecode(os.fspath(path))))
                raise PermissionError(f"stand-in: {name} refused")
            return real(*args, **kwargs)

        monkeypatch.setattr(owner, name, guarded)
