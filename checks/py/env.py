"""Dev/test naming helpers shared by the Python checks."""
from __future__ import annotations

import ast
import re
from pathlib import PurePosixPath

_DEV_STEMS = {"dev", "development", "local", "test", "testing", "ci"}
_DEV_WORDS = {"dev", "development", "test", "testing", "local"}
_SEGMENT = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")


def _posix(rel: str) -> PurePosixPath:
    return PurePosixPath(rel.replace("\\", "/"))


def is_dev_module(rel: str) -> bool:
    stem = _posix(rel).stem.lower()
    for prefix in ("settings_", "config_"):
        if stem.startswith(prefix):
            stem = stem[len(prefix):]
            break
    return stem in _DEV_STEMS


def is_dev_class(name: str) -> bool:
    return any(seg.lower() in _DEV_WORDS for seg in _SEGMENT.findall(name))


def is_test_file(rel: str) -> bool:
    p = _posix(rel)
    n = p.name
    if n == "conftest.py" or (n.startswith("test_") and n.endswith(".py")) or n.endswith("_test.py"):
        return True
    return any(part in ("tests", "test") for part in p.parts[:-1])


def is_dev_settings(rel: str) -> bool:
    if is_dev_module(rel):
        return True
    stem = _posix(rel).stem.lower()
    return stem.endswith("_settings") and stem[:-len("_settings")] in _DEV_STEMS


def is_settings_module(mod) -> bool:
    p = _posix(mod.pf.rel)
    stem = p.stem
    return (stem == "settings" or stem.startswith("settings_") or stem.endswith("_settings")
            or "settings" in p.parts[:-1])


def abs_import(mod, node: ast.ImportFrom) -> str:
    base = node.module or ""
    if node.level:
        pkg = mod.name if mod.is_package else mod.name.rpartition(".")[0]
        parts = pkg.split(".") if pkg else []
        up = node.level - 1
        if up > len(parts):
            return ""
        parts = parts[:len(parts) - up]
        if base:
            parts.append(base)
        base = ".".join(parts)
    return base
