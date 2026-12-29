"""Helpers shared by the Java engine tests."""
from __future__ import annotations

from pathlib import Path


def write_tree(root: Path, files: dict[str, str]) -> Path:
    """Write `files` (POSIX relative path -> text) under `root` and return it."""
    for rel, text in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    return root


def fresh_model(root: Path):
    from checks.javaengine import project

    project.clear_cache()
    return project.get_model(root)
