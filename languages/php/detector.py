"""PHP is present when the project has a PHP file of its own (also in a folder the scan leaves out), or a composer.json
at its root. There is one analyzer for all of it: `code`."""
from __future__ import annotations

from pathlib import Path

from checks.php.files import collect


def detect_language(target_path: Path) -> bool:
    if (target_path / "composer.json").is_file():
        return True
    found = collect(target_path)
    return bool(found.sources or found.skipped)


def detect_frameworks(target_path: Path) -> list[str]:
    return ["code"] if detect_language(target_path) else []
