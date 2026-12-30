"""Which PHP files are most likely a bundled library, a test or an example, by the folder they are in. It only says
which files are followed first and which the report calls the app's own: every file is checked, and a guess that is
wrong makes no finding go away while there is time for all."""
from __future__ import annotations

import json
import re

from checks.php.files import read
from checks.php.project import Project

_NAMES = frozenset({"vendor", "lib", "libs", "library", "libraries", "third_party", "third-party", "thirdparty",
                    "test", "tests", "example", "examples"})
_LICENCE = re.compile(r"(?:licen[sc]e|copying)(?:[-_.](?:mit|bsd|apache|[al]?gpl|mpl|isc|lesser|v?\d[\d.]*))*"
                      r"(?:\.(?:txt|md|rst))?", re.I)


def _is_package(path) -> bool:
    """A composer.json with a name is that of a library, unless it says "project"."""
    try:
        data = json.loads(read(path)[0].removeprefix("\ufeff"))
    except (ValueError, RecursionError):
        return False
    return isinstance(data, dict) and bool(data.get("name")) and data.get("type") != "project"


def _is_library(folder) -> bool:
    try:
        names = [p.name for p in folder.iterdir() if p.is_file()]
    except OSError:
        return False
    return any(map(_LICENCE.fullmatch, names)) or "composer.json" in names and _is_package(folder / "composer.json")


def bundled(project: Project) -> set[str]:
    """The files below such a folder. The root of the project says nothing, and when nothing would be left, none are."""
    known: dict = {"": False}

    def inside(folder: str) -> bool:
        if folder not in known:
            above, _, name = folder.rpartition("/")
            known[folder] = inside(above) or name.lower() in _NAMES or _is_library(project.root / folder)
        return known[folder]

    rels = {*project.files, *(rel for rel, _ in project.unread)}
    out = {rel for rel in rels if inside(rel.rpartition("/")[0])}
    return out if len(out) < len(rels) else set()


def ordered(project: Project, last: set[str]) -> list[str]:
    """The app's own files first, and of those the ones nearest to the root."""
    return sorted(project.files, key=lambda rel: (rel in last, rel.count("/"), rel))
