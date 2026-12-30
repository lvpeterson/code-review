"""Which PHP files are most likely a bundled library, a test or an example, by the folder they are in. It only says
which files are followed first and which the report calls the app's own: every file is checked, and a guess that is
wrong makes no finding go away while there is time for all."""
from __future__ import annotations

import json
import re

from checks.php.files import read
from checks.php.project import Project

_LIB, _SURE = 1, 2       # a folder by its name, where an app may keep its own classes too; and one that says more
_NAMES = {**dict.fromkeys(("lib", "libs", "library", "libraries"), _LIB),
          **dict.fromkeys(("vendor", "third_party", "third-party", "thirdparty", "test", "tests", "example",
                           "examples"), _SURE)}
_NAMESPACE = re.compile(rb"^[ \t]*(?:<\?php\s+)?namespace\s+(\w+)", re.I | re.M)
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
    """The files below such a folder. The root of the project says nothing, and when nothing would be left, none are.
    A file in `lib` with the namespace of the app's other files is the app's own."""
    known: dict = {"": 0}

    def kind(folder: str) -> int:
        if folder not in known:
            above, _, name = folder.rpartition("/")
            known[folder] = max(kind(above), _NAMES.get(name.lower(), 0))
            if known[folder] != _SURE and _is_library(project.root / folder):
                known[folder] = _SURE
        return known[folder]

    def spaces(rel: str) -> set:
        file = project.files.get(rel)
        return {n.lower() for n in _NAMESPACE.findall(file.tree.text)} if file is not None else set()

    kinds = {rel: kind(rel.rpartition("/")[0]) for rel in {*project.files, *(rel for rel, _ in project.unread)}}
    own = {name for rel, found in kinds.items() if not found for name in spaces(rel)}
    out = {rel for rel, found in kinds.items() if found == _SURE or found and not spaces(rel) & own}
    return out if len(out) < len(kinds) else set()


def ordered(project: Project, last: set[str]) -> list[str]:
    """The app's own files first, and of those the ones nearest to the root."""
    return sorted(project.files, key=lambda rel: (rel in last, rel.count("/"), rel))
