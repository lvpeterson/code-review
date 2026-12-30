"""Which PHP files are most likely a bundled library, a test or an example, by the folder they are in. It only says
which files are followed first and which the report calls the app's own: every file is checked, and a guess that is
wrong makes no finding go away while there is time for all."""
from __future__ import annotations

import json
import re

from checks.php.files import read
from checks.php.parse import Tree, walk
from checks.php.project import Project

_LIB, _SURE = 1, 2       # a folder by its name: an app may keep its own classes there too; it leaves no doubt
_NAMES = {**dict.fromkeys(("lib", "libs", "library", "libraries"), _LIB),
          **dict.fromkeys(("vendor", "third_party", "third-party", "thirdparty", "test", "tests", "example",
                           "examples"), _SURE)}
# files that an app has and a library has not, in small letters; a folder with one is an app, whatever its licence or composer.json says
_ENTRIES = ("index.php", "public/index.php", "web/index.php", "www/index.php", "htdocs/index.php", "webroot/index.php",
            "artisan", "bin/console", "spark", "yii", "routes/web.php", "routes/api.php", "config/routes.php",
            "config/routes.yaml", "app/config/routes.php")
_REQUEST = re.compile(rb"\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|\bINPUT_(?:GET|POST|COOKIE)\b|php://input", re.I)
_NAMED = frozenset({"function_definition", "method_declaration", "class_declaration", "trait_declaration",
                    "enum_declaration", "interface_declaration", "anonymous_class"})
_NAMESPACE = re.compile(rb"^[ \t]*(?:<\?php\s+)?(?:declare[^;\n]{0,40};[ \t]*)?namespace\s+(\w+)", re.I | re.M)
_LICENCE = re.compile(r"(?:licen[sc]e|copying)(?:[-_.](?:mit|bsd|apache|[al]?gpl|mpl|isc|lesser|v?\d+))*"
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


def _reads_request(tree: Tree) -> tuple[bool, bool]:
    """(the code reads what the client sent, it does so outside every named function: it is a page)."""
    reads, named = False, 0         # where the last named function ends
    if not _REQUEST.search(tree.text):
        return False, False
    for node in walk(tree.root):
        if node.type in _NAMED:
            named = max(named, node.end_byte)
        elif node.type != "comment" and (node.type == "variable_name" or not node.child_count) \
                and _REQUEST.search(tree.text, node.start_byte, node.end_byte):
            reads = True
            if node.start_byte >= named:
                return True, True
    return reads, False


def _has(folder, parts: list[str]) -> bool:
    """Whether the folder holds such a file. The case does not matter, so the answer is the same on every system."""
    try:
        found = [p for p in folder.iterdir() if p.name.lower() == parts[0]]
        return any(_has(p, parts[1:]) if parts[1:] else p.is_file() for p in found)
    except OSError:
        return False


def bundled(project: Project) -> set[str]:
    """The files below such a folder. The root of the project says nothing, and when nothing would be left, none are.
    In doubt a file is the app's own: one in `lib` with the namespace of the app's other files, one below a folder with
    an entry file or a page of an app, and one that reads the request, wherever it is. Only the folders that are named
    `third_party`, `test`, `example` and the like leave no doubt."""
    known: dict = {"": (0, False)}
    reads, apps = set(), set()
    for rel, file in project.files.items():
        any_, page = _reads_request(file.tree)
        folders = rel.split("/")[:-1]
        if any_:
            reads.add(rel)
        if page:
            for i in range(len(folders), 0, -1):
                if _NAMES.get(folders[i - 1].lower()) == _SURE:
                    break
                apps.add("/".join(folders[:i]))

    def is_app(folder: str) -> bool:
        return folder in apps or any(_has(project.root / folder, entry.split("/")) for entry in _ENTRIES)

    def kind(folder: str) -> tuple[int, bool]:
        """(what its name says, whether a licence or a package there or above says that it is a library)."""
        if folder not in known:
            above, _, name = folder.rpartition("/")
            named, marked = kind(above)
            marked = (marked or _is_library(project.root / folder)) and not is_app(folder)
            known[folder] = max(named, _NAMES.get(name.lower(), 0)), marked
        return known[folder]

    def spaces(rel: str) -> set:
        file = project.files.get(rel)
        return {n.lower() for n in _NAMESPACE.findall(file.tree.text)} if file is not None else set()

    kinds = {rel: kind(rel.rpartition("/")[0]) for rel in {*project.files, *(rel for rel, _ in project.unread)}}
    own = {name for rel, found in kinds.items() if found == (0, False) for name in spaces(rel)}
    out = {rel for rel, (named, marked) in kinds.items()
           if named == _SURE or rel not in reads and (marked or named and not spaces(rel) & own)}
    return out if len(out) < len(kinds) else set()


def guessed(files) -> list[str]:
    """Of the files that count as bundled, those in no folder whose name leaves no doubt: they may be the app's own."""
    return [rel for rel in files if all(_NAMES.get(name.lower()) != _SURE for name in rel.split("/")[:-1])]


def ordered(project: Project, last: set[str]) -> list[str]:
    """The app's own files first, and of those the ones nearest to the root."""
    return sorted(project.files, key=lambda rel: (rel in last, rel.count("/"), rel))
