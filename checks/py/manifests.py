"""Readers for the files that say what a Python project depends on and which Python it runs on.

Nothing is executed, imported or fetched. Every dependency a reader meets ends up as a ``Requirement`` or as an
``Unread``: what cannot be read is reported, never skipped. Specifiers are kept as written and are not evaluated here.
``Unread.why`` never quotes file content, which may hold credentials.
"""
from __future__ import annotations

import ast
import codecs
import configparser
import os
import re
import shlex
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from checks.py.project import PyProject
from core.fsutil import _SKIP_DIRS

MAX_BYTES = 2 * 1024 * 1024
MAX_LINE = 200_000          # a longer line is not read
MAX_CFG_LINE = 10_000       # configparser's option regex is quadratic in a run of spaces
MAX_ARG = 512
MAX_ITEMS = 100_000         # requirements read out of one setup.py, where one list can be referenced many times
MAX_CHARS = 4 * MAX_BYTES   # and their total length
MAX_DEPTH = 25              # names looked through to decide that a setup.py name is a literal


def canonical_name(name: str) -> str:
    """PEP 503."""
    return re.sub(r"[-_.]+", "-", name).lower()


@dataclass(frozen=True)
class Requirement:
    """One declared dependency. ``name`` is canonical, and empty for a URL that names none (also reported unread).
    ``url`` is as written and may hold a user name and password: redact it before it reaches a report."""
    name: str
    spec: str
    file: str
    line: int
    url: str = field(default="", kw_only=True)
    vcs: str = field(default="", kw_only=True)
    ref: str = field(default="", kw_only=True)
    hashes: bool = field(default=False, kw_only=True)
    marker: str = field(default="", kw_only=True)
    group: str = field(default="main", kw_only=True)      # main, dev, optional, constraint or build


@dataclass(frozen=True)
class Locked:
    name: str
    version: str
    file: str
    line: int
    hashes: bool = field(default=False, kw_only=True)
    group: str = field(default="main", kw_only=True)
    vcs: str = field(default="", kw_only=True)
    ref: str = field(default="", kw_only=True)


@dataclass(frozen=True)
class IndexSetting:
    """``kind`` is index-url, extra-index-url, trusted-host, find-links or source. ``url`` is as written and may
    hold a user name and password: redact it before it reaches a report."""
    kind: str
    url: str
    file: str
    line: int
    explicit: bool = False


@dataclass(frozen=True)
class RuntimePin:
    """``source`` is requires-python, runtime.txt, .python-version, dockerfile or pipfile. ``spec`` is a specifier
    for requires-python and a bare version for the others."""
    source: str
    spec: str
    file: str
    line: int


@dataclass(frozen=True)
class Unread:
    file: str
    line: int
    why: str


@dataclass
class Inventory:
    requirements: list[Requirement] = field(default_factory=list)
    locked: list[Locked] = field(default_factory=list)
    indexes: list[IndexSetting] = field(default_factory=list)
    runtimes: list[RuntimePin] = field(default_factory=list)
    unread: list[Unread] = field(default_factory=list)
    manifests: list[str] = field(default_factory=list)
    lockfiles: list[str] = field(default_factory=list)


def _read(path: Path) -> tuple[str | None, str]:
    """(text, "") or (None, why)."""
    try:
        if not path.is_file():
            return None, "not found, or not a regular file"
        with path.open("rb") as handle:
            data = handle.read(MAX_BYTES + 1)
    except (OSError, ValueError) as ex:
        return None, f"could not be read ({type(ex).__name__})"
    if len(data) > MAX_BYTES:
        return None, "larger than 2 MB"
    utf16 = data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE))
    text = data.decode("utf-16" if utf16 else "utf-8-sig", errors="replace")
    if "\x00" in text:
        return None, "contains NUL bytes (not UTF-8, and not UTF-16 with a byte order mark)"
    return text, ""


# -- one requirement -----------------------------------------------------------------------------------------------
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
_NAMED_URL = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]*) ?(?:\[[^\]]*\])? ?@ ?(\S.*)")
_URL_START = re.compile(r"(?:[A-Za-z][A-Za-z0-9+.-]*://|(?:git|hg|svn|bzr)\+)")
_EXTRAS = re.compile(r"\[[^\[\]]*\]$")
_ARCHIVES = (".whl", ".zip", ".egg", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")
_DEV_SEGMENTS = {"dev", "test", "docs", "lint"}


def _is_dev(name: str) -> bool:
    return any(s in _DEV_SEGMENTS for s in re.split(r"[^a-z0-9]+", name.lower()))


def _url_fields(text: str) -> tuple[dict, str]:
    """Fields of a URL requirement (``url ; marker``), and why part of it could not be read."""
    parts = re.split(r"\s;", text, maxsplit=1)
    url = parts[0].strip()
    out = {"url": url, "marker": parts[1].strip() if len(parts) > 1 else ""}
    why = "unexpected text after a URL" if len(url.split()) > 1 else ""
    vcs = re.match(r"(git|hg|svn|bzr)\+", url, re.IGNORECASE)
    out["vcs"] = vcs[1].lower() if vcs else ""
    bare, _, fragment = url.partition("#")
    try:
        split = urlsplit(bare)
    except ValueError:
        return out, "a URL that cannot be parsed"
    if not split.scheme or not (split.netloc or split.path):
        why = why or "a direct reference that is not a URL"
    if vcs and "@" in split.path:
        out["ref"] = split.path.rpartition("@")[2]
    for item in fragment.split("&"):
        key, _, value = item.partition("=")
        m = _NAME.match(value) if key == "egg" else None
        if m:
            out["name"] = canonical_name(m[0])
    return out, why


def _requirement(text: str) -> tuple[dict | None, str, str]:
    """(Requirement fields, why it is unread, local path). At least one of the three is set."""
    text = " ".join(text.split())
    named = None if _URL_START.match(text) else _NAMED_URL.fullmatch(text)
    if named:
        out, why = _url_fields(named[2])
        out.update(name=canonical_name(named[1]), spec="")
        return out, why, ""
    if _URL_START.match(text):
        out, why = _url_fields(text)
        out.setdefault("name", "")
        out["spec"] = ""
        return out, why or ("" if out["name"] else "a URL requirement that names no package"), ""
    head, _, marker = text.partition(";")
    head = head.strip()
    if "/" in head or "\\" in head or head.startswith((".", "~")) or head.lower().endswith(_ARCHIVES):
        return None, "", head
    m = _NAME.match(head)
    if not m or not m[0][-1].isalnum():
        return None, "not a requirement that can be read", ""
    rest = head[m.end():].strip()
    if rest.startswith("["):
        _, closed, rest = rest.partition("]")
        if not closed:
            return None, "not a requirement that can be read", ""
        rest = rest.strip()
    if rest.startswith("(") and rest.endswith(")"):
        rest = rest[1:-1].strip()
    if rest and rest[0] not in "<>=!~":
        return None, "not a requirement that can be read", ""
    return {"name": canonical_name(m[0]), "spec": rest, "marker": marker.strip()}, "", ""


# -- requirements and constraints files ----------------------------------------------------------------------------
_CONSTRAINT, _DEV, _MAIN = 1, 2, 3
_GROUPS = {_CONSTRAINT: "constraint", _DEV: "dev", _MAIN: "main"}
_COMMENT_LINE = re.compile(r"\s*#")
_CODING = re.compile(r"coding[:=]\s*([-\w.]+)")
_SHORT = ("-r", "-c", "-e", "-i", "-f", "-C")
# Never handed to the filesystem: UNC and device paths, drive-relative paths and file: URLs. Opening a UNC path
# connects to a host that the scanned file chose.
_NEVER_OPENED = re.compile(r"[\\/]{2}|\\\?\?\\|file:|[A-Za-z]:(?![\\/])", re.IGNORECASE)
_DEVICE = re.compile("(?:con|prn|aux|nul|conin\\$|conout\\$|(?:com|lpt)[0-9\u00b9\u00b2\u00b3]) *(?:[.:].*)?",
                     re.IGNORECASE)
_INCLUDES = {"-r": False, "--requirement": False, "-c": True, "--constraint": True}
_INDEX_OPTIONS = {"-i": "index-url", "--index-url": "index-url", "--pypi-url": "index-url",
                  "--extra-index-url": "extra-index-url", "--trusted-host": "trusted-host",
                  "-f": "find-links", "--find-links": "find-links"}
# options that cannot add, remove or redirect a dependency
_HARMLESS_FLAGS = {"--pre", "--prefer-binary", "--require-hashes", "--use-pep517", "--no-use-pep517", "--no-index"}
_HARMLESS_VALUES = {"--no-binary", "--only-binary", "--use-feature", "--global-option", "--build-option",
                    "--install-option", "--config-settings", "-C"}


def _own_role(name: str) -> int:
    return _DEV if _is_dev(name) else _MAIN


def _name_role(rel: str) -> int | None:
    """The role a file has by its name, or None when it is not a requirements or constraints file by name."""
    parts = rel.lower().split("/")
    name = parts[-1]
    stem, _, extension = name.rpartition(".")
    if extension not in ("txt", "in"):
        return None
    words = re.split(r"[-_.]", stem)
    if any(w.startswith("constraints") for w in words):
        return _CONSTRAINT
    if any(w.startswith("requirements") for w in words) or (len(parts) > 1 and parts[-2] == "requirements"):
        return _own_role(name)
    return None


def _strip_comment(line: str) -> str:
    at = line.find("#")
    while at >= 0:
        if at == 0 or line[at - 1].isspace():
            return line[:at].rstrip()
        at = line.find("#", at + 1)
    return line


def _logical_lines(text: str):
    """(first line number, line) as pip joins continuations; a comment line ends one and never continues."""
    buf: list[str] = []
    start = 0
    for number, line in enumerate(text.splitlines(), 1):
        comment = _COMMENT_LINE.match(line)
        if line.endswith("\\") and not comment:
            if not buf:
                start = number
            buf.append(line.strip("\\"))
            continue
        if comment:
            line = " " + line
        if buf:
            yield start, "".join(buf) + line
            buf = []
        else:
            yield number, line
    if buf:
        yield start, "".join(buf)


@dataclass
class _File:
    rel: str
    path: Path
    role: int = _CONSTRAINT
    expanded: int = 0                                       # the role last passed on to the included files
    requirements: list = field(default_factory=list)        # Requirement fields, without file and group
    includes: list = field(default_factory=list)            # (is a constraint, key of the target)


class _Scan:
    def __init__(self, project: PyProject):
        self.project = project
        self.root = project.root.resolve()
        self.spellings = {os.path.normcase(str(self.root)), os.path.normcase(os.path.abspath(project.root))}
        self.inv = Inventory()
        self.files: dict[Path, _File] = {}                  # requirements files by resolved path
        self.queue: list[_File] = []
        self.roles: list[tuple[_File, int]] = []            # roles the files have by their names
        self.included: dict[tuple[Path, str], _File | str] = {}     # include -> target, or why not

    def unread(self, rel: str, line: int, why: str) -> None:
        self.inv.unread.append(Unread(rel, line, why))

    def inside(self, path: Path) -> Path | None:
        """The resolved path when it is the root or under it."""
        try:
            real = path.resolve()
        except (OSError, RuntimeError, ValueError):
            return None
        return real if real == self.root or self.root in real.parents else None

    def lexical(self, base: Path, value: str) -> Path | None:
        """The path that a scanned file names, when its text alone keeps it under the root. No filesystem call is
        made here, and none may be made on a target this rejects. ``inside`` then checks where links lead."""
        if _NEVER_OPENED.match(value):
            return None
        if os.name == "nt":
            if any(_DEVICE.fullmatch(part) for part in re.split(r"[\\/]", value)):
                return None
        elif re.match(r"[A-Za-z]:", value):
            return None
        joined = os.path.normpath(os.path.join(base, value))
        folded = os.path.normcase(joined)
        if not any(folded == r or folded.startswith(r.rstrip(os.sep) + os.sep) for r in self.spellings):
            return None
        return Path(joined) if os.name == "nt" else base / value     # elsewhere ".." follows links

    def add(self, real: Path, path: Path, rel: str) -> _File:
        """The one entry for a file however it is reached."""
        got = self.files.get(real)
        if got is None:
            got = self.files[real] = _File(rel, path)
            self.inv.manifests.append(rel)
            self.queue.append(got)
        return got

    # -- parsing ------------------------------------------------------

    def parse(self, f: _File) -> None:
        text, why = _read(f.path)
        if text is None:
            self.unread(f.rel, 1, why)
            return
        for number, line in enumerate(text.splitlines()[:2], 1):
            coding = _CODING.search(line) if len(line) <= MAX_LINE and _COMMENT_LINE.match(line) else None
            if coding and coding[1].lower().replace("_", "-") not in ("utf-8", "utf8", "ascii", "us-ascii"):
                self.unread(f.rel, number, "declares an encoding other than UTF-8; read as UTF-8")
        for number, line in _logical_lines(text):
            if len(line) > MAX_LINE:
                self.unread(f.rel, number, "line too long to read")
                continue
            try:
                self.line(f, number, _strip_comment(line).strip())
            except Exception as ex:
                self.unread(f.rel, number, f"line could not be read ({type(ex).__name__})")

    def line(self, f: _File, number: int, line: str) -> None:
        if not line:
            return
        if "${" in line:
            self.unread(f.rel, number, "uses an environment variable, so its value is not known")
        tokens = line.split()
        first = next((i for i, t in enumerate(tokens) if t.startswith("-")), len(tokens))
        hashes = False
        if first < len(tokens):
            options = " ".join(tokens[first:])
            if first == 0:
                options = line
            try:
                words = shlex.split(options) if '"' in options or "'" in options else options.split()
            except ValueError:
                self.unread(f.rel, number, "options with an unclosed quote")
                words = options.split()
            hashes = self.options(f, number, words)
        if first:
            got, why, local = _requirement(" ".join(tokens[:first]))
            if local:
                self.local(f, number, local)
            if why:
                self.unread(f.rel, number, why)
            if got:
                f.requirements.append({**got, "line": number, "hashes": hashes})

    def options(self, f: _File, number: int, words: list[str]) -> bool:
        """Apply the options of one line; True when it has a --hash."""
        hashes = False
        i = 0
        while i < len(words):
            word = words[i]
            i += 1
            value = None
            if word.startswith("--"):
                word, eq, rest = word.partition("=")
                value = rest if eq else None
            elif word[:2] in _SHORT and len(word) > 2:
                word, value = word[:2], word[2:].removeprefix("=")
            if word in _HARMLESS_FLAGS:
                continue
            known = (word in _INCLUDES or word in _INDEX_OPTIONS or word in _HARMLESS_VALUES
                     or word in ("-e", "--editable", "--hash"))
            if not known:
                self.unread(f.rel, number, "an option or text that is not understood")
                continue
            if value is None and i < len(words):
                value = words[i]
                i += 1
            if not value:
                self.unread(f.rel, number, "an option with no value")
            elif word == "--hash":
                hashes = True
            elif word in _INDEX_OPTIONS:
                self.inv.indexes.append(IndexSetting(_INDEX_OPTIONS[word], value, f.rel, number))
            elif word in _INCLUDES:
                self.include(f, number, value, _INCLUDES[word])
            elif word in ("-e", "--editable"):
                self.editable(f, number, value)
        return hashes

    def include(self, f: _File, number: int, value: str, constraint: bool) -> None:
        if "${" in value:
            return                                          # already reported for the line
        if "://" in value:
            self.unread(f.rel, number, "includes a remote file, which is not fetched")
            return
        key = (f.path.parent, value)
        target = self.included.get(key)
        if target is None:
            path = self.lexical(f.path.parent, value)
            target = self.included[key] = ("includes a file outside the scan root, or a network or device path, "
                                           "which is not read") if path is None else self.target(path)
        if isinstance(target, str):
            self.unread(f.rel, number, target)
        else:
            f.includes.append((constraint, target))

    def target(self, path: Path) -> _File | str:
        real = self.inside(path)
        if real is None:
            return "includes a file outside the scan root, which is not read"
        if not real.is_file():
            return "includes a file that was not found, or is not a regular file"
        return self.add(real, path, real.relative_to(self.root).as_posix())

    def editable(self, f: _File, number: int, value: str) -> None:
        if _URL_START.match(value) or _NAMED_URL.fullmatch(value):
            got, why, _ = _requirement(value)
            if why:
                self.unread(f.rel, number, why)
            f.requirements.append({**got, "line": number})
        else:
            self.local(f, number, value)

    def local(self, f: _File, number: int, value: str) -> None:
        """A local path needs nothing more only when it is a project this scan reads on its own."""
        value = _EXTRAS.sub("", value.strip()).strip()
        for base in (f.path.parent, self.root):             # pip resolves against its working directory
            path = self.lexical(base, value) if value else None
            real = None if path is None else self.inside(path)
            if real is None or not real.is_dir():
                continue
            parts = real.relative_to(self.root).parts
            skipped = any(p in _SKIP_DIRS for p in parts) or self.project._skipped(parts + ("",))
            if not skipped and any((real / m).is_file() for m in ("setup.py", "setup.cfg", "pyproject.toml")):
                return
        self.unread(f.rel, number, "a local path or archive whose dependencies are not read")

    # -- the include graph --------------------------------------------

    def requirement_files(self) -> None:
        done = 0
        while done < len(self.queue):                       # parsing appends the files it includes
            f = self.queue[done]
            done += 1
            try:
                self.parse(f)
            except Exception as ex:
                self.unread(f.rel, 1, f"could not be read ({type(ex).__name__})")
        # A name gives a file its role, -r and -c pass one on, and the strongest one holds.
        roles = self.roles + [(f, _name_role(f.rel)) for f in self.queue if _name_role(f.rel)]
        while roles:
            f, role = roles.pop()
            f.role = max(f.role, role)
            if f.role == f.expanded:
                continue
            f.expanded = f.role
            for constraint, target in f.includes:
                if constraint or f.role == _CONSTRAINT:
                    new = _CONSTRAINT
                elif f.role == _MAIN:
                    new = _MAIN
                else:
                    new = _own_role(target.path.name)
                if new > target.role:
                    roles.append((target, new))
        for f in self.queue:
            self.inv.requirements += [Requirement(file=f.rel, group=_GROUPS[f.role], **r) for r in f.requirements]


# -- setup.py ------------------------------------------------------------------------------------------------------
_SETUP_MODULES = {"setuptools", "distutils.core", "distutils"}
_REQUIRE_GROUPS = {"install_requires": "main", "tests_require": "dev", "setup_requires": "build"}


def _add_requirement(inv: Inventory, rel: str, line: int, text: str, group: str, marker: str = "") -> None:
    text = _strip_comment(text).strip()
    if not text:
        return
    got, why, local = _requirement(text) if len(text) <= MAX_LINE else (None, "line too long to read", "")
    if local:
        why = "a local path or archive whose dependencies are not read"
    if why:
        inv.unread.append(Unread(rel, line, why))
    if got:
        if marker and not got.get("marker"):
            got["marker"] = marker
        inv.requirements.append(Requirement(file=rel, line=line, group=group, **got))


def _extra_group(key: str) -> tuple[str, str]:
    """(group, marker) of an extras_require key, which may be ``name:marker``."""
    name, _, marker = key.partition(":")
    if not name.strip():
        return "main", marker.strip()
    return ("dev" if _is_dev(name) else "optional"), marker.strip()


def _setup_calls(tree: ast.Module) -> tuple[list[ast.Call], list[ast.expr]]:
    """Every call of setup(), and every other use of it or its module, through which it could be called unseen."""
    functions, modules = {"setup"}, set(_SETUP_MODULES)
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module in _SETUP_MODULES:
            functions.update(a.asname or a.name for a in node.names if a.name == "setup")
        elif isinstance(node, ast.Import):
            modules.update(a.asname for a in node.names if a.asname and a.name in _SETUP_MODULES)

    def dotted(node) -> str:
        parts: list[str] = []
        while isinstance(node, ast.Attribute) and len(parts) < 3:     # no setup module has more parts
            parts.append(node.attr)
            node = node.value
        return ".".join([node.id, *reversed(parts)]) if isinstance(node, ast.Name) else "?"

    def is_setup(node) -> bool:
        if isinstance(node, ast.Name):
            return node.id in functions and isinstance(node.ctx, ast.Load)
        return isinstance(node, ast.Attribute) and node.attr == "setup" and dotted(node.value) in modules

    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and is_setup(n.func)]
    called = {id(c.func) for c in calls}
    bases = {id(n.value) for n in ast.walk(tree) if isinstance(n, ast.Attribute)}

    def passed_on(node) -> bool:
        return (isinstance(node, ast.Name) and node.id in modules and isinstance(node.ctx, ast.Load)
                and id(node) not in bases)

    return calls, [n for n in ast.walk(tree) if id(n) not in called and (is_setup(n) or passed_on(n))]


def _bindings(node: ast.AST) -> list[str]:
    """The names that a node binds, deletes or declares global or nonlocal."""
    if isinstance(node, ast.Name):
        return [] if isinstance(node.ctx, ast.Load) else [node.id]
    if isinstance(node, ast.arg):
        return [node.arg]
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        return [a.asname or a.name.split(".")[0] for a in node.names]
    if isinstance(node, (ast.Global, ast.Nonlocal)):
        return node.names
    if isinstance(node, ast.MatchMapping):
        return [node.rest] if node.rest else []
    # def, class, except-as, match captures and type parameters
    name = None if isinstance(node, ast.alias) else getattr(node, "name", None)
    return [name] if isinstance(name, str) else []


class _Literals:
    """The names that stand for a literal: bound exactly once in the whole file, by a plain module-level assignment,
    and used for nothing but setup() arguments, directly or as a value of a dict that is. Any other use could change
    the value, so the name is then not known. Names are decided when setup() asks for them."""

    def __init__(self, tree: ast.Module, calls: list[ast.Call]):
        stores: dict[str, int] = {}
        self.loads: dict[str, list[ast.Name]] = {}
        dynamic = False                                             # names can be bound without being seen
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                dynamic = dynamic or node.id in ("globals", "locals", "vars", "exec", "eval")
                self.loads.setdefault(node.id, []).append(node)
            elif isinstance(node, ast.ImportFrom) and any(a.name == "*" for a in node.names):
                dynamic = True
            for name in _bindings(node):
                stores[name] = stores.get(name, 0) + 1
        self.values: dict[str, ast.expr] = {}
        for st in [] if dynamic else tree.body:
            if isinstance(st, ast.Assign) and len(st.targets) == 1:
                target = st.targets[0]
                if isinstance(target, ast.Name) and stores.get(target.id) == 1:
                    self.values[target.id] = st.value
        self.allowed = {id(k.value) for c in calls for k in c.keywords}
        for call in calls:
            for keyword in call.keywords:
                if isinstance(keyword.value, ast.Dict):
                    self.allowed.update(map(id, keyword.value.values))
        self.owner = {id(v): name for name, d in self.values.items() if isinstance(d, ast.Dict) for v in d.values}
        self.known: dict[str, bool] = {}

    def unchanged(self, name: str, depth: int = 0) -> bool:
        got = self.known.get(name)
        if got is None:
            if depth > MAX_DEPTH:
                return False
            self.known[name] = False                                # a cycle is not known
            got = self.known[name] = all(
                id(n) in self.allowed or (id(n) in self.owner and self.unchanged(self.owner[id(n)], depth + 1))
                for n in self.loads.get(name, ()))
        return got

    def deref(self, node):
        if isinstance(node, ast.Name) and node.id in self.values and self.unchanged(node.id):
            return self.values[node.id]
        return node


def _read_setup_py(text: str, rel: str, inv: Inventory) -> None:
    tree = ast.parse(text)
    calls, others = _setup_calls(tree)
    for line in sorted({n.lineno for n in others}):
        inv.unread.append(Unread(rel, line, "setup is used other than by calling it, so a call may not be read"))
    if not calls:
        inv.unread.append(Unread(rel, 1, "no setup() call that can be read"))
        return
    deref = _Literals(tree, calls).deref
    seen: set = set()                   # (value, how it is read): one literal can be referenced any number of times
    items = chars = 0

    def first(value, *how) -> bool:
        key = (id(value), *how)
        new = key not in seen
        seen.add(key)
        return new

    def afford(line: int, item: str = "") -> bool:
        nonlocal items, chars
        items += 1
        chars += len(item)
        if items <= MAX_ITEMS and chars <= MAX_CHARS:
            return True
        if first(None, "over"):
            inv.unread.append(Unread(rel, line, "too many requirements to read; the rest are not read"))
        return False

    def computed(node, what: str) -> None:
        inv.unread.append(Unread(rel, node.lineno, f"{what} is computed, so it is not known"))

    def requirements(node, what: str, group: str, marker: str = "") -> None:
        value = deref(node)
        if not first(value, group, marker) or (isinstance(value, ast.Constant) and value.value is None):
            return
        if isinstance(value, ast.Constant) and isinstance(value.value, str):
            if afford(value.lineno, value.value):
                for item in value.value.splitlines():
                    if not afford(value.lineno):
                        return
                    _add_requirement(inv, rel, value.lineno, item, group, marker)
        elif isinstance(value, (ast.List, ast.Tuple, ast.Set)):
            for element in value.elts:
                item = deref(element)
                literal = isinstance(item, ast.Constant) and isinstance(item.value, str)
                if not afford(element.lineno, item.value if literal else ""):
                    return
                if literal:
                    _add_requirement(inv, rel, item.lineno, item.value, group, marker)
                else:
                    computed(element, what)
        else:
            computed(node, what)

    for call in calls:
        if call.args:
            computed(call, "a positional setup() argument")
        for keyword in call.keywords:
            name, node = keyword.arg, keyword.value
            if name is None:
                computed(node, "a ** setup() argument")
            elif name in _REQUIRE_GROUPS:
                requirements(node, name, _REQUIRE_GROUPS[name])
            elif name == "python_requires":
                value = deref(node)
                if not first(value, name):
                    continue
                if isinstance(value, ast.Constant) and isinstance(value.value, str):
                    inv.runtimes.append(RuntimePin("requires-python", value.value.strip(), rel, value.lineno))
                elif not (isinstance(value, ast.Constant) and value.value is None):
                    computed(node, name)
            elif name == "extras_require":
                extras = deref(node)
                if not first(extras, name):
                    continue
                if not isinstance(extras, ast.Dict):
                    computed(node, name)
                    continue
                for key, item in zip(extras.keys, extras.values):
                    if key is None:
                        computed(item, name)
                    elif isinstance(key, ast.Constant) and isinstance(key.value, str):
                        requirements(item, name, *_extra_group(key.value))
                    else:
                        computed(key, "an extras_require name")
                        requirements(item, name, "optional")


# -- setup.cfg -----------------------------------------------------------------------------------------------------
def _cfg_lines(lines: list[str]) -> dict[tuple[str, str], list[tuple[int, str]]]:
    """(section, key) -> (line number, text) of the key's value, split into lines as configparser splits them."""
    out: dict[tuple[str, str], list[tuple[int, str]]] = {}
    section, value, indent = "", None, 0
    for number, line in enumerate(lines, 1):
        text = line.strip()
        if not text or text.startswith(("#", ";")):
            continue
        depth = len(line) - len(line.lstrip())
        if value is not None and depth > indent:
            value.append((number, text))
            continue
        indent = depth
        header = re.match(r"\[(.+)\]", text)
        if header:
            section, value = header[1], None
            continue
        parts = re.split("[=:]", text, maxsplit=1)
        value = out[section, parts[0].strip().lower()] = [(number, parts[-1].strip())]
    return out


def _read_setup_cfg(text: str, rel: str, inv: Inventory) -> None:
    lines = text.splitlines()
    if any(len(line) > MAX_CFG_LINE for line in text.split("\n")):     # the only line end configparser knows
        inv.unread.append(Unread(rel, 1, "has a line too long to read"))
        return
    parser = configparser.ConfigParser(interpolation=None, default_section="\n")
    try:
        parser.read_string(text)
    except configparser.Error as ex:
        inv.unread.append(Unread(rel, getattr(ex, "lineno", None) or 1, f"not readable as INI ({type(ex).__name__})"))
        return

    if any(s == "options" or s.replace("-", "_") == "options.extras_require" for s in parser.sections()):
        inv.manifests.append(rel)
    where = _cfg_lines(lines)

    def key_line(section: str, key: str) -> int:
        got = where.get((section, key))
        return got[0][0] if got else 1

    def items(section: str, key: str):
        """(line number, item) of a list value, or nothing after reporting a file: or attr: one."""
        value = parser.get(section, key).strip()
        at = key_line(section, key)
        if value.startswith(("file:", "attr:")):
            inv.unread.append(Unread(rel, at, "a file: or attr: value is not followed"))
            return
        got = where.get((section, key), [])
        if "\n" not in value:
            number = next((n for n, line in got if line), at)
            yield from ((number, item.strip()) for item in value.split(";") if item.strip()[:1] not in ("", "#"))
            return
        numbers: dict[str, deque] = {}                      # then one item to a line
        for n, line in got:
            numbers.setdefault(line, deque()).append(n)
        number = at
        for item in value.splitlines():
            item = item.strip()
            if not item or item.startswith("#"):
                continue
            if numbers.get(item):
                number = numbers[item].popleft()
            yield number, item

    for section in parser.sections():
        if section == "options":
            for key in parser.options(section):
                name = key.replace("-", "_")
                if name in _REQUIRE_GROUPS:
                    for number, item in items(section, key):
                        _add_requirement(inv, rel, number, item, _REQUIRE_GROUPS[name])
                elif name == "python_requires":
                    value = parser.get(section, key).strip()
                    if value.startswith(("file:", "attr:")):
                        inv.unread.append(Unread(rel, key_line(section, key), "a file: or attr: value is not followed"))
                    elif value:
                        inv.runtimes.append(RuntimePin("requires-python", value, rel, key_line(section, key)))
                elif name == "extras_require":
                    inv.unread.append(Unread(rel, key_line(section, key), "extras_require in [options] is not read"))
        elif section.replace("-", "_") == "options.extras_require":
            for key in parser.options(section):
                group, marker = _extra_group(key)
                for number, item in items(section, key):
                    _add_requirement(inv, rel, number, item, group, marker)


# -- runtime files and Dockerfiles ---------------------------------------------------------------------------------
_RUNTIME = re.compile(r"(?:python-)?(\d+(?:\.\d+)*(?:[A-Za-z]+\d*)?(?:-dev)?)")


def _runtime_reader(source: str):
    def read(text: str, rel: str, inv: Inventory) -> None:
        for number, line in enumerate(text.splitlines(), 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            m = _RUNTIME.fullmatch(line) if len(line) <= 64 else None
            if m:
                inv.runtimes.append(RuntimePin(source, m[1], rel, number))
            else:
                inv.unread.append(Unread(rel, number, "not a Python version that can be read"))
    return read


_VAR = re.compile(r"\$(?:\{([A-Za-z_]\w*)(?:(:?-)([^{}$]*))?\}|([A-Za-z_]\w*))")
_TAG = re.compile(r"(\d+(?:\.\d+){0,2}(?:(?:a|b|rc)\d+)?)(?:-.*)?")
_DOCKER_HUB = {"", "docker.io", "index.docker.io", "registry-1.docker.io"}


def _instructions(text: str):
    """(first line number, instruction); comments dropped, continuations joined."""
    buf: list[str] = []
    start = 0
    for number, raw in enumerate(text.split("\n"), 1):
        line = raw.strip()
        if line.startswith("#") or (not line and not buf):
            continue
        if not buf:
            start = number
        if line.endswith("\\"):
            buf.append(line[:-1])
            continue
        buf.append(line)
        yield start, " ".join(buf)
        buf = []
    if buf:
        yield start, " ".join(buf)


def _expand(text: str, args: dict[str, str]) -> str:
    """Substitute ARG defaults; what has no default is left as written."""
    def value(m):
        got = args.get(m[1] or m[4])
        if m[2] and (got is None or (m[2] == ":-" and not got)):
            return m[3]
        return m[0] if got is None else got
    return _VAR.sub(value, text)


def _read_dockerfile(text: str, rel: str, inv: Inventory) -> None:
    args: dict[str, str] = {}
    stages: set[str] = set()
    seen_from = False
    for number, instruction in _instructions(text):
        words = instruction.split()
        keyword = words[0].upper() if words else ""
        if keyword not in ("ARG", "FROM"):
            continue
        if len(instruction) > MAX_LINE:
            inv.unread.append(Unread(rel, number, "line too long to read"))
            continue
        if keyword == "ARG":
            for token in words[1:] if not seen_from else ():
                name, eq, default = token.partition("=")
                if eq:
                    default = _expand(default.strip("\"'"), args)
                    if len(default) <= MAX_ARG:
                        args[name] = default
            continue
        seen_from = True
        operands = [w for w in words[1:] if not w.startswith("--")]
        if not operands:
            continue
        if len(operands) > 2 and operands[1].lower() == "as":
            alias = operands[2].lower()
        else:
            alias = ""
        image = _expand(operands[0].strip("\"'"), args)
        why = version = ""
        if image.lower() not in stages:
            ref, _, _digest = image.partition("@")
            parts = ref.split("/")
            registry = ""
            if len(parts) > 1 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
                registry, parts = parts[0], parts[1:]
            last, _, tag = parts[-1].partition(":")
            if "$" in image:
                if last == "python" or "$" in last:
                    why = "the base image uses a build argument with no default, so its version is not known"
            elif last == "python":
                m = _TAG.fullmatch(tag)
                if registry not in _DOCKER_HUB or parts[:-1] not in ([], ["library"]):
                    why = "a python image that is not the official one; its version is not checked"
                elif m:
                    version = m[1]
                else:
                    why = "the python image has no tag that names a version"
        if why:
            inv.unread.append(Unread(rel, number, why))
        if version:
            inv.runtimes.append(RuntimePin("dockerfile", version, rel, number))
        if alias:
            stages.add(alias)


# -- dispatch ------------------------------------------------------------------------------------------------------
# lower-case file name -> (what the file counts as: "manifest", "lockfile", "runtime", or "" when the reader decides;
# reader(text, rel, inventory))
READERS = {
    "setup.py": ("manifest", _read_setup_py),
    "setup.cfg": ("", _read_setup_cfg),
    "runtime.txt": ("runtime", _runtime_reader("runtime.txt")),
    ".python-version": ("runtime", _runtime_reader(".python-version")),
}


def _is_dockerfile(name: str) -> bool:
    if name.endswith((".dockerignore", ".md", ".txt")):
        return False
    return (name in ("dockerfile", "containerfile") or name.startswith(("dockerfile.", "containerfile."))
            or name.endswith((".dockerfile", ".containerfile")))


def _reader_for(rel: str):
    """(kind, reader) for a file that is not a requirements file, or None."""
    name = rel.rpartition("/")[2].lower()
    if name in READERS:
        return READERS[name]
    return ("runtime", _read_dockerfile) if _is_dockerfile(name) else None


def _discover(scan: _Scan) -> list[tuple[Path, str]]:
    """(path, relative posix path) of every file outside the directories PyProject skips. Linked directories are
    not walked, except that the files of a linked ``requirements`` directory inside the root are listed."""
    root = scan.root
    found: list[tuple[Path, str]] = []

    def failed(ex: OSError) -> None:
        try:
            rel = Path(ex.filename).relative_to(root).as_posix()
        except (TypeError, ValueError):
            rel = "."
        scan.unread(rel, 1, f"directory could not be listed ({type(ex).__name__})")

    for dirpath, dirnames, filenames in os.walk(root, onerror=failed):
        here = Path(dirpath)
        parts = here.relative_to(root).parts
        walk = []
        for d in sorted(dirnames):
            rel = "/".join(parts + (d,))
            try:
                if d in _SKIP_DIRS or scan.project._skip_part(parts + (d,), len(parts)):
                    continue
                path = here / d
                real = scan.inside(path)
                if real is None:
                    scan.unread(rel, 1, "a link to a place outside the scan root; not read")
                elif real == here.resolve() / d:
                    walk.append(d)
                elif d.lower() == "requirements":
                    found += [(p, f"{rel}/{p.name}") for p in sorted(path.iterdir()) if p.is_file()]
            except (OSError, RuntimeError, ValueError) as ex:
                scan.unread(rel, 1, f"directory could not be listed ({type(ex).__name__})")
        dirnames[:] = walk
        found += [(here / name, "/".join(parts + (name,))) for name in sorted(filenames)]
    return found


def read_inventory(project: PyProject) -> Inventory:
    got = project.__dict__.get("_inventory")
    if got is not None:
        return got
    scan = _Scan(project)
    inv = scan.inv
    others = []
    try:
        found = _discover(scan)
    except Exception as ex:
        found = []
        scan.unread(".", 1, f"dependency files could not all be listed ({type(ex).__name__})")
    for path, rel in found:
        try:
            role = _name_role(rel)
            entry = None if role else _reader_for(rel)
            if not role and entry is None:
                continue
            real = scan.inside(path)
            if real is not None and role:
                scan.roles.append((scan.add(real, path, rel), role))
                continue
            kind = "manifest" if role else entry[0]
            if kind in ("manifest", "lockfile"):
                (inv.lockfiles if kind == "lockfile" else inv.manifests).append(rel)
            if real is None:
                scan.unread(rel, 1, "a link to a place outside the scan root; not read")
            else:
                others.append((path, rel, entry[1]))
        except Exception as ex:
            scan.unread(rel, 1, f"could not be read ({type(ex).__name__})")
    for path, rel, reader in others:
        text, why = _read(path)
        if text is None:
            scan.unread(rel, 1, why)
            continue
        try:
            reader(text, rel, inv)
        except Exception as ex:
            scan.unread(rel, 1, f"could not be read ({type(ex).__name__})")
    try:
        scan.requirement_files()
    except Exception as ex:
        scan.unread(".", 1, f"requirements files could not all be grouped ({type(ex).__name__})")
    inv.manifests = sorted(set(inv.manifests))
    inv.lockfiles = sorted(set(inv.lockfiles))
    project.__dict__["_inventory"] = inv
    return inv
