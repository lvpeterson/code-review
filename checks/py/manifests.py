"""Readers for the files that say what a Python project depends on and which Python it runs on: requirements, setup
and runtime files, pyproject.toml, Pipfile and the lockfiles.

Nothing is executed, imported or fetched. Every dependency a reader meets ends up as a ``Requirement`` or as an
``Unread``: what cannot be read is reported, never skipped. Specifiers are kept as written and are not evaluated here.
``Unread.why`` never quotes file content, which may hold credentials.
"""
from __future__ import annotations

import ast
import codecs
import configparser
import json
import os
import re
import shlex
import stat
from collections import deque
from dataclasses import dataclass, field, replace
from pathlib import Path
from urllib.parse import urlsplit

from checks.py import toml_min
from checks.py.localpath import DEVICE, NEVER_OPENED, spellings, under
from checks.py.parse import quiet_parse
from checks.py.pep440 import lowest_allowed, parse_specifier, parse_version
from checks.py.project import _EXTRA_SKIP, _VENV_NAMES, PyProject, _is_venv_dir
from core.fsutil import _SKIP_DIRS, walk

MAX_BYTES = 2 * 1024 * 1024
MAX_LINE = 200_000          # a longer line is not read
MAX_CFG_LINE = 10_000       # configparser's option regex is quadratic in a run of spaces
MAX_ARG = 512
MAX_PATH_CHARS = 1024       # of a path that a scanned file names; resolving one is quadratic in its parts
MAX_PATH_PARTS = 100
MAX_ITEMS = 100_000         # requirements read out of one setup.py, where one list can be referenced many times
MAX_CHARS = 4 * MAX_BYTES   # and their total length
MAX_DEPTH = 25              # names looked through to decide that a setup.py name is a literal


def canonical_name(name: str) -> str:
    """PEP 503."""
    return re.sub(r"[-_.]+", "-", name).lower()


_VALID_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?")
_NO_NAME = "a package with no name that can be read"


def valid_package_name(name) -> bool:
    """PEP 508."""
    return isinstance(name, str) and _VALID_NAME.fullmatch(name) is not None


def _checked_name(entry) -> None:
    """Every Requirement and Locked is built through this: a name is a package name or it is "". The text it was
    taken from may be a URL with a password, so it is not kept; ``unnamed`` makes the inventory report it."""
    if entry.name and not valid_package_name(entry.name):
        object.__setattr__(entry, "name", "")
        object.__setattr__(entry, "unnamed", True)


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
    extra: str = field(default="", kw_only=True)          # the extra or group that lists it, canonical
    settings: bool = field(default=False, kw_only=True)   # a Poetry table of settings, with no version of its own
    build_only: bool = field(default=False, kw_only=True)  # a constraint on build requirements only
    movable: bool = field(default=False, kw_only=True)    # ``ref`` names a tag or branch, so it is never a commit
    overridden: bool = field(default=False, kw_only=True)  # a uv source installs it from somewhere else
    cut: bool = field(default=False, kw_only=True)        # ``url`` may be only the start of one: show no part of it
    unnamed: bool = field(default=False, kw_only=True)    # it was given a name that is not a package name

    def __post_init__(self) -> None:
        _checked_name(self)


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
    unpublished: bool = field(default=False, kw_only=True)    # from a URL, file or directory, not an index
    unnamed: bool = field(default=False, kw_only=True)

    def __post_init__(self) -> None:
        _checked_name(self)


@dataclass(frozen=True)
class IndexSetting:
    """``kind`` is index-url, extra-index-url, trusted-host, find-links or source. ``url`` is as written and may
    hold a user name and password: redact it before it reaches a report."""
    kind: str
    url: str
    file: str
    line: int
    explicit: bool = False
    tool: str = field(default="", kw_only=True)        # poetry, pdm, uv or pipfile; "" for a requirements file
    shared: bool = field(default=False, kw_only=True)  # searched beside another index
    cut: bool = field(default=False, kw_only=True)     # ``url`` may be only the start of one: show no part of it


@dataclass(frozen=True)
class RuntimePin:
    """``source`` is requires-python, runtime.txt, .python-version, dockerfile, pipfile or lambda-template. ``spec``
    is a specifier for requires-python and a bare version for the others (a Pipfile may hold either)."""
    source: str
    spec: str
    file: str
    line: int


@dataclass(frozen=True)
class Unread:
    file: str
    line: int
    why: str
    runtime: bool = field(default=False, kw_only=True)    # what is unread says which Python is used


@dataclass
class Inventory:
    requirements: list[Requirement] = field(default_factory=list)
    locked: list[Locked] = field(default_factory=list)
    indexes: list[IndexSetting] = field(default_factory=list)
    runtimes: list[RuntimePin] = field(default_factory=list)
    unread: list[Unread] = field(default_factory=list)
    manifests: list[str] = field(default_factory=list)
    lockfiles: list[str] = field(default_factory=list)
    includes: dict[str, list[str]] = field(default_factory=dict)    # by -r or -c
    local_names: set = field(default_factory=set)     # (directory, name) declared or locked as a local member
    local_dirs: set = field(default_factory=set)      # (directory, directory of a project it installs by path)
    workspaces: list = field(default_factory=list)    # (directory, uv workspace member patterns, excluded ones)
    spaced: set = field(default_factory=set)   # (file, line) where what follows a URL on the line may be its rest
    rests: set = field(default_factory=set)    # (file, line) that may be the rest of a URL on an earlier line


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
# text that starts like a URL; after ``name@``, anything else may be the rest of a URL that lost its scheme
_SCHEMED = re.compile(r"(?:[A-Za-z][A-Za-z0-9+.-]*://|file:|(?:git|hg|svn|bzr)\+)")
_PLAIN_URL = re.compile(r"(?:(?:git|hg|svn|bzr)\+)?(?:https?|ftps?|ssh|git|svn|file)://", re.IGNORECASE)


def _is_rest(word: str) -> bool:
    """A word with "@" that does not start as a URL does: it may be what follows the space or ``;`` in the user
    info of the URL before it."""
    return "@" in word and word != "@" and not _PLAIN_URL.match(word)


def _holds_rest(words: list) -> bool:
    """Whether a later word may be the rest of a URL: one that ``_is_rest``, or a lone "@" right after a URL."""
    return any(_is_rest(word) or (word == "@" and "://" in before) for before, word in zip(words, words[1:]))


# a URL whose every "@" and "://" is one of the scheme, the user info or a VCS ref
_STRICT_URL = re.compile(r"(?:(?:git|hg|svn|bzr)\+)?(?:https?|ftps?|sftp|ssh|git|svn|static-http|file)://"
                         r"(?:[^/?#@\s]*@)?[^/?#@\s]*", re.IGNORECASE)


# git's "user@host:path" form, which pip takes after "git+"; the user is "git", so it holds no secret
_SCP = re.compile(r"git\+git@[A-Za-z0-9.-]+:(?!//)(?P<path>[^\s?#]+)")
# the URL of a PEP 508 direct reference: a known scheme and no space. An "@" in its path, query or fragment is its own
_DIRECT = re.compile(r"(?:(?:git|hg|svn|bzr)\+)?(?:(?:https?|ftps?|sftp|ssh|git|svn|static-http|file|s3|gs)://|file:)\S*",
                     re.IGNORECASE)


def _accounted(url: str) -> bool:
    """Only the ``#egg=`` name of a URL that passes this is kept: any other URL may hold the rest of a password, which
    the name would then be taken from."""
    if any(c.isspace() for c in url):
        return False
    if url[:5].lower() == "file:":
        return "@" not in url and "://" not in url[5:]
    found = _STRICT_URL.match(url)
    if not found:
        return False
    tail = url[found.end():]
    if tail[:1] not in ("", "/", "?", "#") or "://" in tail:
        return False
    path = re.split("[?#]", tail, maxsplit=1)[0]
    refs = 1 if re.match(r"(?:git|hg|svn|bzr)\+", url, re.IGNORECASE) else 0
    return tail.count("@") == path.count("@") <= refs


_EXTRAS = re.compile(r"\[[^\[\]]*\]$")
_ARCHIVES = (".whl", ".zip", ".egg", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")
_NOT_A_REQUIREMENT = "not a requirement that can be read"
_DEV_SEGMENTS = {"dev", "test", "docs", "lint"}


def _dir(rel: str) -> str:
    return rel.rpartition("/")[0]


def _is_dev(name: str) -> bool:
    return any(s in _DEV_SEGMENTS for s in re.split(r"[^a-z0-9]+", name.lower()))


def _long_path(value: str) -> bool:
    """Checked before the value is split or joined."""
    return len(value) > MAX_PATH_CHARS or value.count("/") + value.count("\\") >= MAX_PATH_PARTS


def _url_fields(text: str) -> tuple[dict, str]:
    """Fields of a URL requirement (``url ; marker``), and why part of it could not be read."""
    parts = re.split(r"\s;", text, maxsplit=1)
    url = parts[0].strip()
    out = {"url": url, "marker": parts[1].strip() if len(parts) > 1 else ""}
    if "@" in out["marker"]:                  # no marker holds one: it is the rest of a URL that had a space
        out = {"url": text.strip(), "marker": ""}
    why = "unexpected text after a URL" if len(url.split()) > 1 else ""
    vcs = re.match(r"(git|hg|svn|bzr)\+", url, re.IGNORECASE)
    out["vcs"] = vcs[1].lower() if vcs else ""
    bare, _, fragment = url.partition("#")
    try:
        split = urlsplit(bare)
    except ValueError:
        return out, "a URL that cannot be parsed"
    scp = _SCP.match(bare)
    if not scp and (not split.scheme or not (split.netloc or split.path)):
        why = why or "a direct reference that is not a URL"
    path = scp["path"] if scp else split.path          # in the scp form the first "@" is the user's
    if vcs and "@" in path:
        out["ref"] = path.rpartition("@")[2]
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
        # ``token@host/path`` reads as ``name @ url``, so the name is kept only before what has the form of a URL
        url = out["url"]
        broken = not (_DIRECT.fullmatch(url) or _SCP.match(url) and not any(c.isspace() for c in url)) \
            or why == "a URL that cannot be parsed"
        out.update(name="" if broken else canonical_name(named[1]), spec="")
        if broken:
            why = why or "a direct reference whose URL cannot be read, so it names no package"
        return out, why, ""
    if _URL_START.match(text):
        out, why = _url_fields(text)
        if not _accounted(out["url"]):
            out["name"] = ""                                   # an ``#egg=`` of a broken URL may be its password
        out.setdefault("name", "")
        out["spec"] = ""
        return out, why or ("" if out["name"] else "a URL requirement that names no package"), ""
    head, _, marker = text.partition(";")
    head = head.strip()
    if "/" in head or "\\" in head or head.startswith((".", "~")) or head.lower().endswith(_ARCHIVES):
        return None, "", head
    m = _NAME.match(head)
    if not m or not m[0][-1].isalnum() or "@" in text:       # no specifier or marker holds one
        return None, _NOT_A_REQUIREMENT, ""
    rest = head[m.end():].strip()
    if rest.startswith("["):
        _, closed, rest = rest.partition("]")
        if not closed:
            return None, _NOT_A_REQUIREMENT, ""
        rest = rest.strip()
    if rest.startswith("(") and rest.endswith(")"):
        rest = rest[1:-1].strip()
    if rest and rest[0] not in "<>=!~":
        return None, _NOT_A_REQUIREMENT, ""
    return {"name": canonical_name(m[0]), "spec": rest, "marker": marker.strip()}, "", ""


# -- requirements and constraints files ----------------------------------------------------------------------------
_CONSTRAINT, _DEV, _MAIN = 1, 2, 3
_GROUPS = {_CONSTRAINT: "constraint", _DEV: "dev", _MAIN: "main"}
_COMMENT_LINE = re.compile(r"\s*#")
_CODING = re.compile(r"coding[:=]\s*([-\w.]+)")
_SHORT = ("-r", "-c", "-e", "-i", "-f", "-C")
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
        self.spellings = spellings(project.root)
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
        if NEVER_OPENED.match(value):
            return None
        if os.name == "nt":
            if any(DEVICE.fullmatch(part) for part in re.split(r"[\\/]", value)):
                return None
        elif re.match(r"[A-Za-z]:", value):
            return None
        joined = os.path.normpath(os.path.join(base, value))
        if under(self.spellings, joined) is None:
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
                # a later word with "@" and no scheme may be the rest of a URL that had a space in its user info
                if any(map(_is_rest, line.split())):
                    self.inv.rests.add((f.rel, number))
                if _holds_rest(line.split()):
                    self.inv.spaced.add((f.rel, number))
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
            if value and i < len(words) and not words[i].startswith("-") and (
                    word in _INDEX_OPTIONS or (word in ("-e", "--editable") and _URL_START.match(value))):
                value = f"{value} {words[i]}"               # not one URL: kept whole, so no part is taken for a host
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
        if _long_path(value):
            self.unread(f.rel, number, "includes a path too long to read")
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
        if _long_path(value):
            self.unread(f.rel, number, "a local path too long to read")
            return
        value = _EXTRAS.sub("", value.strip()).strip()
        for base in (f.path.parent, self.root):             # pip resolves against its working directory
            path = self.lexical(base, value) if value else None
            real = None if path is None else self.inside(path)
            if real is None or not real.is_dir():
                continue
            parts = real.relative_to(self.root).parts
            skipped = any(p in _SKIP_DIRS for p in parts) or self.project._skipped(parts + ("",))
            if not skipped and any((real / m).is_file() for m in ("setup.py", "setup.cfg", "pyproject.toml")):
                self.inv.local_dirs.add((_dir(f.rel), "/".join(parts)))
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
            if f.includes:
                self.inv.includes[f.rel] = [target.rel for _, target in f.includes]
            self.inv.requirements += [Requirement(file=f.rel, group=_GROUPS[f.role], **r) for r in f.requirements]


# -- setup.py ------------------------------------------------------------------------------------------------------
_SETUP_MODULES = {"setuptools", "distutils.core", "distutils"}
_REQUIRE_GROUPS = {"install_requires": "main", "tests_require": "dev", "setup_requires": "build"}


def _add_requirement(inv: Inventory, rel: str, line: int, text: str, group: str, marker: str = "") -> None:
    kept = _strip_comment(text)
    if "@" in text[len(kept):]:
        inv.spaced.add((rel, line))
    text = kept.strip()
    if any(map(_is_rest, text[:MAX_LINE].split())):
        inv.rests.add((rel, line))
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


def _name_extra(inv: Inventory, start: int, extra: str) -> None:
    """The requirements read since ``start`` are listed by the extra or group of this name."""
    inv.requirements[start:] = [replace(r, extra=canonical_name(extra.partition(":")[0].strip()))
                                for r in inv.requirements[start:]]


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
    tree = quiet_parse(text)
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
        inv.unread.append(Unread(rel, node.lineno, f"{what} is computed, so it is not known",
                                 runtime=what == "python_requires"))

    def requirements(node, what: str, group: str, marker: str = "", extra: str = "") -> None:
        value = deref(node)
        if not first(value, group, marker, extra) or (isinstance(value, ast.Constant) and value.value is None):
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
                        start = len(inv.requirements)
                        requirements(item, name, *_extra_group(key.value), extra=key.value)
                        _name_extra(inv, start, key.value)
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
            pieces = value.split(";")
            first = value.find("://")
            if first >= 0 and any(_is_rest(p.strip()) for p in value[first:].split(";")[1:]):
                pieces = [value]                             # the ``;`` is inside a URL's user info
            yield from ((number, item.strip()) for item in pieces if item.strip()[:1] not in ("", "#"))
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
                        inv.unread.append(Unread(rel, key_line(section, key), "a file: or attr: value is not followed", runtime=True))
                    elif value:
                        inv.runtimes.append(RuntimePin("requires-python", value, rel, key_line(section, key)))
                elif name == "extras_require":
                    inv.unread.append(Unread(rel, key_line(section, key), "extras_require in [options] is not read"))
        elif section.replace("-", "_") == "options.extras_require":
            for key in parser.options(section):
                group, marker = _extra_group(key)
                start = len(inv.requirements)
                for number, item in items(section, key):
                    _add_requirement(inv, rel, number, item, group, marker)
                _name_extra(inv, start, key)


# -- pip.conf, pip.ini and uv.toml: where packages come from, not what is depended on ------------------------------
_PIP_KEYS = ("index-url", "extra-index-url", "trusted-host", "find-links")


def _read_pip_conf(text: str, rel: str, inv: Inventory) -> None:
    lines = text.splitlines()
    if any(len(line) > MAX_CFG_LINE for line in text.split("\n")):
        inv.unread.append(Unread(rel, 1, "has a line too long to read"))
        return
    parser = configparser.ConfigParser(interpolation=None, default_section="\n", strict=False)
    try:
        parser.read_string(text)
    except configparser.Error as ex:
        inv.unread.append(Unread(rel, getattr(ex, "lineno", None) or 1, f"not readable as INI ({type(ex).__name__})"))
        return
    where = _cfg_lines(lines)
    for section in parser.sections():
        for key in parser.options(section):
            kind = key.replace("_", "-")
            if kind not in _PIP_KEYS:
                continue
            value = parser.get(section, key).strip()
            items = value.split()
            if _holds_rest(items):
                items = [value]                  # a URL with a space in it: kept whole, so no part is shown as a host
            got = where.get((section, key), [])
            numbers: dict = {}                       # word -> the first line of the value that holds it
            for n, line in got:
                for word in line.split():
                    numbers.setdefault(word, n)
            for item in items:
                number = numbers.get(item, got[0][0] if got else 1)
                inv.indexes.append(IndexSetting(kind, item, rel, number, tool="pip"))


def _read_uv_toml(text: str, rel: str, inv: Inventory) -> None:
    doc = _Doc(text, rel, inv)
    data = _toml(doc)
    if data is not None:
        _uv_indexes(doc, data)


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
_TAG = re.compile(r"(\d+(?:\.\d+){0,2}(?:(?:a|b|rc)\d+)?)t?(?:-.*)?")      # "t": free-threaded
_DOCKER_HUB = {"", "docker.io", "index.docker.io", "registry-1.docker.io"}
_OFFICIAL = {(r, p) for r in _DOCKER_HUB for p in ("", "library")} | {("public.ecr.aws", "docker/library"),
                                                                       ("mirror.gcr.io", "library")}
_DATED_TAG = re.compile(r"(\d+\.\d+)\.20\d\d\.\d\d\.\d\d(?:\.\d+)?(?:-.*)?")      # AWS Lambda base images
# what, anywhere in a Dockerfile, shows that an unknown base image runs Python
_SHOWS_PYTHON = re.compile(r"(?i)python|\.py\b|(?<![\w-])(?:pip3?|pipenv|pipx|uvx?|poetry|gunicorn|uvicorn)(?![\w-])")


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
    unknown: list[int] = []      # FROM lines whose image is wholly a build argument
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
                if "$" in last:
                    unknown.append(number)
                elif last == "python":
                    why = "the base image uses a build argument with no default, so its version is not known"
            elif last == "python" or (last == "aws-lambda-python" and parts[:-1] == ["amazon"]):
                aws = ((registry == "public.ecr.aws" and parts[:-1] == ["lambda"])
                       or (registry in _DOCKER_HUB and last == "aws-lambda-python"))
                m = (aws and _DATED_TAG.fullmatch(tag)) or _TAG.fullmatch(tag)
                if not aws and (registry, "/".join(parts[:-1])) not in _OFFICIAL:
                    why = "a python image that is not the official one; its version is not checked"
                elif m:
                    version = m[1]
                else:
                    why = "the python image has no tag that names a version, so it is not pinned to a line"
        if why:
            inv.unread.append(Unread(rel, number, why))
        if version:
            inv.runtimes.append(RuntimePin("dockerfile", version, rel, number))
        if alias:
            stages.add(alias)
    if unknown and any(_SHOWS_PYTHON.search(instruction) for _, instruction in _instructions(text)):
        why = "the base image uses a build argument with no default, so its version is not known"
        inv.unread += [Unread(rel, number, why) for number in unknown]


# -- Lambda templates ----------------------------------------------------------------------------------------------
_RUNTIME_KEY = re.compile(r"""(?:^\s*(?:-\s+)?|[{,]\s*)(["']?)[Rr]untime\1\s*:(?=\s|$)""")
_SPACES = re.compile(r"\s*")
_YAML_COMMENT = re.compile(r"(?:^|(?<=\s))#.*")
_YAML_PROPERTY = re.compile(r"(?:[&!][\w!.:-]*\s+)*")          # an anchor or a type tag before a value
_PY_RUNTIME = re.compile(r"""(["']?)python(\d+\.\d+)\1\s*(?:[,}\]].*)?""")
_BLOCK_VALUE = re.compile(r"[>|][-+\d]{0,2}")
_MAX_RUNTIME = 300                                         # of a value: a line can hold very many keys
_REFERENCE = re.compile(r"""["']?(?:[!*{]|python|Ref\s*:|Fn::)|.*(?:\$\{|\{\{)""")


def _read_template(text: str, rel: str, inv: Inventory) -> None:
    """``Runtime: pythonX.Y`` in a SAM, CloudFormation or serverless file, read line by line."""
    lines = [_YAML_COMMENT.sub("", line).rstrip() for line in text.split("\n")]
    python = any("python" in line.lower() for line in lines)
    for number, line in enumerate(lines, 1):
        if len(line) > MAX_LINE:
            inv.unread.append(Unread(rel, number, "line too long to read"))
            continue
        for key in _RUNTIME_KEY.finditer(line):
            start = _SPACES.match(line, key.end()).end()
            value = line[start:start + _MAX_RUNTIME].strip()
            value = value[_YAML_PROPERTY.match(value + " ").end():] if value.startswith(("&", "!!")) else value
            if not value or _BLOCK_VALUE.fullmatch(value):  # the value is on the next line
                after = next((x for x in lines[number:number + 5] if x), "")
                if len(after) - len(after.lstrip()) > len(line) - len(line.lstrip()):
                    value = after.strip()
            m = _PY_RUNTIME.fullmatch(value)
            if m:
                inv.runtimes.append(RuntimePin("lambda-template", m[2], rel, number))
            elif python and _REFERENCE.match(value):
                inv.unread.append(Unread(rel, number, "the Lambda runtime is a reference, so it is not determined"))


# -- TOML files and lockfiles --------------------------------------------------------------------------------------
_QUOTED_NAME = re.compile(r"""["'][ \t]*([A-Za-z0-9][A-Za-z0-9._-]*)(?=[ \t]*(?:["'\[<>=!~;@(]|$))""")
_KEYED_NAME = re.compile(r"[ \t]*([A-Za-z0-9][A-Za-z0-9._-]*)[ \t]*=")
_JSON_SHAPE = re.compile(r"""\"(?:[^"\\]+|\\[\s\S])*\"?|[\[\]{}]""")
_VCS_KEYS = ("git", "hg", "svn", "bzr")
# a quoted string of one line; the closing quote is optional, so a match never fails and the scan stays linear
_STRING = re.compile(r"""\"((?:[^"\\]+|\\.)*)\"?|'([^']*)'?""")


class _Doc:
    """One TOML or JSON file being read. Every method that meets the wrong type says so as an Unread."""

    def __init__(self, text: str, rel: str, inv: Inventory):
        self.text, self.rel, self.inv = text, rel, inv
        self.locals: list[tuple[int, str]] = []     # local paths it installs, checked as those of requirements files
        self.found: dict[str, int] | None = None
        self.strings: dict[str, int] | None = None
        self.keys: dict[str, int] = {}

    def at(self, name: str) -> int:
        """The first line with the name quoted or used as a key, else 1. The file is indexed once."""
        if self.found is None:
            self.found = {}
            for number, line in enumerate(self.text.split("\n"), 1):
                if len(line) > MAX_LINE:
                    continue
                names = _QUOTED_NAME.findall(line)
                keyed = _KEYED_NAME.match(line)
                if keyed:
                    names.append(keyed[1])
                    self.keys.setdefault(keyed[1], number)
                head = line.strip()
                if head.startswith("[") and head.endswith("]"):
                    names.append(head.strip("[] ").rpartition(".")[2].strip("\"'"))
                for got in names:
                    self.found.setdefault(canonical_name(got), number)
        return self.found.get(canonical_name(name), 1) if name else 1

    def line_of(self, value: str) -> int:
        """The first line with the value as a quoted string, else 1. The file is indexed once."""
        if self.strings is None:
            self.strings = {}
            for number, line in enumerate(self.text.split("\n"), 1):
                if len(line) <= MAX_LINE:
                    for m in _STRING.finditer(line):
                        self.strings.setdefault(m[1] if m[1] is not None else m[2], number)
        return self.strings.get(value, 1)

    def local_name(self, name: str) -> None:
        self.inv.local_names.add((_dir(self.rel), canonical_name(name)))

    def unread(self, why: str, name: str = "", *, runtime: bool = False) -> None:
        self.inv.unread.append(Unread(self.rel, self.at(name), why, runtime=runtime))

    def table(self, value, what: str) -> dict:
        if value is None or isinstance(value, dict):
            return value or {}
        self.unread(f"{what} is not a table")
        return {}

    def array(self, value, what: str) -> list:
        if value is None or isinstance(value, list):
            return value or []
        self.unread(f"{what} is not an array")
        return []

    def tables(self, value, what: str):
        for item in self.array(value, what):
            if isinstance(item, dict):
                yield item
            else:
                self.unread(f"{what} holds something that is not a table")

    def requirement(self, value, what: str, group: str, build_only: bool = False) -> None:
        """One PEP 508 string."""
        if not isinstance(value, str):
            self.unread(f"{what} holds something that is not a requirement string")
            return
        text = value.strip()
        named = _NAME.match(text)
        line = self.at(named[0]) if named else 1
        if "${" in text:
            self.inv.unread.append(Unread(self.rel, line, "uses an environment variable, so its value is not known"))
        before = len(self.inv.requirements) + len(self.inv.unread)
        kept = len(self.inv.requirements)
        _add_requirement(self.inv, self.rel, line, text, group)
        if build_only:
            self.inv.requirements[kept:] = [replace(r, build_only=True) for r in self.inv.requirements[kept:]]
        if before == len(self.inv.requirements) + len(self.inv.unread):
            self.inv.unread.append(Unread(self.rel, line, f"{what} holds an empty requirement"))

    def requirements(self, value, what: str, group: str, build_only: bool = False) -> None:
        for item in self.array(value, what):
            self.requirement(item, what, group, build_only)

    def add(self, name: str, spec: str, group: str, **fields) -> None:
        self.inv.requirements.append(Requirement(canonical_name(name), spec, self.rel, self.at(name),
                                                 group=group, **fields))

    def valid_name(self, name) -> bool:
        if isinstance(name, str) and _NAME.fullmatch(name):
            return True
        self.unread(_NO_NAME)
        return False

    def index(self, kind: str, url, what: str, explicit: bool = False, *, tool: str = "",
              shared: bool = False) -> None:
        if isinstance(url, str) and url:
            self.inv.indexes.append(IndexSetting(kind, url, self.rel, self.line_of(url), explicit, tool=tool,
                                                 shared=shared))
        else:
            self.unread(f"{what} has no URL that can be read")

    def runtime(self, source: str, value, what: str, key: str) -> None:
        if isinstance(value, str) and value.strip():
            line = self.at(key)                                 # a line that sets the key beats one that names it
            self.inv.runtimes.append(RuntimePin(source, value.strip(), self.rel, self.keys.get(key, line)))
        elif value is not None:
            self.unread(f"{what} is not a version that can be read", key, runtime=not isinstance(value, str))      # an empty string constrains nothing


def _toml(doc: _Doc) -> dict | None:
    try:
        return toml_min.load(doc.text)
    except toml_min.TomlError as ex:
        doc.inv.unread.append(Unread(doc.rel, ex.lineno, "not readable as TOML"))
        return None


def _is_local_dir(value) -> bool:
    """Whether a lock or manifest path names a directory: not a URL, and not an archive of a release."""
    return isinstance(value, str) and "://" not in value and not value.lower().endswith(_ARCHIVES)


# -- Poetry constraints --------------------------------------------------------------------------------------------
_CONSTRAINT_PART = re.compile(r"[\s,]*(===|==|~=|!=|>=|<=|>|<|\^|~|=)?\s*([^\s,<>=!~^|]+)[\s,]*")


def _poetry_clause(op: str, version: str) -> str | None:
    if version == "*":
        return "" if op in ("", "=", "==") else None
    if version.endswith(".*"):
        if op not in ("", "=", "==", "!="):
            return None
        return f"{'!=' if op == '!=' else '=='}{version}"
    parsed = parse_version(version)
    if parsed is None:
        return None
    if op in ("", "="):
        return f"=={version}"
    if op not in ("^", "~"):
        return f"{op}{version}"
    if parsed.local:
        return None
    release = parsed.release
    if op == "~":
        at = min(1, len(release) - 1)
    else:
        at = next((i for i, part in enumerate(release) if part), len(release) - 1)
    upper = ".".join(map(str, (*release[:at], release[at] + 1)))
    epoch = f"{parsed.epoch}!" if parsed.epoch else ""
    return f">={version},<{epoch}{upper}"


def _poetry_range(text: str) -> str | None:
    """One alternative: the clauses that must all hold."""
    text = text.strip()
    if not text:
        return None
    out, pos = [], 0
    while pos < len(text):
        m = _CONSTRAINT_PART.match(text, pos)
        if not m:
            return None
        clause = _poetry_clause(m[1] or "", m[2])
        if clause is None:
            return None
        if clause:
            out.append(clause)
        pos = m.end()
    spec = ",".join(out)
    return spec if parse_specifier(spec) is not None else None


def _poetry_spec(text: str) -> str | None:
    """A Poetry constraint as a specifier, or None when it cannot be written as one. Alternatives (``||`` or ``|``)
    are kept only as their one lowest bound, which is possible when each is a range with a lower bound."""
    if not isinstance(text, str) or len(text) > MAX_ARG:
        return None
    parts = re.split(r"\|\|?", text)
    if len(parts) == 1:
        return _poetry_range(text)
    lows = []
    for part in parts:
        spec = _poetry_range(part)
        clauses = None if spec is None else parse_specifier(spec)
        if not clauses or any(c.op in ("==", "===") and not c.wildcard for c in clauses):
            return None
        low, excluded = lowest_allowed(clauses)
        if low is None:
            return None
        lows.append((low, excluded))
    low, excluded = min(lows)
    return f"{'>' if excluded else '>='}{low}"


# -- pyproject.toml ------------------------------------------------------------------------------------------------
_POETRY_MARKERS = ("markers", "python", "platform")
_POETRY_KEYS = {*_POETRY_MARKERS, "version", "allow-prereleases", "allows-prereleases", "extras", "source",
                "optional", "develop", "git", "branch", "tag", "rev", "subdirectory", "url", "path", "file"}


def _marker(entry: dict, keys: tuple) -> str:
    """The conditions on a dependency: ``markers`` as written, any other as ``key value``."""
    return " and ".join(entry[k] if k == "markers" else f"{k} {entry[k]}" for k in keys if isinstance(entry.get(k), str))


def _poetry_dependency(doc: _Doc, name: str, value, group: str) -> None:
    if name.lower() == "python":
        spec = _poetry_spec(value) if isinstance(value, str) else None
        if spec is None:
            doc.unread("the Python constraint cannot be written as a specifier", name, runtime=True)
        elif spec:
            doc.runtime("requires-python", spec, "the Python constraint", name)
        return
    if not doc.valid_name(name):
        return
    if isinstance(value, list):
        doc.unread("a dependency with several constraints is not read", name)
        return
    entry = value if isinstance(value, dict) else {"version": value}
    if set(entry) - _POETRY_KEYS:
        doc.unread("a dependency has a key that is not understood", name)
    if entry.get("optional") is True and group == "main":
        group = "optional"
    marker = _marker(entry, _POETRY_MARKERS)
    if "path" in entry or "file" in entry:
        if _is_local_dir(entry.get("path", entry.get("file"))):
            doc.local_name(name)
        doc.unread("a local path or archive whose dependencies are not read", name)
        return
    if "git" in entry or "url" in entry:
        vcs = "git" if "git" in entry else ""
        url = entry["git" if vcs else "url"]
        ref = next((entry[k] for k in ("rev", "tag", "branch") if isinstance(entry.get(k), str)), "")
        if isinstance(url, str):
            movable = not isinstance(entry.get("rev"), str) and bool(ref)
            doc.add(name, "", group, url=url, vcs=vcs, ref=ref, marker=marker, movable=movable)
        doc.unread("a git or URL dependency, whose version is not known", name)
        return
    version = entry.get("version")
    settings = version is None and isinstance(value, dict) and bool(value)
    if settings:
        spec = ""                                   # settings for a dependency that [project] declares
    else:
        spec = _poetry_spec(version) if isinstance(version, str) else None
    if spec is None:
        doc.unread("a version constraint that cannot be written as a specifier", name)
    else:
        doc.add(name, spec, group, marker=marker, settings=settings)


def _not_read(doc: _Doc, table: dict, key: str, what: str) -> None:
    """One Unread for a table of dependencies that is not modelled."""
    if table.get(key):
        doc.unread(f"{what} is not read", key)


def _poetry(doc: _Doc, poetry: dict) -> None:
    for key in ("requires-plugins", "build-constraints"):
        _not_read(doc, poetry, key, f"tool.poetry.{key}")
    sections = [(poetry.get("dependencies"), "main", ""), (poetry.get("dev-dependencies"), "dev", "")]
    for group, body in doc.table(poetry.get("group"), "tool.poetry.group").items():
        role = "dev" if _is_dev(group) else "main" if group == "main" else "optional"
        sections.append((doc.table(body, "a Poetry group").get("dependencies"), role, group))
    for body, group, extra in sections:
        start = len(doc.inv.requirements)
        for name, value in doc.table(body, "a Poetry dependency section").items():
            _poetry_dependency(doc, name, value, group)
        _name_extra(doc.inv, start, extra)
    sources = list(doc.tables(poetry.get("source"), "tool.poetry.source"))
    searched = sum(source.get("priority") != "explicit" for source in sources)     # PyPI counts when it is listed
    for source in sources:
        name = source.get("name")
        if "url" not in source and isinstance(name, str) and name.lower() == "pypi":
            continue
        explicit = source.get("priority") == "explicit"
        beside = not explicit and (searched > 1 or source.get("secondary") is True
                                   or source.get("priority") in ("supplemental", "secondary"))
        doc.index("source", source.get("url"), "a Poetry source", explicit, tool="poetry", shared=beside)


def _pdm(doc: _Doc, pdm: dict) -> None:
    for group, items in doc.table(pdm.get("dev-dependencies"), "tool.pdm.dev-dependencies").items():
        for item in doc.array(items, "a PDM dev group"):
            if isinstance(item, str) and item.startswith("-e "):
                doc.locals.append((1, item[3:].strip()))
            else:
                doc.requirement(item, "a PDM dev group", "dev")
    for source in doc.tables(pdm.get("source"), "tool.pdm.source"):
        kind = "find-links" if source.get("type") == "find_links" else "source"
        name = source.get("name")
        beside = kind == "source" and not (isinstance(name, str) and name.lower() == "pypi")   # PyPI stays in use
        doc.index(kind, source.get("url"), "a PDM source", tool="pdm", shared=beside)
        if source.get("verify_ssl") is False:
            doc.index("trusted-host", source.get("url"), "a PDM source")
    resolution = doc.table(pdm.get("resolution"), "tool.pdm.resolution")
    if resolution.get("overrides"):
        doc.unread("tool.pdm.resolution.overrides changes versions and is not read", "overrides")
    _not_read(doc, pdm, "overrides", "tool.pdm.overrides")


def _hatch(doc: _Doc, hatch: dict) -> None:
    _not_read(doc, doc.table(hatch.get("env"), "tool.hatch.env"), "requires", "tool.hatch.env.requires")
    for env in doc.table(hatch.get("envs"), "tool.hatch.envs").values():
        env = doc.table(env, "a Hatch environment")
        for key in ("dependencies", "extra-dependencies"):
            doc.requirements(env.get(key), "a Hatch environment", "dev")
        for matrix in doc.table(env.get("overrides"), "Hatch overrides").values():
            if "dependencies" in str(list(_keys(matrix))):
                doc.unread("Hatch dependency overrides are not read", "overrides")
    build = doc.table(hatch.get("build"), "tool.hatch.build")
    targets = [build, *(doc.table(t, "a Hatch build target")
                        for t in doc.table(build.get("targets"), "tool.hatch.build.targets").values())]
    for target in targets:
        hooks = doc.table(target.get("hooks"), "Hatch build hooks").values()
        for part in [target, *(doc.table(h, "a Hatch build hook") for h in hooks)]:
            doc.requirements(part.get("dependencies"), "a Hatch build section", "build")


def _keys(value, depth: int = 0):
    if isinstance(value, dict) and depth <= toml_min.MAX_DOTS:
        for key, inner in value.items():
            yield key
            yield from _keys(inner, depth + 1)


def _uv(doc: _Doc, uv: dict) -> None:
    _not_read(doc, uv, "extra-build-dependencies", "tool.uv.extra-build-dependencies")
    for key, group in (("dev-dependencies", "dev"), ("override-dependencies", "main"),
                       ("constraint-dependencies", "constraint"), ("build-constraint-dependencies", "constraint")):
        doc.requirements(uv.get(key), f"tool.uv.{key}", group, key == "build-constraint-dependencies")
    _uv_indexes(doc, uv)
    workspace = doc.table(uv.get("workspace"), "tool.uv.workspace")
    if workspace:
        members, exclude = ([p for p in doc.array(workspace.get(k), f"tool.uv.workspace.{k}") if isinstance(p, str)]
                            for k in ("members", "exclude"))
        doc.inv.workspaces.append((_dir(doc.rel), members, exclude))


def _uv_indexes(doc: _Doc, uv: dict) -> None:
    """The index settings of [tool.uv] or of a uv.toml."""
    for index in doc.tables(uv.get("index"), "tool.uv.index"):
        kind = "index-url" if index.get("default") is True else "source"
        doc.index(kind, index.get("url"), "a uv index", index.get("explicit") is True, tool="uv")
    for table in (uv, doc.table(uv.get("pip"), "tool.uv.pip")):
        for key, kind in (("index-url", "index-url"), ("extra-index-url", "extra-index-url"),
                          ("find-links", "find-links"), ("allow-insecure-host", "trusted-host")):
            value = table.get(key)
            for url in value if isinstance(value, list) else [] if value is None else [value]:
                doc.index(kind, url, f"tool.uv {key}")


_UV_KINDS = ("git", "url", "path", "workspace", "index")
_UV_KEYS = {*_UV_KINDS, "rev", "tag", "branch", "subdirectory", "editable", "package", "marker", "extra", "group", "lfs"}


def _uv_source(value) -> str:
    """The kind of one uv source, or "" when its shape is not known."""
    if not isinstance(value, dict) or set(value) - _UV_KEYS:
        return ""
    kinds = [k for k in _UV_KINDS if k in value]
    if len(kinds) != 1:
        return ""
    got = value[kinds[0]]
    good = got is True if kinds[0] == "workspace" else isinstance(got, str) and bool(got)
    return kinds[0] if good else ""


def _uv_sources(doc: _Doc, sources: dict, first: int, workspace: bool) -> None:
    """Join [tool.uv.sources] to the dependencies it overrides. ``first``: where this file's requirements start. A git
    or URL source gives an entry of its own with the URL and ref. The declared entry stays, for what pip installs. A
    source for a name this file does not declare gives an entry only at a workspace root, whose sources its members
    use."""
    reqs = doc.inv.requirements
    declared: dict = {}
    for at in range(first, len(reqs)):
        if reqs[at].group != "constraint" and not reqs[at].url:
            declared.setdefault(reqs[at].name, []).append(at)
    done: set = set()                  # each package once: its declared entries are walked for one spelling only
    for name, value in sources.items():
        if canonical_name(name) in done:
            doc.unread("a uv source that is a second spelling of the same package name; it is not read", name)
            continue
        done.add(canonical_name(name))
        items = value if isinstance(value, list) else [value]
        kinds = [_uv_source(item) for item in items]
        if not items or not all(kinds):
            doc.unread("a uv source override that is not understood changes where a dependency comes from", name)
            continue
        own = declared.get(canonical_name(name), [])
        group = reqs[own[0]].group if own else "main"
        # an entry is replaced only when one source applies everywhere and it is not an index
        if len(items) == 1 and kinds[0] != "index" and not {"marker", "extra", "group"} & set(items[0]):
            for at in own:
                reqs[at] = replace(reqs[at], overridden=True)
        for item, kind in zip(items, kinds):
            if kind in ("git", "url"):
                doc.unread("a git or URL dependency, whose version is not known", name)
                if not (own or workspace):
                    continue
                ref_key = next((k for k in ("rev", "tag", "branch") if isinstance(item.get(k), str)), "")
                marker = item.get("marker")
                doc.add(name, "", group, url=item[kind], vcs="git" if kind == "git" else "",
                        ref=item[ref_key] if ref_key and kind == "git" else "",
                        movable=ref_key in ("tag", "branch"), marker=marker if isinstance(marker, str) else "")
            elif kind == "path":
                if _is_local_dir(item[kind]):
                    doc.local_name(name)
                doc.locals.append((doc.at(name), item[kind]))
            elif kind == "workspace":
                doc.local_name(name)


def _dependency_groups(doc: _Doc, groups: dict) -> None:
    known = {canonical_name(g) for g in groups}
    for group, items in groups.items():
        role = "dev" if _is_dev(group) else "optional"
        start = len(doc.inv.requirements)
        for item in doc.array(items, "a dependency group"):
            if isinstance(item, dict):                      # an included group is read where it is defined
                name = item.get("include-group")
                if set(item) != {"include-group"} or not isinstance(name, str) or canonical_name(name) not in known:
                    doc.unread("a dependency group entry that is not understood")
            else:
                doc.requirement(item, "a dependency group", role)
        _name_extra(doc.inv, start, group)


def _read_pyproject(text: str, rel: str, inv: Inventory):
    doc = _Doc(text, rel, inv)
    data = _toml(doc)
    if data is None:
        return doc.locals
    first = len(inv.requirements)
    project = doc.table(data.get("project"), "[project]")
    doc.runtime("requires-python", project.get("requires-python"), "requires-python", "requires-python")
    doc.requirements(project.get("dependencies"), "[project] dependencies", "main")
    for extra, items in doc.table(project.get("optional-dependencies"), "[project] optional-dependencies").items():
        start = len(inv.requirements)
        doc.requirements(items, "an optional dependency list", _extra_group(extra)[0])
        _name_extra(inv, start, extra)
    for name in doc.array(project.get("dynamic"), "[project] dynamic"):
        if name in ("dependencies", "optional-dependencies", "requires-python"):
            doc.unread(f"[project] {name} is dynamic, so it is not read", "dynamic",
                       runtime=name == "requires-python")
    build = doc.table(data.get("build-system"), "[build-system]")
    doc.requirements(build.get("requires"), "[build-system] requires", "build")
    _dependency_groups(doc, doc.table(data.get("dependency-groups"), "[dependency-groups]"))
    tool = doc.table(data.get("tool"), "[tool]")
    for name, reader in (("poetry", _poetry), ("pdm", _pdm), ("hatch", _hatch), ("uv", _uv)):
        reader(doc, doc.table(tool.get(name), f"tool.{name}"))
    rye = doc.table(tool.get("rye"), "tool.rye")
    doc.requirements(rye.get("dev-dependencies"), "tool.rye.dev-dependencies", "dev")
    flit = doc.table(doc.table(tool.get("flit"), "tool.flit").get("metadata"), "tool.flit.metadata")
    if flit.get("requires") or flit.get("requires-extra"):
        doc.unread("tool.flit.metadata requirements are not read", "requires")
    if any("dependencies" in key for key in _keys(tool.get("pixi"))):
        doc.unread("tool.pixi dependencies are not read", "pixi")
    uv = doc.table(tool.get("uv"), "tool.uv")
    _uv_sources(doc, doc.table(uv.get("sources"), "tool.uv.sources"), first, bool(uv.get("workspace")))
    return doc.locals


# -- Pipfile and Pipfile.lock --------------------------------------------------------------------------------------
_PIPENV_MARKERS = ("os_name", "sys_platform", "platform_machine", "platform_python_implementation",
                   "platform_release", "platform_system", "platform_version", "python_version",
                   "python_full_version", "implementation_name", "implementation_version")
_PIPENV_KEYS = {*_PIPENV_MARKERS, *_VCS_KEYS, "version", "extras", "markers", "index", "ref", "editable", "path",
                "file", "subdirectory", "platform"}


def _pipfile_group(section: str, main: str) -> str:
    return "main" if section == main else "dev" if _is_dev(section) or section == "develop" else "optional"


def _pipfile_dependency(doc: _Doc, name: str, value, group: str) -> None:
    if not doc.valid_name(name):
        return
    entry = value if isinstance(value, dict) else {"version": value}
    if set(entry) - _PIPENV_KEYS:
        doc.unread("a dependency has a key that is not understood", name)
    marker = _marker(entry, ("markers", *_PIPENV_MARKERS))
    vcs = next((k for k in _VCS_KEYS if k in entry), "")
    path = entry.get("path", entry.get("file"))
    if vcs or (isinstance(path, str) and "://" in path):
        url = entry[vcs] if vcs else path
        ref = entry.get("ref")
        if isinstance(url, str):
            doc.add(name, "", group, url=url, vcs=vcs, ref=ref if isinstance(ref, str) else "", marker=marker)
        doc.unread("a git or URL dependency, whose version is not known", name)
    elif "path" in entry or "file" in entry:
        if isinstance(path, str) and path:
            if _is_local_dir(path):
                doc.local_name(name)
            doc.locals.append((doc.at(name), path))
        else:
            doc.unread("a local path that cannot be read", name)
    else:
        version = entry.get("version", "*")
        if isinstance(version, str) and version.strip():
            doc.add(name, "" if version.strip() == "*" else version.strip(), group, marker=marker)
        else:
            doc.unread("a version that cannot be read", name)


def _pipenv_sources(doc: _Doc, value) -> None:
    sources = list(doc.tables(value, "the Pipfile sources"))
    beside = len({str(source.get("url")) for source in sources}) > 1
    for source in sources:
        doc.index("source", source.get("url"), "a Pipfile source", tool="pipfile", shared=beside)
        if source.get("verify_ssl") is False:
            doc.index("trusted-host", source.get("url"), "a Pipfile source")


def _pipenv_requires(doc: _Doc, value) -> None:
    requires = doc.table(value, "the Pipfile requires section")
    for key in ("python_version", "python_full_version"):
        doc.runtime("pipfile", requires.get(key), key, key)


def _read_pipfile(text: str, rel: str, inv: Inventory):
    doc = _Doc(text, rel, inv)
    data = _toml(doc)
    for section, body in (data or {}).items():
        if section == "source":
            _pipenv_sources(doc, body)
        elif section == "requires":
            _pipenv_requires(doc, body)
        elif section not in ("scripts", "pipenv"):         # packages, dev-packages and custom categories
            group = _pipfile_group(section, "packages")
            for name, value in doc.table(body, "a Pipfile package section").items():
                _pipfile_dependency(doc, name, value, group)
    return doc.locals


def _no_duplicates(pairs: list) -> dict:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("duplicate key")
    return out


def _json(doc: _Doc):
    depth = 0
    for m in _JSON_SHAPE.finditer(doc.text):
        if m[0] in "[{":
            depth += 1
            if depth > toml_min.MAX_DEPTH:
                doc.unread("nested too deeply to read")
                return None
        elif m[0] in "]}":
            depth -= 1
    try:
        return json.loads(doc.text, object_pairs_hook=_no_duplicates)
    except (ValueError, RecursionError):
        doc.unread("not readable as JSON, or has a key twice")
        return None


def _locked_entry(doc: _Doc, name: str, version, *, group: str, hashes: bool, vcs: str = "", ref="",
                  unpublished: bool = False) -> None:
    """A git entry may have no version; any other must have one."""
    if not (isinstance(version, str) and version.strip()):
        if not vcs or version not in (None, ""):
            doc.unread("a lock package without a version that can be read", name)
            return
        version = ""
    doc.inv.locked.append(Locked(canonical_name(name), version.strip(), doc.rel, doc.at(name), hashes=hashes,
                                 group=group, vcs=vcs, ref=ref if isinstance(ref, str) else "",
                                 unpublished=unpublished))


def _read_pipfile_lock(text: str, rel: str, inv: Inventory):
    doc = _Doc(text, rel, inv)
    data = _json(doc)
    if data is None:
        return
    if not isinstance(data, dict) or not isinstance(data.get("default"), dict):
        doc.unread("not the layout of a Pipfile.lock")
        if not isinstance(data, dict):
            return
    meta = doc.table(data.get("_meta"), "_meta")
    if meta.get("pipfile-spec", 6) != 6:
        doc.unread("a Pipfile.lock layout version that is not known", "pipfile-spec")
    _pipenv_sources(doc, meta.get("sources"))
    _pipenv_requires(doc, meta.get("requires"))
    for section, body in data.items():
        if section == "_meta":
            continue
        group = _pipfile_group(section, "default")
        for name, entry in doc.table(body, "a Pipfile.lock section").items():
            if not doc.valid_name(name):
                continue
            if not isinstance(entry, dict):
                doc.unread("a lock entry that is not an object", name)
                continue
            vcs = next((k for k in _VCS_KEYS if k in entry), "")
            if not vcs and ("path" in entry or "file" in entry) and _is_local_dir(entry.get("path", entry.get("file"))):
                doc.local_name(name)
                continue                                    # this project or another local one
            version = entry.get("version")
            if version is not None:
                version = version[2:].lstrip("=") if isinstance(version, str) and version.startswith("==") else 0
            _locked_entry(doc, name, version, group=group, hashes=bool(entry.get("hashes")), vcs=vcs,
                          ref=entry.get("ref"), unpublished="path" in entry or "file" in entry)


# -- poetry.lock, uv.lock and pdm.lock -----------------------------------------------------------------------------
def _lock(doc: _Doc, version, known: tuple) -> tuple[dict, list]:
    """(the document, its packages). ``version`` picks the layout version out of the document."""
    data = _toml(doc)
    if data is None:
        return {}, []
    got = version(data)
    unknown = got is not None and str(got).partition(".")[0] not in known
    if unknown or (got is None and "package" not in data):
        doc.unread("a lock layout version that is not known, so packages may be missed")
    packages = [p for p in doc.tables(data.get("package"), "the package list") if doc.valid_name(p.get("name"))]
    return data, packages


def _metadata(data: dict) -> dict:
    got = data.get("metadata")
    return got if isinstance(got, dict) else {}


def _groups_of(names, optional: bool = False) -> str:
    """The group of a locked package by the groups the lock lists it under."""
    names = [n for n in names if isinstance(n, str)]
    if names and not {"main", "default"} & set(names):
        return "dev" if all(_is_dev(n) for n in names) else "optional"
    return "optional" if optional else "main"


def _read_poetry_lock(text: str, rel: str, inv: Inventory):
    doc = _Doc(text, rel, inv)
    data, packages = _lock(doc, lambda d: _metadata(d).get("lock-version"), ("1", "2"))
    files = doc.table(_metadata(data).get("files"), "metadata.files")
    for package in packages:
        name = package["name"]
        source = doc.table(package.get("source"), "a package source")
        kind = source.get("type")
        if kind == "directory" and _is_local_dir(source.get("url")):
            doc.local_name(name)
            continue
        vcs = kind if kind in _VCS_KEYS else ""
        category = package.get("category")
        groups = package.get("groups", [category] if isinstance(category, str) else [])
        _locked_entry(doc, name, package.get("version"), vcs=vcs, unpublished=kind in ("url", "file", "directory"),
                      ref=source.get("resolved_reference", source.get("reference")) if vcs else "",
                      group=_groups_of(doc.array(groups, "package groups"), package.get("optional") is True),
                      hashes=bool(package.get("files") or files.get(name)))


def _read_uv_lock(text: str, rel: str, inv: Inventory):
    doc = _Doc(text, rel, inv)
    _, packages = _lock(doc, lambda d: d.get("version"), ("1",))
    for package in packages:
        source = doc.table(package.get("source"), "a package source")
        if any(_is_local_dir(source.get(k)) for k in ("editable", "virtual", "directory")):
            doc.local_name(package["name"])
            continue                                        # this project, a workspace member or a local one
        vcs, ref = "", ""
        if "git" in source:
            vcs = "git"
            if not isinstance(source["git"], str):
                doc.unread("a git source that cannot be read", package["name"])
            ref = str(source["git"]).partition("#")[2]
        files = [package.get("sdist"), *doc.array(package.get("wheels"), "package wheels")]
        unpublished = any(k in source for k in ("url", "path", "directory", "editable", "virtual"))
        _locked_entry(doc, package["name"], package.get("version"), vcs=vcs, ref=ref, group="main",
                      unpublished=unpublished,
                      hashes=any(isinstance(f, dict) and f.get("hash") for f in files))


def _read_pdm_lock(text: str, rel: str, inv: Inventory):
    doc = _Doc(text, rel, inv)
    data, packages = _lock(doc, lambda d: _metadata(d).get("lock_version"), ("2", "3", "4"))
    files = doc.table(_metadata(data).get("files"), "metadata.files")
    for package in packages:
        name, version = package["name"], package.get("version")
        vcs = next((k for k in _VCS_KEYS if k in package), "")
        if not vcs and "path" in package and _is_local_dir(package["path"]):
            doc.local_name(name)
            continue                                        # this project or another local one
        _locked_entry(doc, name, version, vcs=vcs, ref=package.get("revision", package.get("ref")) if vcs else "",
                      unpublished="url" in package or "path" in package,
                      group=_groups_of(doc.array(package.get("groups"), "package groups")),
                      hashes=bool(package.get("files") or files.get(f"{name} {version}")))


# -- dependency files in formats that are not read -----------------------------------------------------------------
_PYLOCK = re.compile(r"pylock(?:\.[^.]+)?\.toml")
_CONDA = ("environment.yml", "environment.yaml")
_NOT_A_FORMAT = "not a format this check reads"


def _read_pylock(text: str, rel: str, inv: Inventory) -> None:
    inv.unread.append(Unread(rel, 1, _NOT_A_FORMAT))


_CONDA_KEY = re.compile(r"""(?:dependencies|"dependencies"|'dependencies')[ \t]*:""")
_YAML_TOKEN = re.compile(r""""(?:[^"\\]+|\\[\s\S])*"?|'[^']*'?|#[^\n]*|[\[\]{},:]|[^\s\[\]{},:"'#][^\s\[\]{},:]*""")


def _flow_key(text: str, start: int) -> int | None:
    """Where the flow mapping that opens at ``start`` has its own ``dependencies`` key, else None."""
    depth, key_next, found = 0, False, None
    for m in _YAML_TOKEN.finditer(text, start):
        token = m[0]
        if token.startswith("#"):
            continue
        if found is not None and token == ":":
            return found
        found = None
        if token in ("{", "["):
            depth += 1
            key_next = depth == 1
        elif token in ("}", "]"):
            depth -= 1
            if depth <= 0:
                return None
        elif token == ",":
            key_next = depth == 1
        else:
            if key_next and token.strip("\"'") == "dependencies":
                found = m.start()
            key_next = False
    return None


def _conda_dependencies(text: str) -> int | None:
    """The line of the root ``dependencies`` key, else None. The root is the least indented level."""
    content = []                                            # (line number, indent, offset of the text, text)
    offset = 0
    for number, line in enumerate(text.split("\n"), 1):
        line = line.rstrip("\r")
        body = line.lstrip(" \t")
        indent = len(line) - len(body)
        if indent == 0 and (body == "---" or body.startswith("--- ")):
            body = body[3:].lstrip(" \t")
            indent = 0 if body.startswith("{") else indent
            if not body.startswith("{"):
                body = ""
        if body and not body.startswith(("#", "%", "{%", "{{", "{#")) and body != "...":     # {%: a template's own line
            content.append((number, indent, offset + len(line) - len(body), body))
        offset = text.find("\n", offset) + 1
    if not content:
        return None
    if content[0][3].startswith("{"):
        at = _flow_key(text, content[0][2])
        return None if at is None else text.count("\n", 0, at) + 1
    root = min(indent for _, indent, _, _ in content)
    return next((number for number, indent, _, body in content if indent == root and _CONDA_KEY.match(body)), None)


def _read_unread(text: str, rel: str, inv: Inventory) -> None:
    inv.unread.append(Unread(rel, 1, _NOT_A_FORMAT))


def _is_unread_lock(rel: str) -> bool:
    """A list of pins in a place this check does not read by name. It is read when another file includes it."""
    directory, _, name = rel.lower().rpartition("/")
    return name == "requirements.lock" or directory.rpartition("/")[2] == "requirements.d" and name.endswith(".txt")


def _read_conda(text: str, rel: str, inv: Inventory) -> None:
    """Only one that lists dependencies: other tools use the same file name."""
    number = _conda_dependencies(text)
    if number is not None:
        inv.unread.append(Unread(rel, number, _NOT_A_FORMAT))


# -- dispatch ------------------------------------------------------------------------------------------------------
# lower-case file name -> (what the file counts as: "manifest", "lockfile", "runtime", "config" for index settings,
# or "" when the reader decides;
# reader(text, rel, inventory), which may return (line, local path) pairs to check)
READERS = {
    "setup.py": ("manifest", _read_setup_py),
    "setup.cfg": ("", _read_setup_cfg),
    "runtime.txt": ("runtime", _runtime_reader("runtime.txt")),
    ".python-version": ("runtime", _runtime_reader(".python-version")),
    "pyproject.toml": ("manifest", _read_pyproject),
    "pipfile": ("manifest", _read_pipfile),
    "pipfile.lock": ("lockfile", _read_pipfile_lock),
    "poetry.lock": ("lockfile", _read_poetry_lock),
    "uv.lock": ("lockfile", _read_uv_lock),
    "pdm.lock": ("lockfile", _read_pdm_lock),
    "pip.conf": ("config", _read_pip_conf),
    "pip.ini": ("config", _read_pip_conf),
    "uv.toml": ("config", _read_uv_toml),
    **{name: ("runtime", _read_template)
       for name in ("template.yaml", "template.yml", "serverless.yml", "serverless.yaml")},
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
    if _PYLOCK.fullmatch(name):
        return "", _read_pylock
    if name in _CONDA:
        return "", _read_conda
    if _is_unread_lock(rel):
        return "", _read_unread
    return ("runtime", _read_dockerfile) if _is_dockerfile(name) else None


def is_runtime_file(rel: str) -> bool:
    """A file that says which Python is used, not what the project depends on."""
    got = None if _name_role(rel) else _reader_for(rel)
    return got is not None and got[0] == "runtime"


_REDIRECTS = (stat.IO_REPARSE_TAG_SYMLINK, stat.IO_REPARSE_TAG_MOUNT_POINT) if os.name == "nt" else ()


def has_manifest(root: Path) -> bool:
    """Whether a dependency file is named anywhere under the root outside the skipped directories. Names only: it
    runs for every target without Python source, stops at the first hit and never raises."""
    pending: list[tuple[str, str]] = [(os.fspath(root), "")]
    while pending:
        directory, prefix = pending.pop()
        try:
            with os.scandir(directory) as entries:
                for entry in entries:
                    name, rel = entry.name, prefix + entry.name
                    link = entry.is_symlink() or (os.name == "nt"
                                                  and entry.stat(follow_symlinks=False).st_reparse_tag in _REDIRECTS)
                    if link and name.lower() == "requirements" and entry.is_dir():
                        return True                          # not walked; the inventory lists its files
                    if not link and entry.is_dir(follow_symlinks=False):
                        skip = (name in _SKIP_DIRS or name in _EXTRA_SKIP or name.endswith(".egg-info")
                                or (name in _VENV_NAMES and _is_venv_dir(Path(entry.path))))
                        if not skip:
                            pending.append((entry.path, rel + "/"))
                    elif _name_role(rel) or _is_dependency_name(name.lower()) or _is_unread_lock(rel):
                        return True
        except (OSError, ValueError):
            continue
    return False


def _is_dependency_name(name: str) -> bool:
    got = READERS.get(name)
    if got is not None:
        return got[0] not in ("runtime", "config")
    return name in _CONDA or _PYLOCK.fullmatch(name) is not None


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

    not_read: list[tuple[str, str | None]] = []
    for dirpath, dirnames, filenames in walk(root, not_read, onerror=failed):
        here = Path(dirpath)
        parts = here.relative_to(root).parts
        keep = []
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
                    keep.append(d)
                elif d.lower() == "requirements":
                    found += [(p, f"{rel}/{p.name}") for p in sorted(path.iterdir()) if p.is_file()]
            except (OSError, RuntimeError, ValueError) as ex:
                scan.unread(rel, 1, f"directory could not be listed ({type(ex).__name__})")
        dirnames[:] = keep
        found += [(here / name, "/".join(parts + (name,))) for name in sorted(filenames)]
    # links to a folder read under its own path need nothing more
    for link, real in not_read:
        if real is None or scan.inside(Path(real)) is None:
            scan.unread(Path(link).relative_to(root).as_posix(), 1, "a link whose folder cannot be read; not read")
    return found


def _mark_cut_urls(inv: Inventory) -> None:
    """A URL wrapped or split inside its user info leaves ``scheme://token`` here and ``rest@host`` as the next entry.
    Such a first part is marked, so that nothing takes the token for a host."""
    wrapped = {(r.file, r.line) for r in inv.requirements
               if not r.name and r.url and not _SCHEMED.match(r.url)}
    wrapped |= {(u.file, u.line) for u in inv.unread if u.why == _NOT_A_REQUIREMENT}
    wrapped |= inv.rests
    if not (wrapped or inv.spaced):
        return

    def marked(entry):
        url = entry.url
        # nothing but a host, or cut right after a "/": the rest is on the line, or on one of the next two
        start = "://" in url and ("/" not in url.partition("://")[2] or url.endswith("/"))
        start = start or (getattr(entry, "kind", "") == "trusted-host" and "/" not in url)     # a bare host
        if url and ((entry.file, entry.line) in inv.spaced or start and any(
                (entry.file, entry.line + n) in wrapped for n in range(3))):
            return replace(entry, cut=True)
        return entry

    inv.requirements = [marked(r) for r in inv.requirements]
    inv.indexes = [marked(s) for s in inv.indexes]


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
    unless_included = []
    for path, rel, reader in others:
        if reader is _read_unread:
            unless_included.append((path, rel))
            continue
        text, why = _read(path)
        if text is None:
            scan.unread(rel, 1, why)
            continue
        try:
            for line, value in reader(text, rel, inv) or ():
                scan.local(_File(rel, path), line, value)
        except Exception as ex:
            scan.unread(rel, 1, f"could not be read ({type(ex).__name__})")
    try:
        scan.requirement_files()
    except Exception as ex:
        scan.unread(".", 1, f"requirements files could not all be grouped ({type(ex).__name__})")
    for path, rel in unless_included:
        if scan.inside(path) not in scan.files:
            _read_unread("", rel, inv)
    _mark_cut_urls(inv)
    inv.unread += [Unread(file, line, _NO_NAME) for file, line in
                   dict.fromkeys((e.file, e.line) for e in [*inv.requirements, *inv.locked] if e.unnamed)]
    inv.manifests = sorted(set(inv.manifests))
    inv.lockfiles = sorted(set(inv.lockfiles))
    project.__dict__["_inventory"] = inv
    return inv
