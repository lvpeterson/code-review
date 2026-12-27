"""PY-SCA-002..006: how Python dependencies are declared, where they come from and what installing them runs.

The inventory, the lock coverage rule and the analysis cache are those of ``rules_sca``. No URL is ever quoted as
written: ``safe_url`` keeps the scheme and host and nothing else, because the user part, path and query of an index or
repository URL can each hold a token. Nothing is executed, imported or fetched.

002 and 005 are REVIEW low for a library. Any finding under a test or example directory is REVIEW low.
"""
from __future__ import annotations

import ast
import configparser
import fnmatch
import ipaddress
import os
import posixpath
import re

from checks.py import manifests, toml_min
from checks.py.callgraph import _dotted
from checks.py.parse import quiet_parse
from checks.py.project import PyProject
from checks.py.rulebase import py_finding
from checks.py.rules_sca import _NOT_REQUIREMENTS, _TEST_DIRS, _analysis, _clauses, _count
from checks.py.pep440 import matches
from core.models import Finding

REVIEW = "REVIEW"
_LEVEL = {"low": 0, "medium": 1, "high": 2}
_LISTED = 10
_SENSITIVE = frozenset(
    "django flask werkzeug jinja2 markupsafe itsdangerous starlette fastapi python-multipart pyyaml requests urllib3 "
    "cryptography pyjwt python-jose pillow lxml gunicorn uvicorn sqlalchemy psycopg2 psycopg2-binary "
    "djangorestframework aiohttp paramiko".split())
_INSTALLED = ("main", "optional")


def _finding(rule: str, severity: str, title: str, description: str, file: str, line: int,
             reasons=()) -> Finding:
    """``reasons`` are why a person has to look; any of them makes the finding REVIEW."""
    reasons = list(reasons)
    if any(part.lower() in _TEST_DIRS for part in file.split("/")[:-1]):
        severity = "low"
        reasons.append("the file is under a test or example directory")
    if reasons:
        description += f" Review: {'; '.join(reasons)}."
    return py_finding(rule, severity, title, description, file, line, confidence=REVIEW if reasons else None)


def _listed(items: list) -> str:
    shown = "; ".join(items[:_LISTED])
    return shown + (f"; and {len(items) - _LISTED} more" if len(items) > _LISTED else "")


# -- URLs -----------------------------------------------------------------------------------------------------------
_SCHEMES = frozenset(
    "http https ftp ftps git ssh svn git+https git+http git+ssh git+git git+file hg+http hg+https hg+ssh "
    "hg+static-http svn+http svn+https svn+ssh svn+svn bzr+http bzr+https bzr+ssh bzr+sftp bzr+ftp host".split())
# [user-info@]host[:port], then the end or the start of the path, query or fragment. Linear: each part is one run.
_AUTHORITY = re.compile(r"(?:[^/\\?#@\s\x00-\x1f\x7f]*@)?(\[[0-9A-Fa-f:.]{2,45}\]|[A-Za-z0-9.-]{1,253})"
                        r"(?::([0-9]{1,5}))?(?=[/?#]|\Z)")
_REF = re.compile(r"[^@:\\\s]+")
_HOSTLIKE = re.compile(r"(?i)localhost|[a-z0-9.-]*\.[a-z]{2,}|[0-9]{1,3}(?:\.[0-9]{1,3}){3}")
_BRANCH_PREFIXES = frozenset("release releases feature features bugfix hotfix fix refs heads tags users dependabot "
                             "renovate".split())


def _without_ref(url: str, ref: str) -> str:
    """The URL without the ``@ref`` the reader split off, only when that is plainly a ref after a repository path.
    Otherwise it may be the host behind a token or password that holds ``/``: a ref that reads as a host name, or with
    a ``/`` that does not start like a branch name, or after a path of one part that is not ``*.git``."""
    base, mark, fragment = url.partition("#")
    if not (base.endswith("@" + ref) and _REF.fullmatch(ref)):
        return url
    first, slash, _ = ref.partition("/")
    if _HOSTLIKE.fullmatch(first) or (slash and first.lower() not in _BRANCH_PREFIXES):
        return url
    path = base[:-len(ref) - 1].partition("://")[2].partition("/")[2].rstrip("/")
    if not (path.endswith(".git") or "/" in path):
        return url
    return base[:-len(ref) - 1] + mark + fragment


def _authority(url: str):
    """The match of a URL's authority, only when the whole text has the one strict form: nothing before the host
    but user info, and no ``@`` anywhere after it (a password holding ``/``, ``?`` or ``#`` moves the rest of itself
    out of the authority). None otherwise."""
    scheme, separator, rest = url.partition("://")
    if not separator or len(scheme) > 20 or scheme.lower() not in _SCHEMES:
        return None
    found = _AUTHORITY.match(rest)
    if not found or rest.find("@", found.end()) >= 0 or (found[2] and not 0 < int(found[2]) <= 65535):
        return None
    return found


def safe_url(url: str, ref: str = "") -> str:
    """``scheme://host[:port]``, with ``***@`` for user info, or "" when the host is not positively known to be one.
    The path, query and fragment are never shown. ``ref`` is the VCS ref the reader split off the URL. When an "@"
    follows the host, as before a ref, what reads as the host may be a user and the start of a password with a "/",
    so it needs more proof: a dot, ``localhost``, an IP address, or a path that ends in ``.git``."""
    whole = url
    if ref:
        url = _without_ref(url, ref)
    found = _authority(url)
    if not found:
        return ""
    if url != whole:
        host, path = found[1], re.split("[?#]", url.partition("://")[2][found.end():], maxsplit=1)[0]
        if not ("." in host or host.startswith("[") or host.lower() == "localhost" or path.rstrip("/").endswith(".git")):
            return ""
    user = "***@" if found.start(1) else ""
    port = f":{found[2]}" if found[2] else ""
    return f"{url.partition('://')[0]}://{user}{found[1]}{port}"


def _loopback(url: str) -> bool:
    found = _authority(url)
    if not found:
        return False
    host = found[1].strip("[]").lower()
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


# -- projects -------------------------------------------------------------------------------------------------------
def _project_dir(file: str) -> str:
    directory = posixpath.dirname(file)
    return posixpath.dirname(directory) if posixpath.basename(directory).lower() == "requirements" else directory


def _text_of(project: PyProject, rel: str) -> str:
    """The file's text, or "" when it is absent. Raises ValueError when it is there and cannot be read."""
    path = project.root / rel
    if not os.path.lexists(path):
        return ""
    real, root = path.resolve(), project.root.resolve()
    if root not in real.parents:
        raise ValueError("outside the scan root")
    text, why = manifests._read(real)
    if text is None:
        raise ValueError(why)
    return text


def _table(value) -> dict:
    return value if isinstance(value, dict) else {}


def _packaging(project: PyProject, directory: str) -> tuple[str, bool, bool]:
    """(the project's own name, it has a build backend, it may be an application) from the packaging files of one
    directory. What cannot be read may be an application."""
    cache = project.__dict__.setdefault("_py_packaging", {})
    got = cache.get(directory)
    if got is None:
        try:
            got = _read_packaging(project, directory)
        except (OSError, ValueError, SyntaxError, RecursionError, MemoryError, configparser.Error,
                toml_min.TomlError):
            got = ("", False, True)
        cache[directory] = got
    return got


def _read_packaging(project: PyProject, directory: str) -> tuple[str, bool, bool]:
    name, backend, application = "", False, False
    join = (directory + "/").lstrip("/")
    text = _text_of(project, join + "pyproject.toml")
    if text:
        data = toml_min.load(text)
        table, tool = _table(data.get("project")), _table(data.get("tool"))
        poetry, build = _table(tool.get("poetry")), _table(data.get("build-system"))
        name = table.get("name") or poetry.get("name") or ""
        backend = bool(build.get("build-backend") or build.get("requires"))
        points = _table(table.get("entry-points"))
        application = bool(table.get("scripts") or table.get("gui-scripts") or poetry.get("scripts")
                           or points.get("console_scripts") or points.get("gui_scripts")
                           or poetry.get("package-mode") is False or _table(tool.get("uv")).get("package") is False)
    text = _text_of(project, join + "setup.cfg")
    if text:
        if any(len(line) > manifests.MAX_CFG_LINE for line in text.split("\n")):
            raise ValueError("line too long")
        parser = configparser.ConfigParser(interpolation=None, default_section="\n")
        parser.read_string(text)
        name = name or parser.get("metadata", "name", fallback="")
        entry_points = parser.get("options.entry_points", "console_scripts", fallback="") + parser.get(
            "options.entry_points", "gui_scripts", fallback="")
        application = application or bool(entry_points.strip() or parser.get("options", "scripts", fallback=""))
    text = _text_of(project, join + "setup.py")
    if text:
        calls, _ = manifests._setup_calls(quiet_parse(text))
        for call in calls:
            backend = True
            for keyword in call.keywords:
                value = keyword.value
                if keyword.arg is None or keyword.arg == "scripts":
                    application = True
                elif keyword.arg == "name":
                    name = name or (value.value if isinstance(value, ast.Constant) else "?")
                elif keyword.arg == "entry_points":
                    application = application or not isinstance(value, (ast.Dict, ast.Constant)) or any(
                        isinstance(n, ast.Constant) and isinstance(n.value, str)
                        and ("console_scripts" in n.value or "gui_scripts" in n.value) for n in ast.walk(value))
    return (name if isinstance(name, str) else ""), backend, application


def is_library(project: PyProject, directory: str) -> bool:
    """Whether the directory holds a distributable library and nothing that runs as an application."""
    cache = project.__dict__.setdefault("_py_is_library", {})
    got = cache.get(directory)
    if got is None:
        got = cache[directory] = _is_library(project, directory)
    return got


def _is_library(project: PyProject, directory: str) -> bool:
    try:
        names = [entry.lower() for entry in os.listdir(project.root / directory)]
    except (OSError, ValueError):
        return False
    if any(n == "manage.py" or n == "procfile" or n.startswith("procfile.") or manifests._is_dockerfile(n)
           for n in names):
        return False
    name, backend, application = _packaging(project, directory)
    return bool(name) and backend and not application


def _library_reason(project: PyProject, directory: str) -> list:
    if not is_library(project, directory):
        return []
    return ["this looks like a library, where ranges are normal and pins belong to the application that uses it"]


def _own_name(project: PyProject, file: str) -> str:
    return manifests.canonical_name(_packaging(project, _project_dir(file))[0])


# -- locks and pins -------------------------------------------------------------------------------------------------
def _unreadable_locks(got) -> set:
    """Directories with a lockfile that gave no package because it could not be read."""
    unread = {u.file for u in got.inv.unread}
    read = {e.file for e in got.inv.locked}
    out = {_project_dir(f) for f in got.inv.lockfiles if f in unread and f not in read}
    return out | {_project_dir(f) for f in unread if manifests._PYLOCK.fullmatch(posixpath.basename(f).lower())}


def _above(directory: str):
    while True:
        yield directory
        if not directory:
            return
        directory = posixpath.dirname(directory)


def _specs(got) -> dict:
    """file -> {name: the specifiers it is declared with} for entries from an index."""
    by_file: dict = {}
    for r in got.inv.requirements:
        if r.name and not r.url and not r.vcs:
            by_file.setdefault(r.file, {}).setdefault(r.name, []).append(r.spec)
    return by_file


def _exact(names: dict) -> dict:
    """name -> the versions it is pinned at, for names with only exact pins."""
    pins = {}
    for name, specs in names.items():
        versions = [_clauses(s)[1] for s in specs]
        if None not in versions:
            pins[name] = set(versions)
    return pins


def _compiled(got) -> tuple[set, dict, set]:
    """pip-compile pairs, an x.in beside an x.txt that pins every name in it and in the .in files it includes: (those
    .in files, directory -> names the .txt files of such pairs pin, (directory, name) declared in an .in file that is
    not compiled after all). An .in file that is included is compiled only when every file that includes it is itself
    compiled, or pins all of the names it brings in."""
    by_file = _specs(got)
    candidates: dict = {}                  # .in file of a pair -> the pins of its .txt
    pairs: list = []
    for file in by_file.keys() | got.inv.includes.keys():
        stem, _, extension = file.rpartition(".")
        if extension.lower() != "in" or stem + ".txt" not in by_file:
            continue
        pinned_at = _exact(by_file[stem + ".txt"])
        layers = [f for f in got.includes(file) if f.lower().endswith(".in")]
        if all(_satisfies(pinned_at.get(name), specs)
               for layer in layers for name, specs in by_file.get(layer, {}).items()):
            pairs.append((layers, pinned_at))
            candidates.update(dict.fromkeys(layers))
    includers: dict = {}
    for file, targets in got.inv.includes.items():
        for target in targets:
            includers.setdefault(target, set()).add(file)
    exact: dict = {}                       # file -> its own exact pins
    budget = manifests.MAX_ITEMS * 10      # of names looked up; beyond it nothing more counts as pinned

    def pins_all(file: str, layer: str) -> bool:
        nonlocal budget
        pinned = exact.get(file)
        if pinned is None:
            pinned = exact[file] = _exact(by_file.get(file, {}))
        for brought in got.includes(layer):
            budget -= 1
            for name, specs in by_file.get(brought, {}).items():
                budget -= 1
                if budget < 0 or not _satisfies(pinned.get(name), specs):
                    return False
        return budget >= 0

    # a file that is not compiled and pins too little uncovers what it includes, and so on downwards
    todo = [f for f in candidates
            if any(i not in candidates and not pins_all(i, f) for i in includers.get(f, ()))]
    loose = set(todo)
    while todo:
        file = todo.pop()
        for target in got.inv.includes.get(file, ()):
            if target in candidates and target not in loose and not pins_all(file, target):
                loose.add(target)
                todo.append(target)
    pins: dict = {}
    for layers, pinned_at in pairs:
        for layer in layers:
            if layer not in loose:
                pins.setdefault(_project_dir(layer), set()).update(pinned_at)
    uncovered = {(_project_dir(f), name) for f in loose for name in by_file.get(f, {})}
    return candidates.keys() - loose, pins, uncovered


_OUTPUT_DIRS = frozenset({"requirements", "requirements.d"})
# the marker ``poetry export`` puts on every line: the project's own range of Python versions
_PYTHON_RANGE = re.compile(r"""python(?:_full)?_version ?>=? ?["'][0-9.]{1,12}["']"""
                           r"""(?: and python(?:_full)?_version ?<=? ?["'][0-9.]{1,12}["'])?""")
_MAX_OUTPUTS = 16                          # compiled files looked at for one manifest
# a compiled file named for one of these covers only the extra or group of its name
_PURPOSES = frozenset("test tests testing ci tox nox build typing types mypy lint docs doc dev windows win macos "
                      "linux lambda aws bench release tools".split())
_MAIN_LABELS = frozenset("main base prod production default common all app".split())
_WORD_BREAK = re.compile(r"[^a-z0-9]+")


def _label(file: str) -> str:
    """What a compiled file is named for: its name without the word "requirements", or ""."""
    stem = posixpath.basename(file).lower().rpartition(".")[0]
    return "-".join(w for w in _WORD_BREAK.split(stem) if w and not w.startswith("requirements"))


def _purpose(label: str) -> bool:
    return not _PURPOSES.isdisjoint(label.split("-"))


def _is_main_file(label: str, own: str, only: bool) -> bool:
    """Whether a compiled file's name says, or does not deny, that it pins what is installed. ``own`` is the
    project's name and ``only`` says it is the one compiled file of the project."""
    if not label or label in _MAIN_LABELS or (label == own and own not in _PURPOSES):
        return True
    return only and not _purpose(label)


def _pinned_by_outputs(project: PyProject, got) -> tuple[set, dict, dict]:
    """pyproject.toml, setup.py and setup.cfg against the compiled files of the same project: a requirements .txt in
    the manifest's directory or in its ``requirements``/``requirements.d`` subdirectory that pins everything it lists
    and was read in full. Returns ((manifest, name) pinned there, directory -> names that count as locked,
    directory -> names declared there that are not covered). A name is covered only when one such file pins it at a
    version every declared range allows. Main names come from the one file that pins most of them, of those
    ``_is_main_file`` accepts, so a file for tests or for one platform does not stand for what is installed. A file
    named for a purpose covers only the extra or group of that name. A Pipfile also keeps the older rule: its own
    directory, and every main name."""
    unread = {u.file for u in got.inv.unread}
    entries: dict = {}                     # file -> (name, version, marker) of what it lists
    loose: set = set()                     # files that list something from an index without pinning it
    for r in got.inv.requirements:
        if r.group != "constraint" and not (r.url or r.vcs):
            version = _clauses(r.spec)[1]
            if not r.name or version is None:
                loose.add(r.file)
            else:
                entries.setdefault(r.file, []).append((r.name, version, r.marker))
    in_directory: dict = {}                # directory -> requirements .txt files there
    below: dict = {}                       # directory -> those in its requirements subdirectories
    for file in sorted(entries.keys() | got.inv.includes.keys()):
        role = manifests._name_role(file)
        if file.lower().endswith(".txt") and role in (manifests._MAIN, manifests._DEV):
            directory = posixpath.dirname(file)
            in_directory.setdefault(directory, []).append(file)
            if posixpath.basename(directory).lower() in _OUTPUT_DIRS:
                below.setdefault(posixpath.dirname(directory), []).append(file)
    cache: dict = {}

    def pins_of(file: str):
        """name -> {(version, marker)}, or None when the file is not a compiled output."""
        if file not in cache:
            parts = got.includes(file)
            pins = None
            if not (parts & unread or parts & loose):
                pins = {}
                for part in parts:
                    for name, version, marker in entries.get(part, ()):
                        pins.setdefault(name, set()).add((version, marker))
            cache[file] = pins
        return cache[file]

    declared: dict = {}                    # manifest -> name -> its entries
    for r in got.inv.requirements:
        if r.name and not (r.url or r.vcs or r.settings or r.overridden) and r.group in _INSTALLED \
                and posixpath.basename(r.file).lower() in _NOT_REQUIREMENTS:
            declared.setdefault(r.file, {}).setdefault(r.name, []).append(r)
    covered: set = set()
    used: dict = {}                        # directory -> names its compiled outputs pin
    uncovered: dict = {}                   # directory -> names declared there and not covered
    for file, names in declared.items():
        directory, own = posixpath.dirname(file), _own_name(project, file)
        pipfile = posixpath.basename(file).lower() == "pipfile"
        found = in_directory.get(directory, []) + ([] if pipfile else below.get(directory, []))
        outputs = [(f, _label(f), pins) for f in found[:_MAX_OUTPUTS] if (pins := pins_of(f)) is not None]
        only = len(found) <= _MAX_OUTPUTS and len(outputs) == 1
        wanted = {n: e for n, e in names.items() if n != own and not _is_local(project, got, file, n)}
        main = {n: [r for r in e if r.group == "main"] for n, e in wanted.items()}
        main = {n: e for n, e in main.items() if e}
        best, matched = None, set()
        for f, label, pins in outputs:
            if _is_main_file(label, own, only):
                got_here = {n for n, e in main.items() if _pinned(pins.get(n), e)}
                if len(got_here) > len(matched):
                    best, matched = (f, pins), got_here
        if pipfile and len(matched) < len(main):
            best, matched = None, set()
            wanted = {} if main else wanted
        sources = dict([best] if best else [])
        here = set()
        for name, listed in wanted.items():
            optional = [r for r in listed if r.group != "main"]
            if name in main and name not in matched:
                continue
            if optional:
                by_extra: dict = {}
                for r in optional:
                    by_extra.setdefault(r.extra, []).append(r)
                found_in = [next(((f, pins) for f, label, pins in outputs
                                  if (not _purpose(label) or label == extra) and _pinned(pins.get(name), listed_there)),
                                 None) for extra, listed_there in by_extra.items()]
                if None in found_in or (pipfile and not main):
                    continue
                sources.update(found_in)
            here.add(name)
        covered.update((file, n) for n in here)
        project_dir = _project_dir(file)
        uncovered.setdefault(project_dir, set()).update(n for n in names if n != own and n not in here
                                                        and not _is_local(project, got, file, n))
        for output, pins in sources.items():
            for d in (project_dir, _project_dir(output)):
                used.setdefault(d, set()).update(pins)
    return covered, {d: names - uncovered.get(d, set()) for d, names in used.items()}, uncovered


def _pinned(pins, entries) -> bool:
    """Whether one compiled file's pins of a name satisfy every declared entry of it. A pin under a marker says nothing
    about other platforms, unless the file pins the name under more than one."""
    if not pins:
        return False
    markers = {"" if _PYTHON_RANGE.fullmatch(marker) else marker for _, marker in pins}
    if "" not in markers and len(markers) < 2 and not all(r.marker for r in entries):
        return False
    return _satisfies({version for version, _ in pins}, list({r.spec for r in entries}))


def _coverage(project: PyProject, got) -> tuple[set, set, dict, set]:
    """What compiled files pin, for PY-SCA-002, PY-SCA-005 and the scan note: (.in files compiled in full,
    (manifest, name) pinned by a compiled file, directory -> names locked, (directory, name) not compiled after all)."""
    cached = project.__dict__.get("_py_coverage")
    if cached is None:
        paired, locked, loose = _compiled(got)
        covered, more, missed = _pinned_by_outputs(project, got)
        for directory, names in more.items():
            locked.setdefault(directory, set()).update(names)
        # neither the hashes nor the .in pair of a file for another purpose lock what a manifest declares
        for r in got.inv.requirements:
            directory = _project_dir(r.file)
            if r.name in missed.get(directory, ()) and _purpose(_label(r.file)):
                loose.add((directory, r.name))
        cached = project.__dict__["_py_coverage"] = (paired, covered, locked, loose)
    return cached


def matched_by_pins(project: PyProject, got, entries) -> set:
    """Of (file, name) entries, those whose version a compiled file pins."""
    paired, covered, _, _ = _coverage(project, got)
    return {(file, name) for file, name in entries if file in paired or (file, name) in covered}


def _satisfies(versions, specs) -> bool:
    if not versions or len(versions) > 8 or len(specs) > 8:
        return False
    return all((clauses := _clauses(s)[0]) is not None and all(matches(clauses, v) for v in versions)
               for s in specs)


# -- PY-SCA-002 -----------------------------------------------------------------------------------------------------
def unpinned(project: PyProject) -> list:
    got = _analysis(project)
    reqs = [r for r in got.inv.requirements if r.name and not r.url and not r.vcs]
    constraints: dict = {}
    declared: set = set()          # (file, name) declared by something other than a table of settings
    pinned_here: set = set()       # (file, name) with an exact version
    for r in reqs:
        if r.group == "constraint":
            constraints.setdefault(r.name, {}).setdefault((r.file, r.spec, r.marker, r.build_only), r)
            continue
        if not r.settings:
            declared.add((r.file, r.name))
        if _clauses(r.spec)[1] is not None:
            pinned_here.add((r.file, r.name))
    pinning = {name: got.narrowers(entries.values()) for name, entries in constraints.items()}
    commits = _locked_commits(got)
    paired, beside, _, _ = _coverage(project, got)
    files: dict = {}
    for r in reqs:
        if r.group not in _INSTALLED or r.overridden or _clauses(r.spec)[1] is not None or r.file in paired:
            continue
        key = (r.file, r.name)
        if (r.settings and key in declared) or (not r.spec and key in pinned_here) or key in beside:
            continue
        clauses = _clauses(r.spec)[0]
        if clauses is not None:
            if got.covered(r, clauses, every=False) is not None:
                continue
            if any(pin is not None and not c.build_only and matches(clauses, pin) and c.file in got.includes(r.file)
                   for c, _, pin in pinning.get(r.name, ())):
                continue
        directory = got.lock_dir(r.file)
        if directory is not None and posixpath.basename(r.file).lower() in _NOT_REQUIREMENTS \
                and (directory, r.name) in commits:
            continue                                   # the lock resolves it to one commit
        own = _own_name(project, r.file)
        if r.name == own or _is_local(project, got, r.file, r.name):
            continue                                   # this project, or a workspace member
        files.setdefault(r.file, {}).setdefault(r.name, r.line)
    unreadable = _unreadable_locks(got)
    out = []
    for file, names in files.items():
        sensitive = [n for n in names if n in _SENSITIVE]
        description = (f"{_count(len(names), 'dependency has', 'dependencies have')} no == pin and no lockfile that "
                       "covers it, so an install takes whatever version the index serves then: "
                       + ", ".join(list(names)[:_LISTED])
                       + (f", and {len(names) - _LISTED} more" if len(names) > _LISTED else "") + ".")
        if sensitive:
            description += f" Security-sensitive among them: {', '.join(sensitive[:_LISTED])}."
        severity = "medium" if sensitive else "low"
        reasons = _library_reason(project, _project_dir(file))
        if reasons:
            severity = "low"
        if any(d in unreadable for d in _above(_project_dir(file))):
            reasons.append("a lockfile could not be read, so what it pins is not known")
        out.append(_finding("PY-SCA-002", severity, f"Unpinned dependencies: {file}", description, file,
                            min(names.values()), reasons))
    return out


def _matches_member(pattern: str, path: str) -> bool:
    """A uv workspace member pattern, segment by segment; ``**`` only as the last one."""
    wanted, parts = pattern.strip("/").removeprefix("./").split("/"), path.split("/")
    if wanted[-1] == "**":
        wanted.pop()
        parts = parts[:len(wanted)]
    return len(wanted) == len(parts) and all(map(fnmatch.fnmatchcase, parts, wanted))


def _local_names(project: PyProject, got) -> dict:
    """directory -> names that are local members for the manifests at and under it: declared as a uv workspace member
    or a path dependency, or marked local by the lock there. A project elsewhere with the same name hides nothing."""
    names = project.__dict__.get("_py_local_names")
    if names is None:
        names = {}
        for directory, name in got.inv.local_names:
            names.setdefault(directory, set()).add(name)
        installed = set(got.inv.local_dirs)
        if got.inv.workspaces:
            projects = {posixpath.dirname(f) for f in got.inv.manifests
                        if posixpath.basename(f).lower() in ("pyproject.toml", "setup.py", "setup.cfg")}
            for root, members, exclude in got.inv.workspaces:
                prefix = (root + "/").lstrip("/")
                for d in projects:
                    rel = d[len(prefix):] if d.startswith(prefix) else ""
                    if rel and any(_matches_member(p, rel) for p in members[:100]) \
                            and not any(_matches_member(p, rel) for p in exclude[:100]):
                        installed.add((root, d))
        for directory, d in installed:
            name = manifests.canonical_name(_packaging(project, d)[0])
            names.setdefault(directory, set()).add(name)
        project.__dict__["_py_local_names"] = names
    return names


def _is_local(project: PyProject, got, file: str, name: str) -> bool:
    local = _local_names(project, got)
    return bool(name) and any(name in local.get(d, ()) for d in _above(posixpath.dirname(file)))


# -- PY-SCA-003 -----------------------------------------------------------------------------------------------------
_OPTION = {"index-url": "index URL", "extra-index-url": "extra index URL", "trusted-host": "trusted host",
           "find-links": "find-links location", "source": "package source"}


def _index_problems(setting) -> list:
    """(severity, needs a person, reason) for one index setting."""
    if setting.kind == "trusted-host":
        return [("medium", False, "certificate checking is turned off for it")]
    out = []
    url = setting.url.strip().lower()
    if url.startswith("http://"):
        out.append(("low", True, "it is plain HTTP to this machine") if _loopback(url)
                   else ("medium", False, "it is plain HTTP, so packages can be replaced on the way"))
    if setting.kind == "extra-index-url" or setting.shared:
        out.append(("medium", False, "it is searched beside another index, so a package of the same name on either "
                                     "one can be installed (dependency confusion)"))
    elif setting.tool == "uv" and setting.kind == "source" and not setting.explicit and not out:
        out.append(("low", True, "this uv index is not explicit = true, so any package may be taken from it"))
    return out


def _shown_index(setting) -> str:
    value = "" if setting.cut else setting.url.strip()
    shown = safe_url(value)
    if not shown and setting.kind == "trusted-host" and "://" not in value:
        shown = safe_url("host://" + value).partition("://")[2]
    return shown or "(not shown)"


def untrusted_index(project: PyProject) -> list:
    got = _analysis(project)
    in_pipfile = {(posixpath.dirname(s.file), s.kind, s.url) for s in got.inv.indexes
                  if posixpath.basename(s.file).lower() == "pipfile"}
    files: dict = {}
    for setting in got.inv.indexes:
        if posixpath.basename(setting.file).lower() == "pipfile.lock" \
                and (posixpath.dirname(setting.file), setting.kind, setting.url) in in_pipfile:
            continue                                   # the lock repeats the Pipfile's sources
        for severity, review, reason in _index_problems(setting):
            text = f"{_OPTION.get(setting.kind, setting.kind)} {_shown_index(setting)}: {reason}"
            found = files.setdefault(setting.file, {}).setdefault(text, [severity, review, setting.line])
            found[2] = min(found[2], setting.line)
    out = []
    for file, problems in files.items():
        # the confident and more severe ones first: they set the verdict and are always among those listed
        ordered = sorted(problems.items(), key=lambda kv: (kv[1][1], -_LEVEL[kv[1][0]], kv[1][2]))
        severity, review, line = ordered[0][1]
        description = ("Package index settings let a dependency come from somewhere unintended. "
                       + _listed([text for text, _ in ordered]) + ".")
        out.append(_finding("PY-SCA-003", severity, f"Untrusted package index settings: {file}", description, file,
                            line, ["confirm that this index is meant to be trusted"] if review else []))
    return out


# -- PY-SCA-004 -----------------------------------------------------------------------------------------------------
_COMMIT = re.compile(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}")
_SHORT_COMMIT = re.compile(r"(?=.*[a-fA-F])[0-9a-fA-F]{7,39}")
_REVISION = re.compile(r"[0-9]{1,12}|[0-9a-fA-F]{12,64}")
_DIGEST = re.compile(r"(?:^|&)(?:sha224=[0-9a-f]{56}|sha256=[0-9a-f]{64}|sha384=[0-9a-f]{96}|sha512=[0-9a-f]{128})"
                     r"(?=&|$)", re.IGNORECASE)


def _locked_commits(got) -> set:
    """(directory, name) that a lock resolves to one git commit."""
    return {(posixpath.dirname(e.file), e.name) for e in got.inv.locked
            if e.vcs == "git" and _COMMIT.fullmatch(e.ref)}


def _reference_problem(r, locked: bool):
    """(severity, needs a person, reason), or None when what gets installed is fixed."""
    if r.vcs:
        if r.vcs == "git" and _COMMIT.fullmatch(r.ref) and not r.movable:
            return None
        if locked:
            return "low", True, "a branch or tag, which a lockfile resolves to a commit; an install without it moves"
        if r.vcs == "git" and _SHORT_COMMIT.fullmatch(r.ref):
            return "low", True, "a shortened commit id, which is not guaranteed to name one commit"
        if r.vcs != "git" and _REVISION.fullmatch(r.ref):
            return "low", True, f"a {r.vcs} revision that may or may not be fixed"
        if not r.ref:
            return "medium", False, "no commit is given, so whatever the default branch holds is installed"
        return "medium", False, "a branch or tag, which can be moved to other code"
    scheme = r.url.partition(":")[0].lower()
    if scheme == "file":
        return None                                    # a local path, reported as unread
    if scheme != "https":
        if scheme == "http" and _loopback(r.url.lower()):
            return "low", True, "an archive over plain HTTP from this machine"
        return "medium", False, "an archive over an unprotected connection"
    if r.hashes or _DIGEST.search(r.url.partition("#")[2]):
        return None
    return "low", True, "an archive with no sha256 or stronger hash, so its content can change"


def mutable_reference(project: PyProject) -> list:
    got = _analysis(project)
    commits = _locked_commits(got)
    files: dict = {}
    for r in got.inv.requirements:
        if not (r.url or r.vcs):
            continue
        # pip ignores the Poetry, uv, PDM and Pipenv locks, so they fix nothing for a requirements file
        locked = (posixpath.basename(r.file).lower() in _NOT_REQUIREMENTS
                  and (got.lock_dir(r.file), r.name) in commits)
        problem = _reference_problem(r, locked)
        if problem:
            files.setdefault(r.file, []).append((problem, r))
    out = []
    for file, found in files.items():
        found.sort(key=lambda p: (p[0][1], -_LEVEL[p[0][0]], p[1].line))
        (severity, review, _), first = found[0]
        listed = [f"line {r.line}, {r.name or 'a dependency with no name'} from {(not r.cut and safe_url(r.url, r.ref)) or '(URL not shown)'}: "
                  f"{reason}" for (_, _, reason), r in found[:_LISTED + 1]]
        description = "Dependencies are installed from a reference whose content can change. " + _listed(listed) + "."
        if len(found) > _LISTED + 1:
            description = description[:-1] + f" ({len(found)} in all)."
        out.append(_finding("PY-SCA-004", severity, f"Mutable dependency reference: {file}", description, file,
                            first.line, ["confirm what gets installed"] if review else []))
    return out


# -- PY-SCA-005 -----------------------------------------------------------------------------------------------------
def no_lock_or_hashes(project: PyProject) -> list:
    got = _analysis(project)
    by_file: dict = {}
    for r in got.inv.requirements:
        if r.group != "constraint":
            by_file.setdefault(r.file, []).append(r)
    _, _, locked, loose = _coverage(project, got)
    fixed = {d: set(n) for d, n in locked.items()}     # directory -> names that are locked or hashed
    dependencies: dict = {}                            # directory -> {name or URL: first entry}
    for file, entries in by_file.items():
        directory = _project_dir(file)
        if all(r.hashes for r in entries):             # pip then refuses anything without a hash
            fixed.setdefault(directory, set()).update(r.name or r.url for r in entries)
        for r in entries:
            if r.group in _INSTALLED and not (r.name and r.name == _own_name(project, file)):
                dependencies.setdefault(directory, {}).setdefault(r.name or r.url, r)
    unreadable = _unreadable_locks(got)
    readable = {e.file for e in got.inv.locked}
    unread = {u.file for u in got.inv.unread}
    locks: dict = {}                                   # directory -> names its lockfiles record
    for file in got.inv.lockfiles:
        if file in readable or file not in unread:
            locks.setdefault(_project_dir(file), set())
    for e in got.inv.locked:
        locks.setdefault(_project_dir(e.file), set()).add(e.name)
    out = []
    for directory, names in dependencies.items():
        if directory in locks:
            continue
        above = next((d for d in _above(directory) if d in locks), None)
        if above is not None and all(n in locks[above] or _is_local(project, got, names[n].file, n) for n in names):
            continue
        missing = [r for n, r in names.items() if n not in fixed.get(directory, ()) or (directory, n) in loose]
        if not missing:
            continue
        first = missing[0]
        where = directory or "the project root"
        description = (f"{_count(len(names), 'dependency is', 'dependencies are')} declared in {where} with no lockfile "
                       "and without a --hash for each, so two installs can get different code and a replaced package "
                       "is not noticed.")
        reasons = _library_reason(project, directory)
        if any(d in unreadable for d in _above(directory)):
            reasons.append("a lockfile could not be read, so it is not counted")
        out.append(_finding("PY-SCA-005", "low", f"No lockfile or hashes: {where}", description, first.file,
                            first.line, reasons))
    return out


# -- PY-SCA-006 -----------------------------------------------------------------------------------------------------
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_SUBPROCESS = frozenset("run call check_call check_output Popen getoutput getstatusoutput".split())
_OS = re.compile(r"os\.(?:system|popen|startfile|posix_spawnp?|(?:exec|spawn)[lv]p?e?)")
_HTTP = frozenset("get post put patch delete head options request stream session Session Client AsyncClient".split())
_MODULE = re.compile(r"[A-Za-z_]\w{0,60}(?:\.[A-Za-z_]\w{0,60}){0,8}")
_DYNAMIC = frozenset({"exec", "eval", "compile", "builtins.exec", "builtins.eval", "builtins.compile"})


_MAX_PARTS = 16       # no listed call or followed name has this many parts, so a longer prefix is not looked at


def _short_dotted(node) -> str:
    """``_dotted`` for a chain of at most ``_MAX_PARTS`` parts, else ""."""
    inner, parts = node, 1
    while isinstance(inner, ast.Attribute) and parts <= _MAX_PARTS:
        inner, parts = inner.value, parts + 1
    return _dotted(node) if parts <= _MAX_PARTS else ""


def _dangerous(name: str) -> bool:
    parts = name.split(".")
    if parts[0] == "subprocess":
        return len(parts) == 2 and parts[1] in _SUBPROCESS
    if parts[0] in ("requests", "httpx"):
        return 2 <= len(parts) <= 3 and parts[-1] in _HTTP
    return parts[-1] in ("urlopen", "urlretrieve") or bool(_OS.fullmatch(name))


def _rebound(tree: ast.Module) -> dict:
    """name -> whether every binding of it, imports aside, is plainly something of its own: a def, a class or a
    literal. Any other binding could be the library by another route."""
    literal = {id(t) for node in ast.walk(tree)
               if isinstance(node, ast.Assign) and isinstance(node.value, (ast.Constant, ast.Dict, ast.List, ast.Set,
                                                                           ast.Tuple))
               for t in node.targets}
    out: dict = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            continue
        plain = id(node) in literal or isinstance(node, (ast.ClassDef, *_FUNCTIONS))
        for name in manifests._bindings(node):
            out[name] = out.get(name, True) and plain
    return out


class _Run:
    """What runs when a setup.py is imported: module and class bodies, decorators and defaults, and the body of every
    function and class that is named from there, at any depth. A function or class is followed when it is named, not
    only when it is called, so one that is passed on or listed in cmdclass counts."""

    def __init__(self, project: PyProject):
        self.project = project
        self.calls: list = []                  # (module, line, qualified name, it may not be the library)
        self.followed: set = set()             # (module, hash of a name): each is looked up once, so linear
        self.bound: dict = {}
        self.dynamic: list = []                # (module, line)
        self.tables: dict = {}
        self.seen: set = set()
        self.todo: list = []

    def table(self, mod) -> dict:
        """name -> the functions and classes of the module with that name; methods are reached with their class."""
        got = self.tables.get(mod.name)
        if got is None:
            got = self.tables[mod.name] = {}
            methods = {id(st) for node in ast.walk(mod.pf.tree) if isinstance(node, ast.ClassDef) for st in node.body}
            for node in ast.walk(mod.pf.tree):
                if isinstance(node, ast.ClassDef) or (isinstance(node, _FUNCTIONS) and id(node) not in methods):
                    got.setdefault(node.name, []).append(node)
        return got

    def reach(self, mod, node) -> None:
        if id(node) in self.seen:
            return
        self.seen.add(id(node))
        if isinstance(node, _FUNCTIONS):
            self.todo += [(mod, st) for st in node.body]
        elif isinstance(node, ast.ClassDef):
            for st in node.body:
                if isinstance(st, _FUNCTIONS):
                    self.reach(mod, st)

    def qualified(self, mod, dotted: str) -> str:
        name = self.project.qualify(mod.name, dotted)
        if "." not in name and self.project.binding(mod.name, name) is None:
            for source in self.project._stars.get(mod.name, ()):
                if _dangerous(f"{source}.{name}"):
                    return f"{source}.{name}"
        return name

    def unsure(self, mod, dotted: str, qualified: str) -> bool | None:
        """For requests, httpx and a bare urlopen, the name has to be an import. None: it is something of this
        module's own. True: it is both, or cannot be told."""
        first = dotted.partition(".")[0]
        if not (qualified.partition(".")[0] in ("requests", "httpx") or dotted in ("urlopen", "urlretrieve")):
            return False
        if mod.name not in self.bound:
            self.bound[mod.name] = _rebound(mod.pf.tree)
        plain = self.bound[mod.name].get(first)
        if self.project.binding(mod.name, first) is not None or qualified != dotted:
            return plain is not None
        return None if plain else True

    def chain(self, mod, node) -> list:
        """Look at a whole attribute chain at once, each prefix of up to ``_MAX_PARTS`` parts, so that a long chain is
        walked once. Returns what is left to visit below it."""
        links = []                                  # the Attribute nodes, innermost first
        while isinstance(node, ast.Attribute):
            links.append(node)
            node = node.value
        links.reverse()
        if isinstance(node, ast.Name):
            dotted = node.id
            self.name(mod, dotted, node.lineno)
            for link in links[:_MAX_PARTS - 1]:
                dotted = f"{dotted}.{link.attr}"
                self.name(mod, dotted, link.lineno)
            return []
        if isinstance(node, ast.Call) and _short_dotted(node.func) == "__import__" and node.args \
                and isinstance(node.args[0], ast.Constant):
            imported = str(node.args[0].value)        # any text can be written there; only a name is quoted
            imported = imported if _MODULE.fullmatch(imported) else "imported_module"
            self.name(mod, f"{imported}.{links[0].attr}", links[0].lineno, by_import=True)
        return [(mod, node)]

    def name(self, mod, dotted: str, line: int, by_import: bool = False) -> None:
        qualified = self.qualified(mod, dotted)
        if _dangerous(qualified):
            unsure = False if by_import else self.unsure(mod, dotted, qualified)
            if unsure is not None:
                self.calls.append((mod, line, qualified, unsure))
        key = (mod.name, hash(dotted))         # a long attribute chain is not kept
        if key in self.followed:
            return
        self.followed.add(key)
        for found in self.table(mod).get(dotted, ()):
            self.reach(mod, found)
        symbol = self.project.resolve(mod.name, dotted)
        if symbol is not None and symbol.kind != "assign":
            self.reach(self.project.module(symbol.module), symbol.node)

    def imported(self, mod, node) -> None:
        """Importing a module of the project runs its body, and those of its packages."""
        if isinstance(node, ast.Import):
            names = [a.name for a in node.names]
        else:
            package = mod.name.split(".") if mod.is_package else mod.name.split(".")[:-1]
            base = package[:max(len(package) - node.level + 1, 0)] if node.level else []
            base = ".".join([*base, *([node.module] if node.module else [])])
            names = [base, *(f"{base}.{a.name}" if base else a.name for a in node.names)]
        for name in names:
            parts = name.split(".")[:32]
            for end in range(1, len(parts) + 1):
                found = self.project.module_for_import(mod.name, ".".join(parts[:end]))
                if found is not None and id(found.pf.tree) not in self.seen:
                    self.seen.add(id(found.pf.tree))
                    self.todo += [(found, st) for st in found.pf.tree.body]

    def module(self, mod) -> None:
        self.seen.add(id(mod.pf.tree))
        self.todo += [(mod, st) for st in mod.pf.tree.body]
        while self.todo:
            mod, node = self.todo.pop()
            if isinstance(node, _FUNCTIONS):
                args = node.args
                every = args.posonlyargs + args.args + args.kwonlyargs + [a for a in (args.vararg, args.kwarg) if a]
                outer = [*node.decorator_list, *args.defaults, *args.kw_defaults, node.returns,
                         *(a.annotation for a in every)]
                self.todo += [(mod, n) for n in outer if n is not None]
                continue
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                self.imported(mod, node)
            elif isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load):
                self.todo += self.chain(mod, node)
                continue
            elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                self.name(mod, node.id, node.lineno)
            elif isinstance(node, ast.Call):
                dotted = _short_dotted(node.func)
                if dotted and self.project.qualify(mod.name, dotted) in _DYNAMIC and not (
                        node.args and isinstance(node.args[0], ast.Constant)):
                    self.dynamic.append((mod, node.lineno))
            self.todo += [(mod, child) for child in ast.iter_child_nodes(node)]


def _cmdclass_line(tree: ast.Module) -> int | None:
    for node in ast.walk(tree):
        if isinstance(node, ast.keyword) and node.arg == "cmdclass":
            value = node.value
            if not ((isinstance(value, ast.Constant) and value.value is None)
                    or (isinstance(value, ast.Dict) and not value.keys)):
                return value.lineno
        elif isinstance(node, ast.Constant) and node.value == "cmdclass":
            return node.lineno
    return None


def _packaging_script(project: PyProject, mod) -> bool:
    """A setup.py inside a package that neither imports nor calls setup() is an ordinary module."""
    if not (project.root / posixpath.dirname(mod.pf.rel) / "__init__.py").is_file():
        return True
    calls, _ = manifests._setup_calls(mod.pf.tree)
    imports = (project.binding(mod.name, n) for n in ("setup", "setuptools", "distutils"))
    return bool(calls) or any(imports)


def _setup_finding(severity: str, description: str, file: str, line: int, reasons=()) -> Finding:
    return _finding("PY-SCA-006", severity, f"Code runs when the package is installed: {file}", description, file,
                    line, reasons)


def _setup_script(project: PyProject, mod) -> Finding | None:
    file = mod.pf.rel
    run = _Run(project)
    run.module(mod)
    hook = _cmdclass_line(mod.pf.tree)

    def at(where, line: int) -> str:
        return f"line {line}" if where is mod else f"{where.pf.rel} line {line}"

    sure = [c for c in run.calls if not c[3]]
    if sure:
        found = sorted({(where is not mod, line, name, at(where, line)) for where, line, name, _ in sure})
        description = ("Installing this package runs commands or network requests with the installer's rights: "
                       + _listed([f"{name} ({place})" for _, _, name, place in found]) + ".")
        return _setup_finding("medium", description, file, 1 if found[0][0] else found[0][1])
    reasons, lines = [], []
    if run.calls:
        names = sorted({name for _, _, name, _ in run.calls})
        reasons.append(f"{', '.join(names[:_LISTED])} may or may not be the library of that name")
        lines += [line for where, line, _, _ in run.calls if where is mod] or [1]
    if hook is not None:
        reasons.append("cmdclass replaces build or install commands")
        lines.append(hook)
    if run.dynamic:
        reasons.append("exec, eval or compile runs text that is not written here")
        lines += [line for where, line in run.dynamic if where is mod] or [1]
    if not reasons:
        return None
    return _setup_finding("low", "setup.py runs code at install time that cannot be judged from here.", file,
                          min(lines), reasons)


def install_time_code(project: PyProject) -> list:
    out = []
    for mod in list(project.iter_modules(include_tests=True)):
        if posixpath.basename(mod.pf.rel).lower() != "setup.py" or not _packaging_script(project, mod):
            continue
        try:
            found = _setup_script(project, mod)
        except Exception:
            found = _setup_finding("low", "setup.py could not be analyzed.", mod.pf.rel, 1,
                                   ["read it before installing"])
        if found:
            out.append(found)
    for pf in project.unparsed:
        rel = str(pf.rel).replace("\\", "/")
        if posixpath.basename(rel).lower() == "setup.py":
            out.append(_setup_finding("low", "setup.py does not parse, so what it runs at install time is not known.",
                                      rel, 1, ["read it before installing"]))
    return out
