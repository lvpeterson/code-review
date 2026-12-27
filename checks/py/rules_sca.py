"""PY-SCA-001: Python dependencies against a bundled, dated advisory table, and the note that says what was checked.
CONFIG-003: interpreter and framework lines past end of life, from ``data/py_eol.json``.

The inventory comes from ``manifests.read_inventory``; the table is ``data/py_advisories.json`` and is never updated at
scan time. Every dependency that is not compared with its rows ends up in a finding or in a sentence of the note.
Manifest text is not quoted: a version is shown only when it parses, and URLs and markers are never shown.

Severity follows the advisory (critical and high are high, moderate is medium), one lower when every read of that
version is a development or build one. A finding is REVIEW when the version that gets installed is not certain.
"""
from __future__ import annotations

import json
import posixpath
import re
from datetime import date
from pathlib import Path

from checks.config import outdated_framework_finding
from checks.py import manifests
from checks.py.pep440 import Version, in_range, lowest_allowed, matches, parse_specifier, parse_version, pinned
from checks.py.project import PyProject
from checks.py.rulebase import py_finding
from core.models import Finding

ADVISORY_PATH = Path(__file__).parent / "data" / "py_advisories.json"
MAX_BYTES = 8 * 1024 * 1024
RULE = "PY-SCA-001"
REVIEW = "REVIEW"
_CACHE = "_py_sca"
_SEVERITY = {"critical": "high", "high": "high", "moderate": "medium", "low": "low"}
_RANK = {"low": 0, "medium": 1, "high": 2}
_LEVELS = ("low", "medium", "high")
_ALIASES = {"psycopg2-binary": "psycopg2"}                 # the same code under a second distribution name
_DEV_GROUPS = {"dev", "build"}
EOL_PATH = Path(__file__).parent / "data" / "py_eol.json"
_EOL_CACHE = "_py_eol"
_LABELS = {"python": "Python", "django": "Django", "flask": "Flask", "werkzeug": "Werkzeug",
           "fastapi": "FastAPI", "starlette": "Starlette"}
_FRAMEWORKS = frozenset(_LABELS) - {"python"}
_TEST_DIRS = {"tests", "test", "examples", "fixtures"}
_MAX_REASONS = 5
# A scanned file can repeat one name any number of times, so what one read is compared with is bounded. Past any
# bound a range is checked at its lowest version, which only adds checks.
_MAX_CONSTRAINT_CLAUSES = 64                               # clauses of one name's constraints that may narrow ranges
_MAX_WALK = 200_000                                        # -r and -c links followed, over the whole scan
_PIP_IGNORES = {"poetry.lock", "uv.lock", "pdm.lock", "pipfile.lock"}
_NOT_REQUIREMENTS = {"pyproject.toml", "setup.py", "setup.cfg", "pipfile"}
_MAX_COVER = 200                                           # distinct locked versions of a name that may cover one

_R_LOWEST = "checked at the lowest version the range allows"
_R_MARKER = "it applies only under an environment marker"
_R_LOCAL = "it has a local version label, so it may not be the published release"
_R_CONSTRAINT = "it is pinned in a constraints file and nothing read requires it"
_R_UNPARSED = "its version could not be read, so every advisory for the package is listed"
_R_GIT = "it is installed from a git source, which may differ from the release of that version"
_R_TESTS = "the file is under a test or example directory"
_R_NOT_PUBLISHED = "it comes from a git, URL or path source"


# -- the table -----------------------------------------------------------------------------------------------------
def _text(row: dict, key: str) -> bool:
    return isinstance(row.get(key), str) and bool(row[key].strip())


def _row_ok(row) -> bool:
    if not isinstance(row, dict) or not all(_text(row, k) for k in ("package", "ghsa", "url", "affected", "summary")):
        return False
    fixed, cve = row.get("fixed"), row.get("cve")
    return (row["url"].startswith("https://") and row.get("severity") in tuple(_SEVERITY)
            and (cve is None or isinstance(cve, str))
            and isinstance(fixed, list) and all(parse_version(v) is not None for v in fixed)
            and all(parse_specifier(part) for part in row["affected"].split("||")))


def load_advisories(path=None) -> tuple[dict | None, list[str]]:
    """The table as {"as_of", "packages": {canonical name: [rows]}} and notes. None when it cannot be used at all."""
    path = Path(path or ADVISORY_PATH)
    try:
        if path.stat().st_size > MAX_BYTES:
            raise ValueError("file too large")
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        if not isinstance(data, dict) or not isinstance(data.get("advisories"), list):
            raise ValueError("not an advisory table")
    except (OSError, ValueError, RecursionError) as ex:
        return None, [f"Python advisory table could not be read ({type(ex).__name__}); no dependency was checked "
                      "against advisories."]
    notes: list[str] = []
    as_of = data.get("as_of")
    try:
        date.fromisoformat(as_of)
    except (TypeError, ValueError):
        as_of = None
        notes.append("Python advisory table has no valid as_of date.")
    packages: dict[str, list[dict]] = {}
    skipped = 0
    for row in data["advisories"]:
        if _row_ok(row):
            packages.setdefault(manifests.canonical_name(row["package"]), []).append(row)
        else:
            skipped += 1
    if skipped:
        notes.append(f"{skipped} advisory rows were skipped because they could not be read.")
    return {"as_of": as_of, "packages": packages}, notes


# -- versions ------------------------------------------------------------------------------------------------------
def _clauses(spec: str):
    """(clauses, the pinned version), or (None, None) when the specifier cannot be trusted: unreadable, two
    different pins, or nothing can satisfy it."""
    clauses = parse_specifier(spec)
    if clauses is None:
        return None, None
    pins = set()
    for c in clauses:
        if c.op == "===":
            version = parse_version(c.version)
            if version is None:
                return None, None
            pins.add(version)
        elif c.op == "==" and not c.wildcard:
            pins.add(c.version)
    if len(pins) > 1:
        return None, None
    pin = pinned(clauses)
    if pin is not None:
        return (clauses, pin) if matches(clauses, pin) else (None, None)
    low, excluded = lowest_allowed(clauses)
    if low is not None and _empty(clauses, low, excluded):
        return None, None
    return clauses, None


def _empty(clauses, low: Version, excluded: bool) -> bool:
    """Whether no version at or above the lower bound ``low`` can satisfy every clause."""
    for c in clauses:
        if c.op == "<" and c.version <= low:
            return True
        if c.op == "<=" and (c.version < low or (c.version == low and excluded)):
            return True
        if (c.op == "~=" or (c.op == "==" and c.wildcard)) and c.version < low and not matches((c,), low):
            return True
    return False


def _above(v: Version) -> Version:
    return Version(v.epoch, v.release + (0, 0, 0, 1), v.pre, v.post, v.dev, ())


def _hit(row: dict, version: Version) -> bool:
    return bool(in_range(row["affected"], version))


def _fix_after(row: dict, version: Version) -> Version | None:
    """The first fixed version of the row above ``version``, on its release line when the row has one."""
    later = [v for v in map(parse_version, row["fixed"]) if v > version]

    def line(v: Version, n: int):
        return v.epoch, (v.release + (0,) * n)[:n]

    for n in (2, 1):
        same = [v for v in later if line(v, n) == line(version, n)]
        if same:
            return min(same)
    return min(later) if later else None


def _update_to(rows: list, hits: list, version: Version) -> Version | None:
    """The highest of the fixes that apply, raised until no row of the package covers it. None when there is none."""
    fixes = [_fix_after(row, version) for row in hits]
    if not fixes or None in fixes:
        return None
    target = max(fixes)
    for _ in range(len(rows)):
        higher = [_fix_after(row, target) for row in rows if _hit(row, target)]
        if not higher:
            return target
        if None in higher:
            return None
        target = max(higher)
    return None


# -- the analysis --------------------------------------------------------------------------------------------------
class _Analysis:
    def __init__(self, project: PyProject):
        self.inv = manifests.read_inventory(project)
        self.table, self.notes = load_advisories()
        self.packages = self.table["packages"] if self.table else {}
        self.hits: dict = {}                     # (file, name, version or raw text) -> one finding being collected
        self.uncheckable: dict = {}              # (file, name) -> line, for packages that have rows
        self.not_checkable: set = set()          # names with a git, URL or path entry
        self.unbounded: set = set()              # names with rows and a read with no lower bound
        self.unbounded_at: set = set()           # (file, name) of those reads
        self.lowest: set = set()                 # (file, name) checked only at the lowest version
        self.compared: set = set()               # names whose version was compared with their rows
        self.frameworks: list = []               # (entry, version or None, reasons): what CONFIG-003 judges
        self.lock_only: set = set()              # (file, name) of requirements ranges left to a lock pip ignores
        self.pip_ignored: set = set()            # (directory, name) pinned by such a lock
        self.walk = _MAX_WALK
        self.reach: dict = {}                    # file -> itself and what it includes
        self.lock_dirs = {posixpath.dirname(f) for f in self.inv.lockfiles}
        self.covering: dict = {}                 # (directory, name) -> locked versions
        self.index_locks()
        self.names = {e.name for e in (*self.inv.requirements, *self.inv.locked) if e.name}
        self.memo: dict = {}

    def rows(self, name: str) -> list:
        own = self.packages.get(name, [])
        return own + self.packages.get(_ALIASES[name], []) if name in _ALIASES else own

    def matching(self, name: str, version: Version) -> list:
        got = self.memo.get((name, version))
        if got is None:
            got = self.memo[name, version] = [r for r in self.rows(name) if _hit(r, version)]
        return got

    def record(self, entry, version: Version | None, hits: list, reasons: list, raw: str = "") -> None:
        if not hits:
            return
        got = self.hits.setdefault((entry.file, entry.name, raw if version is None else version), {
            "line": entry.line, "version": version, "rows": {}, "reasons": [], "certain": False, "dev": True})
        got["rows"].update((id(row), row) for row in hits)
        got["certain"] = got["certain"] or not reasons
        got["dev"] = got["dev"] and entry.group in _DEV_GROUPS
        got["reasons"] += [r for r in reasons if r not in got["reasons"]]

    def select(self, entry, version: Version | None, reasons: list) -> None:
        """Keep the version a framework was judged at, whether or not it has advisories."""
        if entry.name in _FRAMEWORKS:
            if version is not None and version.local:
                reasons = reasons + [_R_LOCAL]
            self.frameworks.append((entry, version, reasons))

    def check(self, entry, version: Version | None, reasons: list, raw: str = "") -> None:
        """Compare one version of one entry with the rows of its package."""
        self.select(entry, version, reasons)
        rows = self.rows(entry.name)
        if not rows:
            return
        self.compared.add(entry.name)
        if version is None:
            self.record(entry, None, rows, reasons + [_R_UNPARSED], raw)
            return
        if version.local:
            reasons = reasons + [_R_LOCAL]
        self.record(entry, version, self.matching(entry.name, version), reasons)

    def cannot_check(self, entry, version: Version | None = None) -> None:
        self.not_checkable.add(entry.name)
        self.select(entry, version, [_R_GIT if version is not None else _R_NOT_PUBLISHED])
        if self.rows(entry.name):
            self.uncheckable.setdefault((entry.file, entry.name), entry.line)

    # -- locks and requirements ------------------------------------

    def index_locks(self) -> None:
        """What the lockfiles cover. A git, URL or path entry never covers a range."""
        for entry in self.inv.locked:
            if entry.unpublished or entry.vcs or not entry.version:
                continue
            key = (posixpath.dirname(entry.file), entry.name)
            self.covering.setdefault(key, set()).add(parse_version(entry.version))
            if posixpath.basename(entry.file).lower() in _PIP_IGNORES:
                self.pip_ignored.add(key)

    def run(self) -> None:
        for entry in self.inv.locked:
            if entry.unpublished and not entry.vcs:
                self.cannot_check(entry)
                continue                             # not a published release
            if entry.vcs or not entry.version:
                version = parse_version(entry.version) if entry.version else None
                if version is None or not self.matching(entry.name, version):
                    self.cannot_check(entry, version)
                else:
                    self.check(entry, version, [_R_GIT])
                continue
            self.check(entry, parse_version(entry.version), [], entry.version)
        self.requirements()

    def requirements(self) -> None:
        reqs = [r for r in self.inv.requirements if r.name]
        constraints: dict = {}                   # name -> {(file, spec, marker, build only): requirement}
        requiring: set = set()                   # names that something other than a constraint requires
        unmarked: set = set()                    # of those, without an environment marker
        bounded: set = set()                     # (file, name) with a version or lower bound, constraints aside
        bounded_main: set = set()                # (file, name, marker) of those in the main group
        for r in reqs:
            if r.url or r.vcs:
                continue
            if r.group == "constraint":
                constraints.setdefault(r.name, {}).setdefault((r.file, r.spec, r.marker, r.build_only), r)
            else:
                requiring.add(r.name)
                if not r.marker:
                    unmarked.add(r.name)
            clauses, pin = _clauses(r.spec)
            # a constraint requires nothing, so it never stands in for a requirement of its name
            if r.group != "constraint" and (pin is not None or (clauses and lowest_allowed(clauses)[0] is not None)):
                bounded.add((r.file, r.name))
                if r.group == "main":
                    bounded_main.add((r.file, r.name, r.marker))
        narrowing = {name: self.narrowers(got.values()) for name, got in constraints.items()}
        locked = {e.name for e in self.inv.locked}
        for r in reqs:
            if r.url or r.vcs:
                self.cannot_check(r)
                continue
            # One pyproject.toml can name a dependency twice. A Poetry table of settings has no version of its own, and
            # an unversioned entry adds nothing to a main one with a version; any other is counted on its own.
            if not r.spec and posixpath.basename(r.file).lower() == "pyproject.toml" and (
                    (r.file, r.name) in bounded if r.settings
                    else {(r.file, r.name, ""), (r.file, r.name, r.marker)} & bounded_main):
                continue
            clauses, pin = _clauses(r.spec)
            reasons = [_R_MARKER] if r.marker else []
            if clauses is None:
                self.check(r, None, reasons, r.spec)
            elif pin is not None:
                if r.group == "constraint" and r.name not in locked:
                    if r.name not in requiring:
                        reasons.append(_R_CONSTRAINT)
                    elif r.name not in unmarked and not r.marker:
                        reasons.append(_R_MARKER)
                self.check(r, pin, reasons)
            elif r.group == "constraint" and r.name in requiring:
                continue                          # it narrows the requirement, which is checked below
            else:
                lock_dir = self.covered(r, clauses)
                if lock_dir is None:
                    self.range(r, clauses, reasons, narrowing.get(r.name, ()))
                elif ((lock_dir, r.name) in self.pip_ignored and self.rows(r.name)
                      and posixpath.basename(r.file).lower() not in _NOT_REQUIREMENTS):
                    self.lock_only.add((r.file, r.name))

    def narrowers(self, constraints) -> list:
        """(constraint, clauses, pin) for those of one name that may narrow a range, each parsed once."""
        out, budget = [], _MAX_CONSTRAINT_CLAUSES
        for c in constraints:
            if c.marker:
                continue
            clauses, pin = _clauses(c.spec)
            if clauses and len(clauses) <= budget:
                budget -= len(clauses)
                out.append((c, clauses, pin))
        return out

    def lock_dir(self, file: str) -> str | None:
        """The directory of the nearest lock at or above the file's."""
        directory = posixpath.dirname(file)
        while directory not in self.lock_dirs:
            if not directory:
                return None
            directory = posixpath.dirname(directory)
        return directory

    def covered(self, r, clauses, every: bool = True) -> str | None:
        """The directory of the nearest lock, when it has the package and every version it has satisfies the range.
        Not ``every``: when one of them does, which is enough to say the range is pinned (split markers lock several).
        """
        directory = self.lock_dir(r.file)
        if directory is None:
            return None
        got = self.covering.get((directory, r.name))
        if got and len(got) <= _MAX_COVER and (all if every else any)(v is not None and matches(clauses, v)
                                                                      for v in got):
            return directory
        return None

    def includes(self, rel: str) -> set:
        """The file and everything it includes with -r or -c."""
        reach = self.reach
        got = reach.get(rel)
        if got is None:
            got = reach[rel] = {rel}
            todo = [rel]
            while todo:
                targets = self.inv.includes.get(todo.pop(), ())
                self.walk -= len(targets)
                if self.walk < 0:
                    got = reach[rel] = {rel}
                    break
                for target in targets:
                    if target not in got:
                        got.add(target)
                        todo.append(target)
        return got

    def range(self, r, clauses, reasons: list, constraints) -> None:
        for c, more, pin in constraints:
            # Only a constraint that this file is shown to use narrows the range; any other may not apply.
            if c.build_only != (r.group == "build") or c.file not in self.includes(r.file):
                continue
            if pin is not None:
                if matches(clauses, pin):
                    return                        # the constraint's pin is what is installed, and is checked there
                continue
            both = clauses + more
            low, excluded = lowest_allowed(both)
            if low is None or not _empty(both, low, excluded):    # a contradiction narrows nothing
                clauses = both
        low, excluded = lowest_allowed(clauses)
        if low is None:
            self.unbounded.add(r.name)
            self.unbounded_at.add((r.file, r.name))
            return
        self.select(r, low, reasons + [_R_LOWEST])
        if not self.rows(r.name):
            return
        self.lowest.add((r.file, r.name))
        self.compared.add(r.name)
        hits = self.matching(r.name, low)
        if excluded and not hits:
            hits = self.matching(r.name, _above(low))
        self.record(r, low, hits, reasons + [_R_LOWEST])

    # -- findings --------------------------------------------------

    def findings(self) -> list[Finding]:
        out = [self.vulnerable(file, name, got) for (file, name, _), got in self.hits.items()]
        out += [self.not_compared(file, name, line) for (file, name), line in self.uncheckable.items()]
        out += self.unread()
        return out

    def finding(self, severity: str, title: str, description: str, file: str, line: int, reasons: list) -> Finding:
        confidence = REVIEW if reasons else None
        if any(part.lower() in _TEST_DIRS for part in file.split("/")[:-1]):
            severity, confidence = "low", REVIEW
            reasons = reasons + [_R_TESTS]
        if reasons:
            description += f" Review: {'; '.join(reasons)}."
        return py_finding(RULE, severity, title, description, file, line, confidence=confidence)

    def vulnerable(self, file: str, name: str, got: dict) -> Finding:
        version = got["version"]
        rows = sorted(got["rows"].values(), key=lambda r: (-_RANK[_SEVERITY[r["severity"]]], r["ghsa"]))
        shown = "(version not readable)" if version is None else str(version)
        listed = []
        for row in rows:
            ids = f"{row['cve']} ({row['ghsa']})" if row.get("cve") else row["ghsa"]
            fixed = f"fixed in {', '.join(row['fixed'])}" if row["fixed"] else "no fixed release"
            listed.append(f"{ids}: {row['summary']} [{fixed}] {row['url']}")
        description = f"{name} {shown} has known advisories. " + " ; ".join(listed) + "."
        if version is not None:
            target = _update_to(self.rows(name), rows, version)
            description += (f" Update to {target} or later." if target is not None
                            else " No single fixed release is listed for all of them.")
        level = _RANK[_SEVERITY[rows[0]["severity"]]]
        if got["dev"]:
            level = max(level - 1, 0)
            description += " Severity is one level lower: used only in development or build."
        return self.finding(_LEVELS[level], f"Vulnerable dependency: {name} {shown}", description, file, got["line"],
                            [] if got["certain"] else got["reasons"])

    def not_compared(self, file: str, name: str, line: int) -> Finding:
        listed = "; ".join(f"{r.get('cve') or r['ghsa']} {r['url']}" for r in self.rows(name))
        description = (f"{name} comes from a git, URL or path source, so its version cannot be checked. There are "
                       f"advisories for this package: {listed}.")
        return self.finding("low", f"Dependency cannot be checked: {name}", description, file, line,
                            ["confirm which version is installed"])

    def unread_files(self) -> dict:
        files: dict = {}
        for u in self.inv.unread:
            if not manifests.is_runtime_file(u.file):
                files.setdefault(u.file, []).append(u)
        return files

    def unread(self) -> list[Finding]:
        out = []
        for file, entries in self.unread_files().items():
            whys = list(dict.fromkeys(u.why for u in entries))
            shown = "; ".join(whys[:_MAX_REASONS])
            if len(whys) > _MAX_REASONS:
                shown += f"; and {len(whys) - _MAX_REASONS} more"
            description = (f"Dependencies in {file} could not be fully read ({shown}); they were not checked against "
                           "advisories")
            out.append(py_finding(RULE, "low", f"Dependencies not fully read: {file}", description, file,
                                  min(u.line for u in entries), confidence=REVIEW))
        return out


def _analysis(project: PyProject) -> _Analysis:
    got = project.__dict__.get(_CACHE)
    if got is None:
        got = _Analysis(project)
        got.run()
        project.__dict__[_CACHE] = got
    return got


def vulnerable_dependencies(project: PyProject) -> list[Finding]:
    got = _analysis(project)
    return got.findings() if got.table is not None else []


# -- end of life (CONFIG-003) --------------------------------------------------------------------------------------
_LINE = re.compile(r"(\d{1,4})\.(\d{1,4})")
_BARE = re.compile(r"(\d{1,4})(?:\.(\d{1,4}))?(?:[.A-Za-z-][A-Za-z0-9.-]*)?")
_MAX_PYTHON_CLAUSES = 64
_LAST_MINOR = 40
_UNPINNED = "it is not pinned to a line"


def _today() -> date:
    return date.today()


def _line_of(text) -> tuple | None:
    m = _LINE.fullmatch(text) if isinstance(text, str) else None
    return (int(m[1]), int(m[2])) if m else None


def _eol_row_ok(row) -> bool:
    if not isinstance(row, dict) or not (_text(row, "source") and row["source"].startswith("https://")):
        return False
    if "below" in row:
        return _line_of(row["below"]) is not None
    try:
        date.fromisoformat(row.get("eol"))
    except (TypeError, ValueError):
        return False
    return _line_of(row.get("line")) is not None


def load_eol(path=None) -> tuple[dict | None, list[str]]:
    """The table as {"as_of", "products": {name: [rows]}} and notes. None when it cannot be used at all."""
    path = Path(path or EOL_PATH)
    try:
        if path.stat().st_size > MAX_BYTES:
            raise ValueError("file too large")
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        if not isinstance(data, dict) or not isinstance(data.get("products"), dict):
            raise ValueError("not an end-of-life table")
    except (OSError, ValueError, RecursionError) as ex:
        return None, [f"Python end-of-life table could not be read ({type(ex).__name__}); no Python or framework "
                      "version was checked for end of life."]
    notes: list[str] = []
    as_of = data.get("as_of")
    try:
        date.fromisoformat(as_of)
    except (TypeError, ValueError):
        as_of = None
        notes.append("Python end-of-life table has no valid as_of date.")
    products, skipped = {}, 0
    for name, rows in data["products"].items():
        rows = rows if isinstance(rows, list) else [rows]
        products[name] = [r for r in rows if _eol_row_ok(r)]
        skipped += len(rows) - len(products[name])
    if skipped:
        notes.append(f"{skipped} end-of-life rows were skipped because they could not be read.")
    return {"as_of": as_of, "products": products}, notes


def _eol(project: PyProject) -> tuple[dict | None, list[str]]:
    got = project.__dict__.get(_EOL_CACHE)
    if got is None:
        got = project.__dict__[_EOL_CACHE] = load_eol()
    return got


def _ended(rows: list, line: tuple) -> tuple[str, str] | None:
    """(why the release line is past end of life, the source), or None when the table does not say that it is."""
    for row in rows:
        if "below" in row and line < _line_of(row["below"]):
            return f"is older than {row['below']}, the oldest line the project's policy supports", row["source"]
    dated = {_line_of(r["line"]): r for r in rows if "below" not in r}
    if not dated:
        return None
    row = dated.get(line)
    if row is not None:
        if date.fromisoformat(row["eol"]) < _today():
            return f"reached end of life on {row['eol']}", row["source"]
        return None
    oldest = dated[min(dated)]
    if line < min(dated):
        return f"is older than {oldest['line']}, the oldest line in the table, and is past end of life", \
            oldest["source"]
    return None


def _ended_major(rows: list, major: int) -> tuple[str, str] | None:
    """For a version that names only the major number: past end of life when every line of it is."""
    lines = [_line_of(r["line"]) for r in rows if "below" not in r]
    mine = [line for line in lines if line[0] == major]
    if mine:
        got = [_ended(rows, line) for line in mine]
        return got[-1] if all(got) else None
    return _ended(rows, (major, 0))


def _admits(clauses, line: tuple) -> bool:
    """Whether any version of the release line satisfies the specifier."""
    tries = [Version(0, (*line, 0), None, None, None, ()), Version(0, (*line, 999_999), None, None, None, ())]
    for c in clauses:
        version = c.version if isinstance(c.version, Version) else parse_version(c.version)
        if version is not None and (version.release + (0,))[:2] == line:
            tries += [version, _above(version)]
    return any(matches(clauses, v) for v in tries)


def _requires_python(rows: list, spec: str):
    """(line or None, (why, source) or None, doubt) for a specifier, or None for nothing to report. It is judged by
    the lines it allows out of those that exist: the table's and any newer. With no supported one among them it is
    certain; with one, it is a doubt at the lowest allowed line, and nothing when it has no lower bound."""
    clauses = parse_specifier(spec)
    if clauses is None or len(clauses) > _MAX_PYTHON_CLAUSES:
        return None, None, "it cannot be read as a version specifier"
    table = sorted(_line_of(r["line"]) for r in rows if "below" not in r)
    if not table:
        return None
    oldest, newest = table[0], table[-1]
    low = pinned(clauses) or lowest_allowed(clauses)[0]
    named = [(c.version.release + (0,))[:2] for c in clauses if isinstance(c.version, Version)]
    lines = {*table, *((newest[0], m) for m in range(newest[1] + 1, _LAST_MINOR)),
             *((newest[0] + 1, m) for m in range(_LAST_MINOR))}
    lines.update(x for major, minor in named for x in ((major, minor), (major, minor + 1), (major + 1, 0))
                 if x > newest)
    if low is not None and (low.release + (0,))[:2] < oldest:
        lines.add((low.release + (0,))[:2])
    older = [(major, m) for major in range(oldest[0] + 1) for m in range(_LAST_MINOR) if (major, m) < oldest]
    for candidates in (sorted(lines), older):         # lines before the table only when nothing else is allowed
        first = last = None
        for line in candidates:
            if not _admits(clauses, line):
                continue
            ended = _ended(rows, line)
            if ended is None:
                if first is None or low is None:
                    return None
                return *first, "checked at the lowest version the range allows"
            first, last = first or (line, ended), (line, ended)
        if first is not None:
            return *(first if low is not None else last), ""
    return None, None, "no known Python version satisfies it"


def _runtime_pin(rows: list, pin):
    """As ``_requires_python``, for any runtime pin."""
    if pin.source == "requires-python" or (pin.source == "pipfile" and pin.spec.startswith(tuple("<>=!~"))):
        return _requires_python(rows, pin.spec)
    m = _BARE.fullmatch(pin.spec)
    if not m:
        return None, None, "it is not a plain version number"
    major = int(m[1])
    if m[2] is None:
        ended = _ended_major(rows, major)
        if ended:
            return (major,), ended, ""
        newest = max((_line_of(r["line"])[0] for r in rows if "below" not in r), default=0)
        return (None, None, _UNPINNED) if major <= newest else None
    line = (major, int(m[2]))
    ended = _ended(rows, line)
    if ended:
        return line, ended, ""
    table = [_line_of(r["line"]) for r in rows if "below" not in r]
    if table and line < max(table) and line not in table:
        return None, None, f"{major}.{line[1]} is not a known line"
    return None


class _EndOfLife:
    """One finding per (file, product, release line); a certain read is never replaced by a doubtful one."""

    def __init__(self, table: dict):
        self.table = table
        self.found: dict = {}

    def add(self, file: str, number: int, product: str, line: tuple | None, ended, doubt: str) -> None:
        key = (file, product, line)
        old = self.found.get(key)
        if old is None or (not doubt, -number) > (not old[2], -old[0]):
            self.found[key] = number, ended, doubt

    def finding(self, file: str, product: str, line: tuple | None, number: int, ended, doubt: str) -> Finding:
        label = _LABELS[product]
        dated = f"{product} end-of-life table dated {self.table['as_of'] or 'unknown'}"
        if line is None:
            shown = "(line not determined)"
            text = (f"Whether this {label} is still supported could not be judged ({dated}). Confirm the release "
                    "line that is used.")
        else:
            shown = ".".join(map(str, line))
            text = (f"{label} {shown} {ended[0]}, so it gets no security fixes. Source: {ended[1]} ({dated}). "
                    "Move to a supported line.")
        severity, confidence = ("low", REVIEW) if doubt else ("medium", None)
        reasons = [doubt] if doubt else []
        if any(part.lower() in _TEST_DIRS for part in file.split("/")[:-1]):
            severity, confidence = "low", REVIEW
            reasons.append(_R_TESTS)
        if reasons:
            text += f" Review: {'; '.join(reasons)}."
        finding = outdated_framework_finding(file, number, severity, label, shown, text)
        finding.confidence = confidence
        return finding

    def findings(self) -> list[Finding]:
        return [self.finding(*key, *value) for key, value in self.found.items()]


def end_of_life(project: PyProject) -> list[Finding]:
    table, _ = _eol(project)
    if table is None:
        return []
    got = _analysis(project)
    inv, products = got.inv, table["products"]
    out = _EndOfLife(table)
    python = products.get("python")
    if python:
        for pin in inv.runtimes:
            judged = _runtime_pin(python, pin)
            if judged:
                out.add(pin.file, pin.line, "python", *judged)
        for u in inv.unread:
            if u.runtime or manifests.is_runtime_file(u.file):
                out.add(u.file, u.line, "python", None, None, u.why)
    for entry, version, reasons in got.frameworks:
        rows = products.get(entry.name)
        if not rows:
            continue
        if version is None:
            # a member of this project installed from its own directory is not an outside release
            if (posixpath.dirname(entry.file), entry.name) not in inv.local_names:
                out.add(entry.file, entry.line, entry.name, None, None,
                        "; ".join(["its version could not be read", *reasons]))
            continue
        line = (version.release + (0,))[:2]
        ended = _ended(rows, line)
        if ended:
            out.add(entry.file, entry.line, entry.name, line, ended, "; ".join(reasons))
    return out.findings()


_RUNTIME_PLACES = (
    "The end-of-support check reads the Python version only from Dockerfiles (official python and AWS Lambda images), "
    "runtime.txt, .python-version, Pipfile and Pipfile.lock, requires-python / python_requires / Poetry python, and "
    "template.yaml|yml and serverless.yml|yaml. A version set elsewhere (other or JSON templates, uv images, "
    "Terraform, CDK, CI files) was not checked by it; the Terraform rule TF-LMB-001 covers only Lambda "
    "runtimes python2.7 and python3.0 to 3.8.")


def _eol_notes(project: PyProject) -> list[str]:
    table, notes = _eol(project)
    if table and table["as_of"] and (_today() - date.fromisoformat(table["as_of"])).days > 365:
        notes = [*notes, f"The bundled Python end-of-life table dated {table['as_of']} is out of date (more than a "
                         "year old); end-of-life dates announced since then are not known."]
    return [*notes, _RUNTIME_PLACES] if table else notes


def _count(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


def sca_notes(project: PyProject) -> list[str]:
    """The one dependency note of a scan."""
    got = _analysis(project)
    inv, table = got.inv, got.table
    out = []
    has_manifest = bool(inv.manifests or inv.lockfiles)
    if not has_manifest and (project.modules or project.unparsed or got.unread_files()):
        out.append("No Python dependency manifest was found, so dependency versions could not be checked. Run "
                   "--sca, or add a requirements or lock file.")
    if table is None:
        return out + got.notes + _eol_notes(project)
    if not has_manifest:
        return out + _eol_notes(project)
    parts = [f"Python dependency check: bundled advisory set dated {table['as_of'] or 'unknown'}, selected "
             "high-impact advisories only, not updated at scan time. A clean result is not \"no vulnerable "
             "dependencies\" -- run --sca for full coverage.", *got.notes]
    if not table["packages"]:
        parts.append("The bundled set has no advisories.")
    if got.unread_files():
        parts.append(_count(len(got.unread_files()), "dependency file", "dependency files")
                     + " could not be fully read.")
    if got.not_checkable:
        parts.append(_count(len(got.not_checkable), "dependency", "dependencies")
                     + " from a git, URL or path source could not be checked.")
    # a name that a compiled file pins was matched at that pin, so it is not counted
    from checks.py.rules_sca_hygiene import matched_by_pins          # it imports this module
    pinned = matched_by_pins(project, got, got.unbounded_at)
    unbounded = {name for file, name in got.unbounded_at - pinned}
    if unbounded:
        parts.append(_count(len(unbounded), "dependency has", "dependencies have")
                     + " no lower version bound and could not be matched at one.")
    if got.lowest:
        parts.append(_count(len(got.lowest), "version range was", "version ranges were")
                     + " checked only at the lowest version allowed; advisories that start at a later version in the "
                       "range are not found.")
    if got.lock_only:
        parts.append(_count(len(got.lock_only), "range in requirements files was", "ranges in requirements files were")
                     + " checked only at the version a Poetry/uv/PDM/Pipenv lockfile pins; pip does not use that "
                       "lockfile.")
    if not got.compared:
        parts.append("No dependency was checked against any advisory.")
    without = sum(not got.rows(name) for name in got.names)
    if got.names:
        parts.append(f"{without} of {len(got.names)} dependencies have no row in the bundled set.")
    parts += _eol_notes(project)
    return [*out, " ".join(parts)]
