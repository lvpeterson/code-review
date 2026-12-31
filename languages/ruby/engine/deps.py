"""Readers for the dependency rules: the application's Gemfile(s) (lowered by the Ruby frontend) and lockfile.

Only what is written literally is read. A statement that could add or change gems and cannot be followed marks the
Gemfile `unread` and records a gap. Nothing is executed, and no file outside the scan root is opened.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from core.fsutil import _SKIP_DIRS, walk
from languages.ruby.engine.frontend import parse_source
from languages.ruby.engine.gem_versions import split_platform
from languages.ruby.engine.ir import Expr, Stmt

MAX_BYTES = 2 * 1024 * 1024
# folders whose Gemfile is not the application's
NOT_APP_DIRS = _SKIP_DIRS | {"test", "tests", "spec", "features", "example", "examples", "sample", "samples",
                             "template", "templates", "fixtures", "dummy", "tmp", "log"}
_PAIRS = (("Gemfile", "Gemfile.lock"), ("gems.rb", "gems.locked"))
_IGNORED_CALLS = {"require", "require_relative", "plugin", "puts", "warn", "abort", "raise"}
_GIT_SHORTHANDS = ("github", "gist", "bitbucket")


@dataclass
class App:
    folder: str                      # "" for the scan root, else posix path
    gemfile: str | None
    lockfile: str | None
    library: bool = False            # the folder holds a gemspec


@dataclass
class Source:
    url: str
    file: str
    line: int
    block: bool
    conditional: bool


@dataclass
class Gem:
    name: str
    reqs: list[str] | None           # None: written, but not readable
    file: str
    line: int
    groups: set[str] = field(default_factory=set)
    conditional: bool = False
    git: str | None = None
    ref: bool = False                # a literal `ref:` or `tag:` (or a computed one)
    path: str | None = None
    source: str | None = None


@dataclass
class Gemfile:
    rel: str
    sources: list[Source] = field(default_factory=list)
    gems: list[Gem] = field(default_factory=list)
    gemspec: bool = False
    ruby: list[str] | None = None    # the `ruby` requirement, when literal
    ruby_line: int = 0
    ruby_engine: str | None = None
    unread: bool = False


@dataclass
class Spec:
    version: str
    platform: str
    line: int
    section: str                     # GEM | GIT | PATH | PLUGIN SOURCE
    deps: list[str] = field(default_factory=list)


@dataclass
class Remote:
    kind: str
    url: str
    line: int
    revision: str | None = None
    names: list[str] = field(default_factory=list)


@dataclass
class Lock:
    rel: str
    specs: dict[str, list[Spec]] = field(default_factory=dict)
    remotes: list[Remote] = field(default_factory=list)
    dependencies: dict[str, int] = field(default_factory=dict)
    ruby: tuple[str, int] | None = None
    ruby_engine: str | None = None
    conflict: int | None = None      # line of the first unresolved merge conflict marker


def applications(root: Path) -> list[App]:
    """Every folder with a Gemfile or lockfile of its own, the scan root first."""
    out: list[App] = []
    libraries: list[App] = []
    for folder, dirs, names in walk(root):
        dirs[:] = sorted(d for d in dirs if d.lower() not in NOT_APP_DIRS)
        rel = Path(folder).relative_to(root).as_posix()
        rel = "" if rel == "." else rel
        library = any(n.endswith(".gemspec") for n in names)
        for gemfile, lockfile in _PAIRS:
            if gemfile in names or lockfile in names:
                join = (lambda n: f"{rel}/{n}" if rel else n)
                app = App(rel, join(gemfile) if gemfile in names else None,
                          join(lockfile) if lockfile in names else None, library)
                # an in-repo or vendored gem is not the application, unless there is no other
                (libraries if rel and library else out).append(app)
                break
    return sorted(out or libraries, key=lambda a: a.folder)


def read_text(root: Path, rel: str) -> str | None:
    """Text of `rel` under `root`; None when it is absent, too big, unreadable or leads out of the project."""
    path = root / rel
    try:
        real = Path(os.path.realpath(path))
        if not real.is_relative_to(os.path.realpath(root)) or not real.is_file() or real.stat().st_size > MAX_BYTES:
            return None
        return real.read_text(encoding="utf-8-sig", errors="replace")
    except (OSError, ValueError):
        return None


# -- Gemfile -----------------------------------------------------------------------------------------------------------
@dataclass(frozen=True)
class _Ctx:
    groups: frozenset = frozenset()
    conditional: bool = False
    source: str | None = None
    git: str | None = None
    ref: bool = False
    path: str | None = None


def read_gemfile(project, rel: str) -> Gemfile:
    reader = _Reader(project, rel)
    reader.file(rel, _Ctx())
    return reader.out


def _literal(e: Expr | None) -> str | None:
    return str(e.value) if e is not None and e.kind in ("str", "sym") else None


def _literals(exprs: list[Expr]) -> list[str] | None:
    """Strings / symbols, arrays of them flattened; None when anything else is there."""
    out: list[str] = []
    for e in exprs:
        if e.kind == "array":
            inner = _literals(e.args)
            if inner is None:
                return None
            out += inner
        elif _literal(e) is None:
            return None
        else:
            out.append(_literal(e))
    return out


class _Reader:
    def __init__(self, project, rel: str):
        self.project = project
        self.out = Gemfile(rel=rel)
        self.seen: set[str] = set()
        self.rel = rel
        self.base = PurePosixPath(rel).parent

    def gap(self, line: int, what: str) -> None:
        self.out.unread = True
        self.project.gap(self.rel, line, f"Gemfile: {what}")

    def file(self, rel: str, ctx: _Ctx) -> None:
        self.seen.add(rel)
        text = read_text(self.project.root, rel)
        if text is None:
            self.rel = rel
            self.gap(1, "unreadable or oversized file")
            return
        ir = parse_source(text, rel)
        outer, self.rel = self.rel, rel
        if ir.errors:
            self.gap(ir.errors[0], "parse error: file partially read")
        if ir.classes:
            self.gap(ir.classes[0].line, "class or module definition not followed")
        self.walk(ir.top, ctx)
        self.rel = outer

    def walk(self, stmts: list[Stmt], ctx: _Ctx) -> None:
        for s in stmts:
            if s.kind in ("if", "case"):
                inner = _Ctx(ctx.groups, True, ctx.source, ctx.git, ctx.ref, ctx.path)
                self.walk(s.then, inner)
                self.walk(s.orelse, inner)
            elif s.kind == "begin":
                self.walk(s.then + s.orelse + s.ensure, ctx)
                for r in s.rescues:
                    self.walk(r.body, _Ctx(ctx.groups, True, ctx.source, ctx.git, ctx.ref, ctx.path))
            elif s.kind == "expr" and s.expr is not None:
                self.call(s.expr, ctx)
            elif s.kind not in ("assign", "opassign"):
                self.gap(s.line, f"{s.kind} statement not followed")

    def call(self, e: Expr, ctx: _Ctx) -> None:
        if e.kind == "lambda" and e.value == "def":
            return                   # only a call of it matters, and that is a gap
        if e.kind != "call" or e.receiver is not None:
            self.gap(e.line, "statement not followed")
            return
        name = e.name
        block = e.block.body if e.block is not None else None
        if name == "gem":
            self.gem(e, ctx)
        elif name == "source":
            url = _literal(e.args[0]) if e.args else None
            if url is None:
                self.gap(e.line, "source that is not a literal")
            else:
                self.out.sources.append(Source(url, self.rel, e.line, block is not None, ctx.conditional))
            if block is not None:
                self.walk(block, _Ctx(ctx.groups, ctx.conditional, url, ctx.git, ctx.ref, ctx.path))
        elif name in ("group", "path", "git", "github", "platforms", "platform", "install_if") and block is not None:
            groups, git, ref, path, conditional = ctx.groups, ctx.git, ctx.ref, ctx.path, ctx.conditional
            first = _literal(e.args[0]) if e.args else None
            if name == "group":
                found = _literals(e.args)
                if found is None:
                    self.gap(e.line, "group name that is not a literal")
                    conditional = True
                else:
                    groups = groups | set(found)
            elif name == "path":
                path = first or "?"
            elif name in ("git", "github"):
                git = first if name == "git" and first else f"{name}:{first or '?'}"
                ref = "ref" in e.kwargs or "tag" in e.kwargs
            elif name == "install_if":
                conditional = True
            self.walk(block, _Ctx(groups, conditional, ctx.source, git, ref, path))
        elif name == "ruby":
            reqs = _literals(e.args)
            self.out.ruby, self.out.ruby_line = reqs or None, e.line
            self.out.ruby_engine = _literal(e.kwargs.get("engine")) or self.out.ruby_engine
        elif name == "gemspec":
            self.out.gemspec = True
        elif name == "git_source":
            pass
        elif name == "eval_gemfile":
            self.include(e, ctx)
        elif name not in _IGNORED_CALLS:
            self.gap(e.line, f"call of `{name}` not followed")

    def include(self, e: Expr, ctx: _Ctx) -> None:
        target = _literal(e.args[0]) if e.args else None
        if target is None:
            self.gap(e.line, "eval_gemfile of a computed path")
            return
        rel = os.path.normpath((self.base / target).as_posix()).replace("\\", "/")
        if rel.startswith("..") or os.path.isabs(rel) or read_text(self.project.root, rel) is None:
            self.gap(e.line, "eval_gemfile of a file that is not in the project")
        elif rel not in self.seen and len(self.seen) < 20:
            self.file(rel, ctx)

    def gem(self, e: Expr, ctx: _Ctx) -> None:
        name = _literal(e.args[0]) if e.args else None
        if name is None:
            self.gap(e.line, "gem whose name is not a literal")
            return
        if e.block is not None:
            self.gap(e.line, "gem with a block")
        reqs = _literals(e.args[1:])
        if reqs is None:
            self.gap(e.line, f"version requirement of `{name}` is not a literal")
        gem = Gem(name, reqs, self.rel, e.line, set(ctx.groups), ctx.conditional, ctx.git, ctx.ref, ctx.path,
                  ctx.source)
        for key, value in e.kwargs.items():
            if key.startswith("<"):
                self.gap(e.line, f"options of `{name}` cannot be read")
            elif key in ("group", "groups"):
                found = _literals([value])
                if found is None:
                    self.gap(e.line, f"group of `{name}` is not a literal")
                    gem.conditional = True
                else:
                    gem.groups |= set(found)
            elif key == "git":
                gem.git = _literal(value) or "git:?"
            elif key in _GIT_SHORTHANDS:
                gem.git = f"{key}:{_literal(value) or '?'}"
            elif key in ("ref", "tag"):
                gem.ref = True
            elif key == "path":
                gem.path = _literal(value) or "?"
            elif key == "source":
                gem.source = _literal(value)
            elif key == "install_if":
                gem.conditional = True
        self.out.gems.append(gem)


# -- lockfile ----------------------------------------------------------------------------------------------------------
_SPEC = re.compile(r"^    (\S+) \(([^()\s]+)\)$")
_SPEC_DEP = re.compile(r"^      (\S+)")
_DEPENDENCY = re.compile(r"^  ([^\s!(]+)")
_RUBY = re.compile(r"^\s+ruby (\d+(?:\.\d+)*)[^()]*(?:\((\w+))?")


def read_lock(root: Path, rel: str) -> Lock | None:
    text = read_text(root, rel)
    if text is None:
        return None
    lock = Lock(rel=rel)
    section, remote, spec = "", None, None
    for number, line in enumerate(text.splitlines(), 1):
        if line.startswith(("<<<<<<<", "=======", ">>>>>>>", "|||||||")):
            lock.conflict = lock.conflict or number      # both sides are read
        elif line and not line[0].isspace():
            section, remote, spec = line.strip(), None, None
        elif section in ("GEM", "GIT", "PATH", "PLUGIN SOURCE"):
            if line.startswith("  remote: "):
                remote = Remote(section, line[10:].strip(), number)
                lock.remotes.append(remote)
            elif line.startswith("  revision: ") and remote is not None:
                remote.revision = line[12:].strip() or None
            elif m := _SPEC.match(line):
                version, platform = split_platform(m.group(2))
                spec = Spec(version, platform, number, section)
                lock.specs.setdefault(m.group(1), []).append(spec)
                if remote is not None:
                    remote.names.append(m.group(1))
            elif spec is not None and (m := _SPEC_DEP.match(line)):
                spec.deps.append(m.group(1))
        elif section == "DEPENDENCIES" and (m := _DEPENDENCY.match(line)):
            lock.dependencies[m.group(1)] = number
        elif section == "RUBY VERSION" and (m := _RUBY.match(line)):
            lock.ruby, lock.ruby_engine = (m.group(1), number), m.group(2)
    return lock
