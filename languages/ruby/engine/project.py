"""RubyProject: one cached whole-project model per scan root, built from the
IR. Constants (reopened classes merged), lexical constant lookup, ancestors
(MRO), method lookup, class-level statement flattening and gaps.

Contract for callers: `find_method` returning None on a class whose
`ClassInfo.partial` is True (or `is_dynamic`, or with an opaque ancestor) is
UNKNOWN, not a negative -- check before concluding anything.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from core.fsutil import _SKIP_DIRS, read_text_safe
from languages.ruby.engine.frontend import parse_source
from languages.ruby.engine.ir import Block, ClassIR, Expr, FileIR, MethodIR, Stmt, default_stmts, kw_exprs
from languages.ruby.engine.versions import Versions, read_versions

RUBY_SKIP_DIRS = {"tmp", "log", "coverage", "spec", "test", "public", "storage"}


@dataclass
class Gap:
    file: str
    line: int
    reason: str


@dataclass
class ClassInfo:
    name: str
    kind: str
    superclass: str | None
    defs: list[ClassIR] = field(default_factory=list)
    partial: bool = False
    includes: list[str] = field(default_factory=list)
    extends: list[str] = field(default_factory=list)
    prepends: list[str] = field(default_factory=list)
    methods: dict[str, MethodIR] = field(default_factory=dict)
    singleton_methods: dict[str, MethodIR] = field(default_factory=dict)


def _walk_exprs(stmts, out_names: set[str]) -> None:
    """Collect every call name reachable in stmts (deep)."""
    def ex(e: Expr | None) -> None:
        if e is None:
            return
        if e.kind in ("call", "lambda") and e.name:
            out_names.add(e.name)
        ex(e.receiver)
        for a in e.args:
            ex(a)
        for a in kw_exprs(e):
            ex(a)
        for a in e.parts:
            ex(a)
        ex(e.block_pass)
        if e.block is not None:
            blk(e.block)

    def blk(b: Block) -> None:
        for d in b.defaults.values():
            ex(d)
        for s in b.body:
            st(s)

    def st(s: Stmt) -> None:
        ex(s.target)
        ex(s.expr)
        ex(s.cond)
        for x in s.then + s.orelse + s.ensure:
            st(x)
        for r in s.rescues:
            for x in r.body:
                st(x)

    for s in stmts:
        st(s)


class RubyProject:
    def __init__(self, root: Path):
        self.root = root
        self.files: dict[str, FileIR] = {}
        self.classes: dict[str, ClassInfo] = {}
        self.gaps: list[Gap] = []
        self._gap_keys: set[tuple[str, int, str]] = set()
        self.versions: Versions = Versions()
        self.cache: dict = {}

    # ---- building ----
    def build(self) -> "RubyProject":
        self.versions = read_versions(self.root)
        for rel, path in self._ruby_files():
            text = read_text_safe(path)
            if not text:
                try:
                    unreadable = path.stat().st_size > 0
                except OSError:
                    unreadable = True
                if unreadable:
                    self.gap(rel, 1, "unreadable file: not analyzed")
            fir = parse_source(text, rel)
            self.files[rel] = fir
            if fir.errors:
                self.gap(rel, fir.errors[0], "parse error: file partially analyzed")
        for rel in sorted(self.files):
            for c in self.files[rel].classes:
                info = self.classes.get(c.name)
                if info is None:
                    info = self.classes[c.name] = ClassInfo(c.name, c.kind, c.superclass)
                info.defs.append(c)
        for info in self.classes.values():
            self._finish(info)
        return self

    def _ruby_files(self) -> list[tuple[str, Path]]:
        # Skip dirs match path parts relative to the scan root (ruling B).
        # _SKIP_DIRS apply at any depth; RUBY_SKIP_DIRS only as the first
        # component under the scan root or an in-repo engine root, because
        # app/controllers/public/ and app/models/log/ are real namespaces.
        found: list[tuple[str, Path]] = []
        engine_roots = self._engine_roots()
        for dirpath, dirnames, filenames in os.walk(self.root):
            base = Path(dirpath)
            top = base == self.root or base in engine_roots
            dirnames[:] = sorted(d for d in dirnames
                                 if d not in _SKIP_DIRS and not (top and d in RUBY_SKIP_DIRS))
            for f in filenames:
                if f.endswith(".rb"):
                    p = base / f
                    found.append((p.relative_to(self.root).as_posix(), p))
        found.sort()
        return found

    def _engine_roots(self) -> set[Path]:
        roots: set[Path] = set()
        for group in ("engines", "components", "gems"):
            g = self.root / group
            if not g.is_dir():
                continue
            for sub in g.iterdir():
                if sub.is_dir() and (sub / "lib").is_dir() and any((sub / "lib").rglob("engine.rb")):
                    roots.add(sub)
        return roots

    def _resolve_for(self, raw: str, own: str, nesting: list[str]) -> str:
        r = self.resolve_const(raw, nesting, exclude=own)
        return r if r is not None else raw.lstrip(":")

    def _finish(self, info: ClassInfo) -> None:
        def add(lst: list[str], v: str) -> None:
            if v not in lst:
                lst.append(v)

        info.superclass = None
        for d in info.defs:
            info.partial = info.partial or d.partial
            if d.superclass and info.kind == "class":
                # last def that names a superclass wins (they should agree)
                sup = self._resolve_for(d.superclass, info.name, d.nesting)
                if info.superclass is not None and info.superclass != sup:
                    self.gap(d.file, d.line, "conflicting superclass across reopened definitions")
                info.superclass = sup
            nest = d.nesting + [d.name]
            for src, dst in ((d.includes, info.includes), (d.extends, info.extends), (d.prepends, info.prepends)):
                for raw in src:
                    add(dst, self._resolve_for(raw, info.name, nest))
            for m in d.methods:
                (info.singleton_methods if m.singleton else info.methods)[m.name] = m
            for m in d.concern_class_methods:
                info.singleton_methods[m.name] = m
            for m in self._included_defs(d):
                info.methods.setdefault(m.name, m)

    @staticmethod
    def _included_defs(d: ClassIR) -> list[MethodIR]:
        """`def`s inside a concern's `included do` block become instance methods."""
        out: list[MethodIR] = []

        def visit(stmts: list[Stmt]) -> None:
            for s in stmts:
                e = s.expr
                if e is not None and e.kind == "lambda" and e.value == "def" and e.block is not None:
                    out.append(MethodIR(owner=d.name, name=e.name, singleton=False, params=list(e.block.params),
                                        body=e.block.body, file=d.file, line=e.line, end_line=e.block.end_line,
                                        visibility="public", partial=d.partial,
                                        defaults=dict(e.block.defaults)))
                visit(s.then)
                visit(s.orelse)

        visit(d.concern_included)
        return out

    # ---- queries ----
    def gap(self, file: str, line: int, reason: str) -> None:
        key = (file, line, reason)
        if key not in self._gap_keys:
            self._gap_keys.add(key)
            self.gaps.append(Gap(file, line, reason))

    def resolve_const(self, name: str, nesting: list[str], exclude: str | None = None) -> str | None:
        """Ruby lexical lookup. `nesting` is outermost first, full names
        (`["Admin", "Admin::Users"]`). `exclude` skips a candidate (a class
        cannot be its own superclass/include)."""
        if name.startswith("::"):
            n = name[2:]
            return n if n in self.classes and n != exclude else None
        for scope in reversed(nesting):
            cand = f"{scope}::{name}"
            if cand in self.classes and cand != exclude:
                return cand
        if name in self.classes and name != exclude:
            return name
        return None

    def _chain(self, name: str, stack: tuple[str, ...]) -> list[str]:
        """prepends (last first), the module/class itself, includes (last
        first, each expanded) -- no superclass."""
        if name in stack:
            return []
        info = self.classes.get(name)
        if info is None:
            return [name]
        stack = stack + (name,)
        out: list[str] = []
        for p in reversed(info.prepends):
            out += self._chain(p, stack)
        out.append(name)
        for i in reversed(info.includes):
            out += self._chain(i, stack)
        return out

    def ancestors(self, cls: str) -> list[str]:
        key = ("anc", cls)
        if key in self.cache:
            return list(self.cache[key])
        out: list[str] = []
        seen: set[str] = set()
        cur: str | None = cls
        while cur is not None and cur not in seen:
            seen.add(cur)
            for n in self._chain(cur, ()):
                if n not in out:
                    out.append(n)
            info = self.classes.get(cur)
            cur = info.superclass if info is not None else None
            if cur is not None and cur not in self.classes:
                if cur not in out:
                    out.append(cur)  # opaque (framework) superclass
                cur = None
        self.cache[key] = out
        return list(out)

    def find_method(self, cls: str, name: str, singleton: bool = False) -> MethodIR | None:
        for a in self.ancestors(cls):
            info = self.classes.get(a)
            if info is None:
                continue
            if not singleton:
                if name in info.methods:
                    return info.methods[name]
                continue
            if name in info.singleton_methods:
                return info.singleton_methods[name]
            mods = list(reversed(info.extends))
            cm = f"{a}::ClassMethods"  # ActiveSupport::Concern auto-extends it
            if cm in self.classes:
                mods.append(cm)
            for mod in mods:
                for b in self.ancestors(mod):
                    bi = self.classes.get(b)
                    if bi is not None and name in bi.methods:
                        return bi.methods[name]
        return None

    def class_body(self, cls: str) -> list[tuple[str, Stmt]]:
        """Class-level statements of every project ancestor, root first. An
        included module's body (then its `included do` statements) is spliced
        in at the position of the `include`."""
        out: list[tuple[str, Stmt]] = []
        done: set[str] = set()

        def emit_module(name: str, stack: tuple[str, ...]) -> None:
            info = self.classes.get(name)
            if info is None or name in done or name in stack:
                return
            done.add(name)
            emit_defs(info, stack + (name,), concern=True)

        def emit_defs(info: ClassInfo, stack: tuple[str, ...], concern: bool) -> None:
            emitted: set[str] = set()
            for d in info.defs:
                nest = d.nesting + [d.name]
                for s in d.body:
                    e = s.expr
                    if e is not None and e.kind == "call" and e.receiver is None and e.name in ("include", "prepend"):
                        for a in reversed(e.args):   # `include A, B` processes B first
                            if a.kind == "const":
                                t = self._resolve_for(str(a.value), info.name, nest)
                                if t in self.classes:
                                    emitted.add(t)
                                    emit_module(t, stack)
                    out.append((info.name, s))
            for m in info.prepends + info.includes:
                if m not in emitted:  # include not seen as a plain statement
                    emit_module(m, stack)
            if concern:
                for d in info.defs:
                    out.extend((info.name, s) for s in d.concern_included)

        for a in reversed(self.ancestors(cls)):
            info = self.classes.get(a)
            if info is None or info.kind == "module" or a in done:
                continue
            done.add(a)
            emit_defs(info, (a,), concern=False)
        return out

    @staticmethod
    def controller_for(ref: str) -> str:
        segs = [s for s in ref.strip("/").split("/") if s]
        camel = ["".join(p[:1].upper() + p[1:] for p in s.split("_") if p) for s in segs]
        return "::".join(camel) + "Controller"

    def is_dynamic(self, cls: str) -> bool:
        key = ("dyn", cls)
        if key in self.cache:
            return self.cache[key]
        res = False
        for a in self.ancestors(cls):
            info = self.classes.get(a)
            if info is None:
                continue
            if "method_missing" in info.methods or "method_missing" in info.singleton_methods:
                res = True
                break
            names: set[str] = set()
            for d in info.defs:
                _walk_exprs(d.body + d.concern_included, names)
                for m in d.methods + d.concern_class_methods:
                    _walk_exprs(default_stmts(m) + m.body, names)
            if "define_method" in names:
                res = True
                break
        self.cache[key] = res
        return res


_PROJECTS: dict[Path, RubyProject] = {}


def get_project(root: Path) -> RubyProject:
    key = Path(root).resolve()
    p = _PROJECTS.get(key)
    if p is None:
        p = _PROJECTS[key] = RubyProject(key).build()
    return p


def reset_cache() -> None:
    _PROJECTS.clear()
