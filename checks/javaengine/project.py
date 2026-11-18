"""Cached project model: modules, source roots, exclusions, counts and scan notes.

Build files are only read, never executed. Paths are POSIX strings relative to
the scan root (the root module's dir is the empty string).
"""
from __future__ import annotations

import os
import posixpath
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

from core.fsutil import _SKIP_DIRS, read_text_safe

from checks.javaengine import frontend, ts
from checks.javaengine.ir import FileIR, iter_types

_EXTRA_SKIP = {"out", ".gradle"}
_TEST_ROOTS = ("src/test", "src/it", "src/integrationTest")
_TEST_DIR_NAMES = {"test", "tests"}
_GRADLE_SCRIPTS = {"build.gradle.kts", "settings.gradle.kts"}
_GRADLE_BUILD_NAMES = ("build.gradle.kts", "build.gradle")


@dataclass
class Module:
    name: str
    dir: str
    source_roots: list[str]
    build_file: str | None
    dependencies: list[tuple[str, str, str | None]]


@dataclass
class ProjectModel:
    root: Path
    modules: list[Module]
    files: list[FileIR]
    notes: list[str]
    counts: dict[str, int]
    cache: dict = field(default_factory=dict)  # lazily filled by later tasks
    unavailable: str | None = None
    _by_path: dict[str, FileIR] = field(init=False, repr=False, default_factory=dict)
    _by_depth: list[Module] = field(init=False, repr=False, default_factory=list)

    def __post_init__(self) -> None:
        self._by_path = {f.path: f for f in self.files}
        self._by_depth = sorted(self.modules, key=lambda m: len(m.dir), reverse=True)

    def file(self, rel: str) -> FileIR | None:
        return self._by_path.get(rel)

    def module_of(self, rel: str) -> Module:
        return _owner(self._by_depth, rel)

    def has_dependency(self, artifact_substring: str) -> bool:
        return any(artifact_substring in dep[1]
                   for m in self.modules for dep in m.dependencies)


_MODELS: dict[Path, ProjectModel] = {}


def clear_cache() -> None:
    _MODELS.clear()


def get_model(root: Path) -> ProjectModel:
    key = root.resolve()
    model = _MODELS.get(key)
    if model is None:
        model = _build(key)
        _MODELS[key] = model
    return model


# -- helpers ---------------------------------------------------------------

def _owner(by_depth: list[Module], rel: str) -> Module:
    """Deepest module whose dir contains `rel` (by_depth is longest dir first)."""
    for m in by_depth:
        if m.dir == "" or rel == m.dir or rel.startswith(m.dir + "/"):
            return m
    return by_depth[-1]


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _children(el: ET.Element, name: str) -> list[ET.Element]:
    return [c for c in el if _local(c.tag) == name]


def _child_text(el: ET.Element, name: str) -> str | None:
    for c in _children(el, name):
        text = (c.text or "").strip()
        return text or None
    return None


def _parse_pom(path: Path) -> ET.Element | None:
    try:
        return ET.fromstring(read_text_safe(path))
    except ET.ParseError:
        return None


def _rel_join(base: str, sub: str) -> str | None:
    joined = posixpath.normpath(posixpath.join(base, sub)) if base else posixpath.normpath(sub)
    if joined == ".":
        return ""
    if joined.startswith("..") or posixpath.isabs(joined):
        return None
    return joined


def _pom_modules(pom: ET.Element) -> list[str]:
    out: list[str] = []
    for mods in _children(pom, "modules"):
        for mod in _children(mods, "module"):
            text = (mod.text or "").strip()
            if text:
                out.append(text)
    return out


def _pom_dependencies(pom: ET.Element) -> list[tuple[str, str, str | None]]:
    deps: list[tuple[str, str, str | None]] = []
    for block in _children(pom, "dependencies"):
        for dep in _children(block, "dependency"):
            group = _child_text(dep, "groupId")
            artifact = _child_text(dep, "artifactId")
            if group and artifact:
                deps.append((group, artifact, _child_text(dep, "version")))
    return deps


def _pom_source_dir(pom: ET.Element) -> str | None:
    for build in _children(pom, "build"):
        text = _child_text(build, "sourceDirectory")
        if text and "${" not in text:
            return text
    return None


_NOTATION = re.compile(r"""["']([\w.\-]+):([\w.\-]+)(?::([^"':@\s]+))?(?:@\w+)?["']""")
_MAP_NOTATION = re.compile(
    r"""group\s*[:=]\s*["']([^"']+)["']\s*,\s*name\s*[:=]\s*["']([^"']+)["']"""
    r"""(?:\s*,\s*version\s*[:=]\s*["']([^"']+)["'])?""")
_INCLUDE = re.compile(r"""\binclude\s*\(?\s*((?:["'][^"']*["']\s*,?\s*)+)""")
_QUOTED = re.compile(r"""["']([^"']*)["']""")


def _gradle_dependencies(text: str) -> list[tuple[str, str, str | None]]:
    deps: list[tuple[str, str, str | None]] = []
    for g, a, v in _MAP_NOTATION.findall(text):
        deps.append((g, a, v or None))
    for g, a, v in _NOTATION.findall(text):
        deps.append((g, a, v or None))
    return deps


def _gradle_includes(text: str) -> list[str]:
    names: list[str] = []
    for group in _INCLUDE.findall(text):
        for raw in _QUOTED.findall(group):
            name = raw.strip().strip(":").replace(":", "/")
            if name:
                names.append(name)
    return names


def _is_test_path(rel_in_module: str) -> bool:
    for root in _TEST_ROOTS:
        if rel_in_module == root or rel_in_module.startswith(root + "/"):
            return True
    parts = rel_in_module.split("/")
    return len(parts) > 1 and parts[0] in _TEST_DIR_NAMES


def _walk(root: Path) -> list[str]:
    """All files under root as POSIX relative paths, with build output pruned."""
    skip = _SKIP_DIRS | _EXTRA_SKIP
    found: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in skip)
        base = Path(dirpath).relative_to(root).as_posix()
        for name in sorted(filenames):
            found.append(name if base == "." else f"{base}/{name}")
    return found


def _discover_modules(root: Path, all_files: set[str]) -> list[Module]:
    mod_dirs: dict[str, str | None] = {"": None}  # dir -> pom.xml path
    poms: dict[str, ET.Element] = {}

    def add_maven(dir_rel: str) -> None:
        pom_rel = f"{dir_rel}/pom.xml" if dir_rel else "pom.xml"
        if pom_rel not in all_files or dir_rel in poms:
            return
        pom = _parse_pom(root / pom_rel)
        if pom is None:
            return
        poms[dir_rel] = pom
        mod_dirs[dir_rel] = pom_rel
        for sub in _pom_modules(pom):
            sub_dir = _rel_join(dir_rel, sub)
            if sub_dir is not None:
                add_maven(sub_dir)

    add_maven("")
    for settings in ("settings.gradle.kts", "settings.gradle"):
        if settings in all_files:
            for name in _gradle_includes(read_text_safe(root / settings)):
                if (root / name).is_dir():
                    mod_dirs.setdefault(name, None)
            break

    modules: list[Module] = []
    for dir_rel in sorted(mod_dirs):
        build_file = mod_dirs[dir_rel]
        deps: list[tuple[str, str, str | None]] = []
        roots: list[str] = []
        prefix = f"{dir_rel}/" if dir_rel else ""
        if build_file is not None:
            deps = _pom_dependencies(poms[dir_rel])
            extra = _pom_source_dir(poms[dir_rel])
            extra_rel = _rel_join(dir_rel, extra) if extra else None
            if extra_rel:
                roots.append(extra_rel)
        else:
            for cand in _GRADLE_BUILD_NAMES:
                if prefix + cand in all_files:
                    build_file = prefix + cand
                    deps = _gradle_dependencies(read_text_safe(root / build_file))
                    break
        main = f"{prefix}src/main/java"
        if (root / main).is_dir():
            roots.insert(0, main)
        modules.append(Module(name=dir_rel, dir=dir_rel, source_roots=roots,
                              build_file=build_file, dependencies=deps))
    return modules


def _build(root: Path) -> ProjectModel:
    all_files = _walk(root)
    modules = _discover_modules(root, set(all_files))
    by_depth = sorted(modules, key=lambda m: len(m.dir), reverse=True)

    counts = {"test_sources": 0, "kotlin": 0, "groovy": 0, "scala": 0, "jsp": 0}
    sources: list[str] = []
    for rel in all_files:
        name = rel.rsplit("/", 1)[-1]
        suffix = posixpath.splitext(name)[1]
        if suffix == ".kt" or (suffix == ".kts" and name not in _GRADLE_SCRIPTS):
            counts["kotlin"] += 1
        elif suffix == ".groovy":
            counts["groovy"] += 1
        elif suffix == ".scala":
            counts["scala"] += 1
        elif suffix == ".jsp":
            counts["jsp"] += 1
        elif suffix == ".java":
            owner = _owner(by_depth, rel)
            in_module = rel[len(owner.dir) + 1:] if owner.dir else rel
            if _is_test_path(in_module):
                counts["test_sources"] += 1
            elif not owner.source_roots or any(rel.startswith(r + "/") for r in owner.source_roots):
                sources.append(rel)

    notes: list[str] = []
    for key, label in (("kotlin", "Kotlin"), ("groovy", "Groovy"), ("scala", "Scala"), ("jsp", "JSP")):
        if counts[key]:
            notes.append(f"{counts[key]} {label} files not analyzed "
                         "(tree-sitter-java reads Java only)")
    if counts["test_sources"]:
        notes.append(f"{counts['test_sources']} test source files "
                     "excluded from routes and findings")

    unavailable = ts.unavailable_reason()
    files: list[FileIR] = []
    if unavailable:
        notes.append(f"Java not analyzed: {unavailable}")
    else:
        for rel in sources:
            files.append(frontend.lower_file(rel, read_text_safe(root / rel)))
        for f in files:
            if not f.parsed:
                notes.append(f"{f.path}: could not be parsed; not analyzed")
            elif f.error_regions:
                spans = ", ".join(f"{a}-{b}" for a, b in f.error_regions)
                partial = [mt.name for t in iter_types(f) for mt in t.methods if mt.partial]
                notes.append(f"{f.path}: syntax errors at lines {spans}; partial methods: "
                             f"{', '.join(partial) if partial else 'none'}")

    return ProjectModel(root=root, modules=modules, files=files, notes=notes,
                        counts=counts, unavailable=unavailable)
