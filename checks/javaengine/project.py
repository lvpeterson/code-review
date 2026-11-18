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
from checks.javaengine.config import Config, load_config
from checks.javaengine.ir import FileIR, iter_types

# Build-output names are pruned only as direct children of a module dir (they are
# also legal Java package names deeper down), so the walk must not drop them.
_BUILD_OUT = {"target", "build", "out", ".gradle", "bin"}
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
    # The module's own POM <artifactId>, or its directory name for Gradle (None for a root
    # Gradle project); other modules' dependencies are matched against it.
    artifact_id: str | None = None
    # Gradle `project(':a:b')` dependencies as POSIX dirs ("a/b"); kept apart from
    # `dependencies` because they are in-repository modules, not external artifacts.
    project_deps: list[str] = field(default_factory=list)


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

    @property
    def index(self):
        """Name-resolution index over all files, built on first use."""
        idx = self.cache.get("index")
        if idx is None:
            from checks.javaengine.names import Index

            idx = self.cache["index"] = Index(self.files)
        return idx

    def has_dependency(self, artifact_substring: str) -> bool:
        return any(artifact_substring in dep[1]
                   for m in self.modules for dep in m.dependencies)

    def config_for(self, rel: str) -> Config:
        """Application config of the module owning `rel`, cached per module.

        Config notes join `self.notes` once per file."""
        module = self.module_of(rel)
        configs = self.cache.setdefault("config", {})
        config = configs.get(module.dir)
        if config is None:
            config = load_config(self.root / module.dir if module.dir else self.root,
                                 self.root)
            configs[module.dir] = config
            self.notes.extend(n for n in config.notes if n not in self.notes)
        return config

    def has_artifact(self, artifact_id: str) -> bool:
        return any(dep[1] == artifact_id for m in self.modules for dep in m.dependencies)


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
            if artifact:  # a hand-written pom may omit the groupId
                deps.append((group or "", artifact, _child_text(dep, "version")))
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


_CATALOG = re.compile(
    r"""(?:^|[{;])[ \t]*\w+[ \t]*\(?[ \t]*(?:(?:enforcedPlatform|platform)\([ \t]*)?"""
    r"""(libs\.(?!plugins\b)[\w.\-]+)""", re.M)


def _strip_gradle_comments(text: str) -> str:
    """Drop // and /* */ comments, leaving string literals intact."""
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if text.startswith('"""', i) or text.startswith("'''", i):
            end = text.find(text[i:i + 3], i + 3)
            end = n if end < 0 else end + 3
            out.append(text[i:end])
            i = end
        elif c in "\"'":
            j = i + 1
            while j < n and text[j] != c and text[j] != "\n":
                j += 2 if text[j] == "\\" else 1
            out.append(text[i:j + 1])
            i = j + 1
        elif text.startswith("//", i):
            end = text.find("\n", i)
            i = n if end < 0 else end
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
            out.append("\n" * text.count("\n", i, end))
            i = end
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _gradle_dependencies(text: str) -> list[tuple[str, str, str | None]]:
    deps: list[tuple[str, str, str | None]] = []
    for g, a, v in _MAP_NOTATION.findall(text):
        deps.append((g, a, v or None))
    for g, a, v in _NOTATION.findall(text):
        deps.append((g, a, v or None))
    return deps


_PROJECT_DEP = re.compile(r"""\bproject\s*\(\s*(?:path\s*[:=]\s*)?["']:?([\w:.\-/]+)["']""")


def _gradle_project_deps(text: str) -> list[str]:
    return list(dict.fromkeys(p.strip(":").replace(":", "/") for p in _PROJECT_DEP.findall(text)))


def _catalog_aliases(text: str) -> list[str]:
    return sorted(set(_CATALOG.findall(text)))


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
    skip = _SKIP_DIRS - _BUILD_OUT
    found: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in skip)
        base = Path(dirpath).relative_to(root).as_posix()
        for name in sorted(filenames):
            found.append(name if base == "." else f"{base}/{name}")
    return found


_RESOURCES = re.compile(r"(?:^|/)src/[^/]+/resources(?:/|$)")


def _fixture_dir(dir_rel: str, mod_dirs: dict[str, str | None]) -> bool:
    """True for dirs under a test root or a resources dir: their build files are
    fixtures, not modules."""
    padded = f"/{dir_rel}/"
    if any(f"/{r}/" in padded for r in _TEST_ROOTS) or _RESOURCES.search(dir_rel):
        return True
    owner = max((d for d in mod_dirs if d == "" or dir_rel.startswith(d + "/")),
                key=len, default="")
    rest = dir_rel[len(owner) + 1:] if owner else dir_rel
    return rest.split("/", 1)[0] in _TEST_DIR_NAMES


def _discover_modules(root: Path, all_files: set[str]) -> tuple[list[Module], list[str]]:
    mod_dirs: dict[str, str | None] = {"": None}  # dir -> pom.xml path
    poms: dict[str, ET.Element] = {}
    seen: set[str] = set()
    notes: list[str] = []

    def add_maven(dir_rel: str) -> None:
        pom_rel = f"{dir_rel}/pom.xml" if dir_rel else "pom.xml"
        if pom_rel not in all_files or dir_rel in seen:
            return
        seen.add(dir_rel)
        mod_dirs[dir_rel] = pom_rel
        pom = _parse_pom(root / pom_rel)
        if pom is None:
            notes.append(f"{pom_rel}: pom.xml could not be parsed; dependencies unknown")
            return
        poms[dir_rel] = pom
        for sub in _pom_modules(pom):
            if sub.endswith(".xml"):
                sub = posixpath.dirname(sub)
            sub_dir = _rel_join(dir_rel, sub)
            if sub_dir is None:
                notes.append(f"{pom_rel}: module '{sub}' could not be resolved "
                             "(outside the scan root)")
                continue
            if not (root / sub_dir).is_dir():
                notes.append(f"{pom_rel}: module '{sub}' could not be resolved "
                             "(directory not found)")
                continue
            add_maven(sub_dir)

    add_maven("")
    for settings in ("settings.gradle.kts", "settings.gradle"):
        if settings in all_files:
            text = _strip_gradle_comments(read_text_safe(root / settings))
            for name in _gradle_includes(text):
                if (root / name).is_dir():
                    mod_dirs.setdefault(name, None)
                else:
                    notes.append(f"{settings}: included module '{name}' directory not found")
            break

    # Every other directory holding a build file is a module too (independent apps
    # with no aggregator). Build-output dirs are never module candidates.
    for rel in sorted(all_files):
        name = rel.rsplit("/", 1)[-1]
        if name not in ("pom.xml", *_GRADLE_BUILD_NAMES) or "/" not in rel and name != rel:
            continue
        dir_rel = posixpath.dirname(rel)
        if dir_rel in seen or (name != "pom.xml" and dir_rel in mod_dirs):
            continue
        if any(part in _BUILD_OUT for part in dir_rel.split("/")):
            continue
        if _fixture_dir(dir_rel, mod_dirs):
            continue
        if name == "pom.xml":
            add_maven(dir_rel)
        else:
            mod_dirs.setdefault(dir_rel, None)

    modules: list[Module] = []
    for dir_rel in sorted(mod_dirs):
        build_file = mod_dirs[dir_rel]
        deps: list[tuple[str, str, str | None]] = []
        roots: list[str] = []
        project_deps: list[str] = []
        artifact_id = posixpath.basename(dir_rel) or None
        prefix = f"{dir_rel}/" if dir_rel else ""
        if dir_rel in poms:
            artifact_id = _child_text(poms[dir_rel], "artifactId") or artifact_id
            deps = _pom_dependencies(poms[dir_rel])
            extra = _pom_source_dir(poms[dir_rel])
            extra_rel = _rel_join(dir_rel, extra) if extra else None
            if extra_rel:
                roots.append(extra_rel)
        for cand in _GRADLE_BUILD_NAMES:
            if prefix + cand in all_files:
                build_file = build_file or prefix + cand
                text = _strip_gradle_comments(read_text_safe(root / (prefix + cand)))
                deps = deps + _gradle_dependencies(text)
                project_deps = _gradle_project_deps(text)
                aliases = _catalog_aliases(text)
                if aliases:
                    notes.append(f"{prefix + cand}: version-catalog dependencies not "
                                 f"resolved ({', '.join(aliases)})")
                break
        main = f"{prefix}src/main/java"
        if (root / main).is_dir():
            roots.insert(0, main)
        modules.append(Module(name=dir_rel, dir=dir_rel, source_roots=roots,
                              build_file=build_file, dependencies=deps,
                              artifact_id=artifact_id, project_deps=project_deps))
    return modules, notes


def _build(root: Path) -> ProjectModel:
    all_files = _walk(root)
    modules, module_notes = _discover_modules(root, set(all_files))
    by_depth = sorted(modules, key=lambda m: len(m.dir), reverse=True)

    counts = {"test_sources": 0, "kotlin": 0, "groovy": 0, "scala": 0, "jsp": 0,
              "outside_source_roots": 0}
    sources: list[str] = []
    for rel in all_files:
        owner = _owner(by_depth, rel)
        in_module = rel[len(owner.dir) + 1:] if owner.dir else rel
        if "/" in in_module and in_module.split("/", 1)[0] in _BUILD_OUT:
            continue  # build output directly under a module dir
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
            if _is_test_path(in_module):
                counts["test_sources"] += 1
            elif not owner.source_roots or any(rel.startswith(r + "/") for r in owner.source_roots):
                sources.append(rel)
            else:
                counts["outside_source_roots"] += 1

    notes: list[str] = list(module_notes)
    for key, label in (("kotlin", "Kotlin"), ("groovy", "Groovy"), ("scala", "Scala"), ("jsp", "JSP")):
        if counts[key]:
            notes.append(f"{counts[key]} {label} files not analyzed "
                         "(tree-sitter-java reads Java only)")
    if counts["test_sources"]:
        notes.append(f"{counts['test_sources']} test source files "
                     "excluded from routes and findings")
    if counts["outside_source_roots"]:
        notes.append(f"{counts['outside_source_roots']} Java files outside source roots "
                     "not analyzed")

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
