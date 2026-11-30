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
    # Non-test dependencies the module declares itself (build-file scope only).
    dependencies: list[tuple[str, str, str | None]]
    # The module's own POM <artifactId>, or its directory name for Gradle (None for a root
    # Gradle project); other modules' dependencies are matched against it.
    artifact_id: str | None = None
    # In-repository module dirs (relative to the scan root) this module depends on,
    # resolved exactly from Gradle project references.
    project_deps: list[str] = field(default_factory=list)
    # Dependencies inherited from build parents (Maven <parent>, Gradle allprojects/subprojects).
    inherited_dependencies: list[tuple[str, str, str | None]] = field(default_factory=list)
    # Declared where we cannot tell whether they apply (profiles, unrecognised blocks, ...).
    uncertain_dependencies: list[tuple[str, str, str | None]] = field(default_factory=list)
    # Project references as written that match no module.
    unresolved_project_deps: list[str] = field(default_factory=list)
    # Resolved project references declared where we cannot tell whether they apply.
    uncertain_project_deps: list[str] = field(default_factory=list)
    group_id: str | None = None
    packaging: str | None = None  # "war" / "jar" / None

    @property
    def effective_dependencies(self) -> list[tuple[str, str, str | None]]:
        return self.dependencies + self.inherited_dependencies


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
                   for m in self.modules for dep in m.effective_dependencies)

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
        return any(dep[1] == artifact_id for m in self.modules
                   for dep in m.effective_dependencies)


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


_Dep = tuple[str, str, str | None]


def _pom_dep_list(block: ET.Element, certain: list[_Dep], uncertain: list[_Dep]) -> None:
    for dep in _children(block, "dependency"):
        group = _child_text(dep, "groupId")
        artifact = _child_text(dep, "artifactId")
        if not artifact:
            continue
        scope = _child_text(dep, "scope")
        if scope == "test":
            continue
        entry = (group or "", artifact, _child_text(dep, "version"))  # groupId may be omitted
        (uncertain if scope and "${" in scope else certain).append(entry)


def _pom_dependencies(pom: ET.Element) -> tuple[list[_Dep], list[_Dep]]:
    """(certain, uncertain): test scope is dropped, profile dependencies are uncertain."""
    certain: list[_Dep] = []
    uncertain: list[_Dep] = []
    for block in _children(pom, "dependencies"):
        _pom_dep_list(block, certain, uncertain)
    for profiles in _children(pom, "profiles"):
        for profile in _children(profiles, "profile"):
            for block in _children(profile, "dependencies"):
                _pom_dep_list(block, uncertain, uncertain)
    return certain, uncertain


def _pom_packaging(pom: ET.Element) -> str | None:
    text = (_child_text(pom, "packaging") or "").lower()
    return text if text in ("war", "jar") else None


def _pom_group_id(pom: ET.Element) -> str | None:
    own = _child_text(pom, "groupId")
    if own:
        return own
    for parent in _children(pom, "parent"):
        return _child_text(parent, "groupId")
    return None


def _pom_parent_dir(dir_rel: str, pom: ET.Element, poms: dict[str, ET.Element]) -> str | None:
    """Dir of the module POM this POM names as its <parent>, or None. Only the
    <relativePath> (default ../pom.xml) is followed, and the artifactId must match."""
    for parent in _children(pom, "parent"):
        artifact = _child_text(parent, "artifactId")
        if not artifact:
            return None
        rel = "../pom.xml"
        for rp in _children(parent, "relativePath"):
            rel = (rp.text or "").strip()
            if not rel:
                return None  # <relativePath/>: resolved from a repository, not the tree
        base = posixpath.basename(rel.rstrip("/"))
        if base.endswith(".xml"):
            if base != "pom.xml":
                return None
            target = _rel_join(dir_rel, posixpath.dirname(rel) or ".")
        else:
            target = _rel_join(dir_rel, rel)
        if target is None or target not in poms:
            return None
        if _child_text(poms[target], "artifactId") != artifact:
            return None
        return target
    return None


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


_PROJECT_REF = re.compile(r"""\bproject\s*\(\s*(?:path\s*[:=]\s*)?["']([\w:.\-/]*)["']""")
_TYPED_REF = re.compile(r"""\bprojects\.([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)""")
_DEPS_HEAD = re.compile(r"^(?:(?:project|rootProject)\.)?dependencies$")
_PROJECT_HEAD = re.compile(r"""^project\(\s*["']:?([\w:.\-/]*)["']\s*\)$""")
_IGNORED_HEADS = frozenset({"buildscript", "plugins", "pluginManagement"})
_CONFIG_WORD = re.compile(r"""^\s*(?:"([\w.\-]+)"|'([\w.\-]+)'|`([\w.\-]+)`|([A-Za-z_]\w*))""")
_WAR_PLUGIN = re.compile(r"""(?<![\w.\-])`?war`?(?![\w.\-])""")
_APPLY_WAR = re.compile(r"""\bapply\s*\(?\s*plugin\s*[:=]\s*["']war["']""")
_PROJECT_DIR = re.compile(
    r"""\bproject\(\s*["']:?([\w:.\-/]*)["']\s*\)\s*\.projectDir\s*=\s*"""
    r"""(?:file\(\s*["']([^"']+)["']\s*\)"""
    r"""|(?:new\s+)?File\(\s*settingsDir\s*,\s*["']([^"']+)["']\s*\))""")
_PROJECT_DIR_ANY = re.compile(r"\.projectDir\s*=")
_INCLUDE_ANY = re.compile(r"""\binclude\b\s*\(?\s*([^\s"'(),;])""")


def _skip_string(text: str, i: int) -> int:
    """Index just past the string literal starting at text[i]."""
    n = len(text)
    q = text[i]
    if text.startswith(q * 3, i):
        end = text.find(q * 3, i + 3)
        return n if end < 0 else end + 3
    j = i + 1
    while j < n and text[j] != q and text[j] != "\n":
        j += 2 if text[j] == "\\" else 1
    return min(j + 1, n)


def _scan_gradle(text: str):
    """Brace-aware, string-aware scan of comment-stripped Gradle text.

    Returns (blocks, plugin_bodies, spans, balanced). `blocks` holds one
    (outer_heads, body) per `dependencies` block; `spans` the (start, end) of every
    dependencies/plugins/buildscript block, so the rest of the file can be examined."""
    blocks: list[tuple[tuple[str, ...], str]] = []
    plugin_bodies: list[str] = []
    spans: list[tuple[int, int]] = []
    stack: list[tuple[str, int, int, int]] = []  # head, open index, saved paren, saved stmt
    balanced = True
    paren = 0
    stmt = 0
    prev = -1
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c in "\"'":
            i = _skip_string(text, i)
            continue
        if c in "([":
            paren += 1
        elif c in ")]":
            paren = max(0, paren - 1)
        elif c == "{":
            head = text[stmt:i].strip()
            if not head and prev >= 0:
                head = text[prev:stmt].strip()
            stack.append((head, i, paren, stmt))
            paren, stmt, prev = 0, i + 1, -1
        elif c == "}":
            if not stack:
                balanced = False
                stmt, prev = i + 1, -1
            else:
                head, start, saved_paren, saved_stmt = stack.pop()
                outer = tuple(h for h, _, _, _ in stack)
                body = text[start + 1:i]
                if _DEPS_HEAD.match(head):
                    spans.append((start, i + 1))
                    blocks.append((outer, body))
                elif head in _IGNORED_HEADS:
                    spans.append((start, i + 1))
                    if head == "plugins" and not outer:
                        plugin_bodies.append(body)
                paren = saved_paren
                if saved_paren > 0:
                    stmt = saved_stmt  # a closure argument: the head continues after it
                else:
                    stmt, prev = i + 1, -1
        elif c == ";" and paren == 0:
            stmt, prev = i + 1, -1
        elif c == "\n" and paren == 0:
            before = text[stmt:i].rstrip()
            if before and not before.endswith(","):
                prev, stmt = stmt, i + 1
            elif not before:
                stmt = i + 1
        i += 1
    if stack:
        balanced = False
    return blocks, plugin_bodies, spans, balanced


def _statements(body: str) -> list[str]:
    """Top-level statements of a block body, with nested `{...}` content removed."""
    out: list[str] = []
    cur: list[str] = []
    paren = depth = 0
    i, n = 0, len(body)

    def flush() -> None:
        stmt = "".join(cur).strip()
        if stmt:
            out.append(stmt)
        cur.clear()

    while i < n:
        c = body[i]
        if c in "\"'":
            j = _skip_string(body, i)
            if depth == 0:
                cur.append(body[i:j])
            i = j
            continue
        if c in "([":
            paren += 1
        elif c in ")]":
            paren = max(0, paren - 1)
        elif c == "{":
            depth += 1
            i += 1
            continue
        elif c == "}":
            depth = max(0, depth - 1)
            i += 1
            continue
        elif depth == 0 and paren == 0 and (c == ";" or c == "\n"):
            if c == ";" or not "".join(cur).rstrip().endswith(","):
                flush()
                i += 1
                continue
        if depth == 0:
            cur.append(c)
        i += 1
    flush()
    return out


def _is_test_config(cfg: str) -> bool:
    return (cfg.startswith(("test", "androidTest"))
            or cfg.endswith(("TestImplementation", "TestRuntimeOnly", "TestCompileOnly"))
            or cfg == "classpath")


def _config_name(stmt: str) -> str | None:
    m = _CONFIG_WORD.match(stmt)
    if not m:
        return None
    cfg = next(g for g in m.groups() if g)
    if cfg == "add":  # add("testImplementation", "g:a:1")
        q = _QUOTED.search(stmt[m.end():])
        return q.group(1) if q else cfg
    return cfg


# An entry is ("dep", (group, artifact, version)) or ("proj", "path"|"typed", value).
_Entry = tuple


def _statement_entries(stmt: str) -> list[_Entry]:
    cfg = _config_name(stmt)
    if cfg is not None and _is_test_config(cfg):
        return []
    entries: list[_Entry] = []
    for g, a, v in _MAP_NOTATION.findall(stmt):
        entries.append(("dep", (g, a, v or None)))
    for g, a, v in _NOTATION.findall(stmt):
        entries.append(("dep", (g, a, v or None)))
    for m in _PROJECT_REF.finditer(stmt):
        entries.append(("proj", "path", m.group(1)))
    for m in _TYPED_REF.finditer(stmt):
        entries.append(("proj", "typed", m.group(1)))
    return entries


def _gradle_dependencies(text: str) -> list[_Dep]:
    """Non-test notations anywhere in `text` (used for isolated fragments and tests)."""
    return [e[1] for stmt in _statements(text) for e in _statement_entries(stmt) if e[0] == "dep"]


def _gradle_project_deps(text: str) -> list[str]:
    return list(dict.fromkeys(e[2] for stmt in _statements(text)
                              for e in _statement_entries(stmt) if e[0] == "proj"))


def _outside_entries(text: str, spans: list[tuple[int, int]]) -> list[_Entry]:
    """Dependency-looking entries outside every recognised dependencies block."""
    chars = list(text)
    for a, b in spans:
        for k in range(a, b):
            if chars[k] != "\n":
                chars[k] = " "
    out: list[_Entry] = []
    for line in "".join(chars).split("\n"):
        out.extend(_statement_entries(line))
    return out


def _classify_heads(outer: tuple[str, ...]) -> tuple[str, str]:
    """How a dependencies block nested in `outer` heads is owned."""
    if any(h in _IGNORED_HEADS for h in outer):
        return "ignore", ""
    if not outer:
        return "own", ""
    if outer == ("allprojects",):
        return "allprojects", ""
    if outer == ("subprojects",):
        return "subprojects", ""
    if len(outer) == 1:
        m = _PROJECT_HEAD.match(outer[0])
        if m:
            return "project", m.group(1)
    return "other", ""


def _camel(segment: str) -> str:
    parts = [p for p in re.split(r"[-_]", segment) if p]
    return "".join(p if k == 0 else p[:1].upper() + p[1:] for k, p in enumerate(parts))


def _gradle_plugin_war(plugin_bodies: list[str], text: str) -> bool:
    return any(_WAR_PLUGIN.search(b) for b in plugin_bodies) or bool(_APPLY_WAR.search(text))


def _catalog_aliases(text: str) -> list[str]:
    return sorted(set(_CATALOG.findall(text)))


def _gradle_includes(text: str) -> list[tuple[tuple[str, ...], str]]:
    """`include` entries as (project path, default dir)."""
    found: list[tuple[tuple[str, ...], str]] = []
    for group in _INCLUDE.findall(text):
        for raw in _QUOTED.findall(group):
            parts = tuple(p for p in raw.strip().split(":") if p)
            if parts:
                found.append((parts, "/".join(parts)))
    return found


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


def _read_build_file(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None


def _gradle_settings(rel: str, base: str, text: str, notes: list[str]
                     ) -> list[tuple[tuple[str, ...], str | None, str]]:
    """`include`d projects of one settings file as (project path, dir relative to the
    scan root or None when it escapes the root, dir as written)."""
    remaps: dict[tuple[str, ...], str] = {}
    for m in _PROJECT_DIR.finditer(text):
        parts = tuple(p for p in m.group(1).split(":") if p)
        remaps[parts] = m.group(2) or m.group(3)
    if len(_PROJECT_DIR_ANY.findall(text)) > len(_PROJECT_DIR.findall(text)):
        notes.append(f"{rel}: projectDir remap not understood; project locations may be wrong")
    if any(not m.group(1) in "\"'" for m in _INCLUDE_ANY.finditer(text)):
        notes.append(f"{rel}: include with a non-literal argument not resolved")
    out = []
    for path, default_dir in _gradle_includes(text):
        written = remaps.get(path, default_dir)
        out.append((path, _rel_join(base, written), written))
    return out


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

    # settings.gradle(.kts) at the root and in subdirectories: each is its own build.
    settings_files: dict[str, str] = {}
    for rel in sorted(all_files):
        name = rel.rsplit("/", 1)[-1]
        if name not in ("settings.gradle.kts", "settings.gradle"):
            continue
        dir_rel = posixpath.dirname(rel)
        if any(part in _BUILD_OUT for part in dir_rel.split("/") if dir_rel):
            continue
        if dir_rel not in settings_files or name == "settings.gradle.kts":
            settings_files[dir_rel] = rel
    build_paths: dict[str, dict[tuple[str, ...], str]] = {}  # settings dir -> path -> dir
    for sdir in sorted(settings_files, key=lambda d: (d.count("/") + 1 if d else 0, d)):
        if sdir and _fixture_dir(sdir, mod_dirs):
            del settings_files[sdir]
            continue
        rel = settings_files[sdir]
        text = _read_build_file(root / rel)
        if text is None:
            notes.append(f"{rel}: settings file could not be read; included modules unknown")
            build_paths[sdir] = {}
            continue
        text = _strip_gradle_comments(text)
        paths = build_paths.setdefault(sdir, {})
        for path, dir_rel, written in _gradle_settings(rel, sdir, text, notes):
            if dir_rel is None:
                notes.append(f"{rel}: included module '{written}' could not be resolved "
                             "(outside the scan root)")
            elif (root / dir_rel).is_dir():
                mod_dirs.setdefault(dir_rel, None)
                paths.setdefault(path, dir_rel)
            else:
                notes.append(f"{rel}: included module '{written}' directory not found")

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

    # -- Gradle build membership ------------------------------------------
    def build_root_of(dir_rel: str) -> str:
        best = ""
        for sdir in settings_files:
            if sdir and (dir_rel == sdir or dir_rel.startswith(sdir + "/")) and len(sdir) > len(best):
                best = sdir
        return best

    for sdir, paths in build_paths.items():
        if sdir in mod_dirs:
            paths.setdefault((), sdir)
    path_of: dict[str, tuple[str, ...]] = {}
    for sdir, paths in sorted(build_paths.items()):
        for path, dir_rel in sorted(paths.items()):
            path_of.setdefault(dir_rel, path)
    if "" not in build_paths and "" in mod_dirs:
        path_of.setdefault("", ())  # no settings file: the scan root is still the root project
        build_paths.setdefault("", {})[()] = ""

    def project_path(dir_rel: str) -> tuple[str, ...]:
        if dir_rel in path_of:
            return path_of[dir_rel]
        base = build_root_of(dir_rel)
        rest = dir_rel[len(base) + 1:] if base else dir_rel
        return tuple(p for p in rest.split("/") if p)

    def relation(decl: str, other: str) -> str | None:
        """How `other` sits below the module `decl`: certain, uncertain or None."""
        if decl == other or build_root_of(decl) != build_root_of(other):
            return None
        if decl in path_of and other in path_of:
            a, b = path_of[decl], path_of[other]
            return "certain" if len(b) > len(a) and b[:len(a)] == a else None
        if decl == "" or other.startswith(decl + "/"):
            return "uncertain"  # not a project of the same build as far as settings say
        return None

    def resolve_project(base: str, kind: str, value: str) -> str | None:
        paths = build_paths.get(base, {})
        if kind == "path":
            return paths.get(tuple(p for p in value.split(":") if p))
        segs = value.split(".")
        found = [d for p, d in paths.items()
                 if p and len(p) == len(segs) and all(_camel(x) == y for x, y in zip(p, segs))]
        return found[0] if len(found) == 1 else None

    # -- per-module facts --------------------------------------------------
    own: dict[str, list[_Dep]] = {d: [] for d in mod_dirs}
    inherited: dict[str, list[_Dep]] = {d: [] for d in mod_dirs}
    uncertain: dict[str, list[_Dep]] = {d: [] for d in mod_dirs}
    pdeps: dict[str, list[str]] = {d: [] for d in mod_dirs}
    pdeps_unc: dict[str, list[str]] = {d: [] for d in mod_dirs}
    unresolved: dict[str, list[str]] = {d: [] for d in mod_dirs}
    packaging: dict[str, str | None] = {d: None for d in mod_dirs}
    group_ids: dict[str, str | None] = {d: None for d in mod_dirs}
    artifact_ids: dict[str, str | None] = {d: posixpath.basename(d) or None for d in mod_dirs}
    pom_own: dict[str, tuple[list[_Dep], list[_Dep]]] = {}
    for dir_rel, pom in poms.items():
        artifact_ids[dir_rel] = _child_text(pom, "artifactId") or artifact_ids[dir_rel]
        pom_own[dir_rel] = _pom_dependencies(pom)
        own[dir_rel].extend(pom_own[dir_rel][0])
        uncertain[dir_rel].extend(pom_own[dir_rel][1])
        packaging[dir_rel] = _pom_packaging(pom)
        group_ids[dir_rel] = _pom_group_id(pom)
    for dir_rel, pom in poms.items():
        visited = {dir_rel}
        cur = _pom_parent_dir(dir_rel, pom, poms)
        while cur is not None and cur not in visited:
            visited.add(cur)
            inherited[dir_rel].extend(pom_own[cur][0])
            uncertain[dir_rel].extend(pom_own[cur][1])
            cur = _pom_parent_dir(cur, poms[cur], poms)

    def deliver(target: str, entries: list[_Entry], bucket: str, base: str) -> None:
        for e in entries:
            if e[0] == "dep":
                {"own": own, "inherited": inherited, "uncertain": uncertain}[bucket][target].append(e[1])
                continue
            dest = resolve_project(base, e[1], e[2])
            if dest is None:
                shown = e[2] if e[1] == "path" else f"projects.{e[2]}"
                unresolved[target].append(shown)
            elif dest != target:
                (pdeps_unc if bucket == "uncertain" else pdeps)[target].append(dest)

    build_files: dict[str, str] = {}
    gradle_scans: dict[str, tuple] = {}
    for dir_rel in sorted(mod_dirs):
        prefix = f"{dir_rel}/" if dir_rel else ""
        for cand in _GRADLE_BUILD_NAMES:
            if prefix + cand not in all_files:
                continue
            build_files[dir_rel] = prefix + cand
            raw = _read_build_file(root / (prefix + cand))
            if raw is None:
                notes.append(f"{prefix + cand}: build file could not be read; dependencies unknown")
                break
            text = _strip_gradle_comments(raw)
            aliases = _catalog_aliases(text)
            if aliases:
                notes.append(f"{prefix + cand}: version-catalog dependencies not "
                             f"resolved ({', '.join(aliases)})")
            gradle_scans[dir_rel] = (prefix + cand, text) + _scan_gradle(text)
            break

    def below(decl: str) -> list[tuple[str, str]]:
        return [(m, r) for m in sorted(mod_dirs) if (r := relation(decl, m))]

    for dir_rel, (rel, text, blocks, plugin_bodies, spans, balanced) in gradle_scans.items():
        base = build_root_of(dir_rel)
        if _gradle_plugin_war(plugin_bodies, text):
            packaging[dir_rel] = "war"
        if not balanced:
            notes.append(f"{rel}: build file braces are unbalanced; dependencies treated "
                         "as uncertain")
            loose = [e for stmt in _statements(text.replace("{", "\n").replace("}", "\n"))
                     for e in _statement_entries(stmt)]
            for target in [dir_rel] + [m for m, _ in below(dir_rel)]:
                deliver(target, loose, "uncertain", base)
            continue
        for outer, body in blocks:
            kind, arg = _classify_heads(outer)
            entries = [e for stmt in _statements(body) for e in _statement_entries(stmt)]
            if kind == "ignore":
                continue
            if kind == "own":
                deliver(dir_rel, entries, "own", base)
            elif kind in ("allprojects", "subprojects"):
                if kind == "allprojects":
                    deliver(dir_rel, entries, "own", base)
                for target, rel_kind in below(dir_rel):
                    deliver(target, entries, "inherited" if rel_kind == "certain" else "uncertain", base)
            elif kind == "project":
                target = build_paths.get(base, {}).get(tuple(p for p in arg.split(":") if p))
                if target is not None:
                    deliver(target, entries, "own", base)
                else:
                    notes.append(f"{rel}: project('{arg}') block matches no module; "
                                 "dependencies treated as uncertain")
                    for t in [dir_rel] + [m for m, _ in below(dir_rel)]:
                        deliver(t, entries, "uncertain", base)
            else:
                for t in [dir_rel] + [m for m, _ in below(dir_rel)]:
                    deliver(t, entries, "uncertain", base)
        loose = _outside_entries(text, spans)
        if loose:
            for t in [dir_rel] + [m for m, _ in below(dir_rel)]:
                deliver(t, loose, "uncertain", base)

    modules: list[Module] = []
    for dir_rel in sorted(mod_dirs):
        build_file = mod_dirs[dir_rel] or build_files.get(dir_rel)
        roots: list[str] = []
        prefix = f"{dir_rel}/" if dir_rel else ""
        if dir_rel in poms:
            extra = _pom_source_dir(poms[dir_rel])
            extra_rel = _rel_join(dir_rel, extra) if extra else None
            if extra_rel:
                roots.append(extra_rel)
        main = f"{prefix}src/main/java"
        if (root / main).is_dir():
            roots.insert(0, main)
        modules.append(Module(
            name=dir_rel, dir=dir_rel, source_roots=roots, build_file=build_file,
            dependencies=own[dir_rel], artifact_id=artifact_ids[dir_rel],
            project_deps=sorted(set(pdeps[dir_rel])),
            inherited_dependencies=inherited[dir_rel],
            uncertain_dependencies=uncertain[dir_rel],
            unresolved_project_deps=sorted(set(unresolved[dir_rel])),
            uncertain_project_deps=sorted(set(pdeps_unc[dir_rel])),
            group_id=group_ids[dir_rel], packaging=packaging[dir_rel]))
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
