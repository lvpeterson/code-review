"""Cached project model: modules, source roots, exclusions, counts and scan notes.

Build files are only read, never executed. Paths are POSIX strings relative to
the scan root (the root module's dir is the empty string).
"""
from __future__ import annotations

import bisect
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
    # `group:artifact` of a Maven <parent> outside the scan (a company parent may add
    # dependencies we cannot see); None when there is none or it is a well-known public one.
    external_parent: str | None = None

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
        typ = (_child_text(dep, "type") or "").lower()
        classifier = (_child_text(dep, "classifier") or "").lower()
        # only compile/runtime/no scope on a plain jar is certain
        sure = (scope in (None, "compile", "runtime") and typ in ("", "jar")
                and classifier not in ("tests", "test", "test-jar"))
        (certain if sure else uncertain).append(entry)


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


_NOTATION = re.compile(r"""["']([\w.\-]+):([\w.\-]+)(?::([^"':@]+))?(?:@\w+)?["']""")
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


_CALL_REF = re.compile(r"(?<![A-Za-z0-9_])(project|findProject)\s*\(")
_LITERAL_ARG = re.compile(r"""^\s*(?:path\s*[:=]\s*)?(["'])([^"'\\$]*)\1\s*(?:,|$)""")
_TYPED_REF = re.compile(r"""\bprojects\.([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)""")
_DEPS_HEAD = re.compile(r"^(?:project\.)?dependencies$")
_PROJECT_DEPS_HEAD = re.compile(r"""^project\(["']:?([\w:.\-/]*)["']\)\.dependencies$""")
_OTHER_DEPS_HEAD = re.compile(r"^(\w+)\.dependencies$")
_OWNER_RECEIVER = re.compile(r"""^project\(["']:?([\w:.\-/]*)["']\)\s*\.\s*dependencies\b""")
_CONFIG_LIKE = re.compile(r"(?i)(?:implementation|api|compileonly|runtimeonly|compile|runtime"
                          r"|providedcompile|providedruntime|developmentonly|annotationprocessor)$")
_NON_DEP_CALLS = ("files(", "fileTree(", "gradleApi(", "localGroovy(", "kotlin(", "testFixtures(",
                  "embeddedKotlin(", "project(", "findProject(", "projects.", "libs.")
_IGNORED_KEYS = frozenset({"configuration", "classifier", "ext", "transitive", "changing", "path",
                           "targetConfiguration"})
_PLAIN = re.compile(r"^[\w.\-]+$")
_LITERAL_STR = re.compile(r"""^(["'])([^"'$\\]*)\1$""")
_PROJECT_HEAD = re.compile(r"""^project\(["']:?([\w:.\-/]*)["']\)$""")
_IGNORED_HEADS = frozenset({"buildscript", "plugins", "pluginManagement"})
# Blocks and statements whose literals are not dependencies of the module (named reasons).
_EXCLUDED_HEADS = frozenset({"buildscript", "plugins", "pluginManagement", "constraints",
                             "resolutionStrategy", "modules", "components"})
_EXC_STMT = re.compile(r"^(?:[\w.]*\.)?(?:exclude|force|forcedModules|substitute|resolutionStrategy"
                       r"|modules)\b")
_REF_EXC_CALLS = re.compile(r"\b(?:dependsOn|mustRunAfter|shouldRunAfter|finalizedBy"
                            r"|evaluationDependsOn\w*)\b")
_REF_RECEIVER = re.compile(r"""^\s*\.\s*(?:dependencies|projectDir|buildFileName)\b""")
_MAP_KEY = re.compile(r"""(?<![\w.])["']?(?:group|name)["']?\s*[:=]\s*["']""")
_ADD_CALL = re.compile(r"(?<![\w])(?:dependencies\s*\.\s*)?add\s*\(")
_CONFIG_WORD = re.compile(r"""^\s*(?:"([\w.\-]+)"|'([\w.\-]+)'|`([\w.\-]+)`|([A-Za-z_]\w*))""")
_CONTROL = re.compile(r"^(?:else\s+if|if|else|for|while|when|switch|try|catch|finally|do)\b\s*")
_WAR_PLUGIN = re.compile(r"""(?<![\w.\-])`?war`?(?![\w.\-])""")
_APPLY_WAR = re.compile(r"""\bapply\s*\(?\s*plugin\s*[:=]\s*["']war["']""")
_APPLY_FROM = re.compile(r"""(?<![A-Za-z0-9_])apply\s*\(?\s*from\s*[:=]\s*([^\n;)}]*)""")
_LITERAL_PATH = re.compile(r"""^\s*(["'])([^"'\\$]+)\1\s*$""")
_PROJECT_DIR = re.compile(
    r"""\bproject\(\s*["']:?([\w:.\-/]*)["']\s*\)\s*\.projectDir\s*=\s*"""
    r"""(?:file\(\s*["']([^"']+)["']\s*\)"""
    r"""|(?:new\s+)?File\(\s*settingsDir\s*,\s*["']([^"']+)["']\s*\))""")
_PROJECT_DIR_ANY = re.compile(r"\.projectDir\s*=")
_BUILD_FILE_NAME = re.compile(
    r"""(?:rootProject|project\(\s*["']:?([\w:.\-/]*)["']\s*\))\s*\.buildFileName\s*=\s*"""
    r"""(["'])([^"'$\\]+)\2""")
_BUILD_FILE_NAME_ANY = re.compile(r"\.buildFileName\s*=")
_INCLUDE_BUILD = re.compile(r"""\bincludeBuild\s*\(?\s*["']([^"'$]+)["']""")
_INCLUDE_BUILD_ANY = re.compile(r"\bincludeBuild\b")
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


def _match_paren(text: str, i: int) -> int:
    """Index just past the parenthesis that closes the one at text[i]."""
    depth = 0
    n = len(text)
    while i < n:
        c = text[i]
        if c in "\"'":
            i = _skip_string(text, i)
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return n


def _norm_head(head: str) -> str:
    """Whitespace-normalised block head: `project (':lib')` equals `project(':lib')`."""
    return re.sub(r"\s*([().])\s*", r"\1", " ".join(head.split()))


@dataclass
class _Scan:
    blocks: list            # (outer heads, body, body offset) per dependencies block
    plugin_bodies: list
    spans: list             # (start, end) of dependencies/plugins/buildscript blocks
    balanced: bool
    all_blocks: list        # (start, end, head) of every block
    bounds: list            # statement start positions, ascending

    def heads_at(self, pos: int) -> tuple[str, ...]:
        return tuple(h for s, e, h in sorted(self.all_blocks) if s < pos < e)

    def clause_start(self, pos: int) -> int:
        """Start of the statement (clause) holding `pos`."""
        return self.bounds[max(0, bisect.bisect_right(self.bounds, pos) - 1)]


def _scan_gradle(text: str) -> _Scan:
    """Brace-aware, string-aware scan of comment-stripped Gradle text."""
    scan = _Scan([], [], [], True, [], [0])
    stack: list[tuple[str, int, int, int]] = []  # head, open index, saved paren, saved stmt
    paren = 0
    stmt = 0
    prev = -1
    i, n = 0, len(text)

    def mark(pos: int) -> None:
        if pos > scan.bounds[-1]:
            scan.bounds.append(pos)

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
            head = _norm_head(text[stmt:i])
            if not head and prev >= 0:
                head = _norm_head(text[prev:stmt])
            stack.append((head, i, paren, stmt))
            paren, stmt, prev = 0, i + 1, -1
            mark(stmt)
        elif c == "}":
            if not stack:
                scan.balanced = False
                stmt, prev = i + 1, -1
                mark(stmt)
            else:
                head, start, saved_paren, saved_stmt = stack.pop()
                outer = tuple(h for h, _, _, _ in stack)
                body = text[start + 1:i]
                scan.all_blocks.append((start, i + 1, head))
                if _DEPS_HEAD.match(head):
                    scan.spans.append((start, i + 1))
                    scan.blocks.append((outer, body, start + 1))
                elif _PROJECT_DEPS_HEAD.match(head):
                    scan.spans.append((start, i + 1))
                    name = _PROJECT_DEPS_HEAD.match(head).group(1)
                    scan.blocks.append((outer + (f"project('{name}')",), body, start + 1))
                elif _OTHER_DEPS_HEAD.match(head):
                    scan.spans.append((start, i + 1))
                    scan.blocks.append(
                        (outer + (_OTHER_DEPS_HEAD.match(head).group(1),), body, start + 1))
                elif head in _IGNORED_HEADS:
                    scan.spans.append((start, i + 1))
                    if head == "plugins" and not outer:
                        scan.plugin_bodies.append(body)
                paren = saved_paren
                if saved_paren > 0:
                    stmt = saved_stmt  # a closure argument: the head continues after it
                else:
                    stmt, prev = i + 1, -1
                    mark(stmt)
        elif c == ";" and paren == 0:
            stmt, prev = i + 1, -1
            mark(stmt)
        elif c == "\n" and paren == 0:
            before = text[stmt:i].rstrip()
            if before and not before.endswith(","):
                prev, stmt = stmt, i + 1
                mark(stmt)
            elif not before:
                stmt = i + 1
                mark(stmt)
        i += 1
    if stack:
        scan.balanced = False
    return scan


def _statements(body: str) -> list[tuple[str, list[tuple[str, int]], int]]:
    """Top-level statements of a block body as (raw text with nested blocks blanked to
    spaces, nested (body, offset) pairs, offset of the raw text in `body`)."""
    out: list[tuple[str, list[tuple[str, int]], int]] = []
    buf: list[str] = []
    nested: list[tuple[str, int]] = []
    paren = depth = 0
    seg = 0
    nested_start = 0
    i, n = 0, len(body)

    def flush(end: int) -> None:
        nonlocal seg
        raw = "".join(buf)
        if raw.strip() or nested:
            out.append((raw, list(nested), seg))
        buf.clear()
        nested.clear()
        seg = end + 1

    while i < n:
        c = body[i]
        if c in "\"'":
            j = _skip_string(body, i)
            buf.append(body[i:j] if depth == 0 else " " * (j - i))
            i = j
            continue
        if depth == 0:
            if c in "([":
                paren += 1
            elif c in ")]":
                paren = max(0, paren - 1)
        if c == "{":
            depth += 1
            if depth == 1:
                nested_start = i + 1
            buf.append(" ")
            i += 1
            continue
        if c == "}":
            if depth > 0:
                depth -= 1
                if depth == 0:
                    nested.append((body[nested_start:i], nested_start))
            buf.append(" ")
            i += 1
            continue
        if depth == 0 and paren == 0 and (c == ";" or c == "\n"):
            if c == ";" or not "".join(buf).rstrip().endswith(","):
                flush(i)
                i += 1
                continue
        buf.append(c if depth == 0 else " ")
        i += 1
    flush(n)
    return out


def _is_test_config(cfg: str) -> bool:
    return (cfg.startswith(("test", "androidTest"))
            or cfg.endswith(("TestImplementation", "TestRuntimeOnly", "TestCompileOnly"))
            or cfg == "classpath")


def _is_config_like(cfg: str, custom: frozenset | set = frozenset()) -> bool:
    return not _is_test_config(cfg) and bool(_CONFIG_LIKE.search(cfg) or cfg in custom)


def _config_name(stmt: str) -> str | None:
    m = _CONFIG_WORD.match(stmt)
    if not m:
        return None
    cfg = next(g for g in m.groups() if g)
    if cfg == "add":  # add("testImplementation", "g:a:1"); a non-literal first argument stays "add"
        rest = stmt[m.end():].lstrip()
        first = _split_args(rest[1:] if rest.startswith("(") else rest)[0].strip()
        q = re.match(r"""^(["'])([\w.\-]+)\1$""", first)
        return q.group(2) if q else cfg
    return cfg


def _strip_control_pos(stmt: str) -> tuple[bool, int]:
    """(controlled, offset of the statement proper): skips leading if/else/for/when/..."""
    controlled = False
    skip = 0
    while True:
        rest = stmt[skip:]
        m = _CONTROL.match(rest.lstrip())
        if not m:
            return controlled, skip + (len(rest) - len(rest.lstrip()))
        controlled = True
        rest = rest.lstrip()[m.end():]
        if rest.startswith("("):
            rest = rest[_match_paren(rest, 0):]
        skip = len(stmt) - len(rest)


def _strip_control(stmt: str) -> tuple[str, bool]:
    controlled, skip = _strip_control_pos(stmt)
    return stmt[skip:].strip(), controlled


# An entry is ("dep", dep, pos, pos), ("proj", "path"|"typed", value, pos, end), ("unres", text
# as written, pos, end) for a project reference that is not one string literal, ("udep", dep,
# None, None) for a dependency with an unknown group, or ("nonlit", text, None, None).
_Entry = tuple


def _logical_line(text: str, i: int) -> tuple[int, int]:
    """Start and end of the logical line (lines joined after a trailing comma) around i."""
    start = text.rfind("\n", 0, i) + 1
    while start > 0 and text[:start - 1].rstrip().endswith(","):
        start = text.rfind("\n", 0, start - 1) + 1
    end = text.find("\n", i)
    while end != -1 and text[start:end].rstrip().endswith(","):
        end = text.find("\n", end + 1)
    return start, len(text) if end == -1 else end


def _map_dependency(stmt: str) -> _Dep | None:
    found = {}
    for key in ("group", "name", "version"):
        value = r"[^\"']*" if key == "version" else r"[^\"'$]*"
        m = re.search(r"""(?<![\w.])["']?%s["']?\s*[:=]\s*(["'])(%s)\1""" % (key, value), stmt)
        if m:
            found[key] = m.group(2)
    if "group" in found and "name" in found:
        return (found["group"], found["name"], found.get("version") or None)
    return None


def _literal_deps(text: str) -> list[tuple[int, _Dep]]:
    """Every literal dependency in `text` by position: group:artifact[:version] strings and
    group/name maps in any key order."""
    out: dict[int, _Dep] = {}
    for m in _NOTATION.finditer(text):
        out[m.start()] = (m.group(1), m.group(2), m.group(3) or None)
    seen: set[int] = set()
    for m in _MAP_KEY.finditer(text):
        ws, we = _logical_line(text, m.start())
        if ws in seen:
            continue
        seen.add(ws)
        dep = _map_dependency(text[ws:we])
        if dep:
            out[ws + min(k.start() for k in _MAP_KEY.finditer(text[ws:we]))] = dep
    return sorted(out.items())


def _ref_occurrences(text: str) -> list[_Entry]:
    """Every project reference in `text`: project(...), findProject(...), projects.x."""
    out: list[_Entry] = []
    for m in _CALL_REF.finditer(text):
        end = _match_paren(text, m.end() - 1)
        lit = (_LITERAL_ARG.match(text[m.end():max(m.end(), end - 1)])
               if m.group(1) == "project" else None)
        if lit:
            out.append(("proj", "path", lit.group(2), m.start(), end))
        else:
            out.append(("unres", text[m.start():end].strip(), m.start(), end))
    for m in _TYPED_REF.finditer(text):
        out.append(("proj", "typed", m.group(1), m.start(), m.end()))
    return out


def _shift(entry: _Entry, off: int) -> _Entry:
    return entry[:-2] + (entry[-2] + off, entry[-1] + off)


def _split_args(text: str) -> list[str]:
    out: list[str] = []
    cur: list[str] = []
    depth = 0
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c in "\"'":
            j = _skip_string(text, i)
            cur.append(text[i:j])
            i = j
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        if c == "," and depth == 0:
            out.append("".join(cur))
            cur = []
        else:
            cur.append(c)
        i += 1
    out.append("".join(cur))
    return out


def _dependency_args(stmt: str) -> list[str] | None:
    """Arguments of a statement that declares a dependency, or None when it is not one."""
    m = _CONFIG_WORD.match(stmt)
    if not m:
        return None
    cfg = next(g for g in m.groups() if g)
    rest = stmt[m.end():].strip()
    if not rest or not (rest[0] in "(\"'$_[" or rest[0].isalnum()):
        return None  # `x = ...`, `a.b()`, a bare word
    if rest[0] == "(":
        end = _match_paren(rest, 0)
        if not rest[end:].strip():
            rest = rest[1:end - 1]
    args = _split_args(rest)
    return args[1:] if cfg == "add" else args


def _classify_args(args: list[str]) -> list[_Entry]:
    """Entries for the arguments that are not fully literal."""
    out: list[_Entry] = []
    mapped: dict[str, str] = {}
    mapped_text: list[str] = []

    def shown(text: str) -> str:
        return re.sub(r"\s+", " ", text)

    for raw in args:
        arg = raw.strip()
        if not arg or arg.startswith(_NON_DEP_CALLS):
            continue
        pm = re.match(r"^(?:platform|enforcedPlatform)\s*\((.*)\)$", arg, re.S)
        if pm:
            out.extend(_classify_args(_split_args(pm.group(1))))
            continue
        q = re.match(r"""^(["'])(.*)\1$""", arg, re.S)
        if q:
            body = q.group(2)
            parts = body.split(":")
            if len(parts) < 2:
                if "$" in body:
                    out.append(("nonlit", shown(arg), None, None))
                continue
            if _PLAIN.match(parts[0]) and _PLAIN.match(parts[1]):
                continue  # fully literal group and artifact (the version may be interpolated)
            if _PLAIN.match(parts[1]):
                ver = parts[2].split("@")[0] if len(parts) > 2 and "$" not in parts[2] else None
                out.append(("udep", ("", parts[1], ver or None), None, None))
            out.append(("nonlit", shown(arg), None, None))
            continue
        k = re.match(r"""^["']?(\w+)["']?\s*[:=]\s*(.*)$""", arg, re.S)
        if k:
            if k.group(1) in ("group", "name", "version"):
                mapped[k.group(1)] = k.group(2).strip()
                mapped_text.append(arg)
            elif k.group(1) not in _IGNORED_KEYS:
                out.append(("nonlit", shown(arg), None, None))
            continue
        out.append(("nonlit", shown(arg), None, None))
    if "group" in mapped or "name" in mapped:
        group = _LITERAL_STR.match(mapped.get("group", ""))
        name = _LITERAL_STR.match(mapped.get("name", ""))
        if not (group and name):
            if name:
                version = _LITERAL_STR.match(mapped.get("version", ""))
                out.append(("udep", ("", name.group(2), version.group(2) if version else None),
                            None, None))
            out.append(("nonlit", shown(", ".join(mapped_text)), None, None))
    return out


def _analyze(stmt: str, custom: frozenset | set = frozenset()) -> list[_Entry]:
    """Non-literal notations of ONE statement: only a statement that starts with a
    configuration-like name (or `add(<configuration>, ...)`) is analysed."""
    cfg = _config_name(stmt)
    if cfg is None or (cfg != "add" and not _is_config_like(cfg, custom)):
        return []
    args = _dependency_args(stmt)
    return _classify_args(args) if args else []


def _statement_entries(stmt: str, analyze: bool = False, custom: frozenset | set = frozenset(),
                       base: int = 0) -> tuple[list[_Entry], bool]:
    """(entries, controlled) of one statement whose first character sits at `base`;
    `controlled` when an if/else/... prefix guards it."""
    controlled, skip = _strip_control_pos(stmt)
    rest = stmt[skip:]
    off = base + skip
    if _EXC_STMT.match(rest.strip()):
        return [], controlled
    cfg = _config_name(rest)
    if cfg is not None and _is_test_config(cfg):
        return [], controlled
    entries: list[_Entry] = [("dep", d, off + p, off + p) for p, d in _literal_deps(rest)]
    entries.extend(_shift(e, off) for e in _ref_occurrences(rest))
    if analyze:
        entries.extend(_analyze(rest.strip(), custom))
    return entries, controlled


_CERTAIN_CONFIGS = frozenset({"implementation", "api", "compile", "runtime", "runtimeOnly"})


def _literal_args(args: list[str]) -> bool:
    """True when every argument is a complete literal dependency (string notation, list of
    them, group/name map, or one literal project reference); nothing else."""
    mapped: dict[str, str] = {}
    seen = False
    for raw in args:
        arg = raw.strip()
        if not arg:
            continue
        seen = True
        q = re.match(r"""^(["'])(.*)\1$""", arg, re.S)
        if q:
            parts = q.group(2).split(":")
            if len(parts) >= 2 and _PLAIN.match(parts[0]) and _PLAIN.match(parts[1]):
                continue
            return False
        if arg.startswith("[") and arg.endswith("]"):
            if not _literal_args(_split_args(arg[1:-1])):
                return False
            continue
        refs = _ref_occurrences(arg)
        if refs:
            e = refs[0]
            if len(refs) == 1 and e[0] == "proj" and e[3] == 0 and e[4] == len(arg):
                continue
            return False
        k = re.match(r"""^["']?(\w+)["']?\s*[:=]\s*(.*)$""", arg, re.S)
        if k and k.group(1) in ("group", "name", "version"):
            mapped[k.group(1)] = k.group(2).strip()
            continue
        if k and k.group(1) in _IGNORED_KEYS:
            continue
        return False
    if mapped:
        return bool(_LITERAL_STR.match(mapped.get("group", "")) and _LITERAL_STR.match(mapped.get("name", "")))
    return seen


def _certain_shape(stmt: str) -> bool:
    """One of implementation/api/compile/runtime/runtimeOnly applied to complete literal
    dependencies only. Anything else may not be on the production runtime classpath, or may
    not be a dependency on what it names (a BOM), so it is never certain."""
    m = _CONFIG_WORD.match(stmt)
    if not m or next(g for g in m.groups() if g) not in _CERTAIN_CONFIGS:
        return False
    args = _dependency_args(stmt)
    return bool(args) and _literal_args(args)


def _block_entries(body: str, base: int = 0, certain: bool = True, out: list | None = None,
                   custom: frozenset | set = frozenset()) -> list:
    """(entry, certain) for the statements of a dependencies body at offset `base` in its
    text. Every nested block is uncertain, except `constraints {}` (it adds nothing)."""
    out = [] if out is None else out
    for raw, nested, seg in _statements(body):
        entries, controlled = _statement_entries(raw, True, custom, base + seg)
        direct = certain and not controlled and _certain_shape(_strip_control(raw)[0])
        out.extend((e, direct) for e in entries)
        if not nested or _strip_control(raw)[0] == "constraints":
            continue
        for nbody, noff in nested:
            _block_entries(nbody, base + noff, False, out, custom)
    return out


def _clause_excluded(clause: str) -> bool:
    """A statement that names a test/classpath configuration, `exclude`, `force`, ..."""
    c, _ = _strip_control(clause)
    if _EXC_STMT.match(c):
        return True
    m = re.search(r"""\badd\s*\(\s*["']([\w.\-]+)["']""", c)
    if m and _is_test_config(m.group(1)):
        return True
    cfg = _config_name(c)
    return bool(cfg and _is_test_config(cfg))


def _head_excluded(scan: _Scan, pos: int) -> bool:
    return any((m := re.match(r"\w+", h)) and m.group(0) in _EXCLUDED_HEADS
               for h in scan.heads_at(pos))


def _dep_excluded(text: str, scan: _Scan, pos: int) -> bool:
    return _head_excluded(scan, pos) or _clause_excluded(text[scan.clause_start(pos):pos])


def _ref_excluded(text: str, scan: _Scan, pos: int, end: int) -> bool:
    """Block heads, `.dependencies`/`.projectDir` receivers, task ordering, test configs."""
    if _REF_RECEIVER.match(text[end:]):
        return True
    clause = text[scan.clause_start(pos):pos]
    if not _strip_control(clause)[0] and re.match(r"\s*\{", text[end:]):
        return True  # a block head is never a dependency
    return (_head_excluded(scan, pos) or bool(_REF_EXC_CALLS.search(clause))
            or _clause_excluded(clause))


def _custom_configs(text: str, scan: _Scan) -> set[str]:
    """Names declared under `configurations {}`."""
    names: set[str] = set()
    for s, e, head in scan.all_blocks:
        if head not in ("configurations", "project.configurations"):
            continue
        body = text[s + 1:e - 1]
        names.update(re.findall(r"""(?:create|register|maybeCreate|getByName)\(\s*["'](\w+)["']""",
                                body))
        for raw, _, _ in _statements(body):
            m = re.match(r"\s*(\w+)\s*$", raw)
            if m:
                names.add(m.group(1))
    return names


def _loose_adds(text: str, scan: _Scan, custom) -> list[tuple[int, _Entry]]:
    """Non-literal entries of `add(<configuration>, ...)` calls outside dependencies blocks."""
    out: list[tuple[int, _Entry]] = []
    for m in _ADD_CALL.finditer(text):
        if any(s <= m.start() < e for s, e in scan.spans):
            continue
        add_at = m.start() + m.group(0).index("add")
        stmt = text[add_at:_match_paren(text, m.end() - 1)]
        if not m.group(0).startswith("dependencies") and _config_name(stmt) == "add":
            continue  # some unrelated .add(...)
        out.extend((m.start(), e) for e in _analyze(stmt, custom))
    return out


def _loose_nonlit(text: str, custom) -> list[tuple[int, _Entry]]:
    """Non-literal entries of a file whose braces cannot be matched."""
    flat = text.replace("{", "\n").replace("}", "\n")
    return [(None, e) for raw, _, _ in _statements(flat)
            for e in _analyze(_strip_control(raw)[0], custom)]


def _entry_excluded(text: str, scan: _Scan, entry: _Entry) -> bool:
    pos = entry[-2]
    if pos is None:
        return False
    if entry[0] == "dep":
        return _dep_excluded(text, scan, pos)
    return _ref_excluded(text, scan, pos, entry[-1])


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


def _gradle_settings(rel: str, base: str, text: str, notes: list[str]):
    """Parse one settings file: (includes, renames, included builds).

    includes: (project path, dir relative to the scan root or None when it escapes the
    root, dir as written); renames: project path -> literal build file name; included
    builds: directories as written to `includeBuild`."""
    remaps: dict[tuple[str, ...], str] = {}
    for m in _PROJECT_DIR.finditer(text):
        parts = tuple(p for p in m.group(1).split(":") if p)
        remaps[parts] = m.group(2) or m.group(3)
    if len(_PROJECT_DIR_ANY.findall(text)) > len(_PROJECT_DIR.findall(text)):
        notes.append(f"{rel}: projectDir remap not understood; project locations may be wrong")
    if any(m.group(1) not in "\"'" for m in _INCLUDE_ANY.finditer(text)):
        notes.append(f"{rel}: include with a non-literal argument not resolved")
    renames: dict[tuple[str, ...], str] = {}
    for m in _BUILD_FILE_NAME.finditer(text):
        renames[tuple(p for p in (m.group(1) or "").split(":") if p)] = m.group(3)
    if len(_BUILD_FILE_NAME_ANY.findall(text)) > len(_BUILD_FILE_NAME.findall(text)):
        notes.append(f"{rel}: buildFileName with a non-literal value not resolved; "
                     "build files may be wrong")
    included = [m.group(1) for m in _INCLUDE_BUILD.finditer(text)]
    for name in included:
        notes.append(f"{rel}: includeBuild '{name}': composite-build substitution is not modelled")
    if len(_INCLUDE_BUILD_ANY.findall(text)) > len(included):
        notes.append(f"{rel}: includeBuild with a non-literal argument not resolved; "
                     "composite-build substitution is not modelled")
    includes = []
    for path, default_dir in _gradle_includes(text):
        written = remaps.get(path, default_dir)
        includes.append((path, _rel_join(base, written), written))
    return includes, renames, included


_WELL_KNOWN_PARENTS = (("org.springframework.boot", "spring-boot-starter-parent"),
                       ("org.apache", "apache"))


def _external_parent(pom: ET.Element) -> str | None:
    """`group:artifact` of a <parent> that is not a well-known public one."""
    for parent in _children(pom, "parent"):
        artifact = _child_text(parent, "artifactId")
        if not artifact:
            return None
        group = _child_text(parent, "groupId") or ""
        if (group, artifact) in _WELL_KNOWN_PARENTS or group.startswith("io.quarkus"):
            return None
        return f"{group}:{artifact}" if group else artifact
    return None


def _discover_modules(root: Path, all_files: set[str]) -> tuple[list[Module], list[str]]:
    mod_dirs: dict[str, str | None] = {"": None}  # dir -> pom.xml path
    poms: dict[str, ET.Element] = {}
    seen: set[str] = set()
    notes: list[str] = []

    def note(text: str) -> None:
        if text not in notes:
            notes.append(text)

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
    renames_of: dict[str, dict[tuple[str, ...], str]] = {}
    included_of: dict[str, list[str]] = {}
    for sdir in sorted(settings_files, key=lambda d: (d.count("/") + 1 if d else 0, d)):
        if sdir and _fixture_dir(sdir, mod_dirs):
            del settings_files[sdir]
            continue
        rel = settings_files[sdir]
        text = _read_build_file(root / rel)
        paths = build_paths.setdefault(sdir, {})
        if text is None:
            notes.append(f"{rel}: settings file could not be read; included modules unknown")
            continue
        text = _strip_gradle_comments(text)
        includes, renames_of[sdir], included = _gradle_settings(rel, sdir, text, notes)
        for inc in included:
            inc_dir = _rel_join(sdir, inc)
            if inc_dir is not None and (root / inc_dir).is_dir():
                included_of.setdefault(sdir, []).append(inc_dir)
        for path, dir_rel, written in includes:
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
    if "" not in build_paths and "" in mod_dirs:
        build_paths[""] = {(): ""}  # no settings file: the scan root is still the root project
    dir_paths: dict[str, dict[str, tuple[str, ...]]] = {}
    for sdir, paths in build_paths.items():
        rev: dict[str, tuple[str, ...]] = {}
        for path, d in sorted(paths.items()):
            rev.setdefault(d, path)
        dir_paths[sdir] = rev
    custom_build: dict[str, str] = {}
    for sdir, renames in renames_of.items():
        for path, fname in renames.items():
            d = build_paths.get(sdir, {}).get(path)
            if d is not None:
                custom_build[d] = fname

    def bases_of(dir_rel: str) -> list[str]:
        """Settings dirs whose project paths may name this module's references."""
        bases = [build_root_of(dir_rel)]
        for sdir in sorted(build_paths):
            if sdir not in bases and dir_rel in dir_paths[sdir]:
                bases.append(sdir)
        return bases

    def relation(decl: str, other: str) -> str | None:
        """How `other` sits below the module `decl`: certain, uncertain or None."""
        if decl == other:
            return None
        rd, ro = build_root_of(decl), build_root_of(other)
        if rd == ro:
            pd, po = dir_paths.get(rd, {}).get(decl), dir_paths.get(rd, {}).get(other)
            if pd is not None and po is not None:
                return "certain" if len(po) > len(pd) and po[:len(pd)] == pd else None
            if decl == "" or other.startswith(decl + "/"):
                return "uncertain"  # not a project of the same build as far as settings say
            return None
        # `other` has a settings file of its own, but the build of `decl` may still list it
        pd, po = dir_paths.get(rd, {}).get(decl), dir_paths.get(rd, {}).get(other)
        if pd is not None and po is not None and len(po) > len(pd) and po[:len(pd)] == pd:
            return "uncertain"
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
    external: dict[str, str | None] = {d: None for d in mod_dirs}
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
        if cur is None:
            ext = _external_parent(pom)
            if ext:
                external[dir_rel] = ext
                notes.append(f"{mod_dirs[dir_rel]}: parent {ext} is not in the scan; "
                             "dependencies it adds are unknown")
        while cur is not None and cur not in visited:
            visited.add(cur)
            inherited[dir_rel].extend(pom_own[cur][0])
            uncertain[dir_rel].extend(pom_own[cur][1])
            nxt = _pom_parent_dir(cur, poms[cur], poms)
            if nxt is None and external[dir_rel] is None:
                external[dir_rel] = _external_parent(poms[cur])
            cur = nxt

    def deliver(target: str, entries: list[_Entry], bucket: str, bases: list[str]) -> None:
        for e in entries:
            if e[0] == "dep":
                {"own": own, "inherited": inherited, "uncertain": uncertain}[bucket][target].append(e[1])
            elif e[0] == "udep":
                uncertain[target].append(e[1])
            elif e[0] == "unres":
                unresolved[target].append(e[1])
            else:
                found = [resolve_project(b, e[1], e[2]) for b in bases]
                dirs = sorted({d for d in found if d is not None and d != target})
                if not any(found):
                    unresolved[target].append(e[2] if e[1] == "path" else f"projects.{e[2]}")
                elif all(found) and len(set(found)) == 1 and bucket != "uncertain":
                    pdeps[target].extend(dirs)
                else:
                    pdeps_unc[target].extend(dirs)

    def below(decl: str) -> list[tuple[str, str]]:
        return [(m, r) for m in sorted(mod_dirs) if (r := relation(decl, m))]

    def place(dir_rel: str, outer: tuple[str, ...], rel: str) -> list[tuple[str, str]]:
        kind, arg = _classify_heads(outer)
        if kind == "ignore":
            return []
        if kind == "own":
            return [(dir_rel, "own")]
        if kind in ("allprojects", "subprojects"):
            out = [(dir_rel, "own")] if kind == "allprojects" else []
            return out + [(t, "inherited" if r == "certain" else "uncertain")
                          for t, r in below(dir_rel)]
        if kind == "project":
            target = build_paths.get(build_root_of(dir_rel), {}).get(
                tuple(p for p in arg.split(":") if p))
            if target is not None:
                return [(target, "own")]
            note(f"{rel}: project('{arg}') block matches no module; "
                 "dependencies treated as uncertain")
        return [(dir_rel, "uncertain")] + [(t, "uncertain") for t, _ in below(dir_rel)]

    nonlit: dict[str, list[str]] = {}

    def contribute(dir_rel: str, rel: str, outer: tuple[str, ...], items: list,
                   forced: bool) -> None:
        bases = bases_of(dir_rel)
        if _classify_heads(outer)[0] != "ignore":
            for entry, _ in items:
                if entry[0] == "nonlit":
                    nonlit.setdefault(rel, []).append(entry[1])
        items = [(e, c) for e, c in items if e[0] != "nonlit"]
        for target, bucket in place(dir_rel, outer, rel):
            for entry, certain in items:
                deliver(target, [entry], bucket if certain and not forced else "uncertain", bases)

    build_files: dict[str, str] = {}
    gradle_scans: dict[str, tuple] = {}
    for dir_rel in sorted(mod_dirs):
        prefix = f"{dir_rel}/" if dir_rel else ""
        cands = (custom_build[dir_rel],) if dir_rel in custom_build else _GRADLE_BUILD_NAMES
        if dir_rel in custom_build and prefix + custom_build[dir_rel] not in all_files:
            notes.append(f"{prefix}{custom_build[dir_rel]}: build file named by settings "
                         "not found; dependencies unknown")
        for cand in cands:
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
            gradle_scans[dir_rel] = (prefix + cand, text, _scan_gradle(text))
            break

    def handle_text(dir_rel: str, rel: str, text: str, scan: _Scan,
                    extra_outer: tuple[str, ...], forced: bool, visited: set[str]) -> None:
        custom = _custom_configs(text, scan)
        placed: set[int] = set()
        if scan.balanced:
            for outer, body, off in scan.blocks:
                items = [(e, c) for e, c in _block_entries(body, off, True, None, custom)
                         if not _entry_excluded(text, scan, e)]
                placed.update(e[-2] for e, _ in items if e[-2] is not None)
                contribute(dir_rel, rel, extra_outer + outer, items, forced)
            extra = _loose_adds(text, scan, custom)
        else:
            note(f"{rel}: build file braces are unbalanced; dependencies treated as uncertain")
            extra = _loose_nonlit(text, custom)
        # Accounting: every literal dependency and project reference of the text is placed
        # above, excluded for a named reason, or uncertain here (for this module and the
        # modules below it).
        leftovers: list[tuple[int | None, _Entry]] = [
            (pos, ("dep", dep, pos, pos)) for pos, dep in _literal_deps(text)
            if pos not in placed and not _dep_excluded(text, scan, pos)]
        leftovers += [(e[-2], e) for e in _ref_occurrences(text)
                      if e[-2] not in placed and not _ref_excluded(text, scan, e[-2], e[-1])]
        leftovers += extra
        bases = bases_of(dir_rel)
        default = [t for t, _ in place(dir_rel, extra_outer + ("?",), rel)]
        for owner_pos, entry in leftovers:
            if entry[0] == "nonlit":
                nonlit.setdefault(rel, []).append(entry[1])
                continue
            targets = default
            if owner_pos is not None:  # project(':x').dependencies.add(...): x owns it
                clause = _strip_control(text[scan.clause_start(owner_pos):owner_pos])[0]
                om = _OWNER_RECEIVER.match(clause)
                owner = (build_paths.get(build_root_of(dir_rel), {}).get(
                    tuple(p for p in om.group(1).split(":") if p)) if om else None)
                if owner is not None:
                    targets = [owner]
            for target in targets:
                deliver(target, [entry], "uncertain", bases)
        for m in _APPLY_FROM.finditer(text):
            outer = extra_outer + scan.heads_at(m.start())
            if any(h in _IGNORED_HEADS for h in outer):
                continue
            arg = m.group(1).strip()
            lit = _LITERAL_PATH.match(arg)
            if not lit:
                note(f"{rel}: apply from with a non-literal target not followed ({arg})")
                continue
            target = lit.group(2)
            if re.match(r"^[A-Za-z][A-Za-z0-9+.\-]*://", target):
                note(f"{rel}: apply from '{target}' not followed (remote script)")
                continue
            target_rel = _rel_join(dir_rel, target)
            if target_rel is None:
                note(f"{rel}: apply from '{target}' not followed (outside the scan root)")
                continue
            if target_rel not in all_files:
                note(f"{rel}: apply from '{target}' not followed (file not found)")
                continue
            if target_rel in visited:
                continue
            raw = _read_build_file(root / target_rel)
            if raw is None:
                note(f"{rel}: apply from '{target}' not followed (could not be read)")
                continue
            ttext = _strip_gradle_comments(raw)
            handle_text(dir_rel, target_rel, ttext, _scan_gradle(ttext), outer, True,
                        visited | {target_rel})

    for dir_rel, (rel, text, scan) in gradle_scans.items():
        if _gradle_plugin_war(scan.plugin_bodies, text):
            packaging[dir_rel] = "war"
        handle_text(dir_rel, rel, text, scan, (), False, {rel})

    for rel, shown in nonlit.items():
        notes.append(f"{rel}: dependency notations not resolved: "
                     + ", ".join(dict.fromkeys(shown)))

    # includeBuild: an external dependency may be substituted by a module of that build.
    for dir_rel in sorted(mod_dirs):
        sdir = build_root_of(dir_rel)
        for inc in included_of.get(sdir, []):
            for other in sorted(mod_dirs):
                if other == dir_rel or not (other == inc or other.startswith(inc + "/")):
                    continue
                aid = artifact_ids[other]
                if aid and any(d[1] == aid for d in own[dir_rel] + inherited[dir_rel]
                               + uncertain[dir_rel]):
                    pdeps_unc[dir_rel].append(other)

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
            group_id=group_ids[dir_rel], packaging=packaging[dir_rel],
            external_parent=external[dir_rel]))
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
