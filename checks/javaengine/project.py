"""Cached project model: modules, source roots, exclusions, counts and scan notes.

Build files are only read, never executed. Paths are POSIX strings relative to
the scan root (the root module's dir is the empty string).
"""
from __future__ import annotations

import posixpath
import re
import tomllib
import xml.etree.ElementTree as ET
from bisect import bisect_left
from dataclasses import dataclass, field
from pathlib import Path

from core.fsutil import _SKIP_DIRS, read_text_safe, walk

from checks.javaengine import frontend, gradle, ts
from checks.javaengine.config import Config, load_config
from checks.javaengine.ir import FileIR, iter_types

# Build-output names are pruned only as direct children of a module dir (they are
# also legal Java package names deeper down), so the walk must not drop them.
_BUILD_OUT = {"target", "build", "out", ".gradle", "bin"}
# skipped names that are also legal Java package names
_PACKAGE_LIKE = {"vendor", "dist", "obj", "venv", "node_modules"}
_SOURCE_TREE = re.compile(r"/(?:src/main/(?:java|kotlin|groovy|scala|resources|webapp)|grails-app)/")
_TEST_ROOTS = ("src/test", "src/it", "src/integrationTest")
_TEST_DIR_NAMES = {"test", "tests"}
_GRADLE_SCRIPTS = {"build.gradle.kts", "settings.gradle.kts"}
_GRADLE_BUILD_NAMES = ("build.gradle.kts", "build.gradle")
_MAX_MODULE_DEPTH = 100    # nested Maven <modules> beyond this are not followed
_MAX_APPLY_DEPTH = 20     # `apply from` chains longer than this are not followed
_MAX_SCRIPT_READS = 500   # applied script files read per build; more are not followed
# Gradle's own plugins: applying one by id or class says nothing about in-repo plugins
_CORE_PLUGIN_IDS = frozenset({
    "java", "java-library", "application", "war", "ear", "groovy", "scala", "maven-publish", "publishing", "idea",
    "eclipse", "jacoco", "checkstyle", "pmd", "signing", "base", "distribution", "java-platform", "java-test-fixtures",
    "version-catalog", "ivy-publish", "antlr", "codenarc", "eclipse-wtp", "war"})
# published plugins that are not in the repo: a wild id in a plugin build does not make these unknown
_KNOWN_PLUGIN_IDS = frozenset({
    "org.springframework.boot", "org.springframework.boot.aot", "io.spring.dependency-management", "org.jetbrains.kotlin.jvm",
    "org.jetbrains.kotlin.plugin.spring", "org.jetbrains.kotlin.plugin.jpa", "org.jetbrains.kotlin.kapt", "com.google.devtools.ksp",
    "com.github.johnrengelman.shadow", "com.gradleup.shadow", "com.diffplug.spotless", "io.freefair.lombok",
    "org.graalvm.buildtools.native", "com.google.protobuf", "com.google.cloud.tools.jib", "io.quarkus", "org.sonarqube",
    "org.owasp.dependencycheck", "org.jetbrains.kotlin.plugin.allopen", "org.jetbrains.kotlin.plugin.noarg",
    "org.jetbrains.kotlin.plugin.serialization", "org.jetbrains.kotlin.plugin.lombok", "org.jetbrains.kotlin.plugin.compose",
    "org.jetbrains.kotlin.multiplatform", "io.freefair.aspectj.post-compile-weaving"})
# a type that implements or extends Gradle's `Plugin` (raw, or of anything but Settings or Gradle), or names Plugin<Project>
_PLUGIN_TYPE = re.compile(
    r"\b(?:class|interface|object)\b[^{;]*?(?:\bimplements\b|\bextends\b|:)[^{;]*?(?<![\w.])(?:org\.gradle\.api\.)?Plugin\b"
    r"(?!\s*<\s*(?:[\w.]*\.)?(?:Settings|Gradle)\s*>)|\bPlugin\s*<\s*(?:org\.gradle\.api\.)?Project\s*>")
_CORE_PLUGIN_CLASSES = frozenset({
    "JavaPlugin", "JavaLibraryPlugin", "ApplicationPlugin", "WarPlugin", "EarPlugin", "GroovyPlugin", "ScalaPlugin",
    "MavenPublishPlugin", "PublishingPlugin", "IdeaPlugin", "EclipsePlugin", "JacocoPlugin", "CheckstylePlugin",
    "PmdPlugin", "SigningPlugin", "BasePlugin", "DistributionPlugin", "JavaPlatformPlugin", "JavaTestFixturesPlugin",
    "JavaBasePlugin", "GroovyBasePlugin", "ReportingBasePlugin", "LifecycleBasePlugin"})
# The closed list of published plugins the dependency rules accept unread. A plugin applied under any other id (or a
# class not named below) may add or change dependencies: `Module.unread_plugins` names it.
_PUBLIC_PLUGIN_IDS = _CORE_PLUGIN_IDS | _KNOWN_PLUGIN_IDS | frozenset({
    # Gradle's own
    "java-base", "groovy-base", "scala-base", "reporting-base", "lifecycle-base", "build-dashboard", "project-report",
    "help-tasks", "wrapper", "jvm-test-suite", "test-report-aggregation", "jacoco-report-aggregation",
    "jvm-toolchains", "java-gradle-plugin", "groovy-gradle-plugin", "kotlin-dsl", "com.gradle.plugin-publish",
    # settings plugins
    "toolchains.foojay-resolver", "toolchains.foojay-resolver-convention", "com.gradle.enterprise",
    "com.gradle.develocity", "com.gradle.common-custom-user-data-gradle-plugin",
    # Kotlin and Android
    "kotlin", "kotlin-android", "kotlin-spring", "kotlin-jpa", "kotlin-kapt", "kotlin-allopen", "kotlin-noarg",
    "kotlinx-serialization", "org.jetbrains.kotlin.android", "org.jetbrains.dokka", "com.android.application",
    "com.android.library", "com.android.test",
    # quality, reports, release, publishing and code generation
    "com.github.ben-manes.versions", "com.github.spotbugs", "net.ltgt.errorprone", "io.gitlab.arturbosch.detekt",
    "org.jlleitschuh.gradle.ktlint", "info.solidsoft.pitest", "me.champeau.jmh", "com.adarshr.test-logger",
    "org.cyclonedx.bom", "io.spring.javaformat", "io.spring.nohttp", "com.gorylenko.gradle-git-properties",
    "org.ajoberstar.grgit", "com.palantir.git-version", "net.researchgate.release",
    "io.github.gradle-nexus.publish-plugin", "com.vanniktech.maven.publish", "com.jfrog.artifactory",
    "com.jfrog.bintray", "de.undercouch.download", "com.google.osdetector", "org.asciidoctor.jvm.convert",
    "org.flywaydb.flyway", "org.liquibase.gradle", "nu.studer.jooq", "org.openapi.generator",
    "com.netflix.dgs.codegen", "org.springdoc.openapi-gradle-plugin", "io.swagger.core.v3.swagger-gradle-plugin",
    # containers, front end
    "com.palantir.docker", "com.bmuschko.docker-remote-api", "com.bmuschko.docker-java-application",
    "com.bmuschko.docker-spring-boot-application", "com.google.cloud.tools.appengine", "com.github.node-gradle.node",
    "com.moowork.node"})
_PUBLIC_PLUGIN_CLASSES = _CORE_PLUGIN_CLASSES | frozenset({"SpringBootPlugin", "DependencyManagementPlugin"})


def _public_plugin(kind: str, name: str | None) -> bool:
    """`name` (an id, or a class for kind "class") is on the closed list of public plugins."""
    if name is None:
        return False
    if kind == "class":
        return name.split(".")[-1] in _PUBLIC_PLUGIN_CLASSES
    return name.removeprefix("org.gradle.") in _PUBLIC_PLUGIN_IDS


def _gradle_plugin_block(text: str) -> str:
    """The text of the `gradlePlugin { ... }` block of a build file ("" when there is none)."""
    i = text.find("gradlePlugin")
    j = text.find("{", i) if i >= 0 else -1
    if j < 0:
        return ""
    depth = 0
    for k in range(j, len(text)):
        if text[k] == "{":
            depth += 1
        elif text[k] == "}":
            depth -= 1
            if depth == 0:
                return text[j:k + 1]
    return text[j:]


@dataclass(frozen=True)
class Exclusion:
    """A dependency exclusion: `group`/`artifact` None means any; `certain` False means it is
    conditional, non-literal or may not apply."""
    group: str | None
    artifact: str | None
    certain: bool
    line: int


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
    # version-catalog accessors that could not be resolved (also among `uncertain_dependencies`, with an empty group)
    unresolved_aliases: list[str] = field(default_factory=list)
    # Project references as written that match no module.
    unresolved_project_deps: list[str] = field(default_factory=list)
    # Resolved project references declared where we cannot tell whether they apply.
    uncertain_project_deps: list[str] = field(default_factory=list)
    group_id: str | None = None
    packaging: str | None = None  # "war" / "jar" / None
    # `group:artifact` of a Maven <parent> outside the scan (a company parent may add
    # dependencies we cannot see); None when there is none or it is a well-known public one.
    external_parent: str | None = None
    # A `war` plugin applied where we cannot tell whether it applies: packaging is then unknown.
    packaging_uncertain: bool = False
    # Why this module's build facts cannot be trusted (a build, settings, applied script or POM that
    # could not be read, parsed or balanced): its dependencies and security are unknown.
    build_unreadable: str | None = None
    # Applied plugins that are neither a public one of the closed list nor a script read here: what they add or
    # change in the dependencies is not known.
    unread_plugins: list[str] = field(default_factory=list)
    # Exclusions on one dependency edge, keyed by the module dir (a resolved project edge) or by
    # "group:artifact"; only keys with at least one exclusion appear, in order of first appearance.
    edge_exclusions: dict[str, list[Exclusion]] = field(default_factory=dict)
    # Exclusions that apply to everything on the module's runtime classpath.
    global_exclusions: list[Exclusion] = field(default_factory=list)
    # (group, artifact) of Maven dependencies marked optional: they count for this module only.
    optional_dependencies: list[tuple[str, str]] = field(default_factory=list)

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
    all_files: list[str] = field(default_factory=list)  # every walked file, tests and build output too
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


_EXCLUSION_TAG = re.compile(r"<(?:[\w.\-]+:)?exclusion(?=[\s/>])")
_DEPENDENCY_TAG = re.compile(r"<(?:[\w.\-]+:)?dependency(?=[\s/>])")
_XML_HIDDEN = re.compile(r"<!--.*?-->|<!\[CDATA\[.*?\]\]>|<\?.*?\?>", re.S)


def _tag_exclusion_lines(root: ET.Element, text: str) -> None:
    """Put the 1-based source line on every <exclusion> and <dependency> element (as the `_line` attribute): the
    n-th start tag in the text, comments and CDATA blanked out, is the n-th element in document order."""
    cleaned = _XML_HIDDEN.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), text)
    newlines = [i for i, ch in enumerate(cleaned) if ch == "\n"]
    for tag, pattern in (("exclusion", _EXCLUSION_TAG), ("dependency", _DEPENDENCY_TAG)):
        starts = [m.start() for m in pattern.finditer(cleaned)]
        elements = [e for e in root.iter() if isinstance(e.tag, str) and _local(e.tag) == tag]
        if len(starts) != len(elements):
            continue
        for el, start in zip(elements, starts):
            el.set("_line", str(bisect_left(newlines, start) + 1))


def _parse_pom(path: Path) -> ET.Element | None:
    try:
        text = read_text_safe(path)
        root = ET.fromstring(text)
    except Exception:       # ParseError, but also anything odd in the text: the POM is unreadable
        return None
    try:
        _tag_exclusion_lines(root, text)
    except Exception:       # the lines are only informative
        pass
    return root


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
_ExclTuple = tuple["str | None", "str | None", bool, int]     # (group, artifact, certain, line)


@dataclass
class _PomDep:
    ga: tuple[str, str]       # (group, artifact) as declared; the group is "" when omitted
    version: str | None
    scope: str | None         # as declared (test-scope dependencies are never recorded)
    typ: str                  # as declared ("" when omitted)
    classifier: str
    profile: bool             # declared in a <profile>: never certain
    excl: list                # _ExclTuple per <exclusion>
    optional: bool            # <optional>true</optional>, or a ${...} value that could be true


@dataclass
class _Managed:
    group: str
    artifact: str
    typ: str
    classifier: str
    scope: str | None
    excl: list
    uncertain: bool           # from a <profile>, or from an imported BOM
    line: int = 1


def _pom_exclusions(dep: ET.Element) -> list[_ExclTuple]:
    """The <exclusions> of one dependency: `*` means any, a placeholder or a missing element is uncertain."""
    out: list[_ExclTuple] = []
    for exclusions in _children(dep, "exclusions"):
        for ex in _children(exclusions, "exclusion"):
            certain = True
            parts: list[str | None] = []
            for name in ("groupId", "artifactId"):
                text = _child_text(ex, name)
                if text is None or "${" in text:
                    certain = False
                    parts.append(None)
                else:
                    parts.append(None if text == "*" else text)
            try:
                line = int(ex.get("_line", "1"))
            except ValueError:
                line = 1
            out.append((parts[0], parts[1], certain, line))
    return out


def _pom_optional(dep: ET.Element) -> bool:
    text = (_child_text(dep, "optional") or "").lower()
    return text == "true" or "${" in text


def _pom_dep_list(block: ET.Element, infos: list[_PomDep], profile: bool) -> None:
    for dep in _children(block, "dependency"):
        artifact = _child_text(dep, "artifactId")
        if not artifact:
            continue
        scope = _child_text(dep, "scope")
        if scope == "test":
            continue
        infos.append(_PomDep((_child_text(dep, "groupId") or "", artifact), _child_text(dep, "version"), scope,
                             (_child_text(dep, "type") or "").lower(), (_child_text(dep, "classifier") or "").lower(),
                             profile, _pom_exclusions(dep), _pom_optional(dep)))


def _pom_dependencies(pom: ET.Element) -> list[_PomDep]:
    """The dependencies a POM declares (test scope dropped); the ones in a profile are marked."""
    infos: list[_PomDep] = []
    for block in _children(pom, "dependencies"):
        _pom_dep_list(block, infos, False)
    for profiles in _children(pom, "profiles"):
        for profile in _children(profiles, "profile"):
            for block in _children(profile, "dependencies"):
                _pom_dep_list(block, infos, True)
    return infos


def _pom_managed(pom: ET.Element) -> list[_Managed]:
    """The <dependencyManagement> entries of a POM, then those of its profiles (uncertain)."""
    out: list[_Managed] = []

    def read(owner: ET.Element, uncertain: bool) -> None:
        for mgmt in _children(owner, "dependencyManagement"):
            for block in _children(mgmt, "dependencies"):
                for dep in _children(block, "dependency"):
                    artifact = _child_text(dep, "artifactId")
                    if artifact:
                        out.append(_Managed(_child_text(dep, "groupId") or "", artifact,
                                            (_child_text(dep, "type") or "").lower(),
                                            (_child_text(dep, "classifier") or "").lower(),
                                            (_child_text(dep, "scope") or "").lower() or None,
                                            _pom_exclusions(dep), uncertain, int(dep.get("_line", "1"))))

    read(pom, False)
    for profiles in _children(pom, "profiles"):
        for profile in _children(profiles, "profile"):
            read(profile, True)
    return out


def _pom_properties(pom: ET.Element) -> dict[str, str]:
    out: dict[str, str] = {}
    for props in _children(pom, "properties"):
        for child in props:
            if isinstance(child.tag, str):
                out[_local(child.tag)] = (child.text or "").strip()
    return out


_PLACEHOLDER = re.compile(r"\$\{([^}]*)\}")


def _subst(text: str, props: dict[str, str]) -> str:
    """Replace ${name} from `props`, a few rounds deep; what has no value stays as written."""
    for _ in range(6):
        new = _PLACEHOLDER.sub(lambda m: props.get(m.group(1).strip(), m.group(0)), text)
        if new == text:
            break
        text = new
    return text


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


def _pom_parent_target(dir_rel: str, pom: ET.Element) -> tuple[str, str] | None:
    """(dir, artifactId) the <parent> of this POM points at through its <relativePath> (default
    ../pom.xml), or None when it points at no directory of the tree."""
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
        return (target, artifact) if target is not None else None
    return None


def _pom_parent_dir(dir_rel: str, pom: ET.Element, poms: dict[str, ET.Element]) -> str | None:
    """Dir of the module POM this POM names as its <parent>, or None. Only the
    <relativePath> (default ../pom.xml) is followed, and the artifactId must match."""
    got = _pom_parent_target(dir_rel, pom)
    if got is None or got[0] not in poms:
        return None
    return got[0] if _child_text(poms[got[0]], "artifactId") == got[1] else None


def _pom_source_dir(pom: ET.Element) -> str | None:
    for build in _children(pom, "build"):
        text = _child_text(build, "sourceDirectory")
        if text and "${" not in text:
            return text
    return None


def _is_test_path(rel_in_module: str) -> bool:
    for root in _TEST_ROOTS:
        if rel_in_module == root or rel_in_module.startswith(root + "/"):
            return True
    parts = rel_in_module.split("/")
    return len(parts) > 1 and parts[0] in _TEST_DIR_NAMES


def _in_source_tree(rel: str, name: str, declared: set[str]) -> bool:
    """True when the directory `rel` may be a Java package: under (or on the way to) a source root."""
    if any(rel.startswith(d + "/") or (d + "/").startswith(rel + "/") for d in declared):
        return True
    padded = f"/{rel}"
    if _SOURCE_TREE.search(padded):
        return True
    # Ant and Eclipse layouts keep packages straight under src/
    inside = padded.partition("/src/")[2]
    return name != "node_modules" and "/" in inside and inside.split("/", 1)[0] != "main"


def _walk(root: Path) -> list[str]:
    """All files under root as POSIX relative paths, with build output pruned. core.fsutil.walk reads each real
    folder once, so linked workspace folders cannot make the scan run without end. Vendored-code names are
    pruned only outside source trees, where they cannot be package names."""
    skip = _SKIP_DIRS - _BUILD_OUT
    found: list[str] = []
    declared: set[str] = set()     # <sourceDirectory> of the POMs walked so far
    for dirpath, dirnames, filenames in walk(root):
        base = Path(dirpath).relative_to(root).as_posix()
        base = "" if base == "." else base
        prefix = f"{base}/" if base else ""
        if "pom.xml" in filenames:
            pom = _parse_pom(Path(dirpath) / "pom.xml")
            source = _pom_source_dir(pom) if pom is not None else None
            target = _rel_join(base, source) if source else None
            if target:
                declared.add(target)
        dirnames[:] = sorted(d for d in dirnames if d not in skip
                             or (d in _PACKAGE_LIKE and _in_source_tree(prefix + d, d, declared)))
        found += [prefix + name for name in sorted(filenames)]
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


def _read_catalog(raw: str | None) -> tuple[dict, dict] | None:
    """A version catalog toml as ({normalised alias: (group, artifact, version)}, {bundle: [aliases]}).
    An entry whose coordinates cannot be read is left out, so it stays unresolved."""
    def key(alias: str) -> str:
        return ".".join(re.split(r"[-_.]", alias))      # `-`, `_` and `.` are equivalent in accessors

    if raw is None:
        return None
    try:
        doc = tomllib.loads(raw.lstrip("\ufeff"))
        versions = doc.get("versions", {})
        libs: dict = {}
        for alias, value in doc.get("libraries", {}).items():
            version = None
            if isinstance(value, str):
                parts = value.split(":")
                module, version = parts[:2], parts[2] if len(parts) > 2 else None
            elif isinstance(value, dict):
                module = (value["module"].split(":") if isinstance(value.get("module"), str)
                          else [value.get("group"), value.get("name")])
                version = value.get("version")
                if isinstance(version, dict):
                    version = versions.get(version.get("ref"))
            else:
                continue
            if len(module) == 2 and all(isinstance(p, str) and re.fullmatch(r"[\w.\-]+", p) for p in module):
                libs[key(alias)] = (module[0], module[1], version if isinstance(version, str) else None)
        bundles = {key(name): [key(m) for m in members] for name, members in doc.get("bundles", {}).items()
                   if isinstance(members, list) and all(isinstance(m, str) for m in members)}
    except Exception:       # not TOML, or not the shape of a catalog
        return None
    return libs, bundles


def _read_build_file(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None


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
    unreadable: dict[str, str] = {}      # module dir -> the note saying why its build facts are unknown

    def note(text: str) -> None:
        if text not in notes:
            notes.append(text)

    def mark_unreadable(dirs, text: str) -> None:
        for d in dirs:
            unreadable.setdefault(d, text)

    def add_maven(dir_rel: str, depth: int = 0) -> None:
        pom_rel = f"{dir_rel}/pom.xml" if dir_rel else "pom.xml"
        if pom_rel not in all_files or dir_rel in seen:
            return
        seen.add(dir_rel)
        if depth > _MAX_MODULE_DEPTH:
            text = f"{pom_rel}: <modules> nested deeper than {_MAX_MODULE_DEPTH} levels; dependencies unknown"
            notes.append(text)
            mark_unreadable([dir_rel], text)
            mod_dirs[dir_rel] = pom_rel
            return
        mod_dirs[dir_rel] = pom_rel
        pom = _parse_pom(root / pom_rel)
        if pom is None:
            text = f"{pom_rel}: pom.xml could not be parsed; dependencies unknown"
            notes.append(text)
            mark_unreadable([dir_rel], text)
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
            add_maven(sub_dir, depth + 1)

    add_maven("")

    def apply_settings(sdir: str, rel: str, top: gradle.Settings, kts: bool) -> None:
        """Read the scripts a settings file applies (a literal path, or `$rootDir/...` and its kin): what they
        include or remap is added to `top`. The module flag stays: nothing here is certain."""
        seen = {rel}
        queue = [(rel, top)]
        while queue:
            owner, cur = queue.pop(0)
            for ap in cur.applies:
                if ap.literal is None:
                    notes.append(f"{owner}: apply from with a non-literal target not followed ({ap.written})")
                    continue
                if re.match(r"^[A-Za-z][A-Za-z0-9+.\-]*://", ap.literal):
                    notes.append(f"{owner}: apply from '{ap.literal}' not followed (remote script)")
                    continue
                target = _rel_join(sdir, ap.literal)
                if target is None:
                    notes.append(f"{owner}: apply from '{ap.literal}' not followed (outside the scan root)")
                    continue
                if target not in all_files:
                    notes.append(f"{owner}: apply from '{target}' not followed (file not found)")
                    continue
                if target in seen:
                    continue
                if len(seen) > _MAX_APPLY_DEPTH:
                    notes.append(f"{owner}: apply from '{target}' not followed (more than {_MAX_APPLY_DEPTH} scripts)")
                    continue
                seen.add(target)
                raw = _read_build_file(root / target)
                if raw is None:
                    notes.append(f"{owner}: apply from '{target}' not followed (could not be read)")
                    continue
                try:
                    extra = gradle.scan_settings(raw, target.endswith(".kts"))
                except Exception as exc:
                    notes.append(f"{target}: could not be scanned ({type(exc).__name__}); its includes are unknown")
                    continue
                for msg in extra.issues:
                    notes.append(f"{target}: {msg}")
                if not extra.balanced:
                    notes.append(f"{target}: braces are unbalanced; included modules may be incomplete")
                top.includes.extend(extra.includes)
                top.remaps.update(extra.remaps)
                top.renames.update(extra.renames)
                top.included.extend(extra.included)
                top.catalogs.extend(c for c in extra.catalogs if c not in top.catalogs)
                if extra.catalog_files:     # relative paths in an applied script are not followed
                    top.catalog_files["*"] = None
                queue.append((target, extra))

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
    catalogs_of: dict[str, list[str]] = {}
    catalog_files_of: dict[str, dict] = {}
    settings_bad: dict[str, str] = {}    # settings dir -> note: every module of that build is unknown
    settings_plugins: dict[str, list[str]] = {}    # settings dir -> unread plugins the settings file applies
    for sdir in sorted(settings_files, key=lambda d: (d.count("/") + 1 if d else 0, d)):
        if sdir and _fixture_dir(sdir, mod_dirs):
            del settings_files[sdir]
            continue
        rel = settings_files[sdir]
        text = _read_build_file(root / rel)
        paths = build_paths.setdefault(sdir, {})
        if text is None:
            settings_bad[sdir] = f"{rel}: settings file could not be read; included modules unknown"
            notes.append(settings_bad[sdir])
            continue
        try:
            parsed = gradle.scan_settings(text, rel.endswith(".kts"))
        except Exception as exc:
            settings_bad[sdir] = (f"{rel}: could not be scanned ({type(exc).__name__}); "
                                  "its dependencies are unknown")
            notes.append(settings_bad[sdir])
            continue
        if parsed.apply_tokens:
            settings_bad.setdefault(sdir, f"{rel}: settings file uses apply (a script or plugin); the modules it includes "
                                          "or remaps may be missing")
            notes.append(settings_bad[sdir])
            apply_settings(sdir, rel, parsed, rel.endswith(".kts"))
        for msg in parsed.issues:
            notes.append(f"{rel}: {msg}")
        if not parsed.balanced:
            settings_bad[sdir] = f"{rel}: settings file braces are unbalanced; included modules may be incomplete"
            notes.append(settings_bad[sdir])
        try:
            uses = gradle.scan_build(text, rel.endswith(".kts")).plugins
        except Exception:   # the settings file is then already reported
            uses = []
        for pu in uses:
            if not _public_plugin(pu.kind, pu.value):
                settings_plugins.setdefault(sdir, []).append(pu.value or "(not literal)")
        catalogs_of[sdir] = parsed.catalogs
        catalog_files_of[sdir] = parsed.catalog_files
        renames_of[sdir] = parsed.renames
        included = parsed.included
        for inc in included:
            inc_dir = _rel_join(sdir, inc)
            if inc_dir is not None and (root / inc_dir).is_dir():
                included_of.setdefault(sdir, []).append(inc_dir)
        includes = []
        for ipath, default_dir in parsed.includes:
            written = parsed.remaps.get(ipath, default_dir)
            includes.append((ipath, _rel_join(sdir, written), written))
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

    def resolve_in(base: str, ctx_dir: str, value: str) -> tuple[str | None, bool]:
        """(module dir, uncertain) of the project path `value` written in the project `ctx_dir`, in the build
        of the settings dir `base`. `:a:b` is absolute; `b` is relative to the project that writes it, as Gradle
        resolves it. A project that settings does not list has no path: the root-relative one stands, uncertain."""
        paths = build_paths.get(base, {})
        parts = tuple(p for p in value.split(":") if p)
        if value.startswith(":") or not parts:
            return paths.get(parts), False
        own_path = dir_paths.get(base, {}).get(ctx_dir)
        if own_path is None:
            return paths.get(parts), True
        return paths.get(own_path + parts), False

    def resolve_project(base: str, kind: str, value: str) -> str | None:
        paths = build_paths.get(base, {})
        segs = value.split(".")
        found = [d for p, d in paths.items()
                 if p and len(p) == len(segs) and all(gradle.camel(x) == y for x, y in zip(p, segs))]
        return found[0] if len(found) == 1 else None

    # -- per-module facts --------------------------------------------------
    own: dict[str, list[_Dep]] = {d: [] for d in mod_dirs}
    inherited: dict[str, list[_Dep]] = {d: [] for d in mod_dirs}
    uncertain: dict[str, list[_Dep]] = {d: [] for d in mod_dirs}
    pdeps: dict[str, list[str]] = {d: [] for d in mod_dirs}
    pdeps_unc: dict[str, list[str]] = {d: [] for d in mod_dirs}
    unresolved: dict[str, list[str]] = {d: [] for d in mod_dirs}
    unresolved_aliases: dict[str, list[str]] = {d: [] for d in mod_dirs}
    packaging: dict[str, str | None] = {d: None for d in mod_dirs}
    packaging_unc: dict[str, bool] = {d: False for d in mod_dirs}
    group_ids: dict[str, str | None] = {d: None for d in mod_dirs}
    artifact_ids: dict[str, str | None] = {d: posixpath.basename(d) or None for d in mod_dirs}
    external: dict[str, str | None] = {d: None for d in mod_dirs}
    pom_infos: dict[str, list[_PomDep]] = {}
    pom_managed: dict[str, list[_Managed]] = {}
    pom_props: dict[str, dict[str, str]] = {}
    chains: dict[str, list[str]] = {}
    # per module and edge key: one list of exclusions per declaration of that edge
    decls: dict[str, dict[str, list[list[Exclusion]]]] = {d: {} for d in mod_dirs}
    global_ex: dict[str, list[Exclusion]] = {d: [] for d in mod_dirs}
    optional: dict[str, list[tuple[str, str]]] = {d: [] for d in mod_dirs}

    def declare(target: str, key: str, excl: list, unc: bool) -> None:
        decls[target].setdefault(key, []).append(
            [Exclusion(g, a, bool(c) and not unc, line) for g, a, c, line in excl])

    for dir_rel, pom in poms.items():
        artifact_ids[dir_rel] = _child_text(pom, "artifactId") or artifact_ids[dir_rel]
        pom_infos[dir_rel] = _pom_dependencies(pom)
        pom_managed[dir_rel] = _pom_managed(pom)
        pom_props[dir_rel] = _pom_properties(pom)
        packaging[dir_rel] = _pom_packaging(pom)
        group_ids[dir_rel] = _pom_group_id(pom)
    broken = {d for d, rel in mod_dirs.items() if rel and d not in poms}    # a POM that could not be parsed

    def broken_parent(dir_rel: str, pom: ET.Element) -> str | None:
        """The POM of the local parent that cannot be parsed, if this POM names one."""
        got = _pom_parent_target(dir_rel, pom)
        return mod_dirs[got[0]] if got is not None and got[0] in broken else None

    for dir_rel, pom in poms.items():
        visited = {dir_rel}
        chain = [dir_rel]
        cur = _pom_parent_dir(dir_rel, pom, poms)
        bad = broken_parent(dir_rel, pom)
        if cur is None and bad is None:
            ext = _external_parent(pom)
            if ext:
                external[dir_rel] = ext
                notes.append(f"{mod_dirs[dir_rel]}: parent {ext} is not in the scan; "
                             "dependencies it adds are unknown")
        while cur is not None and cur not in visited:
            visited.add(cur)
            chain.append(cur)
            nxt = _pom_parent_dir(cur, poms[cur], poms)
            bad = bad or broken_parent(cur, poms[cur])
            if nxt is None and bad is None and external[dir_rel] is None:
                external[dir_rel] = _external_parent(poms[cur])
            cur = nxt
        if bad is not None:
            text = (f"{mod_dirs[dir_rel]}: parent {bad} could not be parsed; "
                    "the dependencies it adds are unknown")
            notes.append(text)
            mark_unreadable([dir_rel], text)
        chains[dir_rel] = chain

    def managed_entries(dir_rel: str, props: dict[str, str]) -> list[tuple[_Managed, bool, str, bool]]:
        """(entry, uncertain, owning POM, from a BOM) of the module's effective <dependencyManagement>, nearest POM
        first: its own and its in-scan parents'. BOMs that are in the scan (imported by it or by another BOM, a cycle
        is followed once) add their entries last, all uncertain; a BOM no POM of the scan defines adds nothing."""
        out: list[tuple[_Managed, bool, str, bool]] = []
        queue: list[tuple[str, str]] = []
        for d in chains[dir_rel]:
            for e in pom_managed[d]:
                if e.scope == "import" and _subst(e.typ or "jar", props) == "pom":
                    queue.append((_subst(e.group, props), _subst(e.artifact, props)))
                else:
                    out.append((e, e.uncertain, d, False))
        seen: set[tuple[str, str]] = set()
        while queue:
            coords = queue.pop(0)
            if coords in seen:
                continue
            seen.add(coords)
            for b in sorted(d for d in poms if (group_ids[d] or "", artifact_ids[d] or "") == coords):
                for d in chains.get(b, [b]):
                    for e in pom_managed[d]:
                        if e.scope == "import" and _subst(e.typ or "jar", props) == "pom":
                            queue.append((_subst(e.group, props), _subst(e.artifact, props)))
                        else:
                            out.append((e, True, b, True))
        return out

    def module_view(dir_rel: str) -> None:
        """The module's dependencies: its own POM's, then its parents'. A dependency with no scope takes the
        managed scope, and one with no exclusions of its own the managed exclusions (Maven's rule). Management
        also reaches transitive dependencies, so what it excludes or takes off the classpath is global."""
        pom = poms[dir_rel]
        props: dict[str, str] = {}
        for d in reversed(chains[dir_rel]):
            props.update(pom_props[d])
        parent_group = ""
        for parent in _children(pom, "parent"):
            parent_group = _child_text(parent, "groupId") or ""
        group = group_ids[dir_rel] or ""
        props.update({"project.groupId": group, "pom.groupId": group, "groupId": group,
                      "project.parent.groupId": parent_group, "project.artifactId": artifact_ids[dir_rel] or "",
                      "pom.artifactId": artifact_ids[dir_rel] or "", "artifactId": artifact_ids[dir_rel] or ""})
        entries = managed_entries(dir_rel, props)
        resolved = [(e, u, o, bom, (_subst(e.group, props), _subst(e.artifact, props), _subst(e.typ or "jar", props),
                                    _subst(e.classifier, props))) for e, u, o, bom in entries]
        literal: list[tuple] = []                       # fully literal entries: all kept
        wildcard: dict[str, list[tuple]] = {}           # per POM, the ones with no group or no artifact
        for e, _u, owner, _bom, parts in resolved:      # management reaches transitive dependencies too
            scope = _subst(e.scope, props).strip() if e.scope else ""
            found_here = []
            if scope not in ("", "compile", "runtime"):
                found_here.append((None if "${" in parts[0] else parts[0], None if "${" in parts[1] else parts[1], e.line))
            found_here.extend((g, a, line) for g, a, _c, line in e.excl)
            for g, a, line in found_here:
                if g is None or a is None:
                    wildcard.setdefault(owner, []).append((g, a, line))
                elif (g, a) not in [(x[0], x[1]) for x in literal]:
                    literal.append((g, a, line))
        for entries_here in wildcard.values():          # one per POM and (group, artifact): unrelated partial ones stay apart
            kept: list[tuple] = []
            for g, a, line in entries_here:
                if (g, a) not in [(x[0], x[1]) for x in kept]:
                    kept.append((g, a, line))
            literal.extend(kept)
        for g, a, line in literal:
            global_ex[dir_rel].append(Exclusion(g, a, False, line))
        for d in chains[dir_rel]:
            for info in pom_infos[d]:
                typ, cls = _subst(info.typ or "jar", props), _subst(info.classifier, props)
                parts = (_subst(info.ga[0], props), _subst(info.ga[1], props), typ, cls)
                matches = []
                for e, e_unc, owner, bom, mine in resolved:
                    if any("${" not in x and "${" not in y and x != y for x, y in zip(parts, mine)):
                        continue
                    matches.append((e, e_unc or any("${" in x or "${" in y for x, y in zip(parts, mine)), owner, bom))
                excl = list(info.excl)
                scope_unc = False
                if matches:
                    first = matches[0]
                    if first[3]:
                        group_m = [m for m in matches if m[3]]
                    else:
                        group_m = [m for m in matches if m[2] == first[2] and not m[3]]
                    differs = len(group_m) > 1 and len({(m[0].scope, m[0].typ, tuple(x[:2] for x in m[0].excl))
                                                        for m in group_m}) > 1
                    shaky = first[1] or differs or (first[3] and len(group_m) > 1)
                    if not excl:
                        merged: list = []
                        for m in group_m:
                            for g, a, c, line in m[0].excl:
                                if (g, a) not in [(x[0], x[1]) for x in merged]:
                                    merged.append((g, a, bool(c) and not (shaky or m[1]), line))
                        excl = merged
                    if info.scope is None:
                        scopes = [((_subst(m[0].scope, props).strip() or "compile") if m[0].scope else "compile")
                                  for m in group_m]
                        if len(set(scopes)) > 1:
                            scope_unc = any(sc not in ("compile", "runtime") for sc in scopes)
                        else:
                            ms = scopes[0]
                            if "${" in ms or ms not in ("compile", "runtime", "test"):
                                scope_unc = True
                            elif ms == "test":
                                if shaky:
                                    scope_unc = True
                                else:
                                    continue                # managed as test: the dependency is not on the classpath
                sure = (info.scope in (None, "compile", "runtime") and info.typ in ("", "jar")
                        and info.classifier not in ("tests", "test", "test-jar") and not info.profile and not scope_unc)
                entry = (info.ga[0], info.ga[1], info.version)
                (own if d == dir_rel else inherited)[dir_rel].append(entry) if sure else uncertain[dir_rel].append(entry)
                declare(dir_rel, f"{info.ga[0]}:{info.ga[1]}", excl, not sure)
                if info.optional and info.ga not in optional[dir_rel]:
                    optional[dir_rel].append(info.ga)

    for dir_rel in poms:
        module_view(dir_rel)

    def deliver(target: str, c: gradle.Claim, bucket: str, bases: list[str], decl: str) -> None:
        unc = bucket == "uncertain"
        eff = list(c.excl) + list(c.shared or [])
        if c.kind == "gexcl":
            g, a, line = c.gexcl
            global_ex[target].append(Exclusion(g, a, not unc, line))
            return
        if c.kind == "eexcl":       # an exclusion on a dependency we know only by its key (`x:y`)
            declare(target, c.text, [(c.gexcl[0], c.gexcl[1], False, c.gexcl[2])], True)
            return
        lost: list = []         # exclusions of an edge that has no key: they stay, uncertain, module-wide
        if c.kind == "dep":
            {"own": own, "inherited": inherited, "uncertain": uncertain}[bucket][target].append(c.dep)
            declare(target, f"{c.dep[0]}:{c.dep[1]}", eff, unc)
        elif c.kind == "alias":     # counts exactly as the coordinates it names would, in the same place
            deps = catalog_deps(decl, c.text)
            if deps is None:
                uncertain[target].append(("", c.text, None))
                unresolved_aliases[target].append(c.text)
                lost = eff      # no coordinates to key its exclusions by: uncertain, module-wide
            for dep in deps or ():
                {"own": own, "inherited": inherited, "uncertain": uncertain}[bucket][target].append(dep)
                declare(target, f"{dep[0]}:{dep[1]}", eff, unc)
        elif c.kind == "unres":
            unresolved[target].append(c.text)
            lost = eff
        else:
            kind, value = c.ref
            # a relative path may be read from the declaring project or from the one it is delivered to
            ctxs = [decl] if decl == target else [decl, target]
            found: list[list[str]] = []
            vague = False
            for b in bases:
                got: list[str] = []
                if kind == "path":
                    for cd in ctxs:
                        d, uncertain_path = resolve_in(b, cd, value)
                        vague = vague or uncertain_path
                        if d is not None and d not in got:
                            got.append(d)
                else:
                    d = resolve_project(b, kind, value)
                    got = [d] if d is not None else []
                vague = vague or len(got) > 1
                found.append(got)
            dirs = sorted({d for got in found for d in got if d != target})
            if not any(found):
                unresolved[target].append(value if kind == "path" else f"projects.{value}")
                lost = eff
            else:
                every = {d for got in found for d in got}
                sure = all(len(got) == 1 for got in found) and len(every) == 1 and not vague and not unc
                (pdeps if sure else pdeps_unc)[target].extend(dirs)
                for d in dirs:
                    declare(target, d, eff, not sure)
        for g, a, _c, line in lost:
            global_ex[target].append(Exclusion(g, a, False, line))

    def below(decl: str) -> list[tuple[str, str]]:
        return [(m, r) for m in sorted(mod_dirs) if (r := relation(decl, m))]

    def place(dir_rel: str, outer: tuple[str, ...], rel: str) -> list[tuple[str, str]]:
        kind, arg = gradle.classify_heads(outer)
        if kind == "own":
            return [(dir_rel, "own")]
        if kind in ("allprojects", "subprojects"):
            out = [(dir_rel, "own")] if kind == "allprojects" else []
            return out + [(t, "inherited" if r == "certain" else "uncertain")
                          for t, r in below(dir_rel)]
        if kind == "project":
            target, vague = resolve_in(build_root_of(dir_rel), dir_rel, arg)
            if target is not None:
                return [(target, "uncertain" if vague else "own")]
            note(f"{rel}: project('{arg}') block matches no module; "
                 "dependencies treated as uncertain")
        return [(dir_rel, "uncertain")] + [(t, "uncertain") for t, _ in below(dir_rel)]

    # a settings file that cannot be trusted makes every module of its build unknown
    for dir_rel in sorted(mod_dirs):
        sd = build_root_of(dir_rel)
        if sd in settings_bad and sd in settings_files:
            mark_unreadable([dir_rel], settings_bad[sd])

    def with_below(dir_rel: str) -> list[str]:
        return [dir_rel] + [m for m, _ in below(dir_rel)]

    def catalogs_for(dir_rel: str) -> tuple[str, ...]:
        return ("libs", *catalogs_of.get(build_root_of(dir_rel), []))

    catalog_cache: dict[str, tuple | None] = {}

    def catalog(base: str, name: str) -> tuple | None:
        """(libraries, bundles) of the version catalog `name` of the build at `base`, or None."""
        declared = catalog_files_of.get(base, {})
        if "*" in declared:
            return None
        written = declared.get(name, "gradle/libs.versions.toml" if name == "libs" else None)
        path = _rel_join(base, written) if written is not None else None
        if path is None or path not in all_files:
            return None
        if path not in catalog_cache:
            catalog_cache[path] = _read_catalog(_read_build_file(root / path))
        return catalog_cache[path]

    def catalog_deps(dir_rel: str, text: str) -> list | None:
        """The coordinates a `libs.x.y` or `libs.bundles.x` accessor names, or None when that cannot be told."""
        name, _, rest = text.partition(".")
        if not re.fullmatch(r"[\w.\-]+", text) or not rest:
            return None
        found = catalog(build_root_of(dir_rel), name)
        if found is None:
            return None
        libs, bundles = found
        segs = re.split(r"[-_.]", rest)
        while True:
            if segs[0] == "bundles":
                members = bundles.get(".".join(segs[1:]))
                if members is not None:
                    return [libs[m] for m in members] if all(m in libs for m in members) else None
            elif ".".join(segs) in libs:
                return [libs[".".join(segs)]]
            if len(segs) < 2 or segs[-1] not in ("get", "asProvider"):
                return None
            segs = segs[:-1]

    def catalog_note(dir_rel: str, rel: str, scan: gradle.BuildScan) -> str | None:
        texts = [*scan.aliases, *(c.text for c in scan.claims if c.kind == "alias")]
        lost = [t for t in dict.fromkeys(texts) if catalog_deps(dir_rel, t) is None]
        return f"{rel}: version-catalog dependencies not resolved ({', '.join(lost)})" if lost else None

    def safe_scan(rel: str, raw: str, catalogs: tuple[str, ...], kts: bool):
        """The scan of one build file, or the note saying why it could not be scanned."""
        try:
            extra = {"names": build_names} if build_names != gradle.BuildNames() else {}
            return gradle.scan_build(raw, kts, catalogs, **extra)
        except Exception as exc:        # a scanner bug must not take the whole project model down
            return f"{rel}: could not be scanned ({type(exc).__name__}); its dependencies are unknown"

    build_names = gradle.BuildNames()      # packaging tasks and helpers any script declares: each one may use them
    for rel in sorted(all_files):
        if rel.endswith((".gradle", ".gradle.kts")):
            raw = _read_build_file(root / rel)
            if raw is None:
                continue
            try:
                build_names.merge(gradle.build_names(raw, rel.endswith(".kts")))
            except Exception as exc:        # the same file is reported when it is scanned
                note(f"{rel}: names could not be read ({type(exc).__name__})")

    build_files: dict[str, str] = {}
    gradle_scans: dict[str, tuple] = {}
    for dir_rel in sorted(mod_dirs):
        prefix = f"{dir_rel}/" if dir_rel else ""
        cands = (custom_build[dir_rel],) if dir_rel in custom_build else _GRADLE_BUILD_NAMES
        if dir_rel in custom_build and prefix + custom_build[dir_rel] not in all_files:
            text = (f"{prefix}{custom_build[dir_rel]}: build file named by settings "
                    "not found; dependencies unknown")
            notes.append(text)
            mark_unreadable(with_below(dir_rel), text)
        for cand in cands:
            if prefix + cand not in all_files:
                continue
            build_files[dir_rel] = prefix + cand
            raw = _read_build_file(root / (prefix + cand))
            if raw is None:
                text = f"{prefix + cand}: build file could not be read; dependencies unknown"
                notes.append(text)
                mark_unreadable(with_below(dir_rel), text)
                break
            scan = safe_scan(prefix + cand, raw, catalogs_for(dir_rel), cand.endswith(".kts"))
            if isinstance(scan, str):
                notes.append(scan)
                mark_unreadable(with_below(dir_rel), scan)
                break
            if lost := catalog_note(dir_rel, prefix + cand, scan):
                notes.append(lost)
            gradle_scans[dir_rel] = (prefix + cand, scan)
            break

    # -- in-repo convention plugins: precompiled script plugins of buildSrc and included builds are applied scripts;
    # binary plugins cannot be read, so a module applying one is unreadable. External plugins are not modelled.
    conv_roots: list[str] = []
    for rel in all_files:
        m = re.match(r"^((?:.*/)?buildSrc/)", rel)
        if m and m.group(1) not in conv_roots:
            conv_roots.append(m.group(1))
    for sdir in sorted(included_of):
        for inc in included_of[sdir]:
            if inc and inc + "/" not in conv_roots:
                conv_roots.append(inc + "/")
    conv_scripts: dict[str, str] = {}      # plugin id -> script path
    unread_stems: set[str] = set()         # precompiled scripts past the read limit (by file name)
    conv_capped: list[bool] = []
    wild_roots: list[str] = []             # plugin builds (buildSrc, included) with an id that is not a literal
    ids_roots: set[str] = set()            # plugin builds with at least one readable (literal) id
    plugin_class_roots: set[str] = set()   # plugin builds with a class that is a Gradle Plugin (not of Settings or Gradle)
    class_reads: list[str] = []
    binary_ids: set[str] = set()
    binary_classes: set[str] = set()
    for rel in sorted(all_files):
        for croot in conv_roots:
            if not rel.startswith(croot + "src/main/"):
                continue
            sub = rel[len(croot):]
            script = re.match(r"^src/main/(?:groovy|kotlin)/(.+?)\.gradle(?:\.kts)?$", sub)
            if script and len(conv_scripts) >= _MAX_SCRIPT_READS:
                unread_stems.add(posixpath.basename(script.group(1)))
                if not conv_capped:
                    conv_capped.append(True)
                    note(f"more than {_MAX_SCRIPT_READS} precompiled convention scripts: the limit was reached and the "
                         "rest are not read; a module applying one is unreadable")
            elif script:
                text = _read_build_file(root / rel) or ""
                pkg = re.search(r"^\s*package\s+([\w.]+)", text, re.M)
                stem = posixpath.basename(script.group(1))
                conv_scripts.setdefault(f"{pkg.group(1)}.{stem}" if pkg else stem, rel)
            props = re.match(r"^src/main/resources/META-INF/gradle-plugins/(.+)\.properties$", sub)
            if props:
                binary_ids.add(props.group(1))
                ids_roots.add(croot)
            cls = re.match(r"^src/main/(?:java|groovy|kotlin)/(?:.+/)?([^/]+)\.(?:java|groovy|kt)$", sub)
            if cls:
                binary_classes.add(cls.group(1))
                if len(class_reads) < _MAX_SCRIPT_READS:
                    class_reads.append(rel)
                    src = _read_build_file(root / rel) or ""
                    if _PLUGIN_TYPE.search(src):
                        plugin_class_roots.add(croot)
    for croot in conv_roots:
        for bname in _GRADLE_BUILD_NAMES:
            if croot + bname in all_files:
                text = _read_build_file(root / (croot + bname)) or ""
                lits, wild = gradle.gradle_plugin_ids(text, bname.endswith(".kts"))
                binary_ids.update(lits)
                if lits:
                    ids_roots.add(croot)
                if wild:
                    wild_roots.append(croot)
    for croot in sorted(plugin_class_roots - ids_roots):    # a Plugin class and no id anywhere: an id we cannot read
        if croot not in wild_roots:
            wild_roots.append(croot)
    # the builds that can use a plugin build with a non-literal id: the one that owns buildSrc, the ones that include it
    wild_builds: set[str] = set()
    for croot in wild_roots:
        if croot.endswith("buildSrc/"):
            wild_builds.add(build_root_of(croot[:-len("buildSrc/")].rstrip("/")))
        for sdir, incs in included_of.items():
            if croot[:-1] in incs:
                wild_builds.add(sdir)
    has_conventions = bool(conv_scripts or binary_ids or binary_classes or wild_roots or unread_stems)
    toml_cache: dict[str, dict[str, str]] = {}

    def catalog_plugins(dir_rel: str) -> dict[str, str]:
        """`[plugins]` of gradle/libs.versions.toml of the module's build: normalised alias -> plugin id."""
        base = build_root_of(dir_rel)
        path = f"{base}/gradle/libs.versions.toml" if base else "gradle/libs.versions.toml"
        if path in toml_cache:
            return toml_cache[path]
        out: dict[str, str] = {}
        toml_cache[path] = out
        raw = _read_build_file(root / path) if path in all_files else None
        if raw is not None:
            try:
                table = tomllib.loads(raw).get("plugins", {})
            except Exception:
                table = {}
            for key, val in table.items():
                pid = val.get("id") if isinstance(val, dict) else (val.split(":")[0] if isinstance(val, str) else None)
                if isinstance(pid, str):
                    out[re.sub(r"[-_.]", ".", key)] = pid
        return out

    unread_plugins: dict[str, list[str]] = {}    # module dir -> labels
    nonlit: dict[str, list[str]] = {}
    war_cert: set[str] = set()
    war_unc: set[str] = set()
    walked: set[tuple] = set()          # (script, applying module, owning heads): each is walked once
    script_scans: dict[tuple, object] = {}
    script_reads: dict[str, int] = {}   # files read per build (settings dir)

    def read_script(target_rel: str, run_dir: str):
        """The scan of an applied script (cached per script and catalogs), a (reason,) tuple when it cannot be
        read or too many scripts were read in this build, or the note text when it cannot be scanned."""
        catalogs = catalogs_for(run_dir)
        key = (target_rel, catalogs)
        if key in script_scans:
            return script_scans[key]
        build = build_root_of(run_dir)
        if script_reads.get(build, 0) >= _MAX_SCRIPT_READS:
            return (f"more than {_MAX_SCRIPT_READS} scripts read in this build",)
        script_reads[build] = script_reads.get(build, 0) + 1
        raw = _read_build_file(root / target_rel)
        got = ("could not be read",) if raw is None else safe_scan(target_rel, raw, catalogs, target_rel.endswith(".kts"))
        script_scans[key] = got
        return got

    def project_dirs(base_dir: str, path_text: str, differs: bool) -> list[str]:
        """Modules the project path `path_text`, written in the build file of `base_dir`, may name. Where the
        project it is relative to may differ (a block, an applied script), the modules below count too."""
        base = build_root_of(base_dir)
        ctxs = [base_dir] + ([m for m, _ in below(base_dir)] if differs and not path_text.startswith(":") else [])
        got: list[str] = []
        for cd in ctxs:
            d, _ = resolve_in(base, cd, path_text)
            if d is not None and d not in got:
                got.append(d)
        return got

    def project_dir(base_dir: str, path_text: str) -> str | None:
        got = project_dirs(base_dir, path_text, False)
        return got[0] if got else None

    def handle_scan(dir_rel: str, rel: str, scan: gradle.BuildScan, extra_outer: tuple[str, ...],
                    forced: bool, visited: set[str], top: bool = True) -> None:
        for msg in scan.issues:
            note(f"{rel}: {msg}")
        for name, line in scan.unread_tasks:
            note(f"packaging task {name} configured in a form the scanner does not read ({rel}:{line})")
        if not scan.balanced:
            text = f"{rel}: build file braces are unbalanced; dependencies treated as uncertain"
            note(text)
            if top:     # an applied script marks the modules it applies to where it is applied
                mark_unreadable(with_below(dir_rel), text)
        if scan.nonlit:
            nonlit.setdefault(rel, []).extend(scan.nonlit)
        bases = bases_of(dir_rel)
        placements: dict[tuple, list] = {}
        for c in scan.claims + scan.excls:
            if c.placed:
                outer = extra_outer + c.heads
            else:
                outer = extra_outer + ("?",)
            targets = placements.get(outer)
            if targets is None:
                targets = placements[outer] = place(dir_rel, outer, rel)
            if not c.placed and c.receiver is not None:
                owners = project_dirs(dir_rel, c.receiver, bool(c.heads) or forced)
                if owners:
                    targets = [(o, "uncertain") for o in owners]
            for target, bucket in targets:
                deliver(target, c, bucket if c.certain and not forced else "uncertain", bases, dir_rel)
        for w in scan.wars:
            outer = extra_outer + w.heads
            if w.receiver == "?":
                targets = [(t, "uncertain") for t in with_below(dir_rel)]
            elif w.receiver is not None:
                # a receiver is certain only directly at the top of a script or in an allprojects, subprojects
                # or project(...) block, and only when the path names one module
                owners = project_dirs(dir_rel, w.receiver, bool(outer) or forced)
                direct = gradle.classify_heads(outer)[0] != "other"
                if len(owners) == 1 and direct:
                    targets = [(owners[0], "own")]
                elif owners:
                    targets = [(o, "uncertain") for o in owners]
                else:
                    targets = [(t, "uncertain") for t in with_below(dir_rel)]
            else:
                targets = place(dir_rel, outer, rel)
            for target, bucket in targets:
                if w.certain and bucket in ("own", "inherited") and not forced and scan.balanced:
                    war_cert.add(target)
                else:
                    war_unc.add(target)
        pending = list(scan.applies)
        for pu in scan.plugins:
            outer_p = extra_outer + pu.heads
            run_p = dir_rel
            if pu.receiver == "?":
                outer_p += ("?receiver",)
            elif pu.receiver is not None:
                owner_p = project_dir(dir_rel, pu.receiver)
                if owner_p is None:
                    outer_p += ("?receiver",)
                else:
                    run_p = owner_p
            pid = pu.value if pu.kind == "id" else None
            label = pu.value or "(not literal)"
            if pu.kind == "alias":
                pid = catalog_plugins(dir_rel).get(re.sub(r"[-_.]", ".", pu.value.split(".", 2)[2])) \
                    if pu.value and pu.value.count(".") >= 2 else None
                label = pu.value or label
            if pid is not None and pid in conv_scripts:
                pending.append(gradle.ApplyFrom(pu.heads, f"plugin {pid}", conv_scripts[pid], pu.receiver, "scan"))
                continue
            if not _public_plugin(pu.kind, pu.value if pu.kind == "class" else pid):
                for target, _ in place(run_p, outer_p, rel):
                    unread_plugins.setdefault(target, []).append(label)
            if not has_conventions:
                continue
            if pu.kind == "class":
                # an in-repo class (by its simple name, whatever the package) or a variable; other classes are external
                unknown = pu.value is None or pu.value.split(".")[-1] in binary_classes \
                    or ("." not in pu.value and pu.value[:1].islower())
            else:
                unknown = (pid is None or pid in binary_ids or pid.split(".")[-1] in unread_stems
                           or (build_root_of(dir_rel) in wild_builds and pid not in _CORE_PLUGIN_IDS
                               and not pid.startswith("org.gradle.") and pid not in _KNOWN_PLUGIN_IDS))
            if unknown:
                text = (f"{rel}: in-repo plugin {label} is not modelled; the dependencies and exclusions it adds "
                        "are unknown")
                note(text)
                mark_unreadable([t for t, _ in place(run_p, outer_p, rel)], text)
        for ap in pending:
            outer = extra_outer + ap.heads
            run_dir = dir_rel
            if ap.receiver == "?":
                outer = outer + ("?receiver",)
            elif ap.receiver is not None:
                owner = project_dir(dir_rel, ap.receiver)
                if owner is None:
                    outer = outer + ("?receiver",)
                else:
                    run_dir = owner

            def failed(text: str, mods: list[str] | None = None) -> None:
                note(text)
                mark_unreadable(mods if mods is not None else [t for t, _ in place(run_dir, outer, rel)], text)

            if ap.literal is None:
                failed(f"{rel}: apply from with a non-literal target not followed ({ap.written})")
                continue
            target = ap.literal
            if re.match(r"^[A-Za-z][A-Za-z0-9+.\-]*://", target):
                failed(f"{rel}: apply from '{target}' not followed (remote script)")
                continue
            # where the script runs: (module, script path or None, heads it is applied under). A path relative to
            # rootDir is the same for everyone (one candidate per settings root); one relative to projectDir is
            # resolved separately for each module an allprojects, subprojects or project block applies it to.
            if ap.base == "scan":
                runs = [(run_dir, ap.literal, outer)]
            elif ap.base == "root":
                roots: list[str] = []
                for b in bases_of(run_dir):
                    if b not in roots:
                        roots.append(b)
                runs = [(run_dir, _rel_join(b, target), outer) for b in roots]
            elif ap.base == "project" and gradle.classify_heads(outer)[0] != "own":
                runs = [(t, _rel_join(t, target), ()) for t, _ in place(run_dir, outer, rel)]
            elif ap.base is None and gradle.classify_heads(outer)[0] != "own":
                # a plain relative path in an allprojects, subprojects or project block: Gradle may read it from
                # each target project, or from the declaring script's directory. Both are read when both exist.
                runs = []
                decl_path = _rel_join(run_dir, target)
                for t, _ in place(run_dir, outer, rel):
                    own_path = _rel_join(t, target)
                    found = [x for x in dict.fromkeys((own_path, decl_path)) if x is not None and x in all_files]
                    runs.extend((t, x, ()) for x in found) if found else runs.append((t, own_path or decl_path, ()))
            else:
                runs = [(run_dir, _rel_join(run_dir, target), outer)]
            for rd, target_rel, o in runs:
                mods = [t for t, _ in place(rd, o, rel)]
                if target_rel is None:
                    failed(f"{rel}: apply from '{target}' not followed (outside the scan root)", mods)
                    continue
                shown = target if ap.base is None else target_rel
                if target_rel not in all_files:
                    failed(f"{rel}: apply from '{shown}' not followed (file not found)", mods)
                    continue
                if target_rel in visited or (target_rel, rd, o) in walked:
                    continue
                walked.add((target_rel, rd, o))
                if len(visited) > _MAX_APPLY_DEPTH:
                    failed(f"{rel}: apply from '{shown}' not followed (scripts nested deeper than "
                           f"{_MAX_APPLY_DEPTH})", mods)
                    continue
                sub = read_script(target_rel, rd)
                if isinstance(sub, tuple):
                    failed(f"{rel}: apply from '{shown}' not followed ({sub[0]})", mods)
                    continue
                if isinstance(sub, str):
                    failed(sub, mods)
                    continue
                if lost := catalog_note(rd, target_rel, sub):
                    note(lost)
                if not sub.balanced:
                    mark_unreadable(mods, f"{target_rel}: build file braces are unbalanced; "
                                          "dependencies treated as uncertain")
                handle_scan(rd, target_rel, sub, o, True, visited | {target_rel}, False)

    for dir_rel, (rel, scan) in gradle_scans.items():
        handle_scan(dir_rel, rel, scan, (), False, {rel})

    for dir_rel in sorted(mod_dirs):
        if dir_rel in war_cert:
            packaging[dir_rel] = "war"
        elif dir_rel in war_unc:
            packaging_unc[dir_rel] = True
            if packaging[dir_rel] != "war":
                packaging[dir_rel] = None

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

    def merge(lists: list[list[Exclusion]]) -> list[Exclusion]:
        """One entry per (group, artifact); certain only when every declaration of the edge has it, certain."""
        order: list[tuple] = []
        for lst in lists:
            for e in lst:
                if (e.group, e.artifact) not in order:
                    order.append((e.group, e.artifact))
        out = []
        for key in order:
            first = next(e for lst in lists for e in lst if (e.group, e.artifact) == key)
            every = all(any((e.group, e.artifact) == key and e.certain for e in lst) for lst in lists)
            out.append(Exclusion(key[0], key[1], every, first.line))
        return out

    modules: list[Module] = []
    for dir_rel in sorted(mod_dirs):
        edge_ex = {k: merged for k, v in decls[dir_rel].items() if (merged := merge(v))}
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
            unresolved_aliases=list(dict.fromkeys(unresolved_aliases[dir_rel])),
            unresolved_project_deps=sorted(set(unresolved[dir_rel])),
            uncertain_project_deps=sorted(set(pdeps_unc[dir_rel])),
            group_id=group_ids[dir_rel], packaging=packaging[dir_rel],
            external_parent=external[dir_rel],
            packaging_uncertain=packaging_unc[dir_rel] or (dir_rel in unreadable and packaging[dir_rel] is None),
            build_unreadable=unreadable.get(dir_rel), edge_exclusions=edge_ex,
            unread_plugins=list(dict.fromkeys(unread_plugins.get(dir_rel, [])
                                              + settings_plugins.get(build_root_of(dir_rel), []))),
            global_exclusions=global_ex[dir_rel], optional_dependencies=optional[dir_rel]))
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
                        counts=counts, unavailable=unavailable, all_files=all_files)
