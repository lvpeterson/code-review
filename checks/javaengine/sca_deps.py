"""Dependencies with their versions and where they are written, for the SCA rules.

Which dependencies a module has comes from ``project.py``; this adds what that model does not keep: the resolved
version and the line. Maven POMs are read again with the helpers of ``project.py`` (the same XML, parsed the same
way). Test-scope dependencies are left out, as in the model. Nothing is run."""
from __future__ import annotations

import posixpath
import re
import tomllib
from dataclasses import dataclass, field

from core.fsutil import read_text_safe

from checks.javaengine import maven_version
from checks.javaengine.project import (_child_text, _children, _parse_pom, _pom_parent_dir, _pom_parent_target,
                                       _pom_properties, _subst)

TEST_DIRS = frozenset({"test", "tests", "testdata", "test-data", "fixtures", "testfixtures", "integrationtest"})
_BOOT = "org.springframework.boot"
_SHAPE = re.compile(r"[0-9\[\(+][^$\s]*|LATEST|RELEASE|latest\.[a-z]+")
_QUOTED = re.compile(r"""["']([^"'\n]{1,300})["']""")
_GRADLE_VAR = re.compile(r"^\$\{?(?:(?:rootProject|project)\.)?(?:ext\.|extra\.)?([A-Za-z_]\w*)\}?$")
_ASSIGN = re.compile(r"""^\s*(?:ext\.|def |val |var )?([A-Za-z_]\w*)\s*=\s*["']([^"'$]+)["']""")
_SET = re.compile(r"""(?:\bset\(\s*["'](\w+)["']\s*,|\bextra\[["'](\w+)["']\]\s*=|\bext\[["'](\w+)["']\]\s*=)"""
                  r"""\s*["']([^"'$]+)["']""")
_BOOT_VERSION = (
    re.compile(r"""\bid\s*(?:\(\s*)?["']org\.springframework\.boot["']\s*(?:\)\s*)?version\s*(?:\(\s*)?["']([^"']+)["']"""),
    re.compile(r"""spring-boot-gradle-plugin:([^"')\s]+)"""),
    re.compile(r"""spring-boot-dependencies:([^"')\s]+)"""))
_OVERRIDE = re.compile(r"""\[\s*["'][\w.\-]+\.version["']\s*\]\s*=""")
_PLATFORM = re.compile(r"""\b(?:enforcedPlatform|resolutionStrategy|constraints|mavenBom|dependencyManagement)\b"""
                       r"""|\bplatform(?:\s*[("']|\s+[A-Za-z_]\w*[.(:])""")
_FORCE = re.compile(r"""\b(?:forcedModules|eachDependency|useVersion|useTarget|substitute|strictly)\b"""
                    r"""|\bforce\b\s*(?:=\s*true|[(\["'])""")
_APPLY_FROM = re.compile(r"\bapply\s*\(?\s*from\b")
_BUILD_NAMES = ("build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts")
_NOTATIONS = ": dependency notations not resolved: "
CHANGED = "an applied script, a convention plugin or a force rule may change the version"
UNREAD = "some of the build's dependencies were not read, and they may change the version"
BROKEN = "the build could not be read fully"
PLUGIN = "a plugin that was not read may change the version"
_TEST_CONFIG = re.compile(r"(?:^|[{;])\s*(?:test|testFixtures|androidTest|integrationTest)"
                          r"(?:Implementation|Compile|CompileOnly|Runtime|RuntimeOnly|Api|AnnotationProcessor)\b")
_COORDINATE = re.compile(r"""["']([\w.\-]{1,100}:[\w.\-]{1,100})""")
_ONE_VERSION = re.compile(r"\[([^,\[\]()]+)\]")


def exact_version(text: str) -> str:
    """`[1.2]` (Maven) and `1.2!!` (Gradle "strictly") name one version; anything else is returned as it is."""
    if text.endswith("!!"):
        text = text[:-2]
    m = _ONE_VERSION.fullmatch(text)
    return m[1] if m and maven_version.parse(m[1]) else text


@dataclass
class Dep:
    group: str
    artifact: str
    version: str | None        # one concrete or dynamic version as written; None when it cannot be told
    file: str                  # where the dependency (or the version that manages it) is written
    line: int
    version_file: str          # where the version text is written (a property may be elsewhere)
    version_line: int
    module: str                # module dir
    why: str = ""              # empty: certain; else why the version is not proven

    @property
    def name(self) -> str:
        return f"{self.group}:{self.artifact}"


@dataclass
class ModuleDeps:
    """What could not be checked in one module."""
    module: str
    file: str
    line: int = 1
    outside: list = field(default_factory=list)       # names whose version comes from outside the repository
    unresolved: list = field(default_factory=list)    # names whose version text cannot be resolved
    boms: list = field(default_factory=list)          # "group:artifact:version" that supply versions
    unreadable: str | None = None
    notations: list = field(default_factory=list)     # dependency notations that were not resolved
    plugins: list = field(default_factory=list)       # applied plugins that were not read


@dataclass
class Inventory:
    deps: list = field(default_factory=list)
    modules: dict = field(default_factory=dict)       # module dir -> ModuleDeps
    boot: list = field(default_factory=list)          # (file, line, version, why)
    any_dependency: bool = False
    both: list = field(default_factory=list)          # dirs with a POM and a Gradle build: the POM is read
    test_deps: list = field(default_factory=list)     # test-scope dependencies: never compared
    parents: list = field(default_factory=list)       # parent POMs outside the repository (not Spring Boot's)
    unread: list = field(default_factory=list)        # sentences: other parts of the build that were not read


def in_tests(rel: str) -> bool:
    return any(p.lower() in TEST_DIRS for p in rel.split("/")[:-1])


class Texts:
    def __init__(self, root):
        self.root = root
        self.cache: dict = {}
        self.indexes: dict = {}

    def lines(self, rel: str) -> list[str]:
        got = self.cache.get(rel)
        if got is None:
            got = self.cache[rel] = read_text_safe(self.root / rel).split("\n")
        return got

    def find(self, rel: str, needle: str, after: int = 1) -> int:
        lines = self.lines(rel)
        for i in range(max(after - 1, 0), len(lines)):
            if needle in lines[i]:
                return i + 1
        return after

    def index(self, rel: str) -> tuple[dict, dict]:
        """({(group, artifact): line}, {(group, artifact) of map notation: line}) of the quoted strings."""
        got = self.indexes.get(rel)
        if got is None:
            colon: dict = {}
            mapped: dict = {}
            for i, line in enumerate(self.lines(rel), 1):
                if line.lstrip().startswith(("//", "#", "*", "/*")):
                    continue
                strings = _QUOTED.findall(line)
                for s in strings:
                    parts = s.split(":")
                    if len(parts) >= 2:
                        colon.setdefault((parts[0], parts[1]), i)
                if ("name" in line or "module" in line) and 2 <= len(strings) <= 8:
                    for g in strings:
                        for a in strings:
                            mapped.setdefault((g, a), i)
            got = self.indexes[rel] = (colon, mapped)
        return got


def _line(el) -> int:
    try:
        return int(el.get("_line", "1"))
    except ValueError:
        return 1


def _dependency_elements(pom, path: str):
    """(element, declared in a profile) of every <dependency> under `path` of the POM and its profiles."""
    owners = [(pom, False)]
    for profiles in _children(pom, "profiles"):
        owners += [(p, True) for p in _children(profiles, "profile")]
    for owner, profile in owners:
        blocks = [owner]
        if path == "managed":
            blocks = [m for o in blocks for m in _children(o, "dependencyManagement")]
        for block in blocks:
            for deps in _children(block, "dependencies"):
                for dep in _children(deps, "dependency"):
                    yield dep, profile


class _Maven:
    def __init__(self, model, texts: Texts, inv: Inventory, boot_table: dict):
        self.texts, self.inv, self.table = texts, inv, boot_table
        self.broken = {m.dir for m in model.modules if m.build_unreadable}
        present = set(model.all_files)
        self.beside = {m.dir for m in model.modules
                       if any(posixpath.join(m.dir, n) in present for n in _BUILD_NAMES[:2])}
        self.poms: dict = {}
        self.files: dict = {}
        for m in model.modules:
            if m.build_file and posixpath.basename(m.build_file) == "pom.xml":
                pom = _parse_pom(model.root / m.build_file)
                if pom is not None:
                    self.poms[m.dir], self.files[m.dir] = pom, m.build_file
        self.coords = {}
        for d, pom in self.poms.items():
            self.coords[_child_text(pom, "groupId") or self.parent_field(pom, "groupId"),
                        _child_text(pom, "artifactId") or ""] = d

    @staticmethod
    def parent_field(pom, name: str) -> str:
        for parent in _children(pom, "parent"):
            return _child_text(parent, name) or ""
        return ""

    def chain(self, d: str) -> list[str]:
        out = [d]
        while True:
            up = _pom_parent_dir(out[-1], self.poms[out[-1]], self.poms)
            if up is None or up in out:
                return out
            out.append(up)

    def module(self, d: str) -> None:
        chain = self.chain(d)
        pom = self.poms[d]
        props: dict = {}
        where: dict = {}                              # property -> (file, line)
        for c in reversed(chain):
            own = _pom_properties(self.poms[c])
            props.update(own)
            for name in own:
                where[name] = (self.files[c], self.texts.find(self.files[c], f"<{name}>"))
        version = _child_text(pom, "version") or self.parent_field(pom, "version")
        group = _child_text(pom, "groupId") or self.parent_field(pom, "groupId")
        for name in ("project.version", "pom.version", "version"):
            props[name] = version
        for name in ("project.groupId", "pom.groupId"):
            props[name] = group
        props["project.parent.version"] = self.parent_field(pom, "version")

        def resolve(text: str) -> str | None:
            got = _subst(text, props).strip()
            return got if got and "${" not in got else None

        other: dict = {}                              # property -> the values profiles give it
        for c in chain:
            for profiles in _children(self.poms[c], "profiles"):
                for p in _children(profiles, "profile"):
                    for name, value in _pom_properties(p).items():
                        other.setdefault(name, set()).add(value)

        def shaky(text: str) -> bool:
            """A profile gives a property of this version text another value (also through another property)."""
            todo, done = re.findall(r"\$\{([^{}$]*)\}", text or ""), set()
            while todo:
                name = todo.pop()
                if name in done:
                    continue
                done.add(name)
                if other.get(name, set()) - {props.get(name)}:
                    return True
                todo += re.findall(r"\$\{([^{}$]*)\}", props.get(name) or "")
            return False

        cause = (BROKEN if d in self.broken else
                 "a Gradle build beside the POM was not read and may use another version" if d in self.beside else "")

        boms: list = []                               # (name, version or None, file, line)
        top = chain[-1]
        for parent in _children(self.poms[top], "parent"):
            target = _pom_parent_target(top, self.poms[top])
            if target is None or target[0] not in self.poms or _pom_parent_dir(top, self.poms[top], self.poms) is None:
                file = self.files[top]
                start = self.texts.find(file, "<parent")
                boms.append((f"{_child_text(parent, 'groupId')}:{_child_text(parent, 'artifactId')}",
                             resolve(_child_text(parent, "version") or ""), file,
                             self.texts.find(file, "<version>", start)))
                if _child_text(parent, "groupId") != _BOOT:
                    self.inv.parents.append(f"{boms[-1][0]}:{boms[-1][1] or '?'}")
        managed: dict = {}                            # (g, a) -> (version text, scope, file, line, profile)
        imported_poms: list = []
        queue = [(c, False) for c in chain]
        seen = set(chain)
        while queue:
            c, from_bom = queue.pop(0)
            for el, profile in _dependency_elements(self.poms[c], "managed"):
                g = resolve(_child_text(el, "groupId") or "") or ""
                a = resolve(_child_text(el, "artifactId") or "") or ""
                if _child_text(el, "scope") == "import":
                    target = self.coords.get((g, a))
                    if target is None:
                        text = _child_text(el, "version") or ""
                        boms.append((f"{g}:{a}", resolve(text), self.files[c], _line(el)))
                    elif target not in seen:
                        seen.add(target)
                        imported_poms.append(target)
                        queue.append((target, True))
                    continue
                managed.setdefault((g, a), (_child_text(el, "version"), _child_text(el, "scope"), self.files[c],
                                            _line(el), profile or from_bom))

        boot = None                                   # (version, file, line)
        for name, got, file, line in boms:
            if name in (f"{_BOOT}:spring-boot-starter-parent", f"{_BOOT}:spring-boot-dependencies") and got:
                boot = boot or (got, file, line)
        if boot:
            self.inv.boot.append((boot[1], boot[2], boot[0], ""))
        for name, got, file, line in boms:            # the framework's own BOM names the framework version
            if name == "org.springframework:spring-framework-bom" and got:
                why = "" if len([b for b in boms if not b[0].startswith(_BOOT + ":")]) == 1 else \
                    "another parent or BOM may change it"
                self.inv.deps.append(Dep("org.springframework", "spring-framework-bom", got, file, line, file, line,
                                         d, why))
        used_props = set()
        declared: list = []                           # (element, profile, pom dir)
        for c in chain:
            declared += [(el, profile, c) for el, profile in _dependency_elements(self.poms[c], "direct")]
        for el, _p, _c in declared:
            for child in el:
                used_props.update(re.findall(r"\$\{([^{}$]*)\}", child.text or ""))
        for entry in managed.values():
            used_props.update(re.findall(r"\$\{([^{}$]*)\}", entry[0] or ""))
        overrides = any(n.endswith(".version") and n not in used_props and n not in ("java.version", "project.version")
                        for c in chain for n in _pom_properties(self.poms[c]))
        other_boms = any(not n.startswith(_BOOT + ":") for n, *_ in boms)

        got_module = ModuleDeps(d, self.files[d], boms[0][3] if boms and boms[0][2] == self.files[d] else 1,
                                boms=[f"{n}:{v or '?'}" for n, v, *_ in boms])
        got_module.unresolved += [n for n, got, *_ in boms
                                  if not got and n.startswith(_BOOT + ":spring-boot-")]
        names = set()
        for el, profile, c in declared:
            g = resolve(_child_text(el, "groupId") or "") or ""
            a = resolve(_child_text(el, "artifactId") or "")
            if not a or not g:
                self.inv.any_dependency = True
                got_module.unresolved.append(f"{_child_text(el, 'groupId')}:{_child_text(el, 'artifactId')}")
                continue
            self.inv.any_dependency = True
            names.add((g, a))
            entry = managed.get((g, a))
            scope = _child_text(el, "scope") or (entry[1] if entry else None)
            if scope == "test":
                self.inv.test_deps.append(f"{g}:{a}")
            if scope == "test":
                continue
            why = "it is declared in a profile that may not be active" if profile else ""
            if not why and scope and (resolve(scope) or "provided") in ("provided", "system"):
                why = f"its scope is {scope}: the version that runs comes from the server or from a file"
            text = _child_text(el, "version")
            file, line = self.files[c], _line(el)
            if not text and entry and entry[0]:
                text, file, line = entry[0], entry[2], entry[3]
                if entry[4] and not why:
                    why = "the version comes from a profile or an imported BOM"
            if not why and shaky(text):
                why = "a profile gives the version property another value"
            why = why or cause
            vfile, vline = file, line
            version = None
            if text:
                version = resolve(text)
                if version is None:
                    if c == d:
                        got_module.unresolved.append(f"{g}:{a}")
                else:
                    m = re.fullmatch(r"\$\{([^}]*)\}", text.strip())
                    if m and m[1] in where:
                        vfile, vline = where[m[1]]
                    version = exact_version(version)
                    if c == d and not maven_version.parse(version):
                        got_module.unresolved.append(f"{g}:{a}")     # a range or a moving version
            elif boot and g == _BOOT and a.startswith("spring-boot"):
                version, vfile, vline = boot[0], boot[1], boot[2]
            else:
                version = self.table.get(boot[0], {}).get(f"{g}:{a}") if boot else None
                if version:
                    vfile, vline = boot[1], boot[2]
                    if (overrides or other_boms) and why in ("", cause):
                        why = "the version is the one Spring Boot manages, and a property or another BOM may change it"
                elif c == d:
                    (got_module.outside if boms else got_module.unresolved).append(f"{g}:{a}")
            self.inv.deps.append(Dep(g, a, version, file, line, vfile, vline, d, why))
        for (g, a), (text, scope, file, line, _prof) in managed.items():
            if (g, a) in names or scope == "test" or file != self.files[d] or not text:
                continue
            version = resolve(text)
            if not version:
                got_module.unresolved.append(f"{g}:{a}")
            else:
                self.inv.any_dependency = True
                self.inv.deps.append(Dep(g, a, version, file, line, file, line, d,
                                         "it is only in dependencyManagement: it applies if something pulls it in"))
        if cause:                                     # the Boot version of this POM is no surer than the rest
            self.inv.boot[:] = [(f, n, v, w or cause) if f == self.files[d] else (f, n, v, w)
                                for f, n, v, w in self.inv.boot]
        if got_module.outside or got_module.unresolved:
            self.inv.modules[d] = got_module


class _Gradle:
    def __init__(self, model, texts: Texts, inv: Inventory, boot_table: dict):
        self.model, self.texts, self.inv, self.table = model, texts, inv, boot_table
        self.dirs = {m.dir: m for m in model.modules}
        self.present = set(model.all_files)
        self.props_cache: dict = {}
        self.catalog_cache: dict = {}
        self.notations: dict = {}                     # module dir -> notations the model did not resolve
        for note in model.notes:
            rel, sep, shown = note.partition(_NOTATIONS)
            if sep:
                self.notations.setdefault(model.module_of(rel).dir, []).append(f"{shown} (in {rel})")
        self._scripts_change = None

    def scripts_change(self) -> bool:
        """An applied script, an init script or the source of a convention plugin holds a rule that can change
        versions. Read once, for the whole project."""
        if self._scripts_change is None:
            self._scripts_change = any(
                pattern.search(line)
                for rel in self.model.all_files
                if not in_tests(rel) and posixpath.basename(rel) not in _BUILD_NAMES
                and (rel.endswith((".gradle", ".gradle.kts"))
                     or "/buildSrc/" in "/" + rel and rel.endswith((".kt", ".java", ".groovy")))
                for line in self.texts.lines(rel) if not line.lstrip().startswith(("//", "*", "/*"))
                for pattern in (_PLATFORM, _OVERRIDE, _FORCE))
        return self._scripts_change

    def ancestors(self, d: str) -> list[str]:
        out = [d]
        while d:
            d = posixpath.dirname(d)
            out.append(d)
        return out

    def files(self, d: str, names) -> list[str]:
        return [p for a in self.ancestors(d) for n in names
                if (p := posixpath.join(a, n) if a else n) in self.present]

    def props(self, d: str) -> dict:
        """name -> (value or None when two places disagree, file, line); the nearest directory wins."""
        got = self.props_cache.get(d)
        if got is not None:
            return got
        got = {}
        for a in reversed(self.ancestors(d)):
            here: dict = {}
            for base in ("gradle.properties", "build.gradle", "build.gradle.kts"):
                rel = posixpath.join(a, base) if a else base
                if rel not in self.present:
                    continue
                for i, line in enumerate(self.texts.lines(rel), 1):
                    pairs = []
                    if base == "gradle.properties":
                        key, sep, value = line.partition("=")
                        if sep and not key.lstrip().startswith("#"):
                            pairs.append((key.strip(), value.strip()))
                    else:
                        m = _ASSIGN.match(line)
                        if m:
                            pairs.append((m[1], m[2]))
                        pairs += [(x[1] or x[2] or x[3], x[4]) for x in _SET.finditer(line)]
                    for name, value in pairs:
                        if name in here and here[name][0] != value:
                            here[name] = (None, rel, i)
                        else:
                            here.setdefault(name, (value, rel, i))
            got.update(here)
        self.props_cache[d] = got
        return got

    def value(self, d: str, text: str) -> tuple | None:
        """(version, file or None, line) of a version text that may be a variable."""
        m = _GRADLE_VAR.match(text)
        if m:
            got = self.props(d).get(m[1])
            if got and got[0] and _SHAPE.fullmatch(got[0]):
                return got
            return None
        return (text, None, 0) if _SHAPE.fullmatch(text) else None

    def boot(self, d: str) -> tuple | None:
        for rel in self.files(d, ("build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts")):
            for i, line in enumerate(self.texts.lines(rel), 1):
                if line.lstrip().startswith(("//", "*", "/*")):
                    continue
                for pattern in _BOOT_VERSION:
                    m = pattern.search(line)
                    if m:
                        got = self.value(posixpath.dirname(rel), m[1])
                        if got and maven_version.parse(got[0]):
                            return got[0], got[1] or rel, got[2] or i
        uses = any("libs.plugins" in line for rel in self.files(d, ("build.gradle", "build.gradle.kts"))
                   for line in self.texts.lines(rel))
        return self.catalog_boot(d) if uses else None

    def catalog_boot(self, d: str) -> tuple | None:
        for rel in self.files(d, ("gradle/libs.versions.toml",)):
            if rel not in self.catalog_cache:
                self.catalog_cache[rel] = None
                try:
                    doc = tomllib.loads("\n".join(self.texts.lines(rel)).lstrip("\ufeff"))
                    for value in doc.get("plugins", {}).values():
                        version = None
                        if isinstance(value, str) and value.startswith(_BOOT + ":"):
                            version = value.split(":")[1]
                        elif isinstance(value, dict) and value.get("id") == _BOOT:
                            version = value.get("version")
                            if isinstance(version, dict):
                                version = doc.get("versions", {}).get(version.get("ref"))
                        if isinstance(version, str) and maven_version.parse(version):
                            self.catalog_cache[rel] = (version, rel, self.texts.find(rel, version))
                except Exception:      # not TOML, or not the shape of a catalog
                    pass
            if self.catalog_cache[rel]:
                return self.catalog_cache[rel]
        return None

    def locate(self, d: str, group: str, artifact: str) -> tuple[str, int]:
        candidates = self.files(d, ("build.gradle", "build.gradle.kts", "gradle/libs.versions.toml"))
        for kind in (0, 1):
            for rel in candidates:
                line = self.texts.index(rel)[kind].get((group, artifact))
                if line:
                    return rel, line
        return (self.dirs[d].build_file or (candidates[0] if candidates else d or ".")), 1

    def module(self, m) -> None:
        d = m.dir
        boot = self.boot(d)
        build = [line for rel in self.files(d, ("build.gradle", "build.gradle.kts")) for line in self.texts.lines(rel)]
        for name in ("build.gradle", "build.gradle.kts"):
            rel = posixpath.join(d, name) if d else name
            if rel not in self.present:
                continue
            for line in self.texts.lines(rel):
                if line.lstrip().startswith(("//", "*", "/*")):
                    continue
                found = _TEST_CONFIG.search(line[:2000])
                if found:
                    got = _COORDINATE.search(line[found.start():found.start() + 300])
                    self.inv.test_deps.append(got[1] if got else line.strip()[:60])
        overridden = any(_PLATFORM.search(x) or _OVERRIDE.search(x) for x in build)
        settings = [line for rel in self.files(d, _BUILD_NAMES[2:]) for line in self.texts.lines(rel)]
        notations = self.notations.get(d, [])
        if m.build_unreadable:
            cause = BROKEN
        elif notations or m.unresolved_aliases or m.unresolved_project_deps:
            cause = UNREAD
        elif (any(_FORCE.search(x) or _APPLY_FROM.search(x) and ".gradle" not in x for x in build + settings)
              or self.scripts_change()):
            cause = CHANGED
        elif m.unread_plugins:
            cause = PLUGIN
        else:
            cause = ""
        if boot:
            self.inv.boot.append((boot[1], boot[2], boot[0], cause))
        got_module = ModuleDeps(d, m.build_file or d or ".", boms=[f"{_BOOT}:spring-boot-dependencies:{boot[0]}"]
                                if boot else [])
        got_module.notations = list(notations)
        got_module.plugins = list(m.unread_plugins)
        got_module.unresolved += [f"project {x}" for x in m.unresolved_project_deps]
        live = [x for x in build if not x.lstrip().startswith(("//", "*", "/*"))]
        if not boot and any(p.search(x) for x in live for p in _BOOT_VERSION
                            ) or not boot and any("libs.plugins" in x and "boot" in x.lower() for x in live):
            got_module.unresolved.append(f"{_BOOT}:spring-boot (the plugin version)")
        first = len(self.inv.deps)
        rows = [(x, "") for x in m.effective_dependencies]
        rows += [(x, "it is declared where it may not apply") for x in m.uncertain_dependencies]
        for (group, artifact, text), why in rows:
            if not group:
                if artifact not in m.unresolved_aliases:
                    got_module.unresolved.append(f"?:{artifact}")
                continue
            self.inv.any_dependency = True
            file, line = self.locate(d, group, artifact)
            vfile, vline, version = file, line, None
            if text:
                got = self.value(d, text)
                if got is None:
                    got_module.unresolved.append(f"{group}:{artifact}")
                else:
                    version = exact_version(got[0])
                    if not maven_version.parse(version):
                        got_module.unresolved.append(f"{group}:{artifact}")
                    if got[1]:
                        vfile, vline = got[1], got[2]
                    if not why and overridden:
                        why = "a platform, constraint or resolution rule in the build may change the version"
            elif boot and group == _BOOT and artifact.startswith("spring-boot"):
                version, vfile, vline = boot[0], boot[1], boot[2]
            else:
                version = self.table.get(boot[0], {}).get(f"{group}:{artifact}") if boot else None
                if version:
                    vfile, vline = boot[1], boot[2]
                    why = why or "the version is the one Spring Boot manages, which Gradle may change"
                else:
                    got_module.outside.append(f"{group}:{artifact}")
            self.inv.deps.append(Dep(group, artifact, version, file, line, vfile, vline, d, why or cause))
        written: dict = {}
        for dep in self.inv.deps[first:]:
            written.setdefault(dep.name, set()).add(dep.version)
        for dep in self.inv.deps[first:]:
            if len(written[dep.name] - {None}) > 1:
                dep.why = dep.why or "it is declared with more than one version, and Gradle picks one"
        got_module.unresolved += m.unresolved_aliases
        said = got_module.notations or got_module.unresolved or got_module.plugins
        self.inv.any_dependency = self.inv.any_dependency or bool(said)
        if got_module.outside or said:
            self.inv.modules[d] = got_module


def inventory(model, texts: Texts, boot_table: dict) -> Inventory:
    inv = Inventory()
    maven = _Maven(model, texts, inv, boot_table)
    gradle = _Gradle(model, texts, inv, boot_table)
    skipped = []
    for m in model.modules:
        if m.build_file and in_tests(m.build_file):
            skipped.append(m.build_file)
            continue
        if m.dir in maven.poms:
            maven.module(m.dir)
            if any(posixpath.join(m.dir, n) in gradle.present for n in ("build.gradle", "build.gradle.kts")):
                inv.both.append(m.dir or ".")
        else:
            gradle.module(m)
        if m.build_unreadable:
            got = inv.modules.setdefault(m.dir, ModuleDeps(m.dir, m.build_file or m.dir or "."))
            got.unreadable = m.build_unreadable
            inv.any_dependency = True
    if skipped:
        more = f" and {len(skipped) - 8} more" if len(skipped) > 8 else ""
        inv.unread.append(f"Build files under test folders were not read: {', '.join(skipped[:8])}{more}.")
    inv.unread += [f"Not read: {n}." for n in model.notes
                   if "module '" in n and ("could not be resolved" in n or "directory not found" in n)]
    for _file, _line_no, version, _why in inv.boot:
        if not maven_version.parse(version):
            inv.unread.append(f"The Spring Boot version {version[:40]} is not one exact version.")
    if inv.both:
        inv.unread.append(f"A Gradle build beside a POM was not read for dependencies: {', '.join('the root folder' if x == '.' else x for x in inv.both[:8])}.")
    return inv
