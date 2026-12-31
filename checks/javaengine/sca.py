"""JAVA-SCA-001..006: known advisories, end of life, unresolvable and moving versions, unsafe downloads, loose jars.

The advisory table (``data/java_advisories.json``) and the Spring Boot managed versions
(``data/java_boot_versions.json``) are built by the scripts in ``tools/`` and never fetched at scan time. While there
is no advisory data, every project with dependencies gets one REVIEW finding saying nothing was checked."""
from __future__ import annotations

import json
import posixpath
import re
import zipfile
from bisect import bisect_left
from datetime import date
from pathlib import Path
from urllib.parse import urlsplit

from core.fsutil import _SKIP_DIRS, walk_files
from core.models import Finding

from checks.javaengine import gradle, maven_version, sca_deps
from checks.javaengine.findings import java_finding
from checks.javaengine.project import (_child_text, _children, _parse_pom, _pom_modules, _pom_parent_dir,
                                       _pom_properties, _pom_source_dir, _rel_join)
from checks.javaengine.sca_deps import in_tests

DATA = Path(__file__).parent / "data"
ADVISORY_PATH = DATA / "java_advisories.json"
BOOT_PATH = DATA / "java_boot_versions.json"
EOL_PATH = DATA / "java_eol.json"
NO_DATA = "no bundled advisory data: known advisories were not checked; run --sca"
MAX_DATA_BYTES = 16 * 1024 * 1024
MAX_JAR_BYTES = 100 * 1024 * 1024
MAX_ENTRY_BYTES = 64 * 1024
MAX_NAMES = 8
MAX_JAR_LIBRARIES = 1000
_VENDORED = frozenset({"vendor", "dist", "obj"})
_SEVERITY = {"critical": "high", "high": "high", "moderate": "medium", "low": "low", "unknown": "medium"}
_LETTERS = {"c": "critical", "h": "high", "m": "moderate", "l": "low", "u": "unknown"}
_RANK = {"low": 0, "medium": 1, "high": 2}
BUILD_OUTPUT = frozenset({"target", "build", "out", ".gradle", "bin", "node_modules"})
_WRAPPERS = ("gradle/wrapper/gradle-wrapper.jar", ".mvn/wrapper/maven-wrapper.jar")
_FRAMEWORK = frozenset(f"spring-{n}" for n in (
    "core", "context", "beans", "web", "webmvc", "webflux", "jdbc", "orm", "aop", "tx", "expression",
    "framework-bom"))
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
_MONTHS = ("January", "February", "March", "April", "May", "June", "July", "August", "September", "October",
           "November", "December")
_JAVA_LEVEL = re.compile(r"(?:1\.)?(\d{1,2})")
_GRADLE_JAVA = re.compile(
    r"(?:\b(?:sourceCompatibility|targetCompatibility)(?:\s*=\s*|\s+)(?:JavaVersion\.VERSION_)?[\"']?"
    r"|\bJavaLanguageVersion\.of\(\s*|\boptions\.release(?:\.set\(\s*|\s*=\s*))(1[._]\d{1,2}|\d{1,2})\b")
_DOCKER_JAVA = re.compile(
    r"^(?:[\w.\-]+/)*(?:openjdk|eclipse-temurin|amazoncorretto|ibm-semeru-runtimes|sapmachine|zulu-openjdk"
    r"|liberica-openjdk\w*|jdk|jre):(?:1\.)?(\d{1,2})(?![0-9])")


def _finding(rule: str, severity: str, title: str, text: str, file: str, line: int, review: str = "") -> Finding:
    if review:
        text += f" Review: {review}."
    return java_finding(rule, severity, title, text, file, line,
                        confidence="REVIEW" if review else None)


def _listed(names: list) -> str:
    names = list(dict.fromkeys(names))
    more = f" and {len(names) - MAX_NAMES} more" if len(names) > MAX_NAMES else ""
    return ", ".join(names[:MAX_NAMES]) + more


# -- data ------------------------------------------------------------------------------------------------------------
def _json(path):
    path = Path(path)
    if path.stat().st_size > MAX_DATA_BYTES:
        raise ValueError("file too large")
    return json.loads(path.read_text(encoding="utf-8-sig"))


def _row_ok(row) -> bool:
    if not isinstance(row, dict) or not all(isinstance(row.get(k), str) and row[k]
                                            for k in ("package", "ghsa", "url", "affected", "summary")):
        return False
    fixed = row.get("fixed")
    return (row["url"].startswith("https://") and row.get("severity") in tuple(_SEVERITY)
            and isinstance(fixed, list) and all(maven_version.parse(v) for v in fixed)
            and maven_version.parse_range(row["affected"]) is not None)


def _rows(data: dict) -> list:
    """The advisory rows as dictionaries. The bundled extract groups short rows by package:
    [GHSA id, CVE id, severity letter, affected, summary], the ids without their prefix."""
    rows = data["advisories"]
    if isinstance(rows, list):
        return rows
    if not isinstance(rows, dict):
        raise ValueError("not an advisory table")
    address = data.get("record_url")
    out: list = []
    for package, group in rows.items():
        for short in group if isinstance(group, list) else [None]:
            try:
                ident, cve, letter, affected, summary = short
                ident = f"GHSA-{ident}"
                # the versions a release fixes are the upper bounds that are left out of the range
                bounds = [v.text for clauses in maven_version.parse_range(affected) for op, v in clauses if op == "<"]
                out.append({"package": package, "ghsa": ident, "cve": f"CVE-{cve}" if cve else None,
                            "url": address.replace("<id>", ident.removeprefix("GHSA-")),
                            "affected": affected, "fixed": list(dict.fromkeys(bounds)),
                            "severity": _LETTERS[letter], "summary": summary})
            except (ValueError, TypeError, KeyError, AttributeError):
                out.append(None)                                   # counted as a row that could not be read
    return out


def load_advisories() -> tuple[dict, str, str | None, list]:
    """({"group:artifact": [rows]}, header text, why there is nothing to compare with, notes)."""
    try:
        data = _json(ADVISORY_PATH)
        rows = _rows(data)
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as ex:
        why = f"the bundled advisory data could not be read ({type(ex).__name__})"
        return {}, "", why, [f"{why}: known advisories were not checked; run --sca"]
    packages: dict = {}
    skipped = 0
    for row in rows:
        if _row_ok(row):
            packages.setdefault(row["package"], []).append(row)
        else:
            skipped += 1
    notes = [f"{skipped} Java advisory rows were skipped because they could not be read."] if skipped else []
    if not packages:
        return {}, "", "no advisory data is bundled", notes + [NO_DATA]
    selected = data.get("packages")
    for name in selected if isinstance(selected, list) else ():
        if isinstance(name, str):
            packages.setdefault(name, [])              # compared, and nothing is recorded against it
    try:
        as_of = date.fromisoformat(data.get("as_of")).isoformat()
    except (TypeError, ValueError):
        as_of = "an unknown date"
    head = (f"Java advisory data as of {as_of} ({data.get('source', 'source not named')}, "
            f"{data.get('license', 'licence not named')}) covers a curated set of packages only; run --sca for full "
            "coverage.")
    partly = data.get("partly_read")
    if isinstance(partly, list) and partly:
        head += f" Some records could not be read when it was built, for: {_listed([str(n) for n in partly])}."
    return packages, head, None, notes + [head]


def load_boot() -> tuple[dict, list]:
    """{Boot version: {"group:artifact": version}}."""
    try:
        data = _json(BOOT_PATH)
        columns = data.get("columns") or []
        out: dict = {}
        for version, row in data["boot"].items():
            if isinstance(row, str):               # the bundled extract: one value per column of packages
                values = row.split()
                if len(values) != len(columns):
                    continue
                row = {name: value for names, value in zip(columns, values) for name in names}
            out[str(version)] = {n: v for n, v in row.items() if maven_version.parse(v)}
        return out, []
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as ex:
        return {}, [f"The Spring Boot managed-version table could not be read ({type(ex).__name__}); versions that "
                    "Spring Boot manages were not checked."]


# -- 001 and 003 ---------------------------------------------------------------------------------------------------
def _advisory(name: str, version: str, hits: list, file: str, line: int, why: str) -> Finding:
    hits = sorted(hits, key=lambda r: (-_RANK[_SEVERITY[r["severity"]]], r["ghsa"]))
    listed = []
    for row in hits:
        ids = f"{row['cve']} ({row['ghsa']})" if row.get("cve") else row["ghsa"]
        fixed = f"fixed in {', '.join(row['fixed'])}" if row["fixed"] else "no fixed release"
        if row["severity"] == "unknown":
            fixed += "; severity unknown"
        listed.append(f"{ids}: {row['summary']} [{fixed}] {row['url']}")
    return _finding("JAVA-SCA-001", _SEVERITY[hits[0]["severity"]], f"Vulnerable dependency: {name} {version}",
                    f"{name} {version} has known advisories. " + " ; ".join(listed) + ".", file, line, why)


def _hits(rows: list, version: str) -> list:
    got = maven_version.parse(version)
    return [r for r in rows if maven_version.in_range(r["affected"], got)] if got else []


def _vulnerable(inv, packages: dict) -> list:
    found: dict = {}                                  # (file, line, name, version) -> why
    deps = [(d.name, d.version, d.file, d.line, d.why) for d in inv.deps if d.version]
    deps += [("org.springframework.boot:spring-boot", v, f, line, why) for f, line, v, why in inv.boot]
    # Spring Boot's own version is one finding per place it is written, however many modules and jars of it use it
    written = {(d.version, d.file, d.line): (d.version_file, d.version_line) for d in inv.deps}
    seen: set = set()
    for name, version, file, line, why in deps:
        if name == "org.springframework.boot:spring-boot":
            place = (version, *written.get((version, file, line), (file, line)))
            if place in seen:
                continue
            seen.add(place)
        if name in packages:
            key = (file, line, name, version)
            if key not in found or not why:
                found[key] = why
    out = []
    for (file, line, name, version), why in found.items():
        hits = _hits(packages[name], version)
        if hits:
            out.append(_advisory(name, version, hits, file, line, why))
    return out


def _unresolved(inv, packages: dict) -> list:
    out = []
    for got in inv.modules.values():
        parts = []
        names = got.outside + got.unresolved
        known = [n for n in names if packages.get(n)]
        if got.outside:
            source = f" ({_listed(got.boms)})" if got.boms else ""
            parts.append(f"{len(set(got.outside))} dependency version(s) come from outside the repository{source}: "
                         f"{_listed(got.outside)}")
        if got.unresolved:
            parts.append(f"{len(set(got.unresolved))} dependency version(s) could not be resolved: "
                         f"{_listed(got.unresolved)}")
        if got.notations:
            parts.append(f"these dependency notations were not resolved: {_listed(got.notations)}")
        if got.unreadable:
            parts.append(f"the build could not be read ({got.unreadable})")
        text = "; ".join(parts) + ". Known vulnerabilities were not checked for these." if parts else ""
        if got.plugins:
            text += (f" These applied plugins were not read: {_listed(got.plugins)}. Known vulnerabilities were not "
                     "checked for what they add or change.")
        if known:
            text += f" Advisories are on file for: {_listed(known)}."
        title = ("Dependency versions not resolvable in the repository" if parts else
                 "Known vulnerabilities were not checked: build plugins not read")
        out.append(_finding("JAVA-SCA-003", "low", title, text.strip(), got.file,
                            got.line, "resolve the build (mvn dependency:tree, gradle dependencies) or run --sca"))
    return out


# -- 002 -----------------------------------------------------------------------------------------------------------
def _ended(rows: list, version: str) -> str | None:
    """"support ended <month year>" for the line of `version`, or None when the table does not say so."""
    got = maven_version.parse(version)
    if got is None:
        return None
    for row in rows:
        exact = "line" in row
        bound = row["line"] if exact else row["below"]
        parts = version.split(".")[:len(bound.split("."))]
        if exact:
            if ".".join(parts) != bound:
                continue
        elif not got < maven_version.Version(bound):
            continue
        year, month = map(int, row["eol"].split("-")[:2])
        if (year, month) >= (date.today().year, date.today().month):
            return None
        return f"support ended {'' if exact else 'before or in '}{_MONTHS[month - 1]} {year}"
    return None


def _eol_table() -> tuple[dict, list]:
    try:
        return _json(EOL_PATH)["products"], []
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as ex:
        return {}, [f"The Java end-of-life table could not be read ({type(ex).__name__}); no version was checked "
                    "for end of life."]


def _java_level(text: str) -> str | None:
    m = _JAVA_LEVEL.fullmatch(text.strip().replace("_", "."))
    return m[1] if m else None


def _java_versions(model, texts) -> list:
    """(level, file, line, why) of every place that names a Java version."""
    out = []
    for rel in model.all_files:
        if in_tests(rel):
            continue
        parts = rel.split("/")
        name = parts[-1]
        if BUILD_OUTPUT.intersection(parts[:-1]):
            continue
        if name == "pom.xml":
            out += _pom_java(model.root / rel, rel, texts)
        elif name.endswith((".gradle", ".gradle.kts")):
            for i, line in enumerate(texts.lines(rel), 1):
                if not line.lstrip().startswith(("//", "*", "/*")):
                    m = _GRADLE_JAVA.search(line)
                    if m:
                        out.append((_java_level(m[1]), rel, i, "it is a compile level; confirm the runtime"))
                        break
        elif name in (".java-version", ".sdkmanrc"):
            for i, line in enumerate(texts.lines(rel), 1):
                value = line.strip()
                if name == ".sdkmanrc":
                    value = value[5:] if value.startswith("java=") else ""
                m = re.match(r"(?:[a-z]+-)?(?:1\.)?(\d{1,2})(?![0-9])", value)
                if m:
                    out.append((m[1], rel, i, "it sets the developer tool version; confirm the runtime"))
                    break
        elif name == "Dockerfile" or name.startswith("Dockerfile.") or name.endswith(".Dockerfile"):
            stages = [(i, line.split()) for i, line in enumerate(texts.lines(rel), 1)
                      if line.strip().upper().startswith("FROM ")]
            if stages:
                i, words = stages[-1]                 # the image that runs
                image = next((w for w in words[1:] if not w.startswith("--")), "")
                m = _DOCKER_JAVA.match(image)
                if m:
                    dev = ".devcontainer" in parts
                    out.append((m[1], rel, i, "it is a development container" if dev else ""))
    return [x for x in out if x[0]]


def _pom_java(path, rel: str, texts) -> list:
    pom = _parse_pom(path)
    if pom is None:
        return []
    values: dict = {}
    for props in _children(pom, "properties"):
        for child in props:
            values[child.tag.rsplit("}", 1)[-1]] = (child.text or "").strip()
    tags = [(n, n) for n in ("maven.compiler.release", "maven.compiler.source", "maven.compiler.target",
                             "java.version", "jdk.version")]
    for build in _children(pom, "build"):
        for group in [build, *_children(build, "pluginManagement")]:
            for plugins in _children(group, "plugins"):
                for plugin in _children(plugins, "plugin"):
                    if _child_text(plugin, "artifactId") == "maven-compiler-plugin":
                        for config in _children(plugin, "configuration"):
                            for n in ("release", "source", "target"):
                                text = _child_text(config, n)
                                if text:
                                    values.setdefault(f"plugin {n}", text)
                                    tags.append((f"plugin {n}", n))
    for key, tag in tags:
        level = _java_level(values.get(key, ""))
        if level:
            return [(level, rel, texts.find(rel, f"<{tag}>"), "it is a compile level; confirm the runtime")]
    return []


def _end_of_life(model, texts, inv, table: dict) -> list:
    out: dict = {}

    def add(product: str, label: str, version: str, file: str, line: int, severity: str, why: str) -> None:
        ended = _ended(table.get(product, []), version)
        if ended and ((file, line) not in out or not why):
            out[file, line] = _finding(
                "JAVA-SCA-002", severity, f"End-of-life {label} {version}",
                f"{label} {version}: {ended} (open-source or vendor support; a paid extension may apply). It gets "
                "no public security fixes.", file, line, why)

    for file, line, version, why in inv.boot:
        add("spring-boot", "Spring Boot", version, file, line, "high" if version.startswith("1.") else "medium", why)
    for d in inv.deps:
        if d.version and d.group == "org.springframework" and d.artifact in _FRAMEWORK:
            major = d.version.split(".")[0]
            add("spring-framework", "Spring Framework", d.version, d.version_file, d.version_line,
                "high" if major.isdigit() and int(major) <= 4 else "medium", d.why)
    for level, file, line, why in _java_versions(model, texts):
        add("java", "Java", level, file, line, "medium" if int(level) <= 7 else "low", why)
    return list(out.values())


# -- 004 -----------------------------------------------------------------------------------------------------------
def _dynamic(version: str) -> bool:
    return (version in ("LATEST", "RELEASE") or version.startswith("latest.") or "+" in version
            and version.endswith("+") or version[:1] in "[(" and "," in version)


def _moving(model, inv) -> list:
    own = {(m.group_id, m.artifact_id) for m in model.modules}
    names = {m.artifact_id for m in model.modules}
    release = _release_modules(model)
    out: dict = {}
    for d in inv.deps:
        v = d.version
        if not v:
            continue
        why = d.why
        if _dynamic(v):
            locked = any(posixpath.basename(f) == "gradle.lockfile" for f in model.all_files)
            why = why or ("a gradle.lockfile may pin it" if locked else "")
            severity, what = "medium", "a dynamic version: the build takes whatever is newest at build time"
            if v[:1] in "[(":
                what = "a version range: the build takes the newest version inside it at build time"
        elif v.endswith("-SNAPSHOT"):
            if (d.group, d.artifact) in own or (d.artifact in names and (None, d.artifact) in own):
                continue
            why = why or ("" if d.module in release else "the build itself is a SNAPSHOT or its version is not read")
            severity, what = "low", "a SNAPSHOT: its content can change without a new version"
        else:
            continue
        out[d.file, d.line, d.name] = _finding("JAVA-SCA-004", severity, f"Moving dependency version: {d.name} {v}",
                                               f"{d.name} {v} is {what}.", d.file, d.line, why)
    return list(out.values())


def _release_modules(model) -> set:
    """Modules whose own Maven version is known and not a SNAPSHOT."""
    out = set()
    for m in model.modules:
        if m.build_file and posixpath.basename(m.build_file) == "pom.xml":
            pom = _parse_pom(model.root / m.build_file)
            if pom is None:
                continue
            version = _child_text(pom, "version")
            if not version:
                version = next((_child_text(p, "version") for p in _children(pom, "parent")), None)
            if version and "${" not in version and not version.endswith("-SNAPSHOT"):
                out.add(m.dir)
    return out


# -- 005 -----------------------------------------------------------------------------------------------------------
def _insecure(url: str) -> str | None:
    """The host of an http:// URL that leaves this machine, or None."""
    if not url.lower().startswith("http://"):
        return None
    try:
        host = urlsplit(url).hostname or ""
    except ValueError:
        host = "?"
    return None if host in _LOCAL_HOSTS else host or "?"


def _download(what: str, host: str, file: str, line: int, why: str = "") -> Finding:
    # the host only: a repository URL may carry a user name and password
    return _finding("JAVA-SCA-005", "medium", f"{what} over plain HTTP",
                    f"{what} from {host} over http://: whoever can change the traffic can put their own code in the "
                    "build. Use https://.", file, line, why)


def _pom_repos(model, rel: str, texts, poms: dict) -> list:
    pom = _parse_pom(model.root / rel)
    if pom is None:
        return []
    props: dict = {}
    at = posixpath.dirname(rel)
    chain = [pom]
    seen = {at}
    while at in poms:                                 # parent POMs in the repository give properties too
        at = _pom_parent_dir(at, poms[at], poms)
        if at is None or at in seen:
            break
        seen.add(at)
        chain.append(poms[at])
    for owner in reversed(chain):
        props.update(_pom_properties(owner))
    owners = [(pom, "")]
    for profiles in _children(pom, "profiles"):
        owners += [(p, "it is in a profile that may not be active") for p in _children(profiles, "profile")]
    out = []
    for owner, why in owners:
        for group, item in (("repositories", "repository"), ("pluginRepositories", "pluginRepository")):
            for repos in _children(owner, group):
                for repo in _children(repos, item):
                    text = _child_text(repo, "url") or ""
                    m = re.fullmatch(r"\$\{([^}]*)\}(.*)", text)
                    url = props.get(m[1], "") + m[2] if m else text
                    host = _insecure(url)
                    if host:
                        out.append(_download("Maven repository", host, rel, texts.find(rel, text), why))
    return out


_GRADLE_REF = re.compile(r"\$(?:\{(?:(?:rootProject|project)\.)?([A-Za-z_]\w*)\}|([A-Za-z_]\w*))")


def _gradle_repos(model, rel: str, props: dict) -> list:
    """http:// in a `repositories { }` block or `apply from:` (also through a variable), allowInsecureProtocol and
    mavenLocal(). Comments are not read."""
    text = sca_deps.read_text_safe(model.root / rel)
    tokens = gradle.tokenize(text, rel.endswith(".kts")).tokens
    out: list = []
    stack: list = []                                  # the name before each open brace
    blocks: list = []                                 # a number for each open brace
    opened = 0
    reported: set = set()                             # repository blocks with an http address
    allowed: list = []                                # (open blocks, line) of allowInsecureProtocol
    last = ""
    newlines = [i for i, c in enumerate(text.lstrip("\ufeff")) if c == "\n"]
    def lookup(name: str) -> tuple:
        value, file, _line = props.get(name) or (None, "", 0)
        return value, ("" if not file.endswith(".properties")
                       else "the address comes from gradle.properties and can be overridden")

    def repository() -> bool:
        return "repositories" in stack and not {"publishing", "uploadArchives", "pom"}.intersection(stack)

    for i, t in enumerate(tokens):
        if t.kind == "id":
            before = [x.name if x.kind == "id" else x.text for x in tokens[max(0, i - 5):i]]
            while before and before[-1] in ("=", "("):
                before.pop()
            if before and before[-1] in ("url", "uri", "set") and repository():
                value, why = lookup(t.name)
                host = _insecure(value or "")
                if host:
                    reported.update(blocks)
                    out.append(_download("Gradle repository", host, rel, bisect_left(newlines, t.pos) + 1, why))
            if t.name in ("allowInsecureProtocol", "isAllowInsecureProtocol") and repository():
                if any(x.kind == "id" and x.name == "true" for x in tokens[i + 1:i + 4]):
                    allowed.append((tuple(blocks), bisect_left(newlines, t.pos) + 1))
            if t.name not in ("url", "uri", "set", "from"):
                last = t.name
            if t.name == "mavenLocal" and "repositories" in stack and "publishing" not in stack:
                out.append(_finding(
                    "JAVA-SCA-005", "low", "mavenLocal() in the build", "The build takes artifacts from the local Maven "
                    "cache, which any other build on the machine can write.", rel,
                    bisect_left(newlines, t.pos) + 1, "confirm it is for development only"))
        elif t.kind == "open" and t.text == "{":
            stack.append(last)
            opened += 1
            blocks.append(opened)
        elif t.kind == "close" and t.text == "}":
            if stack:
                stack.pop()
                blocks.pop()
        elif t.kind == "str":
            why = ""

            def put(m) -> str:
                nonlocal why
                value, note = lookup(m[1] or m[2])
                if value is None:
                    return m[0]
                why = why or note
                return value

            host = _insecure(_GRADLE_REF.sub(put, t.value) if repository() else t.value)
            if not host:
                continue
            before = [x.name for x in tokens[max(0, i - 3):i] if x.kind == "id"]
            line = bisect_left(newlines, t.pos) + 1
            if "apply" in before and "from" in before:
                out.append(_download("Build script applied", host, rel, line))
            elif repository():
                reported.update(blocks)
                out.append(_download("Gradle repository", host, rel, line, why))
    for inside, line in allowed:
        if not inside or inside[-1] not in reported:
            out.append(_finding(
                "JAVA-SCA-005", "medium", "Repository that allows plain HTTP",
                "allowInsecureProtocol lets this repository be reached over http://, where whoever can change the "
                "traffic can put their own code in the build.", rel, line, "check the address it is used with"))
    return out


def _wrapper(rel: str, texts) -> tuple[list, tuple | None]:
    """(http findings, (line, key) of a distribution without a checksum)."""
    values: dict = {}
    for i, line in enumerate(texts.lines(rel), 1):
        key, sep, value = line.partition("=")
        if sep and not key.lstrip().startswith(("#", "!")):
            values[key.strip()] = (value.strip().replace("\\:", ":"), i)
    out = []
    for key in ("distributionUrl", "wrapperUrl"):
        url, line = values.get(key, ("", 0))
        host = _insecure(url)
        if host:
            out.append(_download("Build tool wrapper download", host, rel, line))
    missing = None
    if "distributionUrl" in values and not values.get("distributionSha256Sum", ("",))[0]:
        missing = values["distributionUrl"][1]
    return out, missing


def _downloads(model, texts) -> list:
    out: list = []
    unchecked: list = []
    poms: dict = {}
    for m in model.modules:
        if m.build_file and posixpath.basename(m.build_file) == "pom.xml":
            pom = _parse_pom(model.root / m.build_file)
            if pom is not None:
                poms[m.dir] = pom
    gradle_props = sca_deps._Gradle(model, texts, sca_deps.Inventory(), {}).props
    for rel in model.all_files:
        parts = rel.split("/")
        if in_tests(rel) or BUILD_OUTPUT.intersection(parts[:-1]):
            continue
        name = parts[-1]
        if name == "pom.xml":
            out += _pom_repos(model, rel, texts, poms)
        elif name.endswith((".gradle", ".gradle.kts")):
            out += _gradle_repos(model, rel, gradle_props(posixpath.dirname(rel)))
        elif name in ("gradle-wrapper.properties", "maven-wrapper.properties"):
            found, missing = _wrapper(rel, texts)
            out += found
            if missing:
                unchecked.append((rel, missing))
    if unchecked:
        rel, line = unchecked[0]
        out.append(_finding(
            "JAVA-SCA-005", "low", "Build tool wrapper without a checksum",
            f"distributionSha256Sum is not set, so the downloaded build tool is not verified ({len(unchecked)} "
            f"wrapper file(s): {_listed([r for r, _ in unchecked])}).", rel, line,
            "add the checksum published for that release"))
    return out


# -- 006 -----------------------------------------------------------------------------------------------------------
def not_counted(rel: str) -> bool:
    """A jar the dependency rules say nothing about: of a test folder or build output, or a build tool's wrapper."""
    return in_tests(rel) or bool(BUILD_OUTPUT.intersection(rel.split("/")[:-1])) or rel.endswith(_WRAPPERS)


def jar_finding(title: str, text: str, rel: str, single: bool = False) -> Finding:
    """JAVA-SCA-006 at the folder of the jar `rel`, not at the jar: a report quotes the lines of a finding's file,
    and a jar is not text. `single`: the scanned target is the jar itself."""
    return _finding("JAVA-SCA-006", "low", title, text, rel if single else posixpath.dirname(rel) or ".", 1,
                    "confirm where each comes from and that it is current")


def read_jar(path, unread: list | None = None) -> tuple[list, str]:
    """(Maven coordinates inside the jar, "name version" from its manifest). Reads the directory and small entries
    only; anything corrupt or too large gives ([], ""). What is left unread inside an opened jar goes to
    `unread`."""
    coords: list = []
    manifest = ""
    try:
        if path.is_symlink() or path.stat().st_size > MAX_JAR_BYTES:
            return [], ""
        with zipfile.ZipFile(path) as jar:
            def read(info) -> str:
                if info.file_size > MAX_ENTRY_BYTES:
                    return ""
                with jar.open(info) as stream:
                    return stream.read(MAX_ENTRY_BYTES).decode("utf-8", "replace")

            nested = bad = more = 0
            for info in jar.infolist():
                name = info.filename
                nested += name.lower().endswith((".jar", ".war"))
                if name.startswith("META-INF/maven/") and name.endswith("/pom.properties"):
                    if len(coords) >= MAX_JAR_LIBRARIES:
                        more += 1
                        continue
                    got = dict(line.split("=", 1) for line in read(info).splitlines()
                               if "=" in line and not line.startswith("#"))
                    if got.get("groupId") and got.get("artifactId") and got.get("version"):
                        coords.append((got["groupId"].strip(), got["artifactId"].strip(), got["version"].strip()))
                    else:
                        bad += 1
                elif name == "META-INF/MANIFEST.MF":
                    got = dict(line.split(": ", 1) for line in read(info).splitlines() if ": " in line)
                    title = got.get("Implementation-Title") or got.get("Bundle-SymbolicName") or ""
                    version = got.get("Implementation-Version") or got.get("Bundle-Version") or ""
                    if title and version:
                        manifest = f"{title.strip()[:80]} {version.strip()[:40]}"
            if unread is not None:
                unread += [text for count, text in (
                    (more, f"{more} more libraries not read"), (bad, f"{bad} pom.properties not read"),
                    (nested, f"{nested} archive(s) inside not opened")) if count]
    except Exception:      # not a zip, truncated, encrypted, unknown compression: an unidentified jar
        return [], ""
    return coords, manifest


def _system_dependencies(model, texts) -> tuple[list, set]:
    out: list = []
    paths: set = set()
    for m in model.modules:
        rel = m.build_file
        if not rel or posixpath.basename(rel) != "pom.xml" or in_tests(rel):
            continue
        pom = _parse_pom(model.root / rel)
        if pom is None:
            continue
        for deps in _children(pom, "dependencies"):
            for dep in _children(deps, "dependency"):
                if _child_text(dep, "scope") != "system":
                    continue
                system = _child_text(dep, "systemPath") or ""
                tail = re.sub(r"^\$\{(?:project\.|pom\.)?basedir\}/?", "", system.replace("\\", "/"))
                if "${" not in tail:
                    paths.add(posixpath.normpath(posixpath.join(m.dir, tail)))
                name = f"{_child_text(dep, 'groupId')}:{_child_text(dep, 'artifactId')}"
                out.append(_finding(
                    "JAVA-SCA-006", "low", f"System-scoped dependency: {name}",
                    f"{name} is taken from a file path, not from a repository, so its version and origin are not "
                    "verified and it is not checked by dependency tools. Known vulnerabilities were not checked for the "
                    "version the POM declares.", rel, int(dep.get("_line", "1")),
                    "confirm where the file comes from and that it is current"))
    return out, paths


def _own_name(rel: str, coords: list) -> bool:
    """The jar is named after one of the libraries it names (`name.jar` or `name-1.2...jar`)."""
    stem = posixpath.basename(rel)[:-4].lower()
    names = {a.lower() for _g, a, _v in coords}
    return stem in names or any(stem[i] == "-" and stem[i + 1:i + 2].isdigit() and stem[:i] in names
                                for i in range(min(len(stem), 200)))


def _vendored(model) -> list:
    """Jars in the folders the scanner does not walk (vendor, dist): they are named, not opened."""
    known = set(model.all_files)
    out = []
    for path in walk_files(model.root, (_SKIP_DIRS - _VENDORED) | BUILD_OUTPUT):
        if path.suffix.lower() == ".jar":
            rel = path.relative_to(model.root).as_posix()
            if rel not in known and not not_counted(rel):
                out.append(rel)
    return out


def _jars(model, texts, packages: dict) -> tuple[list, bool, list]:
    """(findings, whether a jar names a library, libraries inside jars that could not be compared)."""
    out, system = _system_dependencies(model, texts)
    uncompared: list = []
    unknown: dict = {}                                # folder -> [(path, manifest text)]
    partly: dict = {}                                 # folder -> [(path, what was not checked in the jar)]
    identified = False
    for rel in model.all_files:
        if not rel.lower().endswith(".jar") or not_counted(rel):
            continue
        unread: list = []
        coords, manifest = read_jar(model.root / rel, unread)
        folder = posixpath.dirname(rel)
        if coords:
            identified = True
            why = "" if len(coords) == 1 else "the jar bundles several libraries"
            if not _own_name(rel, coords):
                unread.insert(0, "its own content, which is named as none of the libraries in it")
                why = why or "the jar is not named after this library, which may be only a part of it"
            for group, artifact, version in coords:
                name = f"{group}:{artifact}"
                if name not in packages or not maven_version.parse(version):
                    uncompared.append(f"{name} {version[:40]} ({rel})")
                hits = _hits(packages.get(name, []), version)
                if hits:
                    # at the folder: a report quotes the lines of a finding's file, and a jar is not text
                    finding = _advisory(name, version, hits, folder or ".", 1, why)
                    finding.description = f"Inside {rel}: {finding.description}"
                    out.append(finding)
        elif rel not in system:
            unknown.setdefault(folder, []).append((rel, manifest))
        if unread:
            partly.setdefault(folder, []).append((rel, f"{rel}: {', '.join(unread)}"))
    for rel in _vendored(model):
        partly.setdefault(posixpath.dirname(rel), []).append(
            (rel, f"{rel}: not opened, in a folder of third-party files"))
    for folder in dict.fromkeys([*unknown, *partly]):
        jars, rest = unknown.get(folder, []), partly.get(folder, [])
        text = []
        if jars:
            listed = _listed([r + (f" (manifest says {m})" if m else "") for r, m in jars])
            text.append(f"{len(jars)} jar file(s) with no Maven coordinates inside: {listed}. Their versions and "
                        "known vulnerabilities were not checked.")
        if rest:
            text.append(f"Known vulnerabilities were not checked for: {_listed([t for _, t in rest])}.")
        title = "Unidentified jar files committed" if jars else "Jar files not fully checked"
        out.append(jar_finding(f"{title}: {folder or '.'}", " ".join(text), (jars or rest)[0][0]))
    return out, identified, uncompared


_MAX_UNCOVERED = 100


def _not_covered(model, inv, packages: dict, jar_uncompared: list) -> list:
    """What the bundled data does not speak about, as sentences. Versions that could not be told are in the
    per-module findings."""
    own = {(m.group_id, m.artifact_id) for m in model.modules}
    names_of_modules = {m.artifact_id for m in model.modules}

    def ours(d) -> bool:
        return (d.group, d.artifact) in own or (d.artifact in names_of_modules and (None, d.artifact) in own)

    def named(names: list) -> str:
        names = list(dict.fromkeys(names))
        more = f" and {len(names) - _MAX_UNCOVERED} more" if len(names) > _MAX_UNCOVERED else ""
        return f"({len(names)}): {', '.join(names[:_MAX_UNCOVERED])}{more}"

    outside = [d.name for d in inv.deps if d.version and d.name not in packages and not ours(d)
               and not d.artifact.endswith(("-bom", "-dependencies"))] + jar_uncompared
    out = []
    if outside:
        out.append(f"Not in the bundled advisory data {named(outside)}.")
    if inv.test_deps:
        out.append(f"Test dependencies are not compared {named(inv.test_deps)}.")
    if inv.parents:
        out.append(f"What these parent POMs from outside the repository add was not read {named(inv.parents)}.")
    return out


def _partly_read() -> set:
    """The packages for which some advisory records could not be read when the data was built."""
    try:
        got = _json(ADVISORY_PATH).get("partly_read")
    except (OSError, ValueError, AttributeError, RecursionError):
        return set()
    return {n for n in got if isinstance(n, str)} if isinstance(got, list) else set()


def _buildless(model, texts) -> tuple[str, str]:
    """(a Java source whose dependencies were not checked, the sentence that says so), else ("", "")."""
    sources = [f for f in sorted(model.all_files)
               if f.endswith(".java") and not in_tests(f) and not BUILD_OUTPUT.intersection(f.split("/")[:-1])]
    builds = {m.dir: m for m in model.modules if m.build_file and not in_tests(m.build_file)}
    if not builds:
        return (sources[0], "Known vulnerabilities were not checked: no build file found, so the dependencies of "
                            "the Java sources are not known.") if sources else ("", "")
    modules = {m.dir: m for m in model.modules}
    declared: set = set()                             # <sourceDirectory> folders: compiled by the POM that names them
    lists_others: set = set()                         # aggregators: their other folders are not theirs
    for d, m in builds.items():
        if posixpath.basename(m.build_file) == "pom.xml":
            pom = _parse_pom(model.root / m.build_file)
            if pom is None:
                continue
            if _pom_modules(pom):
                lists_others.add(d)
            source = _pom_source_dir(pom)
            target = _rel_join(d, source) if source else None
            if target:
                declared.add(target)
            continue
        for name in ("settings.gradle", "settings.gradle.kts"):
            rel = posixpath.join(d, name) if d else name
            text = "\n".join(texts.lines(rel)) if rel in model.all_files else ""
            if text and gradle.scan_settings(text, name.endswith(".kts")).includes:
                lists_others.add(d)

    known: dict = {}                                  # folder -> covered; each folder is judged once

    def covered(d: str) -> bool:
        walked, at = [], d
        while at not in known:
            walked.append(at)
            m = modules.get(at)
            # an unreadable module has its own JAVA-SCA-003, which already speaks for this folder
            if at in declared or m is not None and m.build_unreadable:
                got = True
            elif posixpath.basename(at) == "src" and posixpath.dirname(at) in lists_others:
                got = True
            elif at in builds:
                got = at not in lists_others
            elif m is not None and at:                # a listed Gradle project with no build file of its own
                up = at
                while up and up not in builds:
                    up = posixpath.dirname(up)
                got = up in builds
            elif not at:
                got = False
            else:
                at = posixpath.dirname(at)
                continue
            break
        else:
            got = known[at]
        known.update(dict.fromkeys(walked, got))
        return got

    holds_builds = {""}                               # folders with a build file in or below them
    for d in builds:
        while d not in holds_builds:
            holds_builds.add(d)
            d = posixpath.dirname(d)
    named: dict = {}                                  # folder to name -> its first source
    for f in sources:
        d = posixpath.dirname(f)
        if covered(d):
            continue
        parts = d.split("/") if d else []
        top = next((p for i in range(len(parts)) if (p := "/".join(parts[:i + 1])) not in holds_builds), d)
        named.setdefault(top, f)
    if not named:
        return "", ""
    shown = _listed([n or "the root folder" for n in sorted(named)])
    return (named[min(named)], f"Known vulnerabilities were not checked: no build file covers these sources: "
                               f"{shown}.")


def check(model, routes) -> list[Finding]:
    texts = sca_deps.Texts(model.root)
    boot_table, notes = load_boot()
    inv = sca_deps.inventory(model, texts, boot_table)
    packages, head, missing, advisory_notes = load_advisories()
    eol, eol_notes = _eol_table()
    jars, named_jars, jar_uncompared = _jars(model, texts, packages)
    found = (_vulnerable(inv, packages) + _end_of_life(model, texts, inv, eol) + _unresolved(inv, packages)
             + _moving(model, inv) + _downloads(model, texts) + jars)
    notes += eol_notes
    if inv.both:
        notes.append(f"{_listed(inv.both)}: both a Maven and a Gradle build; dependency versions and lines were "
                     "read from the Maven one only.")
    source, uncovered = _buildless(model, texts)
    if source or inv.any_dependency or named_jars or inv.boot or inv.test_deps or inv.parents or inv.unread:
        notes += advisory_notes
        gaps = list(inv.unread)
        if source:
            gaps.insert(0, uncovered)
        partial = _partly_read()
        partial = [d.name for d in inv.deps if d.name in partial]
        if partial:
            gaps.append(f"Some advisory records could not be read for: {_listed(partial)}.")
        gaps += [n for n in dict.fromkeys([*notes, *eol_notes])
                 if "advisory rows were skipped" in n or "table could not be read" in n]
        text = ""
        if missing:
            text = (f"The dependencies of this project were not compared with any advisory: {missing}. This is not "
                    "a clean result.")
            if jar_uncompared:
                text += f" Libraries named inside committed jars: {_listed(jar_uncompared)}."
            text = " ".join([text, *gaps])
        else:
            parts = _not_covered(model, inv, packages, jar_uncompared) + gaps
            if parts:
                text = f"{' '.join(parts)} This is not a clean result. {head}"
        if text:
            builds = [m.build_file for m in model.modules if m.build_file and not in_tests(m.build_file)]
            jar = next((f for f in model.all_files if f.lower().endswith(".jar") and not not_counted(f)), "")
            anchor = builds[0] if builds else inv.deps[0].file if inv.deps else source or posixpath.dirname(jar) or "."
            # one finding per place: what a module could not resolve at the same line is said here
            for f in [f for f in found if f.check_id == "JAVA-SCA-003" and (f.file, f.line) == (anchor, 1)]:
                found.remove(f)
                text += f" Also: {f.description}"
            found.append(_finding("JAVA-SCA-003", "low", "Known vulnerabilities were not checked", text, anchor, 1,
                                  "run the scan with --sca"))
    model.notes.extend(n for n in notes if n not in model.notes)
    return found
