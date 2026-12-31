"""Build checks/javaengine/data/java_boot_versions.json from a LOCAL folder of Spring Boot BOMs. Downloads nothing.

Put the spring-boot-dependencies POMs in a folder, named <version>.pom or spring-boot-dependencies-<version>.pom, then:

    python -I tools/refresh_java_boot_versions.py path/to/folder

For each Boot version it keeps the versions it manages for the curated packages (see refresh_java_advisories.py).
A version that a BOM manages through another imported BOM (Netty, Spring Framework, Jackson) is taken from that
import when the family is known below; anything else stays unknown and is reported as not checked.

The POMs are part of Spring Boot, licensed under the Apache License 2.0."""
from __future__ import annotations

import json
import re
import sys
import xml.etree.ElementTree as ET
from datetime import date
from email.utils import parsedate_to_datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from refresh_java_advisories import PACKAGES  # noqa: E402

OUTPUT = Path(__file__).resolve().parents[1] / "checks" / "javaengine" / "data" / "java_boot_versions.json"
MAX_POM = 2 * 1024 * 1024
_NAME = re.compile(r"(?:spring-boot-dependencies-)?([0-9]+\.[0-9]+\.[0-9]+(?:\.RELEASE)?)\.pom")
# imported BOM -> groups whose packages all have the BOM's version
_FAMILIES = {
    "org.springframework:spring-framework-bom": ("org.springframework",),
    "org.springframework.security:spring-security-bom": ("org.springframework.security",),
    "org.apache.logging.log4j:log4j-bom": ("org.apache.logging.log4j",),
    "io.netty:netty-bom": ("io.netty",),
    "com.fasterxml.jackson:jackson-bom": ("com.fasterxml.jackson.core",),
}


def managed(path: Path, version: str) -> dict:
    """{"group:artifact": version} of one POM. ValueError for a file that is not one: too large, with a DTD or
    entities, or not UTF-8 (which would hide them)."""
    with path.open("rb") as stream:
        data = stream.read(MAX_POM + 1)
    if len(data) > MAX_POM:
        raise ValueError("over the size limit")
    if b"<!DOCTYPE" in data or b"<!ENTITY" in data or b"\x00" in data:
        raise ValueError("it has a DTD or entities, or is not UTF-8")
    text = data.decode("utf-8-sig")
    text = re.sub(r"^<\?xml[^>]*\?>", "", text.lstrip())     # no other encoding than the one just checked
    root = ET.fromstring(text)
    for el in root.iter():
        el.tag = el.tag.rsplit("}", 1)[-1]
    block = root.find("properties")
    props = {c.tag: (c.text or "").strip() for c in (block if block is not None else ())}
    props["project.version"] = version

    def resolve(text: str) -> str | None:
        for _ in range(4):
            text = re.sub(r"\$\{([^{}$]*)\}", lambda m: props.get(m[1], m[0]), text)
        return None if not text or "${" in text else text

    out: dict = {}
    families: dict = {}
    for dep in root.findall("dependencyManagement/dependencies/dependency"):
        name = f"{dep.findtext('groupId', '')}:{dep.findtext('artifactId', '')}".strip()
        got = resolve((dep.findtext("version") or "").strip())
        if not got:
            continue
        if name in _FAMILIES:
            # jackson-bom 2.13.4.20221013 manages jackson-databind 2.13.4.2: only a plain version names its parts
            if name != "com.fasterxml.jackson:jackson-bom" or re.fullmatch(r"\d+\.\d+\.\d+", got):
                for group in _FAMILIES[name]:
                    families[group] = got
        if name in PACKAGES:
            out[name] = got
    for name in PACKAGES:
        group = name.split(":")[0]
        if group in families:
            out.setdefault(name, families[group])
    return dict(sorted(out.items()))


def table_of(boot: dict) -> tuple[list, dict]:
    """(columns, {version: text}): packages that have the same version in every POM share a column; "-" is unknown."""
    order = sorted(boot, key=lambda v: [int(x) for x in v.split(".")[:3]])
    columns: dict = {}
    for name in sorted({n for row in boot.values() for n in row}):
        columns.setdefault(tuple(boot[v].get(name, "-") for v in order), []).append(name)
    rows = {v: " ".join(values[i] for values in columns) for i, v in enumerate(order)}
    return list(columns.values()), rows


def dumps(table: dict) -> str:
    def one(value) -> str:
        return json.dumps(value, separators=(",", ":"), ensure_ascii=True)

    lines = [f"{one(k)}:{one(v)}" for k, v in table.items() if k not in ("columns", "boot")]
    columns = ",\n".join(one(c) for c in table["columns"])
    boot = ",\n".join(f"{one(k)}:{one(v)}" for k, v in table["boot"].items())
    return ("{\n" + ",\n".join(lines) + ",\n\"columns\":[\n" + columns + "\n],\n\"boot\":{\n" + boot
            + "\n}}\n")


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print(__doc__)
        return 2
    folder = Path(argv[0])
    boot: dict = {}
    saved = 0.0
    skipped = []
    for path in sorted(folder.glob("*.pom")):
        m = _NAME.fullmatch(path.name)
        if not m:
            skipped.append((path.name, "not a release version in the name"))
            continue
        try:
            boot[m[1]] = managed(path, m[1])
            saved = max(saved, path.stat().st_mtime)
        except (OSError, ValueError, ET.ParseError) as ex:
            skipped.append((path.name, f"{type(ex).__name__}: {ex}"))
    print(f"{len(skipped)} file(s) could not be used")
    for name, why in skipped:
        print(f"  {name}: {why}")
    if not any(boot.values()):
        print("No usable spring-boot-dependencies POM was found; the data file was not changed.")
        return 1
    columns, rows = table_of(boot)
    table = {
        "as_of": date.fromtimestamp(saved).isoformat(),
        "source": "spring-boot-dependencies POMs of Spring Boot",
        "source_url": "https://repo1.maven.org/maven2/org/springframework/boot/spring-boot-dependencies/",
        "license": "Apache-2.0",
        "license_url": "https://www.apache.org/licenses/LICENSE-2.0",
        "changes": "Extract: versions of selected packages only, as a table",
        "columns": columns,
        "boot": rows,
    }
    OUTPUT.write_text(dumps(table), encoding="utf-8", newline="\n")
    print(f"{len(rows)} Spring Boot versions written to {OUTPUT} ({OUTPUT.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
