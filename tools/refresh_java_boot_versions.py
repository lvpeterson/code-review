"""Build checks/javaengine/data/java_boot_versions.json from a LOCAL folder of Spring Boot BOMs. Downloads nothing.

Put spring-boot-dependencies-<version>.pom files in a folder, then:

    python tools/refresh_java_boot_versions.py path/to/folder

For each Boot version it keeps the versions it manages for the curated packages (see refresh_java_advisories.py).
A version that a BOM manages through another imported BOM (Jackson, Netty, Spring Framework) is taken from that
import when the family is known below; anything else stays unknown and is reported as not checked."""
from __future__ import annotations

import json
import re
import sys
import xml.etree.ElementTree as ET
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from refresh_java_advisories import PACKAGES  # noqa: E402

OUTPUT = Path(__file__).resolve().parents[1] / "checks" / "javaengine" / "data" / "java_boot_versions.json"
_NAME = re.compile(r"spring-boot-dependencies-(.+)\.pom")
# imported BOM -> groups whose packages all have the BOM's version
_FAMILIES = {
    "org.springframework:spring-framework-bom": ("org.springframework",),
    "org.springframework.security:spring-security-bom": ("org.springframework.security",),
    "org.apache.logging.log4j:log4j-bom": ("org.apache.logging.log4j",),
    "io.netty:netty-bom": ("io.netty",),
    "com.fasterxml.jackson:jackson-bom": ("com.fasterxml.jackson.core",),
}


def managed(path: Path, version: str) -> dict:
    root = ET.parse(path).getroot()
    for el in root.iter():
        el.tag = el.tag.rsplit("}", 1)[-1]
    props = {c.tag: (c.text or "").strip() for c in root.find("properties") or ()}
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
            for group in _FAMILIES[name]:
                families[group] = got
        if name in PACKAGES:
            out[name] = got
    for name in PACKAGES:
        group = name.split(":")[0]
        if group in families:
            out.setdefault(name, families[group])
    return dict(sorted(out.items()))


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print(__doc__)
        return 2
    boot = {}
    for path in sorted(Path(argv[0]).glob("*.pom")):
        m = _NAME.fullmatch(path.name)
        if m:
            boot[m[1]] = managed(path, m[1])
    if not boot:
        print("No spring-boot-dependencies-<version>.pom file found; the data file was not changed.")
        return 1
    table = {"as_of": date.today().isoformat(), "source": "spring-boot-dependencies POMs", "boot": boot}
    OUTPUT.write_text(json.dumps(table, indent=1) + "\n", encoding="utf-8")
    print(f"{len(boot)} Spring Boot versions written to {OUTPUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
