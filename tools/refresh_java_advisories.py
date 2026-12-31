"""Build checks/javaengine/data/java_advisories.json from a LOCAL OSV Maven export. Downloads nothing.

Get https://osv-vulnerabilities.storage.googleapis.com/Maven/all.zip yourself, then:

    python tools/refresh_java_advisories.py path/to/all.zip

Only the packages in PACKAGES are kept. The records are OSV data under CC-BY-4.0."""
from __future__ import annotations

import json
import sys
import zipfile
from datetime import date
from pathlib import Path

OUTPUT = Path(__file__).resolve().parents[1] / "checks" / "javaengine" / "data" / "java_advisories.json"
MAX_RECORD = 2 * 1024 * 1024

_GROUPS = {
    "org.apache.logging.log4j": ("log4j-core", "log4j-api"),
    "log4j": ("log4j",),
    "org.springframework": ("spring-core", "spring-beans", "spring-context", "spring-expression", "spring-web",
                            "spring-webmvc", "spring-webflux"),
    "org.springframework.boot": ("spring-boot", "spring-boot-actuator", "spring-boot-actuator-autoconfigure",
                                 "spring-boot-autoconfigure", "spring-boot-devtools"),
    "org.springframework.security": ("spring-security-core", "spring-security-web", "spring-security-config",
                                     "spring-security-crypto", "spring-security-oauth2-client",
                                     "spring-security-oauth2-resource-server"),
    "org.springframework.data": ("spring-data-commons", "spring-data-rest-webmvc"),
    "com.fasterxml.jackson.core": ("jackson-databind", "jackson-core"),
    "commons-collections": ("commons-collections",),
    "org.apache.commons": ("commons-collections4", "commons-text", "commons-compress"),
    "commons-fileupload": ("commons-fileupload",),
    "commons-io": ("commons-io",),
    "commons-beanutils": ("commons-beanutils",),
    "com.thoughtworks.xstream": ("xstream",),
    "org.yaml": ("snakeyaml",),
    "org.apache.struts": ("struts2-core", "struts-core"),
    "org.apache.tomcat.embed": ("tomcat-embed-core", "tomcat-embed-websocket"),
    "org.apache.tomcat": ("tomcat-catalina", "tomcat-coyote"),
    "io.netty": ("netty-handler", "netty-codec", "netty-codec-http", "netty-codec-http2", "netty-common"),
    "org.hibernate.validator": ("hibernate-validator",),
    "org.hibernate": ("hibernate-core", "hibernate-validator"),
    "org.apache.shiro": ("shiro-core", "shiro-web", "shiro-spring"),
    "com.alibaba": ("fastjson",),
    "com.h2database": ("h2",),
    "ch.qos.logback": ("logback-classic", "logback-core"),
    "mysql": ("mysql-connector-java",),
    "com.mysql": ("mysql-connector-j",),
    "org.postgresql": ("postgresql",),
    "io.jsonwebtoken": ("jjwt",),
    "com.auth0": ("java-jwt",),
    "com.nimbusds": ("nimbus-jose-jwt",),
}
PACKAGES = frozenset(f"{g}:{a}" for g, names in _GROUPS.items() for a in names)


def _affected(entry: dict) -> tuple[list, list]:
    """(range texts, fixed versions) of one `affected` entry, from its ECOSYSTEM ranges."""
    ranges, fixed = [], []
    for rng in entry.get("ranges", []):
        if rng.get("type") != "ECOSYSTEM":
            continue
        low = None
        for event in rng.get("events", []):
            if "introduced" in event:
                low = event["introduced"]
            elif low is not None and ("fixed" in event or "last_affected" in event):
                op, high = ("<", event["fixed"]) if "fixed" in event else ("<=", event["last_affected"])
                ranges.append((f">={low}," if low != "0" else "") + f"{op}{high}")
                if op == "<":
                    fixed.append(high)
                low = None
        if low is not None:
            ranges.append(f">={low}")
    if not ranges:                                    # only a list of versions
        ranges = [f">={v},<={v}" for v in entry.get("versions", [])]
    return ranges, fixed


def rows_from_record(record: dict) -> list[dict]:
    """The table rows of one OSV record, for the curated packages."""
    if record.get("withdrawn") or not record.get("id"):
        return []
    wanted: dict = {}
    for entry in record.get("affected", []):
        package = entry.get("package", {})
        name = package.get("name", "")
        if package.get("ecosystem") != "Maven" or name not in PACKAGES:
            continue
        ranges, fixed = _affected(entry)
        got = wanted.setdefault(name, ([], []))
        got[0].extend(ranges)
        got[1].extend(fixed)
    severity = str(record.get("database_specific", {}).get("severity", "")).lower()
    cve = next((a for a in record.get("aliases", []) if a.startswith("CVE-")), None)
    summary = " ".join(str(record.get("summary") or "no summary").split())[:200]
    return [{"package": name, "ghsa": record["id"], "cve": cve,
             "url": f"https://osv.dev/vulnerability/{record['id']}",
             "affected": "||".join(dict.fromkeys(ranges)), "fixed": list(dict.fromkeys(fixed)),
             "severity": severity if severity in ("critical", "high", "moderate", "low") else "moderate",
             "summary": summary}
            for name, (ranges, fixed) in wanted.items() if ranges]


def build(archive: Path) -> dict:
    rows = []
    with zipfile.ZipFile(archive) as export:
        for info in export.infolist():
            if info.filename.endswith(".json") and info.file_size <= MAX_RECORD:
                rows += rows_from_record(json.loads(export.read(info)))
    rows.sort(key=lambda r: (r["package"], r["ghsa"]))
    return {"as_of": date.today().isoformat(), "source": "OSV (Maven ecosystem)", "source_url": "https://osv.dev/",
            "license": "CC-BY-4.0", "license_url": "https://creativecommons.org/licenses/by/4.0/",
            "advisories": rows}


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print(__doc__)
        return 2
    table = build(Path(argv[0]))
    if not table["advisories"]:
        print("No advisory for any curated package was found; the data file was not changed.")
        return 1
    OUTPUT.write_text(json.dumps(table, indent=1) + "\n", encoding="utf-8")
    print(f"{len(table['advisories'])} rows written to {OUTPUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
