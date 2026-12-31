"""Build checks/javaengine/data/java_advisories.json from a LOCAL OSV Maven export. Downloads nothing.

Get https://osv-vulnerabilities.storage.googleapis.com/Maven/all.zip yourself, then:

    python -I tools/refresh_java_advisories.py path/to/all.zip

Only the packages in PACKAGES are kept, and only the records of the GitHub Advisory Database (ids GHSA-*), which is
licensed CC-BY 4.0; the other records of the export have no clear origin. The archive is read in memory and never
extracted. The date in the file is the newest change date in the archive, not the day of the run."""
from __future__ import annotations

import json
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from checks.javaengine import maven_version  # noqa: E402

OUTPUT = Path(__file__).resolve().parents[1] / "checks" / "javaengine" / "data" / "java_advisories.json"
MAX_RECORD = 2 * 1024 * 1024
MAX_MEMBERS = 100_000
MAX_TOTAL = 512 * 1024 * 1024
SUMMARY = 60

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
    """(range texts, why a part of the entry could not be used) of one `affected` entry."""
    ranges, unused = [], []
    for rng in entry.get("ranges", []):
        if rng.get("type") != "ECOSYSTEM":
            unused.append(f"{str(rng.get('type'))[:20]} range")
            continue
        low = None
        for event in rng.get("events", []):
            if "introduced" in event:
                low = event["introduced"]
            elif low is not None and ("fixed" in event or "last_affected" in event):
                op, high = ("<", event["fixed"]) if "fixed" in event else ("<=", event["last_affected"])
                ranges.append((f">={low}," if low != "0" else "") + f"{op}{high}")
                low = None
            else:
                unused.append("unknown range event")
        if low is not None:
            ranges.append(f">={low}")
    if not ranges:                                    # only a list of versions
        ranges = [f">={v},<={v}" for v in entry.get("versions", [])]
    readable = [r for r in ranges if maven_version.parse_range(r) is not None]
    if len(readable) < len(ranges) or not ranges:
        unused.append("unreadable range")
    return readable, unused


def _short(text: str) -> str:
    text = " ".join(text.split())
    if len(text) <= SUMMARY:
        return text
    cut = text[:SUMMARY - 3]
    return (cut.rsplit(" ", 1)[0] if " " in cut else cut).rstrip(" ,;:.") + "..."


def rows_from_record(record: dict, skipped: list | None = None) -> list[dict]:
    """The rows of one record for the curated packages. What could not be used goes to `skipped` as
    (id, package, reason)."""
    ident = record.get("id")
    if record.get("withdrawn") or not isinstance(ident, str) or not ident.startswith("GHSA-"):
        return []
    wanted: dict = {}
    for entry in record.get("affected", []):
        package = entry.get("package", {})
        name = package.get("name", "")
        if package.get("ecosystem") != "Maven" or name not in PACKAGES:
            continue
        ranges, unused = _affected(entry)
        wanted.setdefault(name, []).extend(ranges)
        if skipped is not None:
            skipped.extend((ident, name, why) for why in unused)
    severity = str(record.get("database_specific", {}).get("severity", "")).lower()
    cve = next((a for a in record.get("aliases", []) if a.startswith("CVE-")), None)
    summary = _short(str(record.get("summary") or "no summary"))
    return [{"package": name, "ghsa": ident, "cve": cve, "affected": "||".join(dict.fromkeys(ranges)),
             "severity": severity if severity in ("critical", "high", "moderate", "low") else "unknown",
             "summary": summary}
            for name, ranges in wanted.items() if ranges]


def _members(archive: Path, skipped: list):
    """(name, bytes) of the JSON members, read in memory with a cap that holds while reading."""
    total = 0
    with zipfile.ZipFile(archive) as export:
        infos = export.infolist()
        if len(infos) > MAX_MEMBERS:
            raise ValueError(f"more than {MAX_MEMBERS} members in the archive")
        for info in infos:
            if not info.filename.endswith(".json"):
                continue
            with export.open(info) as stream:
                data = stream.read(MAX_RECORD + 1)
            total += len(data)
            if total > MAX_TOTAL:
                raise ValueError(f"more than {MAX_TOTAL} bytes in the archive")
            if len(data) > MAX_RECORD:
                skipped.append((info.filename[:80], "?", "record over the size limit"))
                continue
            yield info.filename, data


def build(archive: Path) -> tuple[dict, list]:
    """(the table, [(record, package, reason)] of everything that could not be used)."""
    rows: list = []
    skipped: list = []
    newest = ""
    for name, data in _members(archive, skipped):
        try:
            record = json.loads(data)
            newest = max(newest, str(record.get("modified", ""))[:10])
            rows += rows_from_record(record, skipped)
        except (ValueError, TypeError, AttributeError, KeyError, RecursionError):
            skipped.append((name[:80], "?", "record that could not be read"))
    rows.sort(key=lambda r: (r["package"], r["ghsa"]))
    grouped: dict = {}
    for r in rows:
        grouped.setdefault(r["package"], []).append(
            [r["ghsa"].removeprefix("GHSA-"), (r["cve"] or "").removeprefix("CVE-"), r["severity"][0],
             r["affected"], r["summary"]])
    partial = sorted({package for _, package, _ in skipped if package != "?"})
    table = {
        "as_of": newest or None,
        "source": "GitHub Advisory Database",
        "source_url": "https://github.com/advisories",
        "retrieved_from": "https://osv-vulnerabilities.storage.googleapis.com/Maven/all.zip",
        "license": "CC-BY-4.0",
        "license_url": "https://creativecommons.org/licenses/by/4.0/",
        "changes": "Extract: selected packages and fields only; ranges rewritten; summaries shortened",
        "record_url": "https://github.com/advisories/GHSA-<id>",
        "row": ["GHSA id", "CVE id", "severity (c, h, m, l, u = unknown)", "affected", "summary"],
        "partly_read": partial,
        # compared: a package with no record here has none in the source, unless a record of it was not read
        "packages": sorted(p for p in PACKAGES if p in grouped or p not in partial),
        "advisories": grouped,
    }
    return table, skipped


def dumps(table: dict) -> str:
    """Compact JSON with one package per line, so that a later change can be read."""
    def one(value) -> str:
        return json.dumps(value, separators=(",", ":"), ensure_ascii=True)

    lines = [f"{one(k)}:{one(v)}" for k, v in table.items() if k != "advisories"]
    packages = ",\n".join(f"{one(k)}:{one(v)}" for k, v in table["advisories"].items())
    return "{\n" + ",\n".join(lines) + ",\n\"advisories\":{\n" + packages + "\n}}\n"


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print(__doc__)
        return 2
    table, skipped = build(Path(argv[0]))
    print(f"{len(skipped)} record part(s) could not be used")
    for ident, package, why in skipped:
        print(f"  {ident} {package}: {why}")
    if not table["advisories"]:
        print("No advisory for any curated package was found; the data file was not changed.")
        return 1
    OUTPUT.write_text(dumps(table), encoding="utf-8", newline="\n")
    rows = sum(len(v) for v in table["advisories"].values())
    print(f"{rows} rows as of {table['as_of']}, {OUTPUT.stat().st_size} bytes written to {OUTPUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
