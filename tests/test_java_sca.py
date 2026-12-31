"""JAVA-SCA-001..006. The advisory rows here are made up."""
from __future__ import annotations

import json
import sys
import time
import zipfile

import pytest

import main
from checks.javaengine import jar_files, maven_version, sca
from tests.javaengine_util import fresh_model, write_tree
from tools import refresh_java_advisories, refresh_java_boot_versions

ORDER = ["1.0-alpha", "1.0-beta", "1.0-milestone", "1.0-rc", "1.0-SNAPSHOT", "1.0", "1.0-sp", "1.0.1", "1.1", "1.9",
         "1.10", "2.0.RC1", "2.0"]


@pytest.mark.parametrize("low, high", list(zip(ORDER, ORDER[1:])))
def test_version_order(low, high):
    assert maven_version.parse(low) < maven_version.parse(high)


@pytest.mark.parametrize("a, b", [("1.0", "1.0.0"), ("1.0", "1.0.Final"), ("1.0", "1.0-ga"), ("1.0", "1"),
                                  ("5.3.39.RELEASE", "5.3.39"), ("1.0a1", "1.0-alpha-1"), ("1.0-CR1", "1.0-rc1")])
def test_version_equal(a, b):
    assert maven_version.parse(a) == maven_version.parse(b)


@pytest.mark.parametrize("text", ["[1.0,)", "1.+", "${x}", "LATEST", "", None, "1-" * 500])
def test_not_a_version(text):
    assert maven_version.parse(text) is None


def test_ranges():
    spec = ">=2.0,<2.15.0||<1.9"
    for inside in ("2.0", "2.14.1", "2.15.0-rc1", "1.8"):
        assert maven_version.in_range(spec, maven_version.parse(inside)), inside
    for outside in ("2.15.0", "1.9", "3.0"):
        assert not maven_version.in_range(spec, maven_version.parse(outside)), outside
    assert maven_version.parse_range("about 2") is None


def row(package, affected="<2.0", severity="high"):
    return {"package": package, "ghsa": "GHSA-test-" + package.split(":")[1], "cve": None,
            "url": "https://example.org/advisory", "affected": affected, "fixed": ["2.0"], "severity": severity,
            "summary": "made-up flaw"}


@pytest.fixture
def table(tmp_path, monkeypatch):
    def install(*rows, boot=None):
        data = tmp_path / "_data"
        data.mkdir(exist_ok=True)
        (data / "a.json").write_text(json.dumps({"as_of": "2026-01-02", "source": "test", "license": "CC-BY-4.0",
                                                 "advisories": list(rows)}), encoding="utf-8")
        (data / "b.json").write_text(json.dumps({"boot": boot or {}}), encoding="utf-8")
        monkeypatch.setattr(sca, "ADVISORY_PATH", data / "a.json")
        monkeypatch.setattr(sca, "BOOT_PATH", data / "b.json")
    return install


@pytest.fixture(autouse=True)
def emptied(table):
    """Every test starts with nothing bundled, so none depends on the real data."""
    table()


def scan(tmp_path, files):
    root = tmp_path / "app"
    write_tree(root, files)
    model = fresh_model(root)
    return sca.check(model, []), model


def of(found, number):
    return [f for f in found if f.check_id == f"JAVA-SCA-00{number}"]


def dep(group, artifact, version=None, extra=""):
    v = f"<version>{version}</version>" if version else ""
    return (f"<dependency><groupId>{group}</groupId><artifactId>{artifact}</artifactId>{v}{extra}</dependency>\n")


def pom(deps="", head="", version="1.0.0"):
    return (f"<project>\n<groupId>org.example</groupId><artifactId>app</artifactId><version>{version}</version>\n"
            f"{head}\n<dependencies>\n{deps}</dependencies>\n</project>\n")


def parent(version, artifact="spring-boot-starter-parent", group="org.springframework.boot"):
    return (f"<parent>\n<groupId>{group}</groupId><artifactId>{artifact}</artifactId>\n"
            f"<version>{version}</version>\n</parent>")


def line_of(text, needle):
    return next(i for i, x in enumerate(text.split("\n"), 1) if needle in x)


# -- 001 -------------------------------------------------------------------------------------------------------------
def test_advisory_on_a_vulnerable_version_only(tmp_path, table):
    table(row("org.example:lib"), row("org.example:other"))
    text = pom(dep("org.example", "lib", "1.5") + dep("org.example", "other", "2.0"))
    found, model = scan(tmp_path, {"pom.xml": text})
    (f,) = of(found, 1)
    assert (f.file, f.line, f.confidence, f.severity) == ("pom.xml", line_of(text, "lib"), None, "high")
    assert any("2026-01-02" in n and "curated" in n for n in model.notes)
    assert not of(found, 3)


def test_advisory_through_property_and_managed_version(tmp_path, table):
    table(row("org.example:lib"), row("org.example:pinned"))
    root = pom("", "<properties><lib.version>1.1</lib.version></properties><packaging>pom</packaging>"
               "<modules><module>web</module></modules><dependencyManagement><dependencies>\n"
               + dep("org.example", "pinned", "1.2") + "</dependencies></dependencyManagement>")
    child = ("<project>" + parent("1.0.0", "app", "org.example") + "<artifactId>web</artifactId>\n<dependencies>\n"
             + dep("org.example", "lib", "${lib.version}") + dep("org.example", "pinned")
             + "</dependencies></project>")
    found, _ = scan(tmp_path, {"pom.xml": root, "web/pom.xml": child})
    got = sorted((f.file, f.line, f.confidence) for f in of(found, 1))
    assert got == [("pom.xml", line_of(root, "pinned"), None), ("web/pom.xml", line_of(child, "lib.version"), None)]


def test_advisory_in_a_profile_is_review_and_test_scope_left_out(tmp_path, table):
    table(row("org.example:lib"), row("org.example:t"))
    text = pom(dep("org.example", "t", "1.0", "<scope>test</scope>"),
               "<profiles><profile><id>x</id><dependencies>\n" + dep("org.example", "lib", "1.0")
               + "</dependencies></profile></profiles>")
    found, _ = scan(tmp_path, {"pom.xml": text})
    (f,) = of(found, 1)
    assert "lib" in f.title and f.confidence == "REVIEW"


def test_gradle_advisory_with_variable_and_catalog(tmp_path, table):
    table(row("org.example:lib"), row("org.example:cat"))
    build = ("plugins { id 'java' }\next {\n    libVersion = '1.4'\n}\ndependencies {\n"
             '    implementation "org.example:lib:${libVersion}"\n    implementation libs.cat\n}\n')
    toml = '[libraries]\ncat = { module = "org.example:cat", version = "1.0" }\n'
    found, _ = scan(tmp_path, {"build.gradle": build, "gradle/libs.versions.toml": toml})
    got = sorted((f.file, f.line, f.confidence) for f in of(found, 1))
    assert got == [("build.gradle", 6, None), ("gradle/libs.versions.toml", 2, None)]


def test_boot_managed_version_from_the_table(tmp_path, table):
    boot = {"3.4.1": {"org.example:lib": "1.0"}}
    table(row("org.example:lib"), boot=boot)
    text = pom(dep("org.example", "lib"), parent("3.4.1"))
    found, _ = scan(tmp_path, {"pom.xml": text})
    (f,) = of(found, 1)
    assert (f.line, f.confidence) == (line_of(text, "<artifactId>lib"), None)
    assert not of(found, 3)
    # an override property may change what Boot manages
    over = pom(dep("org.example", "lib"), parent("3.4.1") + "<properties><lib.version>9</lib.version></properties>")
    found, _ = scan(tmp_path / "o", {"pom.xml": over})
    assert of(found, 1)[0].confidence == "REVIEW"
    # a Boot version that is not in the table stays unchecked
    found, _ = scan(tmp_path / "n", {"pom.xml": pom(dep("org.example", "lib"), parent("3.9.9"))})
    assert not of(found, 1)
    assert "org.example:lib" in of(found, 3)[0].description


# -- 003 -------------------------------------------------------------------------------------------------------------
def test_one_review_for_versions_from_outside(tmp_path, table):
    table(row("org.example:lib"))
    text = pom(dep("org.example", "lib") + dep("org.example", "b") + dep("org.example", "c", "${nowhere}")
               + dep("org.springframework.boot", "spring-boot-starter-web"), parent("3.5.0"))
    found, _ = scan(tmp_path, {"pom.xml": text})
    (f,) = [x for x in of(found, 3) if x.title.startswith("Dependency versions")]
    assert f.confidence == "REVIEW" and "2 dependency version(s) come from outside" in f.description
    assert "spring-boot-starter-parent:3.5.0" in f.description and "org.example:c" in f.description
    assert "Advisories are on file for: org.example:lib" in f.description
    assert "spring-boot-starter-web" not in f.description     # it has Boot's own version


@pytest.mark.parametrize("files", [
    {"pom.xml": pom(dep("org.example", "lib", "3.0"))},
    {"pom.xml": "<project><dependencies>"},
    {"pom.xml": pom(dep("org.example", "lib"), parent("3.5.0"))},
    {"build.gradle": "dependencies {\n    implementation libs.unknown\n}\n"},
])
def test_no_data_is_never_clean(tmp_path, files):
    found, model = scan(tmp_path, files)          # the shipped, empty table
    hits = [f for f in of(found, 3) if f.title == "Known vulnerabilities were not checked"]
    assert len(hits) == 1 and hits[0].confidence == "REVIEW" and "--sca" in hits[0].description
    assert sca.NO_DATA in model.notes


def test_unreadable_table_is_never_clean(tmp_path, monkeypatch):
    monkeypatch.setattr(sca, "ADVISORY_PATH", tmp_path / "missing.json")
    found, model = scan(tmp_path, {"pom.xml": pom(dep("org.example", "lib", "1.0"))})
    assert "could not be read" in of(found, 3)[0].description
    assert any("run --sca" in n for n in model.notes)


def test_no_dependencies_no_finding(tmp_path):
    found, model = scan(tmp_path, {"pom.xml": pom()})
    assert not found and sca.NO_DATA not in model.notes


@pytest.mark.parametrize("code", [False, True])
def test_command_line_report_says_not_checked(tmp_path, monkeypatch, capsys, code):
    files = {"pom.xml": pom(dep("org.example", "lib", "1.0"))}
    if code:
        files["src/main/java/org/example/A.java"] = "package org.example;\nclass A {}\n"
    write_tree(tmp_path / "app", files)
    out, page = tmp_path / "out.json", tmp_path / "out.html"
    monkeypatch.setattr(sys, "argv", ["main.py", str(tmp_path / "app"), "--json", str(out), "--html", str(page)])
    main.main()
    text, html = out.read_text(encoding="utf-8"), page.read_text(encoding="utf-8")
    for report in (text, html):
        assert "Known vulnerabilities were not checked" in report
        assert "known advisories were not checked; run --sca" in report
    assert "JAVA-SCA-003" in text and "JAVA-FW-001" in text


def test_one_finding_per_place(tmp_path):
    found, _ = scan(tmp_path, {"pom.xml": pom(dep("org.example", "lib"))})
    (f,) = of(found, 3)
    assert f.title == "Known vulnerabilities were not checked" and "org.example:lib" in f.description


# -- 002 -------------------------------------------------------------------------------------------------------------
def test_end_of_life_boot_and_framework(tmp_path):
    text = pom(dep("org.springframework", "spring-web", "${spring.version}")
               + dep("org.springframework", "spring-core", "${spring.version}"),
               parent("2.7.18") + "\n<properties>\n<spring.version>5.3.39.RELEASE</spring.version>\n</properties>")
    found, _ = scan(tmp_path, {"pom.xml": text})
    got = {f.line: f for f in of(found, 2)}
    assert set(got) == {line_of(text, "<version>2.7.18"), line_of(text, "<spring.version>")}
    assert "support ended June 2023" in got[line_of(text, "<version>2.7.18")].description
    assert all(f.confidence is None for f in got.values())


def test_supported_lines_and_lts_java_are_quiet(tmp_path):
    files = {"pom.xml": pom(dep("org.springframework", "spring-web", "7.0.1"),
                            parent("4.1.0") + "<properties><java.version>17</java.version></properties>"),
             "Dockerfile": "FROM eclipse-temurin:8-jre\n"}
    found, _ = scan(tmp_path, files)
    assert not of(found, 2)


def test_java_levels(tmp_path):
    files = {"pom.xml": pom("", "<properties><maven.compiler.source>1.7</maven.compiler.source></properties>"),
             "Dockerfile": "FROM maven:3-eclipse-temurin-17 AS build\nFROM openjdk:16-jdk-slim\n",
             ".java-version": "11\n"}
    found, _ = scan(tmp_path, files)
    got = {(f.file, f.confidence, f.severity) for f in of(found, 2)}
    assert got == {("pom.xml", "REVIEW", "medium"), ("Dockerfile", None, "low")}


# -- 004 -------------------------------------------------------------------------------------------------------------
def test_moving_versions(tmp_path):
    root = pom("", "<packaging>pom</packaging><modules><module>a</module><module>b</module></modules>")
    a = ("<project>" + parent("1.0.0", "app", "org.example") + "<artifactId>a</artifactId>\n<dependencies>\n"
         + dep("org.example", "b", "1.0.0-SNAPSHOT") + dep("org.example", "self", "${project.version}")
         + dep("org.other", "snap", "2.0-SNAPSHOT") + dep("org.other", "range", "[1.0,)")
         + dep("org.other", "exact", "[1.0]") + dep("org.other", "latest", "LATEST") + "</dependencies></project>")
    b = "<project>" + parent("1.0.0", "app", "org.example") + "<artifactId>b</artifactId></project>"
    found, _ = scan(tmp_path, {"pom.xml": root, "a/pom.xml": a, "b/pom.xml": b})
    got = {f.title.split(": ", 1)[1]: f.confidence for f in of(found, 4)}
    assert got == {"org.other:snap 2.0-SNAPSHOT": None, "org.other:range [1.0,)": None,
                   "org.other:latest LATEST": None}


def test_snapshot_in_a_snapshot_build_is_review(tmp_path):
    found, _ = scan(tmp_path, {"pom.xml": pom(dep("org.other", "snap", "2-SNAPSHOT"), version="1-SNAPSHOT")})
    assert [f.confidence for f in of(found, 4)] == ["REVIEW"]


def test_gradle_dynamic(tmp_path):
    build = "dependencies {\n    implementation 'org.example:a:1.+'\n    implementation 'org.example:b:1.2'\n}\n"
    found, _ = scan(tmp_path, {"build.gradle": build})
    assert [(f.line, f.confidence) for f in of(found, 4)] == [(2, None)]


# -- 005 -------------------------------------------------------------------------------------------------------------
def test_repositories_over_http(tmp_path):
    head = ("<repositories>\n<repository><url>http://user:secretpw@repo.example.org/m2</url></repository>\n"
            "<repository><url>http://localhost:8081/m2</url></repository>\n"
            "<repository><url>https://repo.example.org/m2</url></repository>\n</repositories>")
    found, _ = scan(tmp_path, {"pom.xml": pom("", head)})
    (f,) = of(found, 5)
    assert f.confidence is None and "secretpw" not in f.description


def test_gradle_repositories_and_maven_local(tmp_path):
    build = ("// url 'http://comment.example.org'\nrepositories {\n    mavenLocal()\n"
             "    maven { url 'http://repo.example.org/m2' }\n}\n"
             "publishing { repositories { maven { url 'https://x.example.org' } } }\n"
             "task x { doLast { println 'http://docs.example.org' } }\n")
    found, _ = scan(tmp_path, {"build.gradle": build})
    assert sorted((f.line, f.confidence or "") for f in of(found, 5)) == [(3, "REVIEW"), (4, "")]


def test_wrappers(tmp_path):
    props = "distributionUrl=http\\://dist.example.org/gradle.zip\n"
    good = "distributionUrl=https\\://dist.example.org/gradle.zip\ndistributionSha256Sum=ab\n"
    found, _ = scan(tmp_path, {"gradle/wrapper/gradle-wrapper.properties": props,
                               ".mvn/wrapper/maven-wrapper.properties": "distributionUrl=https://d.example.org/m.zip\n",
                               "x/gradle/wrapper/gradle-wrapper.properties": good})
    got = sorted((f.confidence or "", f.severity) for f in of(found, 5))
    assert got == [("", "medium"), ("REVIEW", "low")]


# -- 006 -------------------------------------------------------------------------------------------------------------
def jar(path, entries):
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as z:
        for name, text in entries.items():
            z.writestr(name, text)


def test_jars(tmp_path, table):
    table(row("org.example:lib"))
    root = tmp_path / "app"
    jar(root / "lib/lib-1.0.jar", {"META-INF/maven/org.example/lib/pom.properties":
                                 "groupId=org.example\nartifactId=lib\nversion=1.0\n"})
    jar(root / "lib/mystery.jar", {"META-INF/MANIFEST.MF": "Implementation-Title: Thing\nImplementation-Version: 3\n"})
    (root / "lib/broken.jar").write_bytes(b"PK\x03\x04not a zip")
    jar(root / "lib/sys.jar", {"a": "b"})
    jar(root / "gradle/wrapper/gradle-wrapper.jar", {"a": "b"})
    jar(root / "src/test/resources/t.jar", {"a": "b"})
    text = pom(dep("com.example", "sys", "1", "<scope>system</scope><systemPath>${basedir}/lib/sys.jar</systemPath>"))
    found, _ = scan(tmp_path, {"pom.xml": text})
    assert [(f.file, f.confidence) for f in of(found, 1)] == [("lib", None)]
    got = {f.file: f for f in of(found, 6)}
    assert set(got) == {"pom.xml", "lib"}                         # the folder: a jar is never quoted
    assert "2 jar file(s)" in got["lib"].description and "Thing 3" in got["lib"].description
    assert "lib/mystery.jar" in got["lib"].description
    assert "versions and known vulnerabilities were not checked" in got["lib"].description
    assert all(f.confidence == "REVIEW" for f in got.values())


# -- tools -----------------------------------------------------------------------------------------------------------
LOG4 = "org.apache.logging.log4j:log4j-core"


def record(ident="GHSA-made-up", events=None, severity="CRITICAL", kind="ECOSYSTEM", name=LOG4, **more):
    events = events or [{"introduced": "2.0"}, {"fixed": "2.5"}, {"introduced": "0"}, {"last_affected": "1.1"}]
    out = {"id": ident, "aliases": ["CVE-0000-1"], "summary": "made up " * 20, "modified": "2026-03-04T05:06:07Z",
           "database_specific": {"severity": severity} if severity else {},
           "affected": [{"package": {"ecosystem": "Maven", "name": name},
                         "ranges": [{"type": kind, "events": events}]}]}
    return {**out, **more}


def build_from(tmp_path, monkeypatch, *records, raw=()):
    archive = tmp_path / "all.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
        for i, got in enumerate(records):
            z.writestr(f"{i}.json", json.dumps(got))
        for name, data in raw:
            z.writestr(name, data)
    out = tmp_path / "advisories.json"
    monkeypatch.setattr(refresh_java_advisories, "OUTPUT", out)
    assert refresh_java_advisories.main([str(archive)]) == 0
    monkeypatch.setattr(sca, "ADVISORY_PATH", out)
    return json.loads(out.read_text(encoding="utf-8")), sca.load_advisories()


def test_refresh_advisories_reads_a_local_archive(tmp_path, monkeypatch):
    data, (packages, head, missing, _) = build_from(
        tmp_path, monkeypatch, record(), record("GHSA-gone", withdrawn="2026-01-01"), record("GRADLE-2000-1"),
        record("GHSA-elsewhere", name="org.example:not-curated", modified="2026-05-06T00:00:00Z"))
    assert not missing and data["as_of"] == "2026-05-06" and "2026-05-06" in head and "curated" in head
    assert (data["source"], data["license"]) == ("GitHub Advisory Database", "CC-BY-4.0")
    assert all(data[k] for k in ("source_url", "retrieved_from", "license_url", "changes"))
    (row,) = packages[LOG4]
    assert (row["affected"], row["fixed"], row["severity"]) == (">=2.0,<2.5||<=1.1", ["2.5"], "critical")
    assert (row["ghsa"], row["cve"]) == ("GHSA-made-up", "CVE-0000-1")
    assert row["url"] == "https://github.com/advisories/GHSA-made-up" and len(row["summary"]) <= 60
    assert packages["org.yaml:snakeyaml"] == []                     # selected, nothing recorded


def test_unknown_severity_is_said(tmp_path, monkeypatch):
    build_from(tmp_path, monkeypatch, record(severity=None))
    (f,) = of(scan(tmp_path, {"pom.xml": pom(dep(*LOG4.split(":"), "2.1"))})[0], 1)
    assert "severity unknown" in f.description


def test_what_the_tool_cannot_use_is_printed_and_not_counted_as_covered(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(refresh_java_advisories, "MAX_RECORD", 2000)
    data, (packages, head, _, _) = build_from(
        tmp_path, monkeypatch, record(),
        record("GHSA-semver", kind="SEMVER", name="org.yaml:snakeyaml"),
        record("GHSA-odd", events=[{"introduced": "x y"}], name="commons-io:commons-io"),
        raw=[("big.json", " " * 3000)])
    printed = capsys.readouterr().out
    assert all(x in printed for x in ("GHSA-semver", "GHSA-odd", "big.json"))
    assert "org.yaml:snakeyaml" not in packages and "commons-io:commons-io" not in packages
    assert "org.yaml:snakeyaml" in head and data["partly_read"] == ["commons-io:commons-io", "org.yaml:snakeyaml"]


def test_the_archive_is_capped(tmp_path, monkeypatch):
    monkeypatch.setattr(refresh_java_advisories, "MAX_TOTAL", 100)
    with pytest.raises(ValueError):
        build_from(tmp_path, monkeypatch, record())


def boot_from(tmp_path, monkeypatch, files):
    write_tree(tmp_path / "poms", files)
    monkeypatch.setattr(refresh_java_boot_versions, "OUTPUT", tmp_path / "boot.json")
    assert refresh_java_boot_versions.main([str(tmp_path / "poms")]) == 0
    monkeypatch.setattr(sca, "BOOT_PATH", tmp_path / "boot.json")
    return json.loads((tmp_path / "boot.json").read_text(encoding="utf-8")), sca.load_boot()[0]


def boot_pom(jackson="2.13.4", extra=""):
    return ('<?xml version="1.0" encoding="UTF-8"?>\n<project xmlns="http://maven.apache.org/POM/4.0.0">'
            "<properties><l.version>2.1</l.version></properties><dependencyManagement><dependencies>"
            + dep("org.yaml", "snakeyaml", "${l.version}") + dep("org.springframework", "spring-framework-bom", "6.9")
            + dep("com.fasterxml.jackson", "jackson-bom", jackson) + extra
            + "</dependencies></dependencyManagement></project>")


def test_refresh_boot_versions_reads_local_poms(tmp_path, monkeypatch, capsys):
    data, table = boot_from(tmp_path, monkeypatch, {
        "spring-boot-dependencies-9.9.0.pom": boot_pom(),
        "2.0.0.RELEASE.pom": boot_pom("2.13.4.20221013"),
        "9.9.1.pom": '<!DOCTYPE project [<!ENTITY a "b">]>\n<project/>'})
    assert set(table) == {"9.9.0", "2.0.0.RELEASE"} and "9.9.1.pom" in capsys.readouterr().out
    got = table["9.9.0"]
    assert got["org.yaml:snakeyaml"] == "2.1" and got["org.springframework:spring-web"] == "6.9"
    assert got["com.fasterxml.jackson.core:jackson-databind"] == "2.13.4"
    # the BOM 2.13.4.20221013 manages databind 2.13.4.2, so its number names no part
    assert "com.fasterxml.jackson.core:jackson-databind" not in table["2.0.0.RELEASE"]
    assert data["license"] == "Apache-2.0" and all(data[k] for k in ("source", "source_url", "license_url", "changes",
                                                                     "as_of"))


# -- review round 1 ------------------------------------------------------------------------------------------------
LOG4J = ("org.apache.logging.log4j", "log4j-core")
LOG4J_NAME = ":".join(LOG4J)


def gradle(line, extra=""):
    return extra + "dependencies {\n    " + line + "\n}\n"


@pytest.mark.parametrize("files", [
    {"build.gradle": "sourceCompatibility" + " " * 40000 + "x\n"},
    {"build.gradle": "id" + " " * 40000 + "x\nid('org.springframework.boot')" + " " * 40000 + "x\n"},
    {"pom.xml": pom(dep("org.example", "lib", "${" * 20000))},
])
def test_long_lines_stay_fast(tmp_path, files):
    root = tmp_path / "app"
    write_tree(root, files)
    model = fresh_model(root)
    start = time.time()
    sca.check(model, [])
    assert time.time() - start < 10


@pytest.mark.parametrize("files", [
    {"pom.xml": pom(dep(*LOG4J, "[2.14.1]"))},
    {"build.gradle": gradle("implementation 'org.apache.logging.log4j:log4j-core:2.14.1!!'")},
    {"build.gradle": gradle("implementation 'org.apache.logging.log4j:log4j-core:[2.14.1]'")},
])
def test_an_exact_version_in_another_spelling_is_judged(tmp_path, table, files):
    table(row(LOG4J_NAME, "<2.15.0"))
    found, _ = scan(tmp_path, files)
    (f,) = of(found, 1)
    assert f.confidence is None and "2.14.1" in f.title and not of(found, 4)


@pytest.mark.parametrize("files", [
    {"pom.xml": pom(dep(*LOG4J, "[2.0,2.14.1]"))},
    {"build.gradle": gradle("implementation 'org.apache.logging.log4j:log4j-core:2.14.+'")},
    {"build.gradle": gradle("implementation 'org.apache.logging.log4j:log4j-core:latest.release'")},
])
def test_a_moving_version_is_named_as_not_checked(tmp_path, table, files):
    table(row(LOG4J_NAME, "<2.15.0"))
    found, _ = scan(tmp_path, files)
    assert of(found, 4) and not of(found, 1)
    (f,) = of(found, 3)
    assert "not checked" in f.description and LOG4J_NAME in f.description


def test_a_closed_range_is_not_described_as_the_newest(tmp_path):
    found, _ = scan(tmp_path, {"pom.xml": pom(dep("org.example", "lib", "[1.0,2.0]"))})
    assert "inside it" in of(found, 4)[0].description


@pytest.mark.parametrize("line", [
    "implementation platform('org.apache.logging.log4j:log4j-bom:2.20.0')",
    "implementation(platform(\"org.apache.logging.log4j:log4j-bom:2.20.0\"))",
    "implementation enforcedPlatform('org.apache.logging.log4j:log4j-bom:2.20.0')",
    "implementation platform libs.log4j.bom",
    "implementation platform project(':bom')",
])
def test_a_platform_makes_the_version_review(tmp_path, table, line):
    table(row(LOG4J_NAME, "<2.15.0"))
    build = gradle(line + "\n    implementation 'org.apache.logging.log4j:log4j-core:2.14.1'")
    found, _ = scan(tmp_path, {"build.gradle": build})
    assert [f.confidence for f in of(found, 1)] == ["REVIEW"]


def test_imported_framework_bom_gives_end_of_life(tmp_path):
    text = pom(dep("org.springframework", "spring-webmvc"),
               "<properties><spring.version>4.3.30.RELEASE</spring.version></properties><dependencyManagement>"
               "<dependencies>\n" + dep("org.springframework", "spring-framework-bom", "${spring.version}",
                                        "<type>pom</type><scope>import</scope>")
               + "</dependencies></dependencyManagement>")
    found, _ = scan(tmp_path, {"pom.xml": text})
    (f,) = of(found, 2)
    assert f.confidence is None and f.line == line_of(text, "spring-framework-bom") and "4.3.30" in f.title


HTTP = "http://nexus.corp.example"


@pytest.mark.parametrize("files, line, confidence", [
    ({"build.gradle": 'repositories {\n maven {\n  url = "${nexusUrl}/releases"\n  allowInsecureProtocol = true\n }\n}\n',
      "gradle.properties": f"nexusUrl={HTTP}\n"}, 3, "REVIEW"),
    ({"build.gradle": f"def repo = '{HTTP}/m2'\nrepositories {{\n maven {{\n  url repo\n  allowInsecureProtocol true\n }}\n}}\n"},
     4, None),
    ({"build.gradle.kts": f'val repo = "{HTTP}/m2"\nrepositories {{\n maven {{\n  url = uri(repo)\n }}\n}}\n'}, 4, None),
    ({"build.gradle": "repositories {\n maven {\n  url = findProperty('r')\n  allowInsecureProtocol = true\n }\n}\n"},
     4, "REVIEW"),
])
def test_insecure_repository_through_a_variable(tmp_path, files, line, confidence):
    found, _ = scan(tmp_path, files)
    assert [(f.line, f.confidence) for f in of(found, 5)] == [(line, confidence)]


def test_repository_url_from_a_parent_property(tmp_path):
    root = pom("", "<packaging>pom</packaging><modules><module>a</module></modules>"
               f"<properties><r>{HTTP}</r></properties>")
    child = ("<project>" + parent("1.0.0", "app", "org.example") + "<artifactId>a</artifactId>\n<repositories>"
             "<repository><url>${r}/m2</url></repository></repositories></project>")
    found, _ = scan(tmp_path, {"pom.xml": root, "a/pom.xml": child})
    assert [f.file for f in of(found, 5)] == ["a/pom.xml"]


def not_checked(found):
    return [f for f in of(found, 3) if "not checked" in f.title + f.description
            or "not compared" in f.description or "Not in the bundled" in f.description]


@pytest.mark.parametrize("data", [False, True])
@pytest.mark.parametrize("files, named", [
    ({"build.gradle": gradle("testImplementation 'org.example:only-test:1.0'")}, "org.example:only-test"),
    ({"pom.xml": pom(dep("org.example", "only-test", "1.0", "<scope>test</scope>"))}, "org.example:only-test"),
    ({"pom.xml": pom("", parent("1.0", "corp-parent", "com.corp"))}, "com.corp:corp-parent"),
    ({"pom.xml": pom(dep("org.example", "uncovered", "1.0"))}, "org.example:uncovered"),
])
def test_what_is_not_covered_is_said(tmp_path, table, files, named, data):
    if data:
        table(row("org.example:lib"))
    found, _ = scan(tmp_path, files)
    hits = [f for f in of(found, 3) if f.title == "Known vulnerabilities were not checked"]
    assert len(hits) == 1
    if data:
        assert named in hits[0].description


def test_a_library_with_the_name_of_a_module_is_still_named(tmp_path, table):
    table(row("org.example:lib"))
    found, _ = scan(tmp_path, {"pom.xml": pom(dep("com.other", "app", "1.0"))})       # the module is org.example:app
    assert "com.other:app" in of(found, 3)[0].description


def test_a_selected_package_without_advisories_is_covered(tmp_path, table, monkeypatch):
    table(row("org.example:lib"))
    data = json.loads(sca.ADVISORY_PATH.read_text(encoding="utf-8"))
    sca.ADVISORY_PATH.write_text(json.dumps({**data, "packages": ["org.example:quiet"]}), encoding="utf-8")
    found, _ = scan(tmp_path, {"pom.xml": pom(dep("org.example", "quiet", "1.0") + dep("org.example", "lib", "3.0"))})
    assert not of(found, 3) and not of(found, 1)


# -- rules that the first tests did not hold ---------------------------------------------------------------------------
def test_boot_itself_is_judged_once_per_place(tmp_path, table):
    table(row("org.springframework.boot:spring-boot"))
    files = {"a/pom.xml": pom("", parent("1.5.0")), "b/pom.xml": pom("", parent("1.5.0"))}
    found, _ = scan(tmp_path, files)
    assert sorted(f.file for f in of(found, 1)) == ["a/pom.xml", "b/pom.xml"]
    assert all(f.confidence is None for f in of(found, 1))


def test_worst_severity_first(tmp_path, table):
    low = {**row("org.example:lib", severity="low"), "ghsa": "GHSA-a-low"}
    crit = {**row("org.example:lib", severity="critical"), "ghsa": "GHSA-z-crit"}
    table(low, crit)
    (f,) = of(scan(tmp_path, {"pom.xml": pom(dep("org.example", "lib", "1.0"))})[0], 1)
    assert f.severity == "high" and f.description.index("GHSA-z-crit") < f.description.index("GHSA-a-low")


@pytest.mark.parametrize("files", [
    {"pom.xml": pom("", "<dependencyManagement><dependencies>\n" + dep("org.example", "lib", "1.0")
                    + "</dependencies></dependencyManagement>")},
    {"build.gradle": gradle("implementation 'org.example:lib:1.0'\n    constraints { }")},
    {"build.gradle": "if (project.hasProperty('x')) {\n    dependencies {\n        implementation 'org.example:lib:1.0'\n"
                     "    }\n}\n"},
    {"pom.xml": pom(dep("org.example", "lib"), parent("3.4.1") + "<dependencyManagement><dependencies>"
                    + dep("com.corp", "corp-bom", "1", "<type>pom</type><scope>import</scope>")
                    + "</dependencies></dependencyManagement>")},
])
def test_an_unproven_version_is_review(tmp_path, table, files):
    table(row("org.example:lib"), boot={"3.4.1": {"org.example:lib": "1.0"}})
    found, _ = scan(tmp_path, files)
    assert [f.confidence for f in of(found, 1)] == ["REVIEW"]


def test_a_jar_that_bundles_several_libraries_is_review(tmp_path, table):
    table(row("org.example:lib"))
    jar(tmp_path / "app/lib/fat.jar", {
        "META-INF/maven/org.example/lib/pom.properties": "groupId=org.example\nartifactId=lib\nversion=1.0\n",
        "META-INF/maven/org.example/o/pom.properties": "groupId=org.example\nartifactId=o\nversion=1.0\n"})
    found, _ = scan(tmp_path, {})
    assert [f.confidence for f in of(found, 1)] == ["REVIEW"]
    (f,) = of(found, 3)
    assert "org.example:o 1.0 (lib/fat.jar)" in f.description


def test_bundled_end_of_support_dates():
    products = sca._eol_table()[0]
    got = {p: {r.get("line") or "below " + r["below"]: r["eol"] for r in rows} for p, rows in products.items()}
    boot, framework, java = got["spring-boot"], got["spring-framework"], got["java"]
    assert [boot[x] for x in ("2.1", "2.7", "3.0", "3.1", "3.2", "4.0")] == [
        "2019-10", "2023-06", "2023-12", "2024-06", "2024-12", "2026-12"]
    assert [framework[x] for x in ("below 5.2", "6.0", "6.1", "6.2")] == ["2020-12", "2024-06", "2025-06", "2026-06"]
    assert [java[x] for x in ("22", "23", "24", "26")] == ["2024-09", "2025-03", "2025-09", "2026-09"]
    assert not {"4.1", "4.2"} & set(boot) and "7.0" not in framework and "25" not in java
    assert all(r["source"].startswith("https://endoflife.date/") for rows in products.values() for r in rows)
    assert sca._ended(products["spring-framework"], "3.2.18") == "support ended before or in December 2020"


def test_eol_in_the_future_is_quiet_and_past_is_not():
    rows = [{"line": "1.0", "eol": "2999-01"}, {"line": "2.0", "eol": "2000-01"}]
    assert sca._ended(rows, "1.0.1") is None and sca._ended(rows, "2.0.1") == "support ended January 2000"


@pytest.mark.parametrize("files", [
    {"build.gradle": "sourceCompatibility = JavaVersion.VERSION_1_7\n"},
    {".sdkmanrc": "java=7.0.352-zulu\n"},
    {".devcontainer/Dockerfile": "FROM eclipse-temurin:7\n"},
])
def test_java_level_from_tool_files_is_review(tmp_path, files):
    found, _ = scan(tmp_path, files)
    assert [f.confidence for f in of(found, 2)] == ["REVIEW"]


@pytest.mark.parametrize("version, severity", [("1.5.22", "high"), ("2.7.18", "medium")])
def test_boot_end_of_life_severity(tmp_path, version, severity):
    found, _ = scan(tmp_path, {"pom.xml": pom("", parent(version))})
    assert [f.severity for f in of(found, 2)] == [severity]


def test_unreadable_build_is_named_when_there_is_data(tmp_path, table):
    table(row("org.example:lib"))
    found, _ = scan(tmp_path, {"pom.xml": "<project><dependencies>"})
    assert "could not be read" in of(found, 3)[0].description


def test_gradle_says_there_is_no_data(tmp_path):
    found, model = scan(tmp_path, {"build.gradle": gradle("implementation 'org.example:lib:1.0'")})
    assert sca.NO_DATA in model.notes
    assert [f for f in of(found, 3) if f.title == "Known vulnerabilities were not checked"]


def test_unidentified_jars_are_said_once(tmp_path):
    jar(tmp_path / "app/lib/x.jar", {"a": "b"})
    found, _ = scan(tmp_path, {})
    assert [f.check_id for f in found] == ["JAVA-SCA-006"]
    assert "known vulnerabilities were not checked" in found[0].description


def test_a_jar_that_names_its_library_is_named_without_data(tmp_path):
    jar(tmp_path / "app/lib/lib-1.0.jar", {"META-INF/maven/org.example/lib/pom.properties":
                                     "groupId=org.example\nartifactId=lib\nversion=1.0\n"})
    found, model = scan(tmp_path, {})
    assert sca.NO_DATA in model.notes and "org.example:lib 1.0 (lib/lib-1.0.jar)" in of(found, 3)[0].description


# -- the line for jar files ----------------------------------------------------------------------------------------
def whole_scan(tmp_path, monkeypatch, capsys, *extra):
    out, page = tmp_path / "out.json", tmp_path / "out.html"
    monkeypatch.setattr(sys, "argv", ["main.py", str(tmp_path / "app"), "--json", str(out), "--html", str(page),
                                      *extra])
    main.main()
    return capsys.readouterr().out, json.loads(out.read_text(encoding="utf-8")), page.read_text(encoding="utf-8")


def binary_jar(path):
    jar(path, {"a": "b"})
    path.write_bytes(b"PK-MARKER-IN-A-JAR\n" + path.read_bytes())


@pytest.mark.parametrize("files", [{}, {"app.py": "print(1)\n", "requirements.txt": "flask\n"}])
def test_a_project_with_only_jars_says_so_everywhere(tmp_path, monkeypatch, capsys, files):
    write_tree(tmp_path / "app", files)
    (tmp_path / "app").mkdir(exist_ok=True)
    for i in range(7):
        binary_jar(tmp_path / f"app/lib/l{i}.jar")
    for rel in ("gradle/wrapper/gradle-wrapper.jar", ".mvn/wrapper/maven-wrapper.jar", "node_modules/x/n.jar",
                "vendor/v.jar", "tests/t.jar"):
        binary_jar(tmp_path / "app" / rel)
    opened = []
    real = zipfile.ZipFile.__init__
    monkeypatch.setattr(zipfile.ZipFile, "__init__", lambda self, *a, **k: (opened.append(a), real(self, *a, **k))[1])
    console, data, page = whole_scan(tmp_path, monkeypatch, capsys)
    (f,) = [f for r in data for f in r["findings"] if f["check_id"] == "JAVA-SCA-006"]
    assert f["description"].startswith("8 jar file(s) in this project: lib/l0.jar")
    assert "and 3 more" in f["description"] and f["file"] == "lib" and f["owasp"]
    for text in (console, page):
        assert "8 jar file(s)" in text and "were not checked" in text and "PK-MARKER" not in text
    assert not opened


def test_jars_in_a_java_project_are_not_quoted_in_the_report(tmp_path, monkeypatch, capsys):
    write_tree(tmp_path / "app", {"pom.xml": pom()})
    binary_jar(tmp_path / "app/src/main/webapp/WEB-INF/lib/x.jar")
    console, data, page = whole_scan(tmp_path, monkeypatch, capsys)
    found = [f for r in data for f in r["findings"] if f["check_id"] == "JAVA-SCA-006"]
    assert len(found) == 1 and "src/main/webapp/WEB-INF/lib/x.jar" in found[0]["description"]
    assert "PK-MARKER" not in page and "were not checked" in console
    assert not [r for r in data if r["framework"] == "jars"]


def test_wrapper_jars_alone_say_nothing(tmp_path, monkeypatch, capsys):
    binary_jar(tmp_path / "app/gradle/wrapper/gradle-wrapper.jar")
    binary_jar(tmp_path / "app/.mvn/wrapper/maven-wrapper.jar")
    _, data, _ = whole_scan(tmp_path, monkeypatch, capsys)
    assert data == []


def test_forced_java_on_only_jars_still_says_so(tmp_path, monkeypatch, capsys):
    binary_jar(tmp_path / "app/x.jar")
    _, data, _ = whole_scan(tmp_path, monkeypatch, capsys, "--language", "java")
    assert [f["check_id"] for r in data for f in r["findings"] if f["check_id"] == "JAVA-SCA-006"]


@pytest.mark.parametrize("files", [
    {"pom.xml": pom(dep("org.example", "lib", "1.0")), "src/main/java/A.java": "class A { }\n"},
    {"app.py": "from flask import Flask\napp = Flask(__name__)\n", "requirements.txt": "flask==3.0.0\n"},
])
def test_a_project_without_jars_is_scanned_as_before(tmp_path, monkeypatch, capsys, files):
    write_tree(tmp_path / "app", files)
    _, with_step, _ = whole_scan(tmp_path, monkeypatch, capsys)
    monkeypatch.setattr(jar_files, "not_checked", lambda target: None)
    _, without_step, _ = whole_scan(tmp_path, monkeypatch, capsys)
    assert with_step == without_step


def test_lockfile_makes_a_dynamic_version_review(tmp_path):
    found, _ = scan(tmp_path, {"build.gradle": gradle("implementation 'org.example:a:1.+'"),
                               "gradle.lockfile": "org.example:a:1.2=runtimeClasspath\n"})
    assert [f.confidence for f in of(found, 4)] == ["REVIEW"]


def test_repository_places(tmp_path):
    profile = pom("", f"<profiles><profile><id>x</id><repositories><repository><url>{HTTP}/m2</url></repository>"
                  "</repositories></profile></profiles>")
    found, _ = scan(tmp_path, {"pom.xml": profile})
    assert [f.confidence for f in of(found, 5)] == ["REVIEW"]
    build = f"apply from: '{HTTP}/x.gradle'\npublishing {{ repositories {{ maven {{ url '{HTTP}/up' }} }} }}\n"
    found, _ = scan(tmp_path / "g", {"build.gradle": build})
    assert [(f.line, f.title) for f in of(found, 5)] == [(1, "Build script applied over plain HTTP")]


def test_large_jar_is_not_opened(tmp_path, monkeypatch):
    jar(tmp_path / "x.jar", {"META-INF/maven/g/a/pom.properties": "groupId=g\nartifactId=a\nversion=1\n"})
    assert sca.read_jar(tmp_path / "x.jar")[0]
    monkeypatch.setattr(sca, "MAX_JAR_BYTES", 10)
    assert sca.read_jar(tmp_path / "x.jar") == ([], "")
    monkeypatch.undo()
    monkeypatch.setattr(type(tmp_path), "is_symlink", lambda self: True)      # a real link needs a privilege
    assert sca.read_jar(tmp_path / "x.jar") == ([], "")


def test_older_spring_boot_finding_is_dropped_only_where_replaced(tmp_path, monkeypatch, capsys):
    write_tree(tmp_path / "app", {
        "pom.xml": pom(dep("org.springframework.boot", "spring-boot-starter-web"), parent("1.5.0")),
        "src/main/java/org/example/A.java": "package org.example;\nimport org.springframework.web.bind.annotation.*;\n"
                                            "@RestController class A { }\n"})
    out = tmp_path / "out.json"
    monkeypatch.setattr(sys, "argv", ["main.py", str(tmp_path / "app"), "--json", str(out)])
    main.main()
    ids = [f["check_id"] for r in json.loads(out.read_text(encoding="utf-8")) for f in r["findings"]]
    assert "JAVA-SCA-002" in ids and "CONFIG-003" not in ids


# -- last review round: what was not read is named, and no version is certain beside it ------------------------------
LOG = "org.apache.logging.log4j:log4j-core:2.14.1"


def unchecked(found):
    return " ".join(f.description for f in of(found, 3))


@pytest.mark.parametrize("name, build", [
    ("build.gradle", "dependencies {\n    implementation Deps.log4j\n    implementation 'org.example:lib:1.0'\n}\n"),
    ("build.gradle.kts", 'dependencies {\n    implementation(Libs.log4j)\n    implementation("org.example:lib:1.0")\n}\n'),
])
def test_an_unresolved_notation_is_named_as_not_checked(tmp_path, table, name, build):
    table(row("org.example:lib"))
    found, _ = scan(tmp_path, {name: build})
    assert ".log4j" in unchecked(found) and "not checked" in unchecked(found)
    assert [f.confidence for f in of(found, 1)] == ["REVIEW"]


@pytest.mark.parametrize("extra", ["<scope>provided</scope>", "<scope>system</scope><systemPath>/x.jar</systemPath>"])
def test_provided_and_system_scope_are_review(tmp_path, table, extra):
    table(row("org.example:lib"))
    managed = ("<dependencyManagement><dependencies>" + dep("org.example", "lib", "1.0", extra)
               + "</dependencies></dependencyManagement>")
    for name, text in (("a", pom(dep("org.example", "lib", "1.0", extra))),
                       ("b", pom(dep("org.example", "lib"), managed))):
        found, _ = scan(tmp_path / name, {"pom.xml": text})
        assert [f.confidence for f in of(found, 1)] == ["REVIEW"]


DECLARES = "dependencies {\n    implementation '" + LOG + "'\n}\n"
FORCE = "configurations.all { resolutionStrategy { force 'org.apache.logging.log4j:log4j-core:2.25.3' } }\n"


@pytest.mark.parametrize("files", [
    {"build.gradle": "apply from: 'v.gradle'\n" + DECLARES, "v.gradle": FORCE},
    {"build.gradle": "apply from: 'v.gradle'\n" + DECLARES,
     "v.gradle": "dependencies { implementation platform('org.apache.logging.log4j:log4j-bom:2.25.3') }\n"},
    {"build.gradle": "apply from: 'https://example.org/v.gradle'\n" + DECLARES},
    {"build.gradle": DECLARES, "init.gradle": "allprojects { " + FORCE + "}\n"},
    {"build.gradle": DECLARES, "buildSrc/src/main/kotlin/C.kt": "fun c() { r.eachDependency { useVersion(v) } }\n"},
    {"settings.gradle": "include 'a'\n", "build.gradle": "subprojects { " + FORCE + "}\n", "a/build.gradle": DECLARES},
])
def test_a_rule_elsewhere_makes_the_version_review(tmp_path, table, files):
    table(row(LOG4J_NAME, "<2.15.0"))
    found, _ = scan(tmp_path, files)
    assert [f.confidence for f in of(found, 1)] == ["REVIEW"]


def test_a_harmless_applied_script_stays_certain(tmp_path, table):
    table(row(LOG4J_NAME, "<2.15.0"))
    found, _ = scan(tmp_path, {"build.gradle": "apply from: 'v.gradle'\n" + DECLARES, "v.gradle": "version = '1'\n"})
    assert [f.confidence for f in of(found, 1)] == [None]


def test_a_profile_property_makes_the_version_review(tmp_path, table):
    table(row("org.example:lib"))
    head = ("<properties><v>1.0</v></properties><profiles><profile><id>x</id><properties><v>3.0</v></properties>"
            "</profile></profiles>")
    found, _ = scan(tmp_path, {"pom.xml": pom(dep("org.example", "lib", "${v}"), head)})
    assert [f.confidence for f in of(found, 1)] == ["REVIEW"]


def props(artifact, version="1.0"):
    return {f"META-INF/maven/g/{artifact}/pom.properties": f"groupId=g\nartifactId={artifact}\nversion={version}\n"}


def test_every_library_of_a_large_jar_is_judged_or_said(tmp_path, table, monkeypatch):
    table(row("g:lib"))
    entries = {}
    for i in range(60):
        entries.update(props(f"f{i}"))
    entries.update(props("lib"))
    jar(tmp_path / "app/x/uber.jar", entries)
    found, _ = scan(tmp_path, {})
    assert [f.file for f in of(found, 1)] == ["x"]
    monkeypatch.setattr(sca, "MAX_JAR_LIBRARIES", 50)
    found, _ = scan(tmp_path, {})
    assert "11 more libraries not read" in of(found, 6)[0].description


def test_a_jar_named_for_none_of_its_libraries_is_said(tmp_path, table):
    table(row("g:other"))
    jar(tmp_path / "app/lib/vendor-sdk-3.0.jar", props("commons-io"))
    jar(tmp_path / "app/lib/commons-io-1.0.jar", props("commons-io"))
    found, _ = scan(tmp_path, {})
    (f,) = of(found, 6)
    assert "vendor-sdk-3.0.jar: its own content" in f.description and "commons-io-1.0.jar:" not in f.description


def test_jars_in_third_party_folders_are_named(tmp_path):
    jar(tmp_path / "app/vendor/v.jar", props("lib"))
    jar(tmp_path / "app/web/dist/d.jar", props("lib"))
    found, _ = scan(tmp_path, {"pom.xml": pom()})
    text = " ".join(f.description for f in of(found, 6))
    assert "vendor/v.jar" in text and "web/dist/d.jar" in text


def test_a_one_line_test_dependency_is_said(tmp_path, table):
    table(row("org.example:lib"))
    found, _ = scan(tmp_path, {"build.gradle": "dependencies { testImplementation 'org.example:only-test:1.0' }\n"})
    assert "org.example:only-test" in unchecked(found)


def test_a_gradle_build_beside_a_pom_is_not_checked(tmp_path, table):
    table(row("org.example:lib"))
    found, _ = scan(tmp_path, {"pom.xml": pom(dep("org.example", "lib", "3.0")), "build.gradle": DECLARES})
    assert "beside a POM" in unchecked(found)


def test_partly_read_advisories_are_said(tmp_path, table):
    table(row("org.example:lib"))
    data = json.loads(sca.ADVISORY_PATH.read_text(encoding="utf-8"))
    sca.ADVISORY_PATH.write_text(json.dumps({**data, "partly_read": ["org.example:lib"]}), encoding="utf-8")
    found, _ = scan(tmp_path, {"pom.xml": pom(dep("org.example", "lib", "3.0"))})
    assert "could not be read for: org.example:lib" in unchecked(found)


@pytest.mark.parametrize("files, named", [
    ({"pom.xml": pom(dep("org.example", "${nowhere}", "1.0"))}, "${nowhere}"),
    ({"pom.xml": pom("", parent("${nowhere}"))}, "spring-boot-starter-parent"),
    ({"build.gradle": "plugins { id 'org.springframework.boot' version \"${nowhere}\" }\n"}, "plugin version"),
    ({"pom.xml": pom("", "<modules><module>gone</module></modules>")}, "gone"),
])
def test_what_was_not_read_is_named(tmp_path, table, files, named):
    table(row("org.example:lib"))
    found, _ = scan(tmp_path, files)
    assert named in unchecked(found)


_LOG4J = "org.apache.logging.log4j:log4j-core"
_KT_PLUGIN = 'class C : Plugin<Project> { override fun apply(p: Project) { } }\n'
_REGISTRATION = ('plugins { `kotlin-dsl` }\ngradlePlugin {\n plugins {\n  register("conv") {\n   id = "my.conventions"\n'
                 '   implementationClass = "C"\n  }\n }\n}\n')


def _nested_plugin_build(build):
    return {"settings.gradle": "pluginManagement { includeBuild 'build-logic' }\n",
            "build-logic/settings.gradle.kts": 'include(":convention")\n',
            "build-logic/convention/build.gradle.kts": _REGISTRATION,
            "build-logic/convention/src/main/kotlin/C.kt": _KT_PLUGIN,
            "build.gradle": build, "src/main/java/A.java": "class A {}"}


def _not_read(found):
    return [f for f in of(found, 3) if "were not checked" in f.description.lower() and "plugin" in f.description]


def test_a_plugin_of_a_nested_build_makes_a_declared_version_review(tmp_path, table):
    table(row(_LOG4J))
    found, _ = scan(tmp_path, _nested_plugin_build(
        "plugins { id 'my.conventions' }\ndependencies { implementation '%s:1.0' }\n" % _LOG4J))
    assert [f.confidence for f in of(found, 1)] == ["REVIEW"]
    assert any("my.conventions" in f.description for f in _not_read(found))


def test_a_plugin_of_a_nested_build_is_named_as_not_read(tmp_path, table):
    table(row(_LOG4J))
    found, _ = scan(tmp_path, _nested_plugin_build(
        "plugins { id 'my.conventions' }\ndependencies { implementation 'commons-io:commons-io:2.18.0' }\n"))
    assert any("my.conventions" in f.description for f in _not_read(found))


@pytest.mark.parametrize("build, named", [
    ("plugins { id 'com.acme.platform' version '1.0' }\n", "com.acme.platform"),
    ("apply plugin: 'com.acme.platform'\n", "com.acme.platform"),
    ("plugins { alias(libs.plugins.acme) }\n", "libs.plugins.acme"),
    ("apply plugin: com.acme.PlatformPlugin\n", "PlatformPlugin"),
])
def test_a_plugin_outside_the_public_list_is_unread(tmp_path, table, build, named):
    table(row(_LOG4J))
    found, _ = scan(tmp_path, {"build.gradle": build + "dependencies { implementation '%s:1.0' }\n" % _LOG4J})
    assert [f.confidence for f in of(found, 1)] == ["REVIEW"]
    assert any(named in f.description for f in _not_read(found))


def test_an_unknown_plugin_counts_for_the_modules_that_apply_it(tmp_path, table):
    table(row(_LOG4J))
    dependency = "dependencies { implementation '%s:1.0' }\n" % _LOG4J
    found, _ = scan(tmp_path, {
        "settings.gradle": "include 'a', 'b'\n",
        "a/build.gradle": "plugins { id 'java'\n id 'com.acme.platform' }\n" + dependency,
        "b/build.gradle": "plugins { id 'java' }\n" + dependency})
    assert {f.file: f.confidence for f in of(found, 1)} == {"a/build.gradle": "REVIEW", "b/build.gradle": None}
    assert [f.file for f in _not_read(found)] == ["a/build.gradle"]


def test_an_unknown_settings_plugin_counts_for_the_whole_build(tmp_path, table):
    table(row(_LOG4J))
    found, _ = scan(tmp_path, {
        "settings.gradle": "plugins { id 'com.acme.settings' version '1' }\n",
        "build.gradle": "dependencies { implementation '%s:1.0' }\n" % _LOG4J})
    assert [f.confidence for f in of(found, 1)] == ["REVIEW"]
    assert any("com.acme.settings" in f.description for f in _not_read(found))


@pytest.mark.parametrize("name, build", [
    ("build.gradle", "plugins { id 'java'\n id 'org.springframework.boot' version '3.3.0'\n"
                     " id 'io.spring.dependency-management' version '1.1.7'\n id 'com.diffplug.spotless' version '6'\n"
                     " id 'org.cyclonedx.bom' version '3'\n id 'io.spring.javaformat' version '0.0.4'\n"
                     " id 'io.spring.nohttp' version '0.0.1'\n id 'com.netflix.dgs.codegen' version '5' }\n"
                     "apply plugin: 'maven-publish'\n"),
    ("build.gradle", "apply plugin: org.springframework.boot.gradle.plugin.SpringBootPlugin\n"),
    ("build.gradle.kts", 'plugins {\n java\n `java-library`\n `maven-publish`\n kotlin("jvm") version "2.0.0"\n'
                         ' id("org.jetbrains.kotlin.plugin.spring") version "2.0.0"\n}\n'),
])
def test_common_public_plugins_add_no_not_read_line(tmp_path, table, name, build):
    table(row(_LOG4J))
    found, _ = scan(tmp_path, {
        "settings.gradle": "pluginManagement { plugins { id 'com.acme.unused' version '1' } }\n"
                           "plugins { id 'org.gradle.toolchains.foojay-resolver-convention' version '0.8.0' }\n",
        name: build + 'dependencies { implementation("%s:2.0") }\n' % _LOG4J})
    assert not _not_read(found)


@pytest.mark.parametrize("files", [
    {"src/main/java/A.java": "import org.apache.logging.log4j.LogManager;\nclass A {}"},
    {"build.xml": "<project/>", "src/A.java": "class A {}", "src/B.java": "class B {}"},
])
def test_java_sources_without_a_build_file_are_not_checked(tmp_path, table, files):
    table(row(_LOG4J))
    found, _ = scan(tmp_path, files)
    assert [f.title for f in of(found, 3)] == ["Known vulnerabilities were not checked"]
    assert "no build file found" in of(found, 3)[0].description


def test_a_project_with_a_build_file_is_not_called_buildless(tmp_path, table):
    table(row(_LOG4J))
    found, _ = scan(tmp_path, {"pom.xml": pom(), "src/main/java/A.java": "class A {}"})
    assert not any("no build file" in f.description for f in of(found, 3))


@pytest.mark.parametrize("name, build", [
    ("build.gradle.kts", 'plugins { `kotlin-dsl` }\ngradlePlugin {\n plugins {\n  register("conv") {\n   id = "a.b"\n'
                         '   implementationClass = "C"\n  }\n }\n}\n'),
    ("build.gradle", "plugins { id 'com.google.protobuf' }\nprotobuf {\n plugins {\n  grpc { artifact = 'x:y:1' }\n }\n"
                     " generateProtoTasks { all().each { task -> task.plugins { grpc {} } } }\n}\n"),
])
def test_a_nested_plugins_block_applies_no_gradle_plugin(tmp_path, table, name, build):
    table(row(_LOG4J))
    found, _ = scan(tmp_path, {name: build + 'dependencies { implementation("%s:1.0") }\n' % _LOG4J})
    assert not _not_read(found)
    assert [f.confidence for f in of(found, 1)] == [None]


def _uncovered(found):
    return [f.description for f in of(found, 3) if "no build file covers these sources" in f.description]


_SRC = "class A {}"
_MODS = "<packaging>pom</packaging>\n<modules><module>a</module><module>b</module></modules>"


@pytest.mark.parametrize("files, folder", [
    ({"legacy/src/A.java": _SRC, "tools/gen/build.gradle": "plugins { id 'java' }\n"}, "legacy"),
    ({"src/A.java": _SRC, "samples/demo/pom.xml": pom()}, "src"),
    ({"pom.xml": pom(head=_MODS), "a/pom.xml": pom(), "b/pom.xml": pom(), "legacy/A.java": _SRC}, "legacy"),
    ({"settings.gradle": "include 'a'\n", "build.gradle": "", "a/build.gradle": "", "old/A.java": _SRC}, "old"),
    ({"settings.gradle": "include 'a'\n", "a/src/main/java/A.java": _SRC, "x/build.gradle": ""}, "a"),
])
def test_sources_that_no_build_file_covers_are_named(tmp_path, table, files, folder):
    table(row(_LOG4J))
    found, _ = scan(tmp_path, files)
    got = _uncovered(found)
    assert len(got) == 1 and f"covers these sources: {folder}." in got[0]


def test_two_uncovered_folders_are_one_finding(tmp_path, table):
    table(row(_LOG4J))
    found, _ = scan(tmp_path, {"app/pom.xml": pom(), "legacy/A.java": _SRC, "extra/src/B.java": _SRC,
                               "extra/src/deep/C.java": _SRC, "D.java": _SRC})
    got = _uncovered(found)
    assert len(got) == 1 and "covers these sources: the root folder, extra, legacy." in got[0]


def test_many_uncovered_folders_are_cut_short(tmp_path, table):
    table(row(_LOG4J))
    files = {f"d{i:02}/A.java": _SRC for i in range(12)}
    found, _ = scan(tmp_path, {**files, "app/pom.xml": pom()})
    assert "d07 and 4 more." in _uncovered(found)[0]


@pytest.mark.parametrize("files", [
    {"pom.xml": pom(head=_MODS), "a/pom.xml": pom(), "a/src/main/java/A.java": _SRC,
     "b/pom.xml": pom(), "b/src/main/java/B.java": _SRC, "src/test/java/T.java": _SRC},
    {"settings.gradle": "include 'a', 'b'\n", "a/build.gradle": "", "a/src/main/java/A.java": _SRC,
     "b/build.gradle": "", "b/src/main/java/B.java": _SRC},
    {"settings.gradle": "include 'a'\n", "build.gradle": "subprojects { apply plugin: 'java' }\n",
     "a/src/main/java/A.java": _SRC, "src/main/java/R.java": _SRC},
    {"app/pom.xml": pom(head="<build><sourceDirectory>../shared</sourceDirectory></build>"), "shared/A.java": _SRC},
    {"pom.xml": "<project>", "legacy/A.java": _SRC},          # unreadable: its own SCA-003 says so
    {"build.gradle": "", "java/A.java": _SRC, "test/B.java": _SRC},
])
def test_covered_sources_add_no_uncovered_finding(tmp_path, table, files):
    table(row(_LOG4J))
    found, _ = scan(tmp_path, files)
    assert not _uncovered(found)


def test_an_aggregators_own_src_stays_covered_whatever_is_judged_first(tmp_path, table):
    table(row(_LOG4J))
    found, _ = scan(tmp_path, {"settings.gradle": "include 'a'\n", "build.gradle": "", "a/build.gradle": "",
                               "A.java": _SRC, "src/main/java/B.java": _SRC})
    assert "covers these sources: the root folder." in _uncovered(found)[0]
    found, _ = scan(tmp_path / "two", {"settings.gradle": "include 'a'\n", "build.gradle": "", "a/build.gradle": "",
                                       "z.java": _SRC, "src/main/java/B.java": _SRC})
    assert len(_uncovered(found)) == 1
