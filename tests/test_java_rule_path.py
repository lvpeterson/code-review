"""JAVA-PATH-001: path access sinks, sanitizers, the startsWith guard and zip slip."""
from __future__ import annotations

import pytest

from checks.javaengine import rules_taint
from languages.java import engine_analyzers as E
from tests.javaengine_util import fresh_model, write_tree

SRC = "src/main/java/com/example/"
HEAD = ("package com.example;\nimport java.io.*;\nimport java.nio.file.*;\nimport java.util.zip.*;\n"
        "import org.apache.commons.io.FilenameUtils;\n"
        "import org.springframework.web.bind.annotation.*;\n")
FIELDS = '  private static final Path BASE = Path.of("/srv/files");\n'


def controller(body, members="", fields=FIELDS):
    return (HEAD + "@RestController\npublic class C {\n" + fields +
            '  @GetMapping("/a") void a(@RequestParam String q) throws Exception {\n    '
            + body + "\n  }\n" + members + "}\n")


def check(tmp_path, body, **kw):
    write_tree(tmp_path, {SRC + "C.java": controller(body, **kw)})
    model = fresh_model(tmp_path)
    return [f for f in rules_taint.check(model, E._discover(model)) if f.check_id == "JAVA-PATH-001"]


def reported(tmp_path, body, **kw):
    found = check(tmp_path, body, **kw)
    assert [(f.severity, f.confidence) for f in found] == [("high", None)], [f.description for f in found]
    return found[0]


def silent(tmp_path, body, **kw):
    assert [f.description for f in check(tmp_path, body, **kw)] == []


@pytest.mark.parametrize("body,call", [
    ('Files.readString(Paths.get("/srv", q));', "Files.readString"),
    ('Files.readAllBytes(BASE.resolve(q));', "Files.readAllBytes"),
    ('new FileInputStream(new File("/srv", q));', "new FileInputStream"),
    ('new File("/srv", q).delete();', "File.delete"),
])
def test_paths_get_and_files_read(tmp_path, body, call):
    assert reported(tmp_path, body).title == "Path traversal via " + call


def test_building_a_path_is_not_a_sink(tmp_path):
    silent(tmp_path, 'Path p = BASE.resolve(q); File f = new File("/srv", q); String s = p.toString();')


@pytest.mark.parametrize("body", [
    'Files.readString(BASE.resolve(Path.of(q).getFileName()));',
    'String n = Path.of(q).getFileName().toString(); Files.readString(BASE.resolve(n));',
    'Files.readString(BASE.resolve(new File(q).getName()));',
    'Files.readString(BASE.resolve(FilenameUtils.getName(q)));',
    'Files.readString(BASE.resolve(java.util.UUID.fromString(q).toString()));',
])
def test_get_file_name_cleans(tmp_path, body):
    silent(tmp_path, body)


NORM = "Path p = BASE.resolve(q).normalize(); "
OUT = "if (!p.startsWith(BASE)) { throw new IllegalStateException(); } "


@pytest.mark.parametrize("body", [
    NORM + OUT + "Files.readString(p);",
    NORM + "if (!p.startsWith(BASE)) return; Files.readString(p);",
    NORM + "if (p.startsWith(BASE)) { Files.readString(p); }",
    NORM + OUT + "Path child = p.resolve(\"x\"); Files.readString(child);",
    NORM + "if (!p.startsWith(BASE)) { log(); return; } else { Files.readString(p); } Files.readString(p);",
    "for (int i = 0; i < 2; i++) { " + NORM + "if (!p.startsWith(BASE)) { continue; } Files.readString(p); }",
    "Path p = BASE.resolve(q).toAbsolutePath().normalize(); " + OUT + "Files.readString(p);",
    "Path p = BASE.resolve(q).toRealPath(); " + OUT + "Files.readString(p);",
    "Path p; p = BASE.resolve(q).normalize(); " + OUT + "Files.readString(p);",
    "String s = new File(\"/srv\", q).getCanonicalPath(); "
    "if (!s.startsWith(\"/srv/\")) return; new FileInputStream(s);",
    "File f = new File(\"/srv\", q); if (!f.getCanonicalPath().startsWith(\"/srv/\")) return; "
    "new FileInputStream(f);",
    "File f = new File(\"/srv\", q); if (f.getCanonicalPath().startsWith(\"/srv/\")) { new FileInputStream(f); }",
])
def test_normalize_startswith_guard_cleans(tmp_path, body):
    silent(tmp_path, body, members="  void log() {}\n")


@pytest.mark.parametrize("body", [
    "Path p = BASE.resolve(q); " + OUT + "Files.readString(p);",
    "Path p = BASE.resolve(q).toAbsolutePath(); " + OUT + "Files.readString(p);",
    "Path p = BASE.resolve(q).normalize().resolve(q); " + OUT + "Files.readString(p);",
    'String p = "/srv/" + q; if (!p.startsWith("/srv/")) return; Files.readString(Path.of(p));',
    'File f = new File("/srv", q); if (!f.getPath().startsWith("/srv/")) return; new FileInputStream(f);',
])
def test_startswith_without_normalize_does_not_clean(tmp_path, body):
    reported(tmp_path, body)


@pytest.mark.parametrize("body", [
    # another variable, or the source of the guarded one
    'Path o = Path.of("/srv/files/i").normalize(); if (!o.startsWith(BASE)) return; Files.readString(BASE.resolve(q));',
    NORM + OUT + "Files.readString(BASE.resolve(q));",
    'Path raw = BASE.resolve(q); Path p = raw.normalize(); ' + OUT + "Files.readString(raw);",
    # the guard does not stop the flow
    NORM + "if (!p.startsWith(BASE)) { log(); } Files.readString(p);",
    NORM + "if (p.startsWith(BASE)) { log(); } Files.readString(p);",
    NORM + "if (!p.startsWith(BASE)) { log(); } else { log(); } Files.readString(p);",
    NORM + "if (p.startsWith(BASE)) { log(); } else { Files.readString(p); }",
    NORM + "for (;;) { if (!p.startsWith(BASE)) { break; } } Files.readString(p);",
    NORM + "for (;;) { if (!p.startsWith(BASE)) { if (q.isEmpty()) break; return; } } Files.readString(p);",
    NORM + "try { " + OUT + "} catch (Exception e) { log(); } Files.readString(p);",
    # other shapes of condition
    NORM + "if (!p.startsWith(BASE) && q.isEmpty()) return; Files.readString(p);",
    NORM + "if (p.startsWith(BASE) || q.isEmpty()) { Files.readString(p); }",
    NORM + "boolean ok = p.startsWith(BASE); Files.readString(p);",
    # reassigned
    NORM + OUT + "p = BASE.resolve(q); Files.readString(p);",
    NORM + "if (q.isEmpty()) { p = BASE.resolve(q); } " + OUT + "Files.readString(p);",
    NORM + "for (int i = 0; i < 3; i++) { " + OUT + "Files.readString(p); p = p.resolve(q); }",
    # a base the request chose
    'Path p = Path.of(q).normalize(); if (!p.startsWith(q)) return; Files.readString(p);',
    'Path p = BASE.resolve(q).normalize(); if (!p.startsWith(Path.of("/srv", q))) return; Files.readString(p);',
    'String s = new File(q).getCanonicalPath(); if (!s.startsWith("")) return; new FileInputStream(s);',
])
def test_guard_on_other_variable_does_not_clean(tmp_path, body):
    found = check(tmp_path, body, members="  void log() {}\n")
    assert found and all(f.severity == "high" for f in found), body


def test_guard_in_a_helper_with_a_tainted_base_parameter(tmp_path):
    helper = ("  void read(Path base, String n) throws Exception {\n"
              "    Path p = base.resolve(n).normalize(); if (!p.startsWith(base)) return; Files.readString(p);\n  }\n")
    reported(tmp_path, "read(Path.of(q), q);", members=helper)


def test_guard_against_a_tainted_base_field(tmp_path):
    body = "root = q; " + NORM + "if (!p.startsWith(root)) return; Files.readString(p);"
    reported(tmp_path, body, fields=FIELDS + "  private String root;\n")


def test_guard_against_a_configured_base_field(tmp_path):
    body = NORM.replace("BASE", "root") + "if (!p.startsWith(root)) return; Files.readString(p);"
    silent(tmp_path, body, fields="  private Path root;\n")


def test_guard_inside_a_helper_cleans_what_it_returns(tmp_path):
    helper = ("  Path safe(String n) {\n    Path p = BASE.resolve(n).normalize();\n"
              "    if (!p.startsWith(BASE)) throw new IllegalStateException();\n    return p;\n  }\n")
    silent(tmp_path, "Files.readString(safe(q));", members=helper)


@pytest.mark.parametrize("body", [
    "for (ZipEntry e : java.util.Collections.list(new ZipFile(\"/srv/a.zip\").entries())) {\n"
    "      new FileOutputStream(new File(\"/srv\", e.getName()));\n    }",
    "ZipInputStream z = new ZipInputStream(new FileInputStream(\"/srv/a.zip\")); ZipEntry e = z.getNextEntry();\n"
    "    Files.newOutputStream(BASE.resolve(e.getName()));",
])
def test_zip_slip(tmp_path, body):
    assert reported(tmp_path, body).title == "Path traversal (zip slip)"


def test_zip_slip_guarded(tmp_path):
    silent(tmp_path, "ZipInputStream z = new ZipInputStream(new FileInputStream(\"/srv/a.zip\"));\n"
                     "    ZipEntry e = z.getNextEntry(); Path p = BASE.resolve(e.getName()).normalize();\n    "
           + OUT + "Files.newOutputStream(p);")
