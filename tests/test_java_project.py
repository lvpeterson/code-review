from javaengine_util import write_tree, fresh_model

POM_ROOT = '<project><modules><module>api</module><module>core</module></modules></project>'
POM_API = ('<project><dependencies><dependency><groupId>org.springframework.boot</groupId>'
           '<artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>')

def test_maven_modules_sources_and_exclusions(tmp_path):
    write_tree(tmp_path, {
        "pom.xml": POM_ROOT, "api/pom.xml": POM_API, "core/pom.xml": "<project/>",
        "api/src/main/java/p/A.java": "package p; class A {}",
        "api/src/test/java/p/ATest.java": "package p; class ATest {}",
        "core/src/main/java/q/B.java": "package q; class B {}",
        "core/target/generated/C.java": "class C {}",
        "core/src/main/kotlin/K.kt": "class K",
    })
    m = fresh_model(tmp_path)
    assert sorted(mod.name for mod in m.modules) == ["", "api", "core"]
    assert sorted(f.path for f in m.files) == ["api/src/main/java/p/A.java", "core/src/main/java/q/B.java"]
    assert m.counts["test_sources"] == 1 and m.counts["kotlin"] == 1
    assert any("Kotlin" in n for n in m.notes)
    assert m.module_of("api/src/main/java/p/A.java").name == "api"
    assert m.has_dependency("spring-boot-starter-web")

def test_gradle_settings_includes(tmp_path):
    write_tree(tmp_path, {
        "settings.gradle.kts": 'include("web", ":svc:impl")',
        "build.gradle.kts": "", "web/build.gradle.kts": 'dependencies { implementation("org.springframework:spring-webflux:6.1.0") }',
        "svc/impl/build.gradle": "dependencies { implementation 'g:a:1.0' }",
        "web/src/main/java/W.java": "class W {}",
    })
    m = fresh_model(tmp_path)
    assert {mod.name for mod in m.modules} == {"", "web", "svc/impl"}
    assert ("org.springframework", "spring-webflux", "6.1.0") in m.modules[[x.name for x in m.modules].index("web")].dependencies

def test_parse_error_note_and_loose_files(tmp_path):
    write_tree(tmp_path, {"Loose.java": "class Loose { void f() { ((( ; } }"})
    m = fresh_model(tmp_path)
    assert [f.path for f in m.files] == ["Loose.java"]
    assert any("Loose.java: syntax errors" in n for n in m.notes)

def test_model_is_cached(tmp_path):
    write_tree(tmp_path, {"A.java": "class A {}"})
    from checks.javaengine import project
    assert project.get_model(tmp_path) is project.get_model(tmp_path)

def test_unavailable_grammar_yields_note_and_no_files(tmp_path, monkeypatch):
    from checks.javaengine import project, ts
    write_tree(tmp_path, {"A.java": "class A {}"})
    monkeypatch.setattr(ts, "unavailable_reason", lambda: "tree-sitter-java not installed")
    m = fresh_model(tmp_path)
    assert m.files == [] and m.unavailable and any("Java not analyzed" in n for n in m.notes)

def test_source_directory_and_test_dirs(tmp_path):
    write_tree(tmp_path, {
        "pom.xml": "<project><build><sourceDirectory>gen/java</sourceDirectory></build></project>",
        "gen/java/G.java": "class G {}",
        "src/main/java/M.java": "class M {}",
        "tests/T.java": "class T {}",
        "src/integrationTest/java/I.java": "class I {}",
    })
    m = fresh_model(tmp_path)
    assert sorted(f.path for f in m.files) == ["gen/java/G.java", "src/main/java/M.java"]
    assert m.counts["test_sources"] == 2
    assert any("2 test source files" in n for n in m.notes)

def test_gradle_map_dependency_and_fallback_sources(tmp_path):
    write_tree(tmp_path, {
        "build.gradle": "dependencies { implementation group: 'g', name: 'a', version: '2' }",
        "app/Plain.java": "class Plain {}",
        "test/Skipped.java": "class Skipped {}",
    })
    m = fresh_model(tmp_path)
    assert ("g", "a", "2") in m.modules[0].dependencies
    assert [f.path for f in m.files] == ["app/Plain.java"]
    assert m.file("app/Plain.java") is m.files[0] and m.file("nope") is None

def test_partial_method_names_in_note(tmp_path):
    write_tree(tmp_path, {"C.java": "class C {\n void ok() {}\n void bad() { ((( ; }\n}\n"})
    m = fresh_model(tmp_path)
    note = next(n for n in m.notes if n.startswith("C.java: syntax errors"))
    assert "partial methods:" in note

def test_independent_apps_without_aggregator(tmp_path):
    dep = ('<project><dependencies><dependency><groupId>g</groupId><artifactId>%s</artifactId>'
           '</dependency></dependencies></project>')
    write_tree(tmp_path, {
        "a/pom.xml": dep % "spring-boot-starter-security", "b/pom.xml": dep % "spring-boot-starter-webflux",
        "b/build/skip/pom.xml": dep % "ghost",
        "src/main/java/R.java": "class R {}", "tools/pom.xml": "<project/>",
        "tools/src/main/java/T.java": "class T {}",
    })
    m = fresh_model(tmp_path)
    assert sorted(x.name for x in m.modules) == ["", "a", "b", "tools"]
    assert m.has_artifact("spring-boot-starter-security") and not m.has_artifact("ghost")
    assert sorted(f.path for f in m.files) == ["src/main/java/R.java", "tools/src/main/java/T.java"]

def test_files_outside_source_roots_are_counted(tmp_path):
    write_tree(tmp_path, {"pom.xml": "<project/>", "src/main/java/A.java": "class A {}",
                          "scripts/Gen.java": "class Gen {}"})
    m = fresh_model(tmp_path)
    assert m.counts["outside_source_roots"] == 1
    assert "1 Java files outside source roots not analyzed" in m.notes

def test_build_named_packages_are_kept(tmp_path):
    write_tree(tmp_path, {
        "pom.xml": "<project/>",
        "src/main/java/com/x/build/B.java": "package com.x.build; class B {}",
        "src/main/java/com/x/bin/C.java": "package com.x.bin; class C {}",
        "target/gen/D.java": "class D {}",
    })
    m = fresh_model(tmp_path)
    assert sorted(f.path for f in m.files) == ["src/main/java/com/x/bin/C.java",
                                               "src/main/java/com/x/build/B.java"]

def test_malformed_pom_keeps_module_and_notes(tmp_path):
    write_tree(tmp_path, {"pom.xml": "<project><modules><module>m</module></modules></project>",
                          "m/pom.xml": "<project>&nbsp;</project>",
                          "m/src/main/java/M.java": "class M {}"})
    m = fresh_model(tmp_path)
    assert "m" in [x.name for x in m.modules]
    assert "m/pom.xml: pom.xml could not be parsed; dependencies unknown" in m.notes
    assert [f.path for f in m.files] == ["m/src/main/java/M.java"]

def test_gradle_comments_are_ignored(tmp_path):
    write_tree(tmp_path, {"build.gradle": (
        "dependencies {\n"
        "  // implementation 'org.springframework.boot:spring-boot-starter-security'\n"
        "  /* implementation 'x:block-commented:1' */\n"
        "  implementation 'x:real:1' // trailing\n"
        "  implementation 'x:url:1' // see http://example.com\n}\n")})
    m = fresh_model(tmp_path)
    assert not m.has_dependency("starter-security") and not m.has_dependency("block-commented")
    assert m.has_artifact("real") and m.has_artifact("url")

def test_unresolved_modules_and_catalog_aliases_noted(tmp_path):
    write_tree(tmp_path, {
        "pom.xml": "<project><modules><module>svc/pom.xml</module><module>gone</module></modules></project>",
        "svc/pom.xml": "<project/>",
        "settings.gradle": "include 'missing'",
        "app/build.gradle.kts": "dependencies { implementation(libs.spring.web)\n implementation(libs.plugins.x) }",
    })
    m = fresh_model(tmp_path)
    assert "svc" in [x.name for x in m.modules]
    assert "pom.xml: module 'gone' could not be resolved (directory not found)" in m.notes
    assert "settings.gradle: included module 'missing' directory not found" in m.notes
    assert any(n.startswith("app/build.gradle.kts: version-catalog") and "libs.spring.web" in n
               and "plugins" not in n for n in m.notes)

def test_has_artifact_is_exact_while_has_dependency_is_substring(tmp_path):
    write_tree(tmp_path, {"pom.xml": (
        '<project><dependencies><dependency><groupId>g</groupId>'
        '<artifactId>spring-boot-starter-webflux</artifactId></dependency></dependencies></project>')})
    m = fresh_model(tmp_path)
    assert m.has_dependency("spring-boot-starter-web")
    assert not m.has_artifact("spring-boot-starter-web")
    assert m.has_artifact("spring-boot-starter-webflux")

def test_fixture_build_files_are_not_modules(tmp_path):
    dep = ('<project><dependencies><dependency><groupId>g</groupId>'
           '<artifactId>spring-boot-starter-security</artifactId></dependency></dependencies></project>')
    write_tree(tmp_path, {
        "pom.xml": "<project/>",
        "src/test/resources/fixtures/pom.xml": dep,
        "src/main/resources/sample/build.gradle": "dependencies { implementation 'g:spring-boot-starter-security:1' }",
        "tests/data/pom.xml": dep,
        "app/src/it/x/pom.xml": dep,
        "app/pom.xml": "<project/>",
        "app/test/y/pom.xml": dep,
    })
    m = fresh_model(tmp_path)
    assert not m.has_artifact("spring-boot-starter-security")
    assert sorted(x.name for x in m.modules) == ["", "app"]

def test_pom_and_gradle_in_same_dir_merge_dependencies(tmp_path):
    write_tree(tmp_path, {
        "svc/pom.xml": ('<project><dependencies><dependency><groupId>g</groupId>'
                        '<artifactId>from-pom</artifactId></dependency></dependencies></project>'),
        "svc/build.gradle": "dependencies { implementation 'g:from-gradle:1' }",
    })
    m = fresh_model(tmp_path)
    assert m.has_artifact("from-pom") and m.has_artifact("from-gradle")

def test_module_path_escaping_root_is_noted(tmp_path):
    write_tree(tmp_path, {"pom.xml": "<project><modules><module>../x</module></modules></project>"})
    m = fresh_model(tmp_path)
    assert any("module '../x' could not be resolved" in n for n in m.notes)


def test_pom_dependency_without_group_id_is_kept(tmp_path):
    from javaengine_util import write_tree, fresh_model
    write_tree(tmp_path, {"pom.xml": "<project><dependencies><dependency><artifactId>spring-webflux</artifactId>"
                                     "</dependency></dependencies></project>"})
    m = fresh_model(tmp_path)
    assert m.has_artifact("spring-webflux") and ("", "spring-webflux", None) in m.modules[0].dependencies


def test_module_artifact_ids_and_gradle_project_deps(tmp_path):
    from javaengine_util import write_tree, fresh_model
    write_tree(tmp_path, {
        "pom.xml": "<project><modules><module>core</module></modules></project>",
        "core/pom.xml": "<project><parent><artifactId>root</artifactId></parent>"
                        "<artifactId>core-lib</artifactId></project>",
        "settings.gradle": "include 'svc'\n",
        "svc/build.gradle": "dependencies { implementation project(':libs:util') }\n",
    })
    mods = {m.dir: m for m in fresh_model(tmp_path).modules}
    assert mods["core"].artifact_id == "core-lib"
    assert mods["svc"].artifact_id == "svc" and mods["svc"].project_deps == ["libs/util"]
