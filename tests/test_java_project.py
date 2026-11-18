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
