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
        # project(':libs:util') now resolves exactly, so the module has to exist
        "settings.gradle": "include 'svc', 'libs:util'\n",
        "svc/build.gradle": "dependencies { implementation project(':libs:util') }\n",
        "libs/util/build.gradle": "",
    })
    mods = {m.dir: m for m in fresh_model(tmp_path).modules}
    assert mods["core"].artifact_id == "core-lib"
    assert mods["svc"].artifact_id == "svc" and mods["svc"].project_deps == ["libs/util"]


# -- build-file dependency truth ------------------------------------------------

def _mods(root):
    return {m.dir: m for m in fresh_model(root).modules}

SEC = "org.springframework.boot:spring-boot-starter-security:3.2.0"

def _arts(deps):
    return [d[1] for d in deps]

def test_test_scoped_dependencies_are_dropped(tmp_path):
    write_tree(tmp_path, {
        "m/pom.xml": "<project><dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId>"
                     "<scope>test</scope></dependency></dependencies></project>",
        "g/build.gradle": f"dependencies {{ testImplementation '{SEC}'\n classpath 'g:c:1'\n"
                          f" integrationTestImplementation 'g:i:1'\n implementation 'g:ok:1' }}"})
    mods = _mods(tmp_path)
    assert mods["m"].dependencies == [] and _arts(mods["g"].dependencies) == ["ok"]

def test_maven_inherits_only_through_parent(tmp_path):
    root = ("<project><groupId>com.example</groupId><artifactId>root</artifactId><modules><module>linked</module>"
            "<module>unlinked</module></modules><dependencies><dependency><groupId>g</groupId>"
            "<artifactId>a</artifactId></dependency></dependencies></project>")
    write_tree(tmp_path, {
        "pom.xml": root,
        "linked/pom.xml": "<project><parent><groupId>com.example</groupId><artifactId>root</artifactId></parent>"
                          "<artifactId>linked</artifactId></project>",
        "unlinked/pom.xml": "<project><artifactId>unlinked</artifactId></project>"})
    mods = _mods(tmp_path)
    assert _arts(mods["linked"].inherited_dependencies) == ["a"] and mods["linked"].group_id == "com.example"
    assert mods["unlinked"].inherited_dependencies == []

def test_gradle_block_ownership(tmp_path):
    write_tree(tmp_path, {
        "settings.gradle": "include 'app', 'lib'",
        "build.gradle": "dependencies { implementation 'g:rootonly:1' }\n"
                        "allprojects { dependencies { implementation 'g:all:1' } }\n"
                        "subprojects { dependencies { implementation 'g:sub:1' } }\n"
                        "project(':lib') { dependencies { implementation 'g:lib:1' } }\n"
                        "configure(subprojects.findAll { it.name == 'app' }) { dependencies { implementation 'g:maybe:1' } }",
        "app/build.gradle": "", "lib/build.gradle": ""})
    mods = _mods(tmp_path)
    assert _arts(mods[""].dependencies) == ["rootonly", "all"]
    assert mods[""].project_deps == []                        # a block head is not a dependency
    assert _arts(mods["app"].inherited_dependencies) == ["all", "sub"]
    assert _arts(mods["lib"].effective_dependencies) == ["lib", "all", "sub"]
    assert "maybe" in _arts(mods["app"].uncertain_dependencies)

def test_gradle_project_paths_are_exact_and_relative_to_the_build_root(tmp_path):
    write_tree(tmp_path, {
        "backend/settings.gradle": "include 'app', 'common:util', 'other:util', 'mapped'\n"
                                   "project(':mapped').projectDir = file('libs/mapped-dir')",
        "backend/app/build.gradle": "dependencies { implementation project(':common:util')\n"
                                    " implementation project(path: ':mapped')\n api(projects.other.util)\n"
                                    " implementation project(':gone')\n testImplementation project(':other') }",
        "backend/common/util/build.gradle": "", "backend/other/util/build.gradle": "",
        "backend/libs/mapped-dir/build.gradle": ""})
    app = _mods(tmp_path)["backend/app"]
    assert app.project_deps == ["backend/common/util", "backend/libs/mapped-dir", "backend/other/util"]
    assert app.unresolved_project_deps == [":gone"]

def test_type_safe_accessor_matches_kebab_directories(tmp_path):
    write_tree(tmp_path, {"settings.gradle.kts": 'include("app", "order-service")',
                          "app/build.gradle.kts": "dependencies { implementation(projects.orderService) }",
                          "order-service/build.gradle.kts": "plugins { war }"})
    mods = _mods(tmp_path)
    assert mods["app"].project_deps == ["order-service"] and mods["order-service"].packaging == "war"


def test_unplaceable_gradle_dependencies_are_uncertain(tmp_path):
    write_tree(tmp_path, {
        "if/build.gradle": f"if (x) {{ dependencies {{ implementation '{SEC}' }} }}",
        "open/build.gradle": f"dependencies {{ implementation '{SEC}' \n",
        "bs/build.gradle": f"buildscript {{ dependencies {{ classpath '{SEC}' }} }}",
        "ex/build.gradle": "dependencies { implementation('g:a:1') { exclude group: 'x', name: 'sec' } }"})
    m = fresh_model(tmp_path)
    mods = {x.dir: x for x in m.modules}
    for d in ("if", "open"):
        assert mods[d].dependencies == [] and _arts(mods[d].uncertain_dependencies) == ["spring-boot-starter-security"]
    assert mods["bs"].effective_dependencies == [] and mods["bs"].uncertain_dependencies == []
    assert _arts(mods["ex"].dependencies) == ["a"]
    assert any(n.startswith("open/build.gradle:") and "unbalanced" in n for n in m.notes)

def test_maven_parent_needs_matching_artifact_and_a_relative_path(tmp_path):
    dep = "<dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId></dependency></dependencies>"
    write_tree(tmp_path, {
        "pom.xml": f"<project><artifactId>root</artifactId>{dep}<modules><module>wrong</module>"
                   "<module>remote</module></modules></project>",
        "wrong/pom.xml": "<project><parent><artifactId>other</artifactId></parent><artifactId>wrong</artifactId></project>",
        "remote/pom.xml": "<project><parent><artifactId>root</artifactId><relativePath/></parent>"
                          "<artifactId>remote</artifactId></project>"})
    mods = _mods(tmp_path)
    assert mods["wrong"].inherited_dependencies == [] and mods["remote"].inherited_dependencies == []

def test_gradle_subprojects_do_not_cross_into_a_nested_build(tmp_path):
    write_tree(tmp_path, {
        "settings.gradle": "include 'a'",
        "build.gradle": f"subprojects {{ dependencies {{ implementation '{SEC}' }} }}",
        "a/build.gradle": "", "x/settings.gradle": "include 'y'", "x/y/build.gradle": ""})
    mods = _mods(tmp_path)
    assert _arts(mods["a"].inherited_dependencies) == ["spring-boot-starter-security"]
    assert mods["x/y"].inherited_dependencies == [] and mods["x/y"].uncertain_dependencies == []


# -- fix round 1: a dependency or project edge is certain only when the build file proves it ----

def test_non_literal_project_arguments_are_unresolved(tmp_path):
    write_tree(tmp_path, {
        "settings.gradle": "include 'a', 'b'", "build.gradle": "", "b/build.gradle": "",
        "a/build.gradle": "dependencies {\n implementation project(':' + n)\n"
                          " implementation project(':b' + suffix)\n implementation project(\":${n}\")\n"
                          " implementation findProject(':b')\n}"})
    a = _mods(tmp_path)["a"]
    assert a.project_deps == []
    assert sorted(a.unresolved_project_deps) == sorted([
        "project(':' + n)", "project(':b' + suffix)", 'project(":${n}")', "findProject(':b')"])

def test_literal_project_argument_forms_resolve(tmp_path):
    write_tree(tmp_path, {
        "settings.gradle": "include 'a', 'b', 'c'", "b/build.gradle": "", "c/build.gradle": "",
        "a/build.gradle": "dependencies {\n implementation project(path: ':b', configuration: 'x')\n"
                          " implementation(project(path = \":c\"))\n}"})
    a = _mods(tmp_path)["a"]
    # round 4: a configuration other than default/runtimeElements/apiElements makes the edge uncertain
    assert a.project_deps == ["c"] and a.uncertain_project_deps == ["b"]

def test_nested_blocks_in_dependencies_are_uncertain(tmp_path):
    write_tree(tmp_path, {
        "a/build.gradle": "dependencies {\n if (x) { implementation 'g:iff:1' }\n"
                          " implementation('g:ok:1') { exclude group: 'x', name: 'y' }\n"
                          " constraints { implementation 'g:con:1' }\n [1].each { implementation 'g:loop:1' }\n}",
        "k/build.gradle.kts": 'dependencies {\n if (flag) {\n implementation("g:kif:1")\n }\n'
                              ' when (x) { 1 -> implementation("g:kwhen:1") }\n implementation("g:kok:1")\n}'})
    mods = _mods(tmp_path)
    assert _arts(mods["a"].dependencies) == ["ok"]
    assert _arts(mods["a"].uncertain_dependencies) == ["iff", "loop"]
    assert _arts(mods["k"].dependencies) == ["kok"]
    assert _arts(mods["k"].uncertain_dependencies) == ["kif", "kwhen"]

def test_nested_settings_make_inherited_dependencies_uncertain(tmp_path):
    write_tree(tmp_path, {
        "settings.gradle": "include 'a', 'b'",
        "build.gradle": "subprojects { dependencies { implementation 'g:sub:1' } }",
        "a/settings.gradle": "include 'x'\ninclude 'b'\nproject(':b').projectDir = file('../b')",
        "a/build.gradle": "dependencies { implementation project(':b')\n implementation project(':x')\n"
                          " implementation project(':zzz') }",
        "a/x/build.gradle": "", "b/build.gradle": ""})
    a = _mods(tmp_path)["a"]
    assert a.inherited_dependencies == [] and _arts(a.uncertain_dependencies) == ["sub"]
    assert a.project_deps == ["b"]                      # the same module from both roots
    assert a.uncertain_project_deps == ["a/x"]          # only the inner build knows it
    assert a.unresolved_project_deps == [":zzz"]

def test_map_notation_in_any_key_order(tmp_path):
    write_tree(tmp_path, {"build.gradle": (
        "dependencies {\n implementation name: 'n1', group: 'g1', version: '1'\n"
        " implementation(version = '2', name = \"n2\", group = \"g2\")\n"
        " implementation group: 'g3', version: '3', name: 'n3'\n}")})
    assert _mods(tmp_path)[""].dependencies == [("g1", "n1", "1"), ("g2", "n2", "2"), ("g3", "n3", "3")]

def test_one_line_control_flow_is_uncertain(tmp_path):
    write_tree(tmp_path, {"build.gradle": (
        "dependencies {\n if (x) implementation 'g:one:1'\n if (x) testImplementation 'g:two:1'\n"
        " else implementation 'g:three:1'\n implementation 'g:plain:1'\n}")})
    m = _mods(tmp_path)[""]
    assert _arts(m.dependencies) == ["plain"] and _arts(m.uncertain_dependencies) == ["one", "three"]

def test_apply_from_scripts_are_uncertain_and_noted(tmp_path):
    write_tree(tmp_path, {
        "settings.gradle": "include 'a'",
        "build.gradle": "apply from: 'gradle/deps.gradle'\napply(from = 'missing.gradle')\n"
                        "apply from: \"$rootDir/x.gradle\"\napply from: 'https://example.com/x.gradle'\n"
                        "subprojects { apply from: 'gradle/sub.gradle' }",
        "gradle/deps.gradle": "apply from: 'gradle/cycle.gradle'\ndependencies { implementation 'g:applied:1' }",
        "gradle/cycle.gradle": "apply from: 'gradle/deps.gradle'\n",
        "gradle/sub.gradle": "dependencies { implementation 'g:subapplied:1' }",
        "a/build.gradle": ""})
    m = fresh_model(tmp_path)
    mods = {x.dir: x for x in m.modules}
    assert _arts(mods[""].dependencies) == [] and "applied" in _arts(mods[""].uncertain_dependencies)
    assert "subapplied" in _arts(mods["a"].uncertain_dependencies)
    assert mods["a"].inherited_dependencies == []
    notes = [n for n in m.notes if n.startswith("build.gradle:") and "apply from" in n]
    assert len(notes) == 3

def test_unfollowable_maven_parent_is_noted(tmp_path):
    write_tree(tmp_path, {
        "pom.xml": "<project><modules><module>a</module><module>boot</module><module>kid</module></modules></project>",
        "a/pom.xml": "<project><parent><groupId>com.example</groupId><artifactId>corp-parent</artifactId></parent>"
                     "<artifactId>a</artifactId></project>",
        "boot/pom.xml": "<project><parent><groupId>org.springframework.boot</groupId>"
                        "<artifactId>spring-boot-starter-parent</artifactId></parent><artifactId>boot</artifactId></project>",
        "kid/pom.xml": "<project><parent><groupId>com.example</groupId><artifactId>a</artifactId>"
                       "<relativePath>../a</relativePath></parent><artifactId>kid</artifactId></project>"})
    m = fresh_model(tmp_path)
    mods = {x.dir: x for x in m.modules}
    assert "a/pom.xml: parent com.example:corp-parent is not in the scan; dependencies it adds are unknown" in m.notes
    assert not any(n.startswith("boot/pom.xml") or n.startswith("kid/pom.xml") for n in m.notes)
    assert mods["a"].external_parent == "com.example:corp-parent" and mods["boot"].external_parent is None
    assert mods["kid"].external_parent == "com.example:corp-parent"   # through the in-repo parent

def test_settings_can_rename_build_files(tmp_path):
    write_tree(tmp_path, {
        "settings.gradle": "include 'a', 'c'\nproject(':a').buildFileName = 'a.gradle'\n"
                           "rootProject.buildFileName = 'root.gradle'\nproject(':c').buildFileName = name",
        "root.gradle": "dependencies { implementation 'g:root:1' }",
        "a/a.gradle": "dependencies { implementation 'g:ren:1' }", "c/build.gradle": ""})
    m = fresh_model(tmp_path)
    mods = {x.dir: x for x in m.modules}
    assert _arts(mods["a"].dependencies) == ["ren"] and mods["a"].build_file == "a/a.gradle"
    assert _arts(mods[""].dependencies) == ["root"]
    assert any("settings.gradle" in n and "buildFileName" in n for n in m.notes)

def test_include_build_is_noted_and_matching_artifacts_are_uncertain_edges(tmp_path):
    write_tree(tmp_path, {
        "settings.gradle": "include 'app'\nincludeBuild 'ext'",
        "app/build.gradle": "dependencies { implementation 'com.example:ext-lib:1' }",
        "ext/settings.gradle": "include 'ext-lib'", "ext/ext-lib/build.gradle": ""})
    m = fresh_model(tmp_path)
    app = {x.dir: x for x in m.modules}["app"]
    assert app.uncertain_project_deps == ["ext/ext-lib"]
    assert any(n.startswith("settings.gradle:") and "includeBuild" in n for n in m.notes)


# -- fix round 2 ---------------------------------------------------------------------------

def test_non_dependency_closures_in_dependencies_are_uncertain(tmp_path):
    write_tree(tmp_path, {
        "g/build.gradle": "dependencies {\n repeat(2) { implementation 'g:rep:1' }\n"
                          " implementation('g:ok:1') { exclude group: 'x', name: 'y' }\n"
                          " implementation platform('g:bom:1')\n constraints { implementation 'g:con:1' }\n}",
        "k/build.gradle.kts": 'dependencies {\n with(extra) { implementation("g:with:1") }\n'
                              ' apply { implementation("g:app:1") }\n also { implementation("g:also:1") }\n'
                              ' listOf("a", "b").forEach { implementation("g:each:1") }\n'
                              ' implementation(libs.x) { isTransitive = false }\n}'})
    mods = _mods(tmp_path)
    # platform(...) is a BOM, not a dependency on its argument: uncertain (round 3 rule E)
    assert _arts(mods["g"].dependencies) == ["ok"] and _arts(mods["g"].uncertain_dependencies) == ["rep", "bom"]
    assert mods["k"].dependencies == []
    # plan 2 task 4: a catalog alias that cannot be resolved is an uncertain dependency under its own text
    assert _arts(mods["k"].uncertain_dependencies) == ["with", "app", "also", "each", "libs.x"]

def test_block_heads_are_never_project_dependencies(tmp_path):
    write_tree(tmp_path, {
        "settings.gradle": "include 'lib', 'other'",
        "build.gradle": "project(':lib') {\n dependencies { implementation 'g:l:1' }\n}\n"
                        "project(':lib').dependencies { implementation 'g:l2:1' }\n"
                        "evaluationDependsOn(':lib')\n"
                        "tasks.register('t') { dependsOn(project(':lib').tasks.x) }\n",
        "lib/build.gradle": "", "other/build.gradle": ""})
    mods = _mods(tmp_path)
    for d in ("", "other"):
        m = mods[d]
        assert m.project_deps == [] and m.uncertain_project_deps == [] and m.unresolved_project_deps == []
    assert _arts(mods["lib"].dependencies) == ["l", "l2"]

def test_loose_dependency_add_with_a_project_reference_is_uncertain(tmp_path):
    write_tree(tmp_path, {
        "settings.gradle": "include 'a', 'b'",
        "build.gradle": "project(':a').dependencies.add(\"implementation\", project(\":b\"))\n",
        "a/build.gradle": "", "b/build.gradle": ""})
    mods = _mods(tmp_path)
    # round 3: the receiver names the owner, so the uncertain edge belongs to `a` only
    assert mods["a"].uncertain_project_deps == ["b"] and mods["a"].project_deps == []
    assert mods[""].uncertain_project_deps == []

def test_non_literal_dependency_notations_are_noted(tmp_path):
    write_tree(tmp_path, {
        "g/build.gradle": "dependencies {\n implementation group: grp, name: 'a'\n"
                          " implementation \"g:each${it}:1\"\n"
                          " implementation \"$springGroup:spring-boot-starter-security\"\n"
                          " implementation deps.security\n implementation \"g:interp:$v\"\n"
                          " implementation group: 'g', name: 'm', version: ver\n"
                          " testImplementation deps.testonly\n}",
        "k/build.gradle.kts": 'dependencies {\n implementation(group = grp, name = "ka")\n'
                              ' implementation("$kgroup:kb")\n implementation(deps.ksec)\n}'})
    m = fresh_model(tmp_path)
    mods = {x.dir: x for x in m.modules}
    g, k = mods["g"], mods["k"]
    assert _arts(g.dependencies) == ["interp", "m"]
    assert [(d[0], d[1]) for d in g.uncertain_dependencies] == [
        ("", "a"), ("", "spring-boot-starter-security")]
    assert [(d[0], d[1]) for d in k.uncertain_dependencies] == [("", "ka"), ("", "kb")]
    gnotes = [n for n in m.notes if n.startswith("g/build.gradle: dependency notations not resolved: ")]
    assert len(gnotes) == 1
    for shown in ("grp", "g:each${it}:1", "$springGroup:spring-boot-starter-security", "deps.security"):
        assert shown in gnotes[0]
    assert "testonly" not in gnotes[0] and "interp" not in gnotes[0] and "ver" not in gnotes[0].replace("version", "")
    knotes = [n for n in m.notes if n.startswith("k/build.gradle.kts: dependency notations not resolved: ")]
    assert len(knotes) == 1 and "deps.ksec" in knotes[0] and "kgroup" in knotes[0]


# -- fix round 3: nothing can be lost (accounting of every literal) ------------------------

def test_closure_bodies_with_any_head_are_uncertain(tmp_path):
    write_tree(tmp_path, {"build.gradle": (
        "dependencies {\n create(\"x\") { implementation 'g:c1:1' }\n"
        " getByName(\"x\") { implementation 'g:c2:1' }\n"
        " myHelper('g:x') { implementation 'g:c3:1' }\n}")})
    m = _mods(tmp_path)[""]
    assert {"c1", "c2", "c3"} <= set(_arts(m.uncertain_dependencies))
    assert not {"c1", "c2", "c3"} & set(_arts(m.dependencies))

def test_block_head_with_spaces_is_still_a_block_head(tmp_path):
    write_tree(tmp_path, {
        "settings.gradle": "include 'lib', 'other'",
        "build.gradle": "project (':lib') {\n dependencies { implementation 'g:ls:1' }\n}\n",
        "lib/build.gradle": "", "other/build.gradle": ""})
    mods = _mods(tmp_path)
    assert _arts(mods["lib"].dependencies) == ["ls"]
    for d in ("", "other"):
        m = mods[d]
        assert m.project_deps == [] and m.uncertain_project_deps == [] and m.unresolved_project_deps == []
        assert "ls" not in _arts(m.effective_dependencies + m.uncertain_dependencies)

def test_loose_add_names_its_receiver_as_the_owner(tmp_path):
    write_tree(tmp_path, {
        "settings.gradle": "include 'a', 'b'",
        "build.gradle": "project(':a').dependencies.add(\"implementation\", project(\":b\"))\n"
                        "project(':a').dependencies.add(\"implementation\", 'g:rcv:1')\n",
        "a/build.gradle": "", "b/build.gradle": ""})
    mods = _mods(tmp_path)
    assert mods["a"].uncertain_project_deps == ["b"] and "rcv" in _arts(mods["a"].uncertain_dependencies)
    root = mods[""]
    assert root.uncertain_project_deps == [] and root.project_deps == []
    assert "rcv" not in _arts(root.uncertain_dependencies + root.dependencies)
    assert mods["b"].uncertain_project_deps == [] and "rcv" not in _arts(mods["b"].uncertain_dependencies)

def test_platform_arguments_and_loose_adds_are_checked_for_non_literals(tmp_path):
    write_tree(tmp_path, {
        "p/build.gradle": "dependencies {\n implementation platform(bom)\n"
                          " implementation platform(\"$g:pbom:1\")\n api(enforcedPlatform(versions.bom))\n}",
        "l/build.gradle": "dependencies.add(\"implementation\", deps.sec)\n"
                          "project.dependencies.add(\"api\", \"$g:lart:1\")\n",
        "u/build.gradle": "dependencies {\n implementation deps.usec\n implementation \"$g:uart:1\"\n"})
    m = fresh_model(tmp_path)
    mods = {x.dir: x for x in m.modules}
    def note(d):
        hits = [n for n in m.notes if n.startswith(f"{d}/build.gradle: dependency notations not resolved: ")]
        assert len(hits) == 1, (d, m.notes)
        return hits[0]
    assert "bom" in note("p") and "$g:pbom:1" in note("p") and "versions.bom" in note("p")
    assert ("", "pbom") in [(d[0], d[1]) for d in mods["p"].uncertain_dependencies]
    assert "deps.sec" in note("l") and "lart" in _arts(mods["l"].uncertain_dependencies)
    assert "deps.usec" in note("u") and "uart" in _arts(mods["u"].uncertain_dependencies)

def test_only_dependency_statements_are_analysed_for_non_literals(tmp_path):
    write_tree(tmp_path, {"build.gradle": (
        "configurations {\n myConf\n}\n"
        "dependencies {\n implementation 'g:ok:1'\n"
        " attributesSchema { attribute(Usage.USAGE_ATTRIBUTE) }\n"
        " components { withModule(\"g:m\") { attributes { attribute(A, objects.named(B, \"x\")) } } }\n"
        " it\n myConf deps.cust\n}")})
    m = fresh_model(tmp_path)
    hits = [n for n in m.notes if n.startswith("build.gradle: dependency notations not resolved: ")]
    assert len(hits) == 1 and "deps.cust" in hits[0]
    for noise in ("attribute", "objects", " it", "withModule"):
        assert noise not in hits[0]

_SEC = "org.springframework.boot:spring-boot-starter-security:3"
_ART = "spring-boot-starter-security"
_SETTINGS = {"settings.gradle": "include 'a', 'lib'", "a/build.gradle": "", "lib/build.gradle": ""}

def _wrap(build, target="", name="build.gradle", extra=None, expect="uncertain"):
    files = dict(_SETTINGS)
    files[name] = build
    files.update(extra or {})
    return files, target, expect

_C = "certain"
# every wrapper says whether the artifact must come out certain or uncertain: only a plain
# direct statement of a certain block may be certain
_PRESENT = {
    "plain": _wrap(f"dependencies {{ implementation '{_SEC}' }}", expect=_C),
    "allprojects-root": _wrap(f"allprojects {{ dependencies {{ implementation '{_SEC}' }} }}", expect=_C),
    "allprojects-child": _wrap(f"allprojects {{ dependencies {{ implementation '{_SEC}' }} }}", "a", expect=_C),
    "subprojects-child": _wrap(f"subprojects {{ dependencies {{ implementation '{_SEC}' }} }}", "a", expect=_C),
    "if-block": _wrap(f"if (x) {{ dependencies {{ implementation '{_SEC}' }} }}"),
    "afterEvaluate": _wrap(f"afterEvaluate {{ dependencies {{ implementation '{_SEC}' }} }}"),
    "configure": _wrap(f"configure(subprojects) {{ dependencies {{ implementation '{_SEC}' }} }}"),
    "repeat": _wrap(f"dependencies {{ repeat(2) {{ implementation '{_SEC}' }} }}"),
    "each": _wrap(f"dependencies {{ [1].each {{ implementation '{_SEC}' }} }}"),
    "kts-forEach": _wrap(f'dependencies {{ listOf("a").forEach {{ implementation("{_SEC}") }} }}', name="build.gradle.kts"),
    "ternary": _wrap(f"dependencies {{ implementation(flag ? '{_SEC}' : 'x:y:1') }}"),
    "elvis": _wrap(f"dependencies {{ implementation(x ?: '{_SEC}') }}"),
    "helper": _wrap(f"dependencies {{ myHelper('{_SEC}') }}"),
    "helper-closure": _wrap(f"dependencies {{ myHelper('x:y') {{ implementation '{_SEC}' }} }}"),
    "loose-add": _wrap(f"dependencies.add('implementation', '{_SEC}')"),
    "project-add": _wrap(f"project.dependencies.add('implementation', '{_SEC}')"),
    "groovy-var": _wrap(f"def sec = '{_SEC}'\ndependencies {{ implementation sec }}"),
    "kts-var": _wrap(f'val sec = "{_SEC}"\ndependencies {{ implementation(sec) }}', name="build.gradle.kts"),
    "unbalanced": _wrap(f"dependencies {{ implementation '{_SEC}'\n"),
    "project-block": _wrap(f"project(':lib') {{ dependencies {{ implementation '{_SEC}' }} }}", "lib", expect=_C),
    "project-deps": _wrap(f"project(':lib').dependencies {{ implementation '{_SEC}' }}", "lib", expect=_C),
    "kts-for": _wrap(f'dependencies {{ for (i in 1..2) {{ implementation("{_SEC}") }} }}', name="build.gradle.kts"),
    "kts-when": _wrap(f'dependencies {{ when (x) {{ 1 -> implementation("{_SEC}") }} }}', name="build.gradle.kts"),
    "one-line-if": _wrap(f"dependencies {{ if (x) implementation '{_SEC}' }}"),
    "with": _wrap(f'dependencies {{ with(extra) {{ implementation("{_SEC}") }} }}', name="build.gradle.kts"),
    "create": _wrap(f"dependencies {{ create(\"x\") {{ implementation '{_SEC}' }} }}"),
    "getByName": _wrap(f"dependencies {{ getByName(\"x\") {{ implementation '{_SEC}' }} }}"),
    "apply-from": _wrap("apply from: 'gradle/s.gradle'", extra={
        "gradle/s.gradle": f"dependencies {{ implementation '{_SEC}' }}"}),
    "kts-map": _wrap('dependencies { implementation(group = "org.springframework.boot", '
                     'name = "spring-boot-starter-security") }', name="build.gradle.kts", expect=_C),
    "map-reordered": _wrap("dependencies { implementation name: 'spring-boot-starter-security', "
                           "group: 'org.springframework.boot' }", expect=_C),
    "kts-multiline-map": _wrap('dependencies {\n implementation(\n group = "org.springframework.boot",\n'
                               ' name = "spring-boot-starter-security"\n )\n}', name="build.gradle.kts", expect=_C),
    "findAll-each": _wrap(f"subprojects.findAll {{ it.name == 'a' }}.each {{ dependencies {{ implementation '{_SEC}' }} }}"),
    "api": _wrap(f"dependencies {{ api '{_SEC}' }}", expect=_C),
    "compile": _wrap(f"dependencies {{ compile '{_SEC}' }}", expect=_C),
    "runtime": _wrap(f"dependencies {{ runtime '{_SEC}' }}", expect=_C),
    "runtimeOnly": _wrap(f"dependencies {{ runtimeOnly '{_SEC}' }}", expect=_C),
    "several": _wrap(f"dependencies {{ implementation 'x:y:1', '{_SEC}' }}", expect=_C),
    "list": _wrap(f"dependencies {{ implementation(['x:y:1', '{_SEC}']) }}", expect=_C),
    "body": _wrap(f"dependencies {{ implementation('{_SEC}') {{ transitive = false }} }}", expect=_C),
    "kts-quoted": _wrap(f'dependencies {{ "implementation"("{_SEC}") }}', name="build.gradle.kts", expect=_C),
    "interpolated-version": _wrap("dependencies { implementation \"org.springframework.boot:spring-boot-starter-security:$v\" }", expect=_C),
    "compileOnly": _wrap(f"dependencies {{ compileOnly '{_SEC}' }}"),
    "compileOnlyApi": _wrap(f"dependencies {{ compileOnlyApi '{_SEC}' }}"),
    "developmentOnly": _wrap(f"dependencies {{ developmentOnly '{_SEC}' }}"),
    "annotationProcessor": _wrap(f"dependencies {{ annotationProcessor '{_SEC}' }}"),
    "providedCompile": _wrap(f"dependencies {{ providedCompile '{_SEC}' }}"),
    "providedRuntime": _wrap(f"dependencies {{ providedRuntime '{_SEC}' }}"),
    "kapt": _wrap(f"dependencies {{ kapt '{_SEC}' }}"),
    "platform": _wrap(f"dependencies {{ implementation platform('{_SEC}') }}"),
    "enforcedPlatform": _wrap(f"dependencies {{ api(enforcedPlatform(\"{_SEC}\")) }}", name="build.gradle.kts"),
    "kts-compileOnly": _wrap(f'dependencies {{ "compileOnly"("{_SEC}") }}', name="build.gradle.kts"),
    "add-in-block": _wrap(f"dependencies {{ add('implementation', '{_SEC}') }}"),
    # round 5: `classpath` is excluded only inside a valid buildscript block; elsewhere it is an
    # unknown configuration and therefore uncertain (the round 1 brief dropped it everywhere)
    "classpath": _wrap(f"dependencies {{ classpath '{_SEC}' }}"),
}

_ABSENT = {
    "test": f"dependencies {{ testImplementation '{_SEC}' }}",
    "buildscript": f"buildscript {{ dependencies {{ classpath '{_SEC}' }} }}",
    "buildscript-impl": f"buildscript {{ dependencies {{ implementation '{_SEC}' }} }}",
    "constraints": f"dependencies {{ constraints {{ implementation '{_SEC}' }} }}",
    "exclude": "dependencies { implementation('x:y:1') { exclude group: 'org.springframework.boot', "
               "name: 'spring-boot-starter-security' } }",
    "force": f"configurations.all {{ resolutionStrategy.force '{_SEC}' }}",
    "force-block": f"configurations.all {{ resolutionStrategy {{ force '{_SEC}' }} }}",
    "integration-test": f"dependencies {{ integrationTestImplementation '{_SEC}' }}",
    "android-test": f"dependencies {{ androidTestImplementation '{_SEC}' }}",
    "add-test": f"dependencies.add('testImplementation', '{_SEC}')",
    "multiline-test": f"dependencies {{ testImplementation(\n '{_SEC}'\n) }}",
}

def test_no_wrapper_loses_a_security_dependency_and_only_plain_statements_are_certain(tmp_path):
    wrong = []
    for name, (files, target, expect) in _PRESENT.items():
        root = tmp_path / ("p-" + name)
        write_tree(root, files)
        m = {x.dir: x for x in fresh_model(root).modules}[target]
        certain = _ART in _arts(m.dependencies + m.inherited_dependencies)
        uncertain = _ART in _arts(m.uncertain_dependencies)
        if expect == "certain" and not certain or expect == "uncertain" and (certain or not uncertain):
            wrong.append((name, expect))
    assert wrong == []
    leaked = []
    for name, build in _ABSENT.items():
        root = tmp_path / ("x-" + name)
        write_tree(root, dict(_SETTINGS, **{"build.gradle": build}))
        for x in fresh_model(root).modules:
            if _ART in _arts(x.dependencies + x.inherited_dependencies + x.uncertain_dependencies):
                leaked.append(name)
                break
    assert leaked == []

def test_gradle_certain_configurations_and_statement_shapes(tmp_path):
    write_tree(tmp_path, {
        "settings.gradle": "include 'c', 'u', 'k', 'a', 'b', 'd'",
        "c/build.gradle": "dependencies {\n implementation 'g:i:1'\n api 'g:ap:1'\n compile 'g:co:1'\n"
                          " runtime 'g:ru:1'\n runtimeOnly 'g:ro:1'\n implementation 'g:m1:1', 'g:m2:1'\n"
                          " implementation(['g:l1:1', 'g:l2:1'])\n implementation('g:body:1') { transitive = false }\n"
                          " implementation \"g:iv:$v\"\n}",
        "u/build.gradle": "dependencies {\n compileOnly 'g:cOnly:1'\n compileOnlyApi 'g:cOnlyApi:1'\n"
                          " developmentOnly 'g:dev:1'\n annotationProcessor 'g:proc:1'\n providedCompile 'g:pc:1'\n"
                          " providedRuntime 'g:pr:1'\n kapt 'g:kapt:1'\n implementation(f ? 'g:tern:1' : 'g:tern2:1')\n"
                          " implementation(x ?: 'g:elvis:1')\n myHelper('g:helper:1')\n"
                          " implementation platform('g:plat:1')\n api(enforcedPlatform('g:eplat:1'))\n}",
        "k/build.gradle.kts": 'dependencies {\n "implementation"("g:kq:1")\n "compileOnly"("g:kco:1")\n}',
        "a/build.gradle": "dependencies {\n implementation project(':b')\n compileOnly project(':d')\n}",
        "b/build.gradle": "", "d/build.gradle": ""})
    mods = _mods(tmp_path)
    assert _arts(mods["c"].dependencies) == ["i", "ap", "co", "ru", "ro", "m1", "m2", "l1", "l2", "body", "iv"]
    assert mods["c"].uncertain_dependencies == []
    assert mods["u"].dependencies == []
    assert set(_arts(mods["u"].uncertain_dependencies)) == {
        "cOnly", "cOnlyApi", "dev", "proc", "pc", "pr", "kapt", "tern", "tern2", "elvis", "helper", "plat", "eplat"}
    assert _arts(mods["k"].dependencies) == ["kq"] and _arts(mods["k"].uncertain_dependencies) == ["kco"]
    assert mods["a"].project_deps == ["b"] and mods["a"].uncertain_project_deps == ["d"]

def test_maven_scopes_types_and_classifiers(tmp_path):
    def dep(art, extra=""):
        return f"<dependency><groupId>g</groupId><artifactId>{art}</artifactId>{extra}</dependency>"
    deps = "".join([
        dep("none"), dep("compile", "<scope>compile</scope>"), dep("runtime", "<scope>runtime</scope>"),
        dep("optional", "<optional>true</optional>"), dep("test", "<scope>test</scope>"),
        dep("provided", "<scope>provided</scope>"), dep("system", "<scope>system</scope>"),
        dep("other", "<scope>weird</scope>"), dep("holder", "<scope>${s}</scope>"),
        dep("pomtype", "<type>pom</type>"), dep("testsclf", "<classifier>tests</classifier>"),
        dep("testjar", "<type>test-jar</type>"),
        dep("testjartest", "<type>test-jar</type><scope>test</scope>")])
    write_tree(tmp_path, {"pom.xml": f"<project><dependencies>{deps}</dependencies></project>"})
    m = _mods(tmp_path)[""]
    assert _arts(m.dependencies) == ["none", "compile", "runtime", "optional"]
    assert _arts(m.uncertain_dependencies) == [
        "provided", "system", "other", "holder", "pomtype", "testsclf", "testjar"]


# -- fix round 4: tokenizer-based scanner ----------------------------------------------------------

def _one(tmp_path, build, name="build.gradle", target="", extra=None, settings=True):
    files = dict(_SETTINGS) if settings else {}
    files[name] = build
    files.update(extra or {})
    write_tree(tmp_path, files)
    return _mods(tmp_path)[target]

def test_four_part_notations(tmp_path):
    m = _one(tmp_path, "dependencies {\n implementation 'g:four:1:linux'\n implementation 'g:tc:1:tests'\n"
                       " implementation 'g:ext:1@pom'\n implementation 'g:cl:1:linux@jar'\n"
                       " implementation 'g:novers::tests'\n implementation 'g:five:1:a:b'\n}")
    assert _arts(m.dependencies) == ["four", "cl"]
    assert set(_arts(m.uncertain_dependencies)) == {"tc", "ext", "novers"}
    km = _one(tmp_path / "k", 'dependencies {\n implementation("g:kfour:1:linux")\n implementation("g:ktc:1:tests")\n}',
              name="build.gradle.kts")
    assert _arts(km.dependencies) == ["kfour"] and _arts(km.uncertain_dependencies) == ["ktc"]

def test_if_on_the_previous_line_guards_the_next_statement(tmp_path):
    m = _one(tmp_path, "dependencies {\n if (flag)\n  implementation 'g:wc:1'\n if (flag)\n"
                       "  implementation 'g:a:1'\n else\n  implementation 'g:b:1'\n"
                       " if (x) {\n  implementation 'g:c:1'\n }\n else\n {\n  implementation 'g:d:1'\n }\n"
                       " implementation 'g:plain:1'\n}")
    assert _arts(m.dependencies) == ["plain"]
    assert _arts(m.uncertain_dependencies) == ["wc", "a", "b", "c", "d"]

def test_if_on_the_previous_line_guards_a_project_reference(tmp_path):
    m = _one(tmp_path, "dependencies {\n if (flag)\n  implementation project(':lib')\n else\n"
                       "  implementation project(':a')\n implementation project(':lib')\n}",
             target="", extra={"lib/build.gradle": ""})
    assert m.project_deps == ["lib"] and m.uncertain_project_deps == ["a", "lib"] or \
        (m.project_deps == ["lib"] and "a" in m.uncertain_project_deps)

def test_concatenation_elvis_and_ternary_are_never_certain(tmp_path):
    m = _one(tmp_path, "dependencies {\n implementation \"g:cat:1\" + \"-x\"\n implementation 'g:el:1' ?: 'h:el2:2'\n"
                       " implementation 'g:tn:1' + (flag ? '' : '-x')\n implementation 'g:two:1', flag ? 'x:y:1' : 'z:w:1'\n"
                       " implementation 'g:str:1' 'g:next:1'\n implementation 'g:as:1' as String\n"
                       " implementation('g:call:1').toString()\n}")
    assert m.dependencies == []
    assert {"cat", "el", "el2", "tn", "two", "str", "next", "as", "call"} <= set(_arts(m.uncertain_dependencies))

def test_non_literal_kapt_ksp_and_command_form_add_are_listed(tmp_path):
    root = tmp_path
    write_tree(root, {"build.gradle": "dependencies {\n kapt deps.proc\n ksp \"$g:kspart:1\"\n"
                                      " implementation(platform(bom))\n}\ndependencies.add \"implementation\", deps.sec\n"})
    m = fresh_model(root)
    note = [n for n in m.notes if n.startswith("build.gradle: dependency notations not resolved: ")]
    assert len(note) == 1
    for shown in ("deps.proc", "\"$g:kspart:1\"", "bom", "deps.sec"):
        assert shown in note[0]
    mod = {x.dir: x for x in m.modules}[""]
    assert ("", "kspart", "1") in mod.uncertain_dependencies

def test_spaced_add_receiver_names_the_owner(tmp_path):
    write_tree(tmp_path, {
        "settings.gradle": "include 'a', 'b'",
        "build.gradle": "project (':a') . dependencies . add ('implementation', project (':b'))\n"
                        "project (':a') . dependencies . add ('implementation', 'g:sp:1')\n"
                        "project (':a').dependencies.add \"implementation\", 'g:cmd:1'\n",
        "a/build.gradle": "", "b/build.gradle": ""})
    mods = _mods(tmp_path)
    assert mods["a"].uncertain_project_deps == ["b"] and {"sp", "cmd"} <= set(_arts(mods["a"].uncertain_dependencies))
    for d in ("", "b"):
        assert mods[d].project_deps == [] and mods[d].uncertain_project_deps == []
        assert not {"sp", "cmd"} & set(_arts(mods[d].uncertain_dependencies + mods[d].dependencies))

def test_components_is_a_named_exclusion(tmp_path):
    m = _one(tmp_path, "dependencies {\n implementation 'g:ok:1'\n components { withModule('g:cm:1') { } }\n}")
    assert _arts(m.dependencies) == ["ok"] and m.uncertain_dependencies == []

def test_leftover_coordinates_and_references_are_uncertain_below_the_declaring_module(tmp_path):
    write_tree(tmp_path, {
        "settings.gradle": "include 'a', 'b'",
        "build.gradle": "def sec = 'g:left:1'\nval = project(':b')\nex = [group: 'g2', name: 'leftmap']\n",
        "a/build.gradle": "", "b/build.gradle": ""})
    mods = _mods(tmp_path)
    for d in ("", "a", "b"):
        assert {"left", "leftmap"} <= set(_arts(mods[d].uncertain_dependencies)), d
    assert mods[""].dependencies == []

def test_unbalanced_text_places_nothing_as_certain(tmp_path):
    m = _one(tmp_path, "dependencies {\n implementation 'g:one:1'\n implementation project(':a')\n")
    assert m.dependencies == [] and m.project_deps == []
    assert "one" in _arts(m.uncertain_dependencies) and m.uncertain_project_deps == ["a"]

def test_test_configuration_inside_uncertain_code_stays_uncertain_unless_it_starts_the_statement(tmp_path):
    m = _one(tmp_path, "dependencies {\n [1].each { testImplementation 'g:starts:1' }\n"
                       " [1].each { add('testImplementation', 'g:addtest:1') }\n"
                       " helper('testImplementation', 'g:arg:1')\n if (x) testImplementation 'g:ifstarts:1'\n}")
    arts = set(_arts(m.uncertain_dependencies))
    assert "arg" in arts and not {"starts", "addtest", "ifstarts"} & arts

def test_project_reference_configuration_makes_the_edge_uncertain(tmp_path):
    write_tree(tmp_path, {
        "settings.gradle": "include 'a', 'b', 'c', 'd'", "b/build.gradle": "", "c/build.gradle": "",
        "d/build.gradle": "",
        "a/build.gradle": "dependencies {\n implementation project(path: ':b', configuration: 'default')\n"
                          " implementation project(path: ':c', configuration: 'other')\n"
                          " implementation project(':d', 'apiElements')\n}"})
    a = _mods(tmp_path)["a"]
    assert a.project_deps == ["b", "d"] and a.uncertain_project_deps == ["c"]

def test_scan_is_deterministic(tmp_path):
    from checks.javaengine import gradle
    text = ("allprojects { dependencies { implementation 'g:a:1'\n kapt deps.x\n if (x) implementation project(':b') } }\n"
            "def y = \"${a}:b:1\"\n")
    assert gradle.scan_build(text) == gradle.scan_build(text)
    assert gradle.scan_settings("include 'a'\nproject(':a').projectDir = file('x')") == \
        gradle.scan_settings("include 'a'\nproject(':a').projectDir = file('x')")

def test_every_token_is_claimed_exactly_once(tmp_path):
    from checks.javaengine import gradle
    text = ("dependencies {\n implementation 'g:a:1'\n testImplementation 'g:t:1'\n compileOnly group: 'g', name: 'm'\n"
            " implementation project(':p')\n implementation \"g:${x('h:i:1')}:2\"\n components { w('g:c:1') }\n"
            " [1].each { implementation 'g:n:1' }\n}\ndef z = 'g:left:1'\nproject(':q') { }\n"
            "tasks.x { dependsOn project(':q') }\n")
    scan = gradle.scan_build(text)
    assert scan.duplicates == 0
    for needle in ("'g:a:1'", "'g:t:1'", "':p'", "'g:c:1'", "'g:n:1'", "'g:left:1'", "'h:i:1'", "':q'"):
        assert needle in text and text.index(needle) in scan.ledger, needle     # claimed exactly once, at its token
    assert scan.ledger[text.index("'g:a:1'")] == "certain"
    assert scan.ledger[text.index("'g:t:1'")].startswith("excluded:")
    assert scan.ledger[text.index("'g:c:1'")] == "excluded:components"
    assert scan.ledger[text.index("'g:n:1'")] == "uncertain"
    assert scan.ledger[text.index("'g:left:1'")] == "uncertain"
    assert scan.ledger[text.index("'h:i:1'")] == "uncertain"
    assert scan.ledger[text.index("project(':q') { }")] == "excluded:block head"
    assert scan.ledger[text.index("project(':q') }")] == "excluded:task ordering"

def test_settings_scan_reads_includes_remaps_and_issues(tmp_path):
    from checks.javaengine import gradle
    s = gradle.scan_settings("include 'a', ':b:c'\ninclude(\"d\")\nproject(':a').projectDir = file('x/a')\n"
                             "project(':d').projectDir = new File(settingsDir, 'dd')\nrootProject.buildFileName = 'r.gradle'\n"
                             "include listOf('z')\nproject(':b').projectDir = other\nincludeBuild '../ext'\n")
    assert [p for p, _ in s.includes] == [("a",), ("b", "c"), ("d",)]
    assert s.remaps == {("a",): "x/a", ("d",): "dd"} and s.renames == {(): "r.gradle"} and s.included == ["../ext"]
    assert any("non-literal argument" in i for i in s.issues) and any("projectDir remap not understood" in i for i in s.issues)
    assert any("includeBuild '../ext'" in i for i in s.issues)


# property test, round 4: 10 wrappers nested in 10 others (100 combinations)

_NEST = [
    ("plain", "{}", True),
    ("if-block", "if (flag) {\n{}\n}", False),
    ("if-next-line", "if (flag)\n  {}", False),
    ("repeat", "repeat(2) {\n{}\n}", False),
    ("each", "[1].each {\n{}\n}", False),
    ("with", "with(ext) {\n{}\n}", False),
    ("afterEvaluate", "afterEvaluate {\n{}\n}", False),
    ("create", "create(\"x\") {\n{}\n}", False),
    ("for", "for (i in 1..2) {\n{}\n}", False),
    ("if-else", "if (flag) {\n{}\n} else {\n other 'x:y:1'\n}", False),
]

def test_nesting_wrappers_never_loses_and_is_certain_only_when_both_are(tmp_path):
    wrong = []
    for oname, outer, ocert in _NEST:
        for iname, inner, icert in _NEST:
            stmt = inner.replace("{}", f"implementation '{_SEC}'")
            body = f"dependencies {{\n{stmt}\n}}"
            text = outer.replace("{}", body)
            root = tmp_path / f"n-{oname}-{iname}"
            write_tree(root, {"build.gradle": text})
            m = {x.dir: x for x in fresh_model(root).modules}[""]
            certain = _ART in _arts(m.dependencies + m.inherited_dependencies)
            uncertain = _ART in _arts(m.uncertain_dependencies)
            if ocert and icert:
                ok = certain and not uncertain
            else:
                ok = uncertain and not certain
            if not ok:
                wrong.append((oname, iname))
    assert wrong == []

_R4_PRESENT = {
    "four-part": _wrap(f"dependencies {{ implementation '{_SEC}:linux' }}", expect=_C),
    "four-part-tests": _wrap(f"dependencies {{ implementation '{_SEC}:tests' }}"),
    "kts-four-part-tests": _wrap(f'dependencies {{ implementation("{_SEC}:tests") }}', name="build.gradle.kts"),
    "ext-pom": _wrap(f"dependencies {{ implementation '{_SEC}@pom' }}"),
    "if-next-line": _wrap(f"dependencies {{\n if (flag)\n  implementation '{_SEC}'\n}}"),
    "else-own-line": _wrap(f"dependencies {{\n if (flag) {{ }}\n else\n  implementation '{_SEC}'\n}}"),
    "concat": _wrap(f"dependencies {{\n implementation \"{_SEC}\" + \"-x\"\n}}"),
    "elvis-literals": _wrap(f"dependencies {{\n implementation '{_SEC}' ?: 'h:el2:2'\n}}"),
    "two-strings": _wrap(f"dependencies {{\n implementation '{_SEC}' 'x:y:1'\n}}"),
    "as-cast": _wrap(f"dependencies {{\n implementation '{_SEC}' as String\n}}"),
    "method-on-result": _wrap(f"dependencies {{\n implementation('{_SEC}').toString()\n}}"),
    "ksp": _wrap(f"dependencies {{\n ksp '{_SEC}'\n}}"),
    "command-add": _wrap(f"dependencies.add 'implementation', '{_SEC}'\n"),
    "spaced-add": _wrap(f"project (':lib') . dependencies . add ('implementation', '{_SEC}')", "lib"),
    "slashy": _wrap(f"def x = /{_SEC}/"),
    "dollar-slashy": _wrap(f"def x = $/{_SEC}/$"),
    "triple": _wrap(f"def x = '''{_SEC}'''"),
    "interp-block": _wrap(f"def x = \"${{foo('{_SEC}')}}\""),
    "list-literal-var": _wrap(f"def libs = ['{_SEC}', 'a:b:1']"),
    "map-literal-var": _wrap("def m = [group: 'org.springframework.boot', name: 'spring-boot-starter-security']"),
    "when-arm": _wrap(f'dependencies {{ when (x) {{ 1 -> implementation("{_SEC}") }} }}', name="build.gradle.kts"),
    "else-if": _wrap(f"dependencies {{ if (a) {{ }} else if (b) {{ implementation '{_SEC}' }} }}"),
    "try": _wrap(f"dependencies {{ try {{ implementation '{_SEC}' }} catch (e) {{ }} }}"),
    "while": _wrap(f"dependencies {{ while (x) {{ implementation '{_SEC}' }} }}"),
    "kts-quoted-compileOnly": _wrap(f'dependencies {{ "compileOnly"("{_SEC}") }}', name="build.gradle.kts"),
    "kts-add": _wrap(f'dependencies.add("implementation", "{_SEC}")', name="build.gradle.kts"),
    "args-list-two": _wrap(f"dependencies {{ implementation(['x:y:1'], ['{_SEC}']) }}"),
    "named-map-in-brackets": _wrap("dependencies { implementation([group: 'org.springframework.boot', "
                                   "name: 'spring-boot-starter-security']) }", expect=_C),
    "classifier-map-tests": _wrap("dependencies { implementation group: 'org.springframework.boot', "
                                  "name: 'spring-boot-starter-security', classifier: 'tests' }"),
    "map-extra-key": _wrap("dependencies { implementation group: 'org.springframework.boot', "
                           "name: 'spring-boot-starter-security', configuration: 'x' }"),
    "bare-project-add-in-block": _wrap(f"dependencies {{ project.dependencies.add('api', '{_SEC}') }}"),
    "nested-closure-in-helper": _wrap(f"dependencies {{ helper {{ other {{ implementation '{_SEC}' }} }} }}"),
    "constraint-sibling": _wrap(f"dependencies {{ constraints {{ api 'x:y:1' }}\n implementation '{_SEC}' }}", expect=_C),
    "dependency-with-body-and-comment": _wrap(f"dependencies {{ implementation('{_SEC}') {{ // c\n because 'x' }} }}", expect=_C),
    "multiline-notation": _wrap(f"dependencies {{ implementation(\n '{_SEC}',\n 'x:y:1'\n) }}", expect=_C),
    "trailing-comma": _wrap(f"dependencies {{ implementation('{_SEC}',) }}", expect=_C),
    "semicolons": _wrap(f"dependencies {{ api 'x:y:1'; implementation '{_SEC}' }}", expect=_C),
    "kts-classpath": _wrap(f'dependencies {{ classpath("{_SEC}") }}', name="build.gradle.kts"),
    # round 5: pluginManagement counts only in settings files
    "pluginManagement-in-build": _wrap(f"pluginManagement {{ plugins {{ id '{_SEC}' }} }}"),
    "project-find-all": _wrap(f"subprojects.findAll {{ it.name == 'a' }}.each {{ dependencies {{ implementation '{_SEC}' }} }}"),
}

_R4_ABSENT = {
    "components": f"dependencies {{ components {{ withModule('{_SEC}') {{ }} }} }}",
    "modules": f"dependencies {{ modules {{ module('{_SEC}') {{ replacedBy('a:b') }} }} }}",
    "substitute": f"configurations.all {{ resolutionStrategy.dependencySubstitution {{ substitute module('x:y') using module('{_SEC}') }} }}",
    "forcedModules": f"configurations.all {{ resolutionStrategy.forcedModules = ['{_SEC}'] }}",
    "plugins": f"plugins {{ id '{_SEC}' }}",
    "kts-test": f'dependencies {{ "testImplementation"("{_SEC}") }}',
    "testRuntimeOnly": f"dependencies {{ testRuntimeOnly '{_SEC}' }}",
    "testFixturesApi": f"dependencies {{ testFixturesApi '{_SEC}' }}",
    "exclude-global": f"configurations.all {{ exclude group: 'org.springframework.boot', module: 'spring-boot-starter-security' }}",
    "exclude-in-block": f"dependencies {{ implementation('x:y:1') {{ exclude(group = \"g\", module = \"{_ART}\") }} }}",
    "if-test": f"dependencies {{ if (x) testImplementation '{_SEC}' }}",
    "else-test": f"dependencies {{ if (x) {{ }} else testImplementation '{_SEC}' }}",
    "kts-add-test": f'dependencies.add("testImplementation", "{_SEC}")',
}

def test_round4_wrappers_and_exclusions(tmp_path):
    wrong = []
    for name, (files, target, expect) in _R4_PRESENT.items():
        root = tmp_path / ("p-" + name)
        write_tree(root, files)
        m = {x.dir: x for x in fresh_model(root).modules}[target]
        certain = _ART in _arts(m.dependencies + m.inherited_dependencies)
        uncertain = _ART in _arts(m.uncertain_dependencies)
        if expect == "certain" and not certain or expect == "uncertain" and (certain or not uncertain):
            wrong.append((name, expect))
    assert wrong == []
    leaked = []
    for name, build in _R4_ABSENT.items():
        root = tmp_path / ("x-" + name)
        write_tree(root, dict(_SETTINGS, **{"build.gradle": build, "build.gradle.kts": ""} if False else
                              {"build.gradle": build}))
        for x in fresh_model(root).modules:
            if _ART in _arts(x.dependencies + x.inherited_dependencies + x.uncertain_dependencies):
                leaked.append(name)
                break
    assert leaked == []


def test_break_it_pass_round4_shapes(tmp_path):
    def mods_of(name, files):
        root = tmp_path / name
        write_tree(root, dict(_SETTINGS, **files))
        m = fresh_model(root)
        return m, {x.dir: x for x in m.modules}
    # a single-argument add (a Dependency object) is a dependency, not a configuration name
    m, mods = mods_of("add1", {"build.gradle": f"configurations.implementation.dependencies.add(project.dependencies.create('{_SEC}'))"})
    assert _ART in _arts(mods[""].uncertain_dependencies)
    # files without a non-literal notation get no empty "not resolved" note
    assert not any(n.endswith("dependency notations not resolved: ") for n in m.notes)
    # project references: ternary, variable, interpolation, rootProject.project, testFixtures are uncertain edges
    for name, build in {"tern": "dependencies { implementation(x ? project(':a') : project(':b')) }",
                        "var": "def p = project(':a')", "interp": 'def s = "${project(\':a\').name}"',
                        "root": "dependencies { implementation rootProject.project(':a') }",
                        "fix": "dependencies { api(testFixtures(project(':a'))) }"}.items():
        m, mods = mods_of("p-" + name, {"build.gradle": build})
        assert mods[""].project_deps == [] and "a" in mods[""].uncertain_project_deps, name
    # a block head, a project property and task ordering are not edges
    m, mods = mods_of("heads", {"build.gradle": "def d = project(':a').projectDir\ntask t { dependsOn project(':b').tasks.jar }"})
    assert mods[""].uncertain_project_deps == [] and mods[""].project_deps == []
    # wrappers around allprojects/subprojects/project blocks
    for name, build in {"if": f"if (x) subprojects {{ dependencies {{ implementation '{_SEC}' }} }}",
                        "else": f"if (x) {{ }} else subprojects {{ dependencies {{ implementation '{_SEC}' }} }}",
                        "nested": f"subprojects {{ project(':a') {{ dependencies {{ implementation '{_SEC}' }} }} }}"}.items():
        m, mods = mods_of("w-" + name, {"build.gradle": build})
        assert _ART in _arts(mods["a"].uncertain_dependencies) and mods["a"].inherited_dependencies == [], name
    # slashy, kotlin raw and triple-quoted notations are still read
    m, mods = mods_of("forms", {"build.gradle": f"dependencies {{ implementation '''{_SEC}''' }}\ndef x = /{_SEC}/"})
    assert _ART in _arts(mods[""].dependencies) and _ART in _arts(mods[""].uncertain_dependencies)


# -- fix round 5: exact exclusions ---------------------------------------------------------------
# One case per row of the exclusion table at the top of gradle.py. "pos" shapes must vanish;
# every near miss (a longer chain, or the same name in the wrong context) must keep the artifact.

import re
import pytest

_S = _SEC
_EXCL_CASES = {
    "plugins": (
        [f"plugins {{ id '{_S}' }}"],
        [f"plugins.withType(JavaPlugin) {{ dependencies {{ implementation '{_S}' }} }}",
         f"plugins.withId('java') {{ dependencies {{ implementation '{_S}' }} }}",
         f"allprojects {{ plugins {{ id '{_S}' }} }}",
         f"if (x) {{ plugins {{ id '{_S}' }} }}",
         f"x.plugins {{ id '{_S}' }}"]),
    "buildscript": (
        [f"buildscript {{ dependencies {{ classpath '{_S}' }} }}",
         f"allprojects {{ buildscript {{ dependencies {{ classpath '{_S}' }} }} }}",
         f"project(':lib') {{ buildscript {{ dependencies {{ classpath '{_S}' }} }} }}"],
        [f"x.buildscript {{ dependencies {{ implementation '{_S}' }} }}",
         f"if (x) {{ buildscript {{ dependencies {{ implementation '{_S}' }} }} }}",
         f"buildscript(x) {{ dependencies {{ implementation '{_S}' }} }}",
         f"afterEvaluate {{ buildscript {{ dependencies {{ classpath '{_S}' }} }} }}"]),
    "pluginManagement": (
        [],   # the positive case is a settings file: see test_plugin_management_counts_only_in_settings_files
        [f"pluginManagement {{ plugins {{ id '{_S}' }} }}",
         f"x.pluginManagement {{ plugins {{ id '{_S}' }} }}"]),
    "constraints": (
        [f"dependencies {{ constraints {{ implementation '{_S}' }} }}",
         f"dependencies.constraints {{ implementation '{_S}' }}"],
        [f"constraints {{ implementation '{_S}' }}",
         f"dependencies {{ x.constraints {{ implementation '{_S}' }} }}",
         f"dependencies {{ constraints(x) {{ implementation '{_S}' }} }}",
         f"dependencies {{ if (c) {{ constraints {{ implementation '{_S}' }} }} }}"]),
    "components": (
        [f"dependencies {{ components {{ withModule('{_S}') {{ }} }} }}"],
        [f"components {{ withModule('{_S}') {{ }} }}",
         f"dependencies {{ x.components {{ withModule('{_S}') {{ }} }} }}",
         f"dependencies {{ components.all {{ w('{_S}') }} }}",
         f"dependencies {{ components(x) {{ w('{_S}') }} }}"]),
    "modules": (
        [f"dependencies {{ modules {{ module('{_S}') {{ replacedBy('a:b') }} }} }}"],
        [f"modules {{ module('{_S}') {{ }} }}",
         f"dependencies {{ modules(x) {{ module('{_S}') {{ }} }} }}",
         f"dependencies {{ foo.modules {{ module('{_S}') {{ }} }} }}"]),
    "resolutionStrategy": (
        [f"configurations.all {{ resolutionStrategy {{ force '{_S}' }} }}",
         f"configurations.runtimeClasspath.resolutionStrategy {{ force '{_S}' }}"],
        [f"resolutionStrategy {{ force '{_S}' }}",
         f"foo.resolutionStrategy {{ force '{_S}' }}",
         f"configurations.all {{ resolutionStrategy(x) {{ force '{_S}' }} }}",
         f"configurations.all {{ if (c) {{ resolutionStrategy {{ force '{_S}' }} }} }}",
         f"resolutionStrategy {{ dependencies {{ implementation '{_S}' }} }}"]),
    "force statement": (
        [f"configurations.all {{ resolutionStrategy.force '{_S}' }}",
         f"configurations.all.resolutionStrategy.force '{_S}'"],
        [f"force '{_S}'",
         f"foo.force '{_S}'",
         f"configurations.all {{ resolutionStrategy.force.bar '{_S}' }}",
         f"configurations.all {{ resolutionStrategy.force('x:y:1') {{ dependencies {{ implementation '{_S}' }} }} }}"]),
    "forcedModules statement": (
        [f"configurations.all {{ resolutionStrategy.forcedModules = ['{_S}'] }}"],
        [f"forcedModules = ['{_S}']",
         f"x.forcedModules = ['{_S}']",
         f"configurations.all {{ resolutionStrategy.forcedModules.add '{_S}' }}"]),
    "substitute statement": (
        [f"configurations.all {{ resolutionStrategy.dependencySubstitution {{ substitute module('x:y') using module('{_S}') }} }}"],
        [f"substitute module('x:y') using module('{_S}')",
         f"foo {{ substitute module('x:y') using module('{_S}') }}",
         f"configurations.all {{ x.substitute module('x:y') using module('{_S}') }}"]),
    "exclude statement": (
        [f"dependencies {{ implementation('x:y:1') {{ exclude group: 'org.springframework.boot', name: '{_ART}' }} }}",
         f"configurations.all {{ exclude group: 'org.springframework.boot', name: '{_ART}' }}"],
        [f"exclude group: 'org.springframework.boot', name: '{_ART}'",
         f"dependencies {{ exclude group: 'org.springframework.boot', name: '{_ART}' }}",
         f"x.exclude(group: 'org.springframework.boot', name: '{_ART}')",
         f"configurations.all {{ exclude(group: 'org.springframework.boot', name: 'x') {{ dependencies {{ implementation '{_S}' }} }} }}",
         f"configurations.all {{ exclude.foo group: 'org.springframework.boot', name: '{_ART}' }}"]),
    "test configuration": (
        [f"dependencies {{ testImplementation '{_S}' }}",
         f"dependencies.add('testImplementation', '{_S}')",
         f"dependencies {{ integrationTestImplementation('{_S}') }}"],
        [f"testImplementation '{_S}'",
         f"dependencies {{ testImplementation.foo '{_S}' }}",
         f"dependencies {{ testImplementation('x:y:1') {{ dependencies {{ implementation '{_S}' }} }} }}",
         f"dependencies {{ testImplementation('x:y:1').foo('{_S}') }}",
         f"dependencies {{ helper('testImplementation', '{_S}') }}"]),
    "classpath": (
        [f"buildscript {{ dependencies {{ classpath '{_S}' }} }}"],
        [f"dependencies {{ classpath '{_S}' }}",
         f"if (x) {{ dependencies {{ classpath '{_S}' }} }}",
         f"dependencies.add('classpath', '{_S}')",
         f"dependencies {{ classpath.foo '{_S}' }}"]),
}


def _all_art(mods):
    out = []
    for m in mods.values():
        out += _arts(m.dependencies + m.inherited_dependencies + m.uncertain_dependencies)
    return out


def _excl_params():
    for row, (pos, near) in _EXCL_CASES.items():
        for k, b in enumerate(pos):
            yield pytest.param(row, "pos", b, id=f"{row}-pos{k}")
        for k, b in enumerate(near):
            yield pytest.param(row, "near", b, id=f"{row}-near{k}")


@pytest.mark.parametrize("row,kind,build", list(_excl_params()))
def test_exclusion_table_rows_are_exact(tmp_path, row, kind, build):
    write_tree(tmp_path, dict(_SETTINGS, **{"build.gradle": build}))
    arts = _all_art(_mods(tmp_path))
    if kind == "pos":
        assert _ART not in arts, build
    else:
        assert _ART in arts, build


def test_kotlin_exclusion_near_misses_keep_the_dependency(tmp_path):
    for k, build in enumerate([
            f'plugins.withType<JavaPlugin> {{ dependencies {{ implementation("{_S}") }} }}',
            f'plugins.withType<JavaPlugin>() {{ dependencies {{ implementation("{_S}") }} }}',
            f'configurations.all {{ resolutionStrategy.force("x:y:1") {{ dependencies {{ implementation("{_S}") }} }} }}']):
        write_tree(tmp_path / str(k), dict(_SETTINGS, **{"build.gradle.kts": build}))
        assert _ART in _all_art(_mods(tmp_path / str(k))), build
    write_tree(tmp_path / "pos", dict(_SETTINGS, **{"build.gradle.kts": (
        f'plugins {{ id("{_S}") }}\nconfigurations.all {{ resolutionStrategy.force("{_S}") }}\n'
        f'configurations.all {{ resolutionStrategy.dependencySubstitution {{ substitute(module("x:y")).using(module("{_S}")) }} }}')}))
    assert _ART not in _all_art(_mods(tmp_path / "pos"))


def test_plugin_management_counts_only_in_settings_files(tmp_path):
    write_tree(tmp_path, {"settings.gradle": f"pluginManagement {{ plugins {{ id '{_S}' }} }}\ninclude 'a', 'lib'",
                          "a/build.gradle": "", "lib/build.gradle": ""})
    mods = _mods(tmp_path)
    assert sorted(mods) == ["", "a", "lib"] and _ART not in _all_art(mods)


_LIB_EDGE_CASES = {
    "block head": (
        ["project(':lib') { }", "if (x) project(':lib') { }"],
        ["foo.project(':lib') { }", "configure(project(':lib')) { }", "project(':lib').foo { }",
         "foo(project(':lib')) { }"]),
    "receiver": (
        ["project(':lib').dependencies { implementation 'x:y:1' }", "project(':lib').projectDir = file('x')",
         "def d = project(':lib').buildFileName", "project(':lib').dependencies.add('api', 'x:y:1')"],
        ["foo.project(':lib').projectDir", "project(':lib').foo", "def p = [project(':lib').projectDir, project(':lib')]",
         "x = project(':lib').dependencies; y = project(':lib')"]),
    "task ordering": (
        ["tasks.register('t') { dependsOn project(':lib') }", "task t { mustRunAfter(project(':lib').tasks.jar) }",
         "task t { finalizedBy project(':lib') }", "task t { shouldRunAfter project(':lib') }",
         "task t { dependsOn(projects.lib) }"],
        ["dependsOn.foo(project(':lib'))", "foo(dependsOn, project(':lib'))", "dependsOn(x).bar(project(':lib'))",
         "def dependsOn = project(':lib')", "task t { dependsOn(x); def p = project(':lib') }",
         "foo(dependsOn(x), projects.lib)"]),
    "evaluationDependsOn": (
        ["evaluationDependsOn(project(':lib').path)", "rootProject.evaluationDependsOn(project(':lib').path)"],
        ["evaluationDependsOn(':x').foo(project(':lib'))", "foo.evaluationDependsOnX(project(':lib'))",
         "def e = evaluationDependsOn; def p = project(':lib')"]),
}


def _lib_edges(mods):
    out = []
    for m in mods.values():
        out += m.project_deps + m.uncertain_project_deps + m.unresolved_project_deps
    return [e for e in out if e in ("lib", ":lib", "projects.lib")]


def _lib_params():
    for row, (pos, near) in _LIB_EDGE_CASES.items():
        for k, b in enumerate(pos):
            yield pytest.param(row, "pos", b, id=f"{row}-pos{k}")
        for k, b in enumerate(near):
            yield pytest.param(row, "near", b, id=f"{row}-near{k}")


@pytest.mark.parametrize("row,kind,build", list(_lib_params()))
def test_reference_exclusions_are_exact(tmp_path, row, kind, build):
    write_tree(tmp_path, dict(_SETTINGS, **{"build.gradle": build}))
    edges = _lib_edges(_mods(tmp_path))
    if kind == "pos":
        assert edges == [], build
    else:
        assert edges, build


def test_exclusions_cover_only_the_own_arguments(tmp_path):
    # the dependency after an excluded call in the same statement, and one in its block, are kept
    write_tree(tmp_path, dict(_SETTINGS, **{"build.gradle": (
        f"configurations.all {{ exclude(group: 'g', name: 'n').foo('{_S}') }}\n")}))
    assert _ART in _all_art(_mods(tmp_path))
    write_tree(tmp_path / "t", dict(_SETTINGS, **{"build.gradle": (
        f"dependencies {{ testImplementation('x:y:1') {{ because 'z' }}\n implementation '{_S}' }}")}))
    m = _mods(tmp_path / "t")[""]
    assert _ART in _arts(m.dependencies) and "y" not in _arts(m.uncertain_dependencies)


def test_every_exclusion_row_has_cases():
    from checks.javaengine import gradle
    cases = {**_EXCL_CASES, **_LIB_EDGE_CASES}
    assert {r.name for r in gradle.EXCLUSIONS} <= set(cases)
    for row in gradle.EXCLUSIONS:
        assert row.name and row.kind and row.shape and row.context
        pos, near = cases[row.name]
        assert len(near) >= 2, row.name                      # a longer chain and the wrong context, at least
        assert pos or row.name == "pluginManagement", row.name   # (its positive case is a settings file)


# -- fix round 5, item 2: apply in any call form ---------------------------------------------------

_APPLY_SCRIPT = {"gradle/s.gradle": f"dependencies {{ implementation '{_SEC}' }}"}


@pytest.mark.parametrize("build", [
    "apply from: 'gradle/s.gradle'",
    "project.apply from: 'gradle/s.gradle'",
    "rootProject.apply(from: 'gradle/s.gradle')",
    "apply(from: 'gradle/s.gradle')",
    "apply { from 'gradle/s.gradle' }",
    "apply { from(\"gradle/s.gradle\") }",
    "apply from: file('gradle/s.gradle')",
    "project.apply { from 'gradle/s.gradle' }",
    "project(':lib').apply from: 'gradle/s.gradle'",
])
def test_apply_from_in_any_call_form_follows_the_script(tmp_path, build):
    files = dict(_SETTINGS, **{"build.gradle": build, "lib/gradle/s.gradle": _APPLY_SCRIPT["gradle/s.gradle"]},
                 **_APPLY_SCRIPT)
    write_tree(tmp_path, files)
    mods = _mods(tmp_path)
    owner = "lib" if "project(':lib')" in build else ""
    assert _ART in _arts(mods[owner].uncertain_dependencies), build
    assert _ART not in _arts(mods[owner].dependencies)


def test_kotlin_apply_forms_follow_the_script(tmp_path):
    for k, build in enumerate(['apply(from = "gradle/s.gradle")', 'apply { from("gradle/s.gradle") }',
                               'project.apply(from = "gradle/s.gradle")']):
        write_tree(tmp_path / str(k), dict(_SETTINGS, **{"build.gradle.kts": build}, **_APPLY_SCRIPT))
        assert _ART in _arts(_mods(tmp_path / str(k))[""].uncertain_dependencies), build


def test_apply_from_that_cannot_be_followed_is_noted(tmp_path):
    write_tree(tmp_path, dict(_SETTINGS, **{"build.gradle": "project.apply from: \"$rootDir/$name.gradle\"\n"
                                                           "rootProject.apply(from: 'gone.gradle')"}))
    m = fresh_model(tmp_path)
    assert any("apply from with a non-literal target not followed" in n for n in m.notes)
    assert any("gone.gradle' not followed (file not found)" in n for n in m.notes)
    assert {x.dir: x for x in m.modules}[""].build_unreadable


@pytest.mark.parametrize("name,build", [
    ("bare", "apply plugin: 'war'"),
    ("project", "project.apply plugin: 'war'"),
    ("root", "rootProject.apply(plugin: 'war')"),
    ("paren", "apply(plugin: 'war')"),
    ("block", "apply { plugin 'war' }"),
    ("block-paren", "apply { plugin('war') }"),
    ("manager", "pluginManager.apply('war')"),
    ("project-manager", "project.pluginManager.apply('war')"),
    ("plugins", "plugins { id 'war' }"),
    ("plugins-bare", "plugins { war }"),
    ("plugins-version", "plugins { id 'war' version '1' }"),
])
def test_groovy_war_forms_set_war_packaging(tmp_path, name, build):
    write_tree(tmp_path, dict(_SETTINGS, **{"build.gradle": build}))
    m = _mods(tmp_path)[""]
    assert m.packaging == "war" and not m.packaging_uncertain, name


@pytest.mark.parametrize("build", [
    'apply<WarPlugin>()', 'pluginManager.apply("war")', 'apply(plugin = "war")', 'apply { plugin("war") }',
    'plugins { war }', 'plugins { id("war") }', 'project.apply<WarPlugin>()', 'apply { plugin(WarPlugin::class.java) }',
])
def test_kotlin_war_forms_set_war_packaging(tmp_path, build):
    write_tree(tmp_path, dict(_SETTINGS, **{"build.gradle.kts": build}))
    m = _mods(tmp_path)[""]
    assert m.packaging == "war" and not m.packaging_uncertain, build


def test_war_applied_to_another_module_lands_there(tmp_path):
    write_tree(tmp_path, dict(_SETTINGS, **{"build.gradle": "project(':lib').apply plugin: 'war'\n"
                                                           "project(':a') { apply plugin: 'war' }"}))
    mods = _mods(tmp_path)
    assert mods["lib"].packaging == "war" and mods["a"].packaging == "war" and mods[""].packaging is None
    write_tree(tmp_path / "all", dict(_SETTINGS, **{"build.gradle": "allprojects { apply plugin: 'war' }"}))
    mods = _mods(tmp_path / "all")
    assert all(m.packaging == "war" for m in mods.values())
    write_tree(tmp_path / "sub", dict(_SETTINGS, **{"build.gradle": "subprojects { apply plugin: 'war' }"}))
    mods = _mods(tmp_path / "sub")
    assert mods["a"].packaging == "war" and mods[""].packaging is None


@pytest.mark.parametrize("build", [
    "if (x) apply plugin: 'war'",
    "if (x) { apply plugin: 'war' }",
    "apply plugin: pluginName",
    "foo.each { it.apply plugin: 'war' }",
    "apply plugin: 'war', to: target",
    "plugins { id 'war' apply false }",
    "afterEvaluate { apply plugin: 'war' }",
    "if (x) { plugins { war } }",
    "def p = 'war'\napply(plugin: p)",
])
def test_uncertain_war_leaves_packaging_unknown(tmp_path, build):
    write_tree(tmp_path, dict(_SETTINGS, **{"build.gradle": build}))
    m = _mods(tmp_path)[""]
    assert m.packaging is None and m.packaging_uncertain, build


def test_apply_with_an_unknown_argument_shape_is_noted(tmp_path):
    write_tree(tmp_path, dict(_SETTINGS, **{"build.gradle": "apply weird\napply plugin: 'java'\napply foo: 'x'"}))
    m = fresh_model(tmp_path)
    notes = [n for n in m.notes if n.startswith("build.gradle: apply argument not understood")]
    assert any("weird" in n for n in notes) and any("foo: 'x'" in n for n in notes)
    assert not any("java" in n for n in notes)


def test_apply_under_a_control_header_is_uncertain(tmp_path):
    files = dict(_SETTINGS, **{"build.gradle": "if (x) project.apply from: 'gradle/s.gradle'"}, **_APPLY_SCRIPT)
    write_tree(tmp_path, files)
    m = _mods(tmp_path)[""]
    assert _ART in _arts(m.uncertain_dependencies) and m.dependencies == []


# -- item 3: never raise, never run away ------------------------------------------------------------

_DEEP = {
    "blocks": "{" * 500 + "}" * 500,
    "ifs": "if (x) {\n" * 300 + "}\n" * 300,
    "interp": 'def s = "' + "${" * 600 + "}" * 600 + '"',
    "subprojects": "subprojects {\n" * 500 + "}\n" * 500,
    "parens": "foo(" * 600 + ")" * 600,
    "lists": "def l = " + "[" * 600 + "]" * 600,
}


@pytest.mark.parametrize("name", list(_DEEP))
def test_deep_nesting_never_raises_and_loses_nothing(tmp_path, name):
    text = _DEEP[name] + f"\ndependencies {{ implementation '{_SEC}' }}\n"
    write_tree(tmp_path, dict(_SETTINGS, **{"build.gradle": text}))
    model = fresh_model(tmp_path)
    mods = {x.dir: x for x in model.modules}
    assert _ART in _arts(mods[""].uncertain_dependencies) and _ART not in _arts(mods[""].dependencies)
    assert any(n.startswith("build.gradle: ") and "unbalanced" in n for n in model.notes)
    assert any(n.startswith("build.gradle: nesting is deeper than") for n in model.notes)
    assert mods[""].build_unreadable and "build.gradle" in mods[""].build_unreadable


def test_a_scan_that_raises_gives_a_note_and_an_unreadable_module(tmp_path, monkeypatch):
    from checks.javaengine import gradle
    real = gradle.scan_build

    def boom(text, kotlin=False, catalogs=("libs",)):
        if "boom" in text:
            raise ValueError("boom")
        return real(text, kotlin, catalogs)

    monkeypatch.setattr(gradle, "scan_build", boom)
    write_tree(tmp_path, dict(_SETTINGS, **{"build.gradle": "// boom\n", "a/build.gradle": f"dependencies {{ api '{_SEC}' }}"}))
    model = fresh_model(tmp_path)
    mods = {x.dir: x for x in model.modules}
    note = "build.gradle: could not be scanned (ValueError); its dependencies are unknown"
    assert note in model.notes and mods[""].build_unreadable == note
    assert mods["a"].build_unreadable == note          # a failed parent build also decides its children
    assert mods["lib"].build_unreadable == note
    assert _ART in _arts(mods["a"].dependencies)


def test_a_settings_scan_that_raises_marks_every_module_of_the_build(tmp_path, monkeypatch):
    from checks.javaengine import gradle

    def boom(text, kotlin=False):
        raise RuntimeError("x")

    monkeypatch.setattr(gradle, "scan_settings", boom)
    write_tree(tmp_path, dict(_SETTINGS, **{"build.gradle": ""}))
    model = fresh_model(tmp_path)
    note = "settings.gradle: could not be scanned (RuntimeError); its dependencies are unknown"
    assert note in model.notes
    assert all(m.build_unreadable == note for m in model.modules if m.dir == "")


def test_unbalanced_settings_mark_every_module_of_the_build(tmp_path):
    write_tree(tmp_path, {"settings.gradle": "include 'a'\nif (x) {\n", "a/build.gradle": "", "build.gradle": ""})
    model = fresh_model(tmp_path)
    mods = {x.dir: x for x in model.modules}
    assert mods[""].build_unreadable and "settings.gradle" in mods[""].build_unreadable
    assert mods["a"].build_unreadable == mods[""].build_unreadable


def test_unreadable_unbalanced_and_unparsable_builds_set_build_unreadable(tmp_path, monkeypatch):
    from checks.javaengine import project
    write_tree(tmp_path, {"settings.gradle": "include 'ok', 'open', 'gone'\n",
                          "ok/build.gradle": "dependencies { implementation 'g:a:1' }",
                          "open/build.gradle": "dependencies { implementation 'g:a:1'\n",
                          "gone/build.gradle": "x",
                          "m/pom.xml": "<project><unclosed></project>",
                          "n/pom.xml": "<project><artifactId>n</artifactId></project>"})
    real = project._read_build_file

    def reader(path):
        return None if path.parent.name == "gone" else real(path)

    monkeypatch.setattr(project, "_read_build_file", reader)
    model = fresh_model(tmp_path)
    mods = {x.dir: x for x in model.modules}
    assert mods["ok"].build_unreadable is None and mods["n"].build_unreadable is None
    assert "unbalanced" in mods["open"].build_unreadable
    assert "could not be read" in mods["gone"].build_unreadable
    assert "could not be parsed" in mods["m"].build_unreadable


def test_a_failing_applied_script_marks_the_modules_it_applies_to(tmp_path):
    write_tree(tmp_path, dict(_SETTINGS, **{
        "build.gradle": "subprojects { apply from: 'bad.gradle' }\n", "bad.gradle": "dependencies {\n"}))
    mods = _mods(tmp_path)
    assert mods["a"].build_unreadable and "bad.gradle" in mods["a"].build_unreadable
    assert mods["lib"].build_unreadable and mods[""].build_unreadable is None
    write_tree(tmp_path / "t", dict(_SETTINGS, **{"build.gradle": "apply from: 'bad.gradle'\n", "bad.gradle": "dependencies {\n"}))
    assert _mods(tmp_path / "t")[""].build_unreadable


# -- item 4: every catalog alias is visible --------------------------------------------------------------

def test_every_catalog_alias_is_listed_wherever_it_appears(tmp_path):
    write_tree(tmp_path, {"build.gradle": (
        "dependencies {\n add('implementation', libs.addone)\n implementation(libs.first, libs.second)\n"
        " implementation platform(libs.bom)\n testImplementation(libs.testone)\n implementation(libs.one) { }\n"
        " if (x) implementation libs.cond\n helper(libs.help)\n}\ndependencies.add('api', libs.loose)\n"
        "dependencies { implementation(\"g:a:${libs.versions.v.get()}\") }\n")})
    m = fresh_model(tmp_path)
    (note,) = [n for n in m.notes if n.startswith("build.gradle: version-catalog dependencies not resolved")]
    for alias in ("libs.addone", "libs.first", "libs.second", "libs.bom", "libs.testone", "libs.one", "libs.cond",
                  "libs.help", "libs.loose"):
        assert alias in note, alias
    assert "versions" not in note


def test_a_catalog_with_another_name_counts_when_settings_declares_it(tmp_path):
    for k, (name, settings, build) in enumerate([
            ("groovy", "dependencyResolutionManagement { versionCatalogs { deps { from(files('x.toml')) } } }",
             "dependencies { implementation deps.sec\n implementation(deps.a, libs.b) }"),
            ("create", "versionCatalogs { create('deps') { from(files('x.toml')) } }",
             "dependencies { implementation deps.sec\n implementation(deps.a, libs.b) }")]):
        write_tree(tmp_path / str(k), {"settings.gradle": settings, "build.gradle": build})
        m = fresh_model(tmp_path / str(k))
        note = [n for n in m.notes if "version-catalog" in n]
        assert note and all(a in note[0] for a in ("deps.sec", "deps.a", "libs.b")), name
        assert not any("notations not resolved" in n and "deps.sec" in n for n in m.notes), name
    write_tree(tmp_path / "kts", {"settings.gradle.kts": 'versionCatalogs { create("deps") { from(files("x.toml")) } }',
                                  "build.gradle.kts": "dependencies { implementation(deps.sec) }"})
    note = [n for n in fresh_model(tmp_path / "kts").notes if "version-catalog" in n]
    assert note and "deps.sec" in note[0]
    # an undeclared name is an ordinary non-literal notation
    write_tree(tmp_path / "undeclared", {"settings.gradle": "include 'a'", "build.gradle": "dependencies { implementation other.sec }",
                                         "a/build.gradle": ""})
    m = fresh_model(tmp_path / "undeclared")
    assert not any("version-catalog" in n for n in m.notes)
    assert any("notations not resolved: other.sec" in n for n in m.notes)


# -- item 6: unbalanced text has no exclusions by block ------------------------------------------------------

@pytest.mark.parametrize("build", [
    f"buildscript {{\ndependencies {{ classpath '{_SEC}' }}\n",
    f"plugins {{\n id 'java'\n\ndependencies {{ implementation '{_SEC}' }}\n",
    f"buildscript {{ repositories {{ }}\ndependencies {{ implementation '{_SEC}' }}\n",
    f"configurations.all {{ exclude group: 'org.springframework.boot', name: '{_ART}'\n",
    f"configurations.all {{ resolutionStrategy {{ force '{_SEC}'\n",
    f"dependencies {{ components {{ withModule('{_SEC}') {{ }} \n",
    f"dependencies {{ constraints {{ implementation '{_SEC}'\n",
    f"dependencies {{ testImplementation('x:y:1'\n implementation '{_SEC}'\n",
    f"dependencies {{ testImplementation = 'x:y:1'\n implementation '{_SEC}'\n",
])
def test_unbalanced_text_has_no_exclusions_by_block(tmp_path, build):
    write_tree(tmp_path, dict(_SETTINGS, **{"build.gradle": build}))
    model = fresh_model(tmp_path)
    m = {x.dir: x for x in model.modules}[""]
    assert _ART in _arts(m.uncertain_dependencies) and m.dependencies == []
    assert any("braces are unbalanced; dependencies treated as uncertain" in n for n in model.notes)
    assert m.build_unreadable


def test_unbalanced_text_excludes_only_a_complete_test_configuration_statement(tmp_path):
    write_tree(tmp_path, dict(_SETTINGS, **{"build.gradle": (
        f"dependencies {{\n testImplementation '{_S}'\n testImplementation(\"{_S}\")\n"
        f" implementation 'g:keep:1'\n")}))
    m = _mods(tmp_path)[""]
    assert _ART not in _all_art({"": m}) and "keep" in _arts(m.uncertain_dependencies)


def test_unbalanced_text_has_no_reference_exclusions(tmp_path):
    write_tree(tmp_path, dict(_SETTINGS, **{"build.gradle": "task t { dependsOn project(':lib')\nproject(':a') { \n"}))
    m = _mods(tmp_path)[""]
    assert "lib" in m.uncertain_project_deps and "a" in m.uncertain_project_deps


# -- items 7 to 9 ----------------------------------------------------------------------------------------------------

def test_a_leading_byte_order_mark_is_ignored(tmp_path):
    from checks.javaengine import gradle
    write_tree(tmp_path, dict(_SETTINGS, **{"build.gradle": "﻿dependencies { implementation '%s' }" % _SEC}))
    (tmp_path / "settings.gradle").write_text("﻿include 'a', 'lib'", encoding="utf-8")
    mods = _mods(tmp_path)
    assert _ART in _arts(mods[""].dependencies) and "a" in mods
    assert gradle.tokenize("﻿x").tokens[0].pos == 0
    assert gradle.scan_settings("﻿include 'a'").includes == [(("a",), "a")]


def test_import_and_package_lines_end_at_the_newline(tmp_path):
    for k, (name, text, kts) in enumerate([
            ("star", f"import org.gradle.api.*\ndependencies {{ implementation '{_SEC}' }}", False),
            ("static", f"import static org.foo.Bar.*\npackage x\ndependencies {{ implementation '{_SEC}' }}", False),
            ("kotlin-postfix", f'val s = foo!!\ndependencies {{ implementation("{_SEC}") }}', True),
            ("kotlin-nullable", f'val s: String?\ndependencies {{ implementation("{_SEC}") }}', True),
            ("kotlin-import", f'import java.io.*\nimport a.b.C as D\ndependencies {{ implementation("{_SEC}") }}', True)]):
        write_tree(tmp_path / str(k), {"build.gradle.kts" if kts else "build.gradle": text})
        m = _mods(tmp_path / str(k))[""]
        assert _ART in _arts(m.dependencies), name


def test_a_quoted_coordinate_inside_a_slashy_string_is_not_lost(tmp_path):
    for k, text in enumerate([f"def v = a /x '{_SEC}' y/ b", f"def v = a /x \"{_SEC}\" y/ b",
                              f"def v = $/x '{_SEC}' y/$", f"def v = '''x '{_SEC}' y'''"]):
        write_tree(tmp_path / str(k), {"build.gradle": text})
        m = _mods(tmp_path / str(k))[""]
        assert _ART in _arts(m.uncertain_dependencies) and m.dependencies == [], text


def test_a_stray_quote_does_not_hide_a_literal(tmp_path):
    write_tree(tmp_path, {"build.gradle": f"x = ' foo '{_SEC}' bar\ndependencies {{ implementation 'g:ok:1' }}\n"})
    m = _mods(tmp_path)[""]
    assert _ART in _arts(m.uncertain_dependencies)


# -- item 11: settings ------------------------------------------------------------------------------------------------

def test_include_flat_is_noted_and_its_references_stay_unresolved(tmp_path):
    write_tree(tmp_path, {"settings.gradle": "include 'a'\nincludeFlat 'flatmod', 'f2'",
                          "build.gradle": "dependencies { implementation project(':flatmod') }",
                          "a/build.gradle": "", "flatmod/build.gradle": ""})
    model = fresh_model(tmp_path)
    assert any("includeFlat 'flatmod', 'f2'" in n and "not modelled" in n for n in model.notes)
    root = {x.dir: x for x in model.modules}[""]
    assert root.project_deps == [] and ":flatmod" in root.unresolved_project_deps


def test_find_project_remaps_work_like_project(tmp_path):
    write_tree(tmp_path, {"settings.gradle": ("include 'a', 'b'\nfindProject(':a')?.projectDir = file('moved/a')\n"
                                              "findProject(':b')!!.buildFileName = 'b.gradle'\n"),
                          "build.gradle": "dependencies { implementation project(':a')\n api project(':b') }",
                          "moved/a/build.gradle": "", "b/b.gradle": f"dependencies {{ api '{_SEC}' }}"})
    mods = _mods(tmp_path)
    assert mods[""].project_deps == ["b", "moved/a"]
    assert _ART in _arts(mods["b"].dependencies)


# -- item 12 ---------------------------------------------------------------------------------------------------------------

def test_a_bare_name_version_stays_certain(tmp_path):
    m = _one(tmp_path, "dependencies { implementation group: 'g', name: 'bare', version: ver\n"
                       " implementation group: 'g', name: 'dotted', version: versions.sec\n"
                       " implementation group: 'g', name: 'call', version: ver.get()\n"
                       " implementation group: 'g', name: 'sum', version: ver + '1' }")
    assert _arts(m.dependencies) == ["bare", "dotted"]
    assert _arts(m.uncertain_dependencies) == ["call", "sum"]


def test_apply_after_an_operator_is_uncertain_not_lost(tmp_path):
    write_tree(tmp_path, dict(_SETTINGS, **{"build.gradle": "cond && apply(plugin: 'war')\nx = flag ? apply(from: 'gradle/s.gradle') : null"},
                              **_APPLY_SCRIPT))
    m = _mods(tmp_path)[""]
    assert m.packaging is None and m.packaging_uncertain
    assert _ART in _arts(m.uncertain_dependencies)


def test_nested_project_calls_are_claimed_once(tmp_path):
    from checks.javaengine import gradle
    scan = gradle.scan_build("project(project(':lib').dependencies ':lib').dependenes { implement;ation 'g:art:1' }")
    assert scan.duplicates == 0


def test_a_very_long_statement_is_accounted_for_and_noted(tmp_path):
    items = ", ".join(f"'g:art{k}:1'" for k in range(3200))
    write_tree(tmp_path, {"build.gradle": f"dependencies {{ implementation({items}) }}\nfoo({items}); apply plugin: 'war'\n"
                                            "x = [" + ", ".join(["1"] * 3100) + "]; apply plugin: 'war'"})
    model = fresh_model(tmp_path)
    m = {x.dir: x for x in model.modules}[""]
    assert "art0" in _arts(m.uncertain_dependencies) and "art3199" in _arts(m.uncertain_dependencies)
    assert any("statement longer than" in n for n in model.notes)
    assert m.packaging == "war"      # the plain statements after the long ones are still read


def test_maven_modules_nested_too_deeply_are_noted(tmp_path, monkeypatch):
    from checks.javaengine import project
    monkeypatch.setattr(project, "_MAX_MODULE_DEPTH", 2)
    files = {"pom.xml": "<project><modules><module>a</module></modules></project>"}
    d = ""
    for name in ("a", "b", "c", "d"):
        d = f"{d}{name}/" if d else f"{name}/"
        nxt = {"a": "b", "b": "c", "c": "d", "d": None}[name]
        files[d + "pom.xml"] = ("<project><modules><module>%s</module></modules></project>" % nxt) if nxt else "<project/>"
    write_tree(tmp_path, files)
    model = fresh_model(tmp_path)
    assert any("nested deeper than 2 levels" in n for n in model.notes)
    assert {x.dir: x for x in model.modules}["a/b/c"].build_unreadable


# == Task 1b, section A: what an edge does not bring with it =====================================================================

from checks.javaengine import gradle as _gradle  # noqa: E402
from checks.javaengine.project import Exclusion as _Ex  # noqa: E402

_XG, _XA = "org.springframework.boot", "spring-boot-starter-security"


def _x(group, artifact, certain=True, line=1):
    return _Ex(group, artifact, certain, line)


def _gtree(app, lib="", name="build.gradle", root="", extra=None):
    files = {"settings.gradle": "include 'app', 'lib'", f"app/{name}": app, "lib/build.gradle": lib}
    if root:
        files["build.gradle"] = root
    files.update(extra or {})
    return files


def _gmods(tmp_path, files):
    write_tree(tmp_path, files)
    return _mods(tmp_path)


def _edge_of(tmp_path, build, name="build.gradle"):
    return _gmods(tmp_path, _gtree(build, name=name))["app"]


_EDGE_FORMS = {
    "groovy-map": ("dependencies { implementation(project(':lib')) { exclude group: 'g', module: 'm' } }", "build.gradle",
                   "lib", [_x("g", "m")]),
    "groovy-reversed": ("dependencies { implementation(project(':lib')) { exclude module: 'm', group: 'g' } }", "build.gradle",
                        "lib", [_x("g", "m")]),
    "group-only": ("dependencies { implementation(project(':lib')) { exclude group: 'g' } }", "build.gradle", "lib", [_x("g", None)]),
    "module-only": ("dependencies { implementation(project(':lib')) { exclude module: 'm' } }", "build.gradle", "lib",
                    [_x(None, "m")]),
    "command-form": ("dependencies { implementation project(':lib'), { exclude group: 'g', module: 'm' } }", "build.gradle",
                     "lib", [_x("g", "m")]),
    "parenthesised": ("dependencies { implementation(project(':lib')) { exclude(group: 'g', module: 'm') } }", "build.gradle",
                      "lib", [_x("g", "m")]),
    "map-literal": ("dependencies { implementation(project(':lib')) { exclude([group: 'g', module: 'm']) } }", "build.gradle",
                    "lib", [_x("g", "m")]),
    "kotlin-named": ('dependencies { implementation(project(":lib")) { exclude(group = "g", module = "m") } }',
                     "build.gradle.kts", "lib", [_x("g", "m")]),
    "kotlin-positional": ('dependencies { implementation(project(":lib")) { exclude("g", "m") } }', "build.gradle.kts", "lib",
                          [_x("g", "m")]),
    "kotlin-module-only": ('dependencies { implementation(project(":lib")) { exclude(module = "m") } }', "build.gradle.kts",
                           "lib", [_x(None, "m")]),
    "transitive-false": ("dependencies { implementation(project(':lib')) { transitive = false } }", "build.gradle", "lib",
                         [_x(None, None)]),
    "kotlin-is-transitive": ('dependencies { implementation(project(":lib")) { isTransitive = false } }', "build.gradle.kts",
                             "lib", [_x(None, None)]),
    "transitive-true": ("dependencies { implementation(project(':lib')) { transitive = true } }", "build.gradle", "lib", []),
    "two-excludes": ("dependencies { implementation(project(':lib')) {\n exclude group: 'g', module: 'm'\n exclude group: 'h' } }",
                     "build.gradle", "lib", [_x("g", "m", line=2), _x("h", None, line=3)]),
    "non-literal-part": ("dependencies { implementation(project(':lib')) { exclude group: grp, module: 'm' } }", "build.gradle",
                         "lib", [_x(None, "m", False)]),
    "non-literal-all": ("dependencies { implementation(project(':lib')) { exclude group: \"$g\", module: \"$m\" } }",
                        "build.gradle", "lib", [_x(None, None, False)]),
    "unreadable": ("dependencies { implementation(project(':lib')) { exclude(spec) } }", "build.gradle", "lib",
                   [_x(None, None, False)]),
    "no-arguments": ("dependencies { implementation(project(':lib')) { exclude() } }", "build.gradle", "lib",
                     [_x(None, None, False)]),
    "extra-key": ("dependencies { implementation(project(':lib')) { exclude group: 'g', module: 'm', foo: 'x' } }", "build.gradle",
                  "lib", [_x("g", "m", False)]),
    "in-if": ("dependencies { implementation(project(':lib')) { if (x) { exclude group: 'g', module: 'm' } } }", "build.gradle",
              "lib", [_x("g", "m", False)]),
    "in-nested-block": ("dependencies { implementation(project(':lib')) { with(it) { exclude group: 'g', module: 'm' } } }",
                        "build.gradle", "lib", [_x("g", "m", False)]),
    "ext-on-a-string": ("dependencies { implementation 'k:art:1@jar' }", "build.gradle", "k:art", [_x(None, None)]),
    "ext-kotlin": ('dependencies { implementation("k:art:1@aar") }', "build.gradle.kts", "k:art", [_x(None, None)]),
    "ext-in-a-map": ("dependencies { implementation group: 'k', name: 'art', version: '1', ext: 'jar' }", "build.gradle", "k:art",
                     [_x(None, None)]),
    "plain-dependency": ("dependencies { implementation('k:art:1') { exclude group: 'g', module: 'm' } }", "build.gradle",
                         "k:art", [_x("g", "m")]),
    "typed-project": ("dependencies { implementation(projects.lib) { exclude group: 'g', module: 'm' } }", "build.gradle", "lib",
                      [_x("g", "m")]),
    "add-call": ("dependencies.add('implementation', project(':lib')) { exclude group: 'g', module: 'm' }", "build.gradle",
                 "lib", [_x("g", "m", False)]),      # an `add` call is an uncertain edge, so is what it excludes
    "near-test-config-body": ("dependencies { testImplementation(project(':lib')) { exclude group: 'g', module: 'm' } }",
                              "build.gradle", "lib", None),
}


@pytest.mark.parametrize("name", sorted(_EDGE_FORMS))
def test_edge_exclusions_of_one_dependency(tmp_path, name):
    build, fname, key, expected = _EDGE_FORMS[name]
    app = _edge_of(tmp_path, build, fname)
    if not expected:
        assert app.edge_exclusions == {}
    else:
        assert app.edge_exclusions == {key: expected}
    assert app.global_exclusions == []


def test_the_four_confirmed_cases_record_their_exact_facts(tmp_path):
    # 1: a Gradle project edge with exclude
    mods = _gmods(tmp_path / "g1", _gtree(
        f"dependencies {{ implementation(project(':lib')) {{ exclude group: '{_XG}', module: '{_XA}' }} }}",
        lib=f"dependencies {{ implementation '{_XG}:{_XA}:3' }}"))
    assert mods["app"].project_deps == ["lib"]
    assert mods["app"].edge_exclusions == {"lib": [_x(_XG, _XA)]} and mods["app"].global_exclusions == []
    assert _XA in _arts(mods["lib"].dependencies) and mods["lib"].edge_exclusions == {}
    # 2: configurations.all { exclude }
    mods = _gmods(tmp_path / "g2", _gtree(
        f"configurations.all {{ exclude group: '{_XG}', module: '{_XA}' }}\ndependencies {{ implementation project(':lib') }}",
        lib=f"dependencies {{ implementation '{_XG}:{_XA}:3' }}"))
    assert mods["app"].project_deps == ["lib"] and mods["app"].edge_exclusions == {}
    assert mods["app"].global_exclusions == [_x(_XG, _XA)] and mods["lib"].global_exclusions == []
    # 3: Maven <exclusions> on a module dependency
    exc = f"<exclusions><exclusion><groupId>{_XG}</groupId><artifactId>{_XA}</artifactId></exclusion></exclusions>"
    mods = _gmods(tmp_path / "m3", {
        "app/pom.xml": ("<project><groupId>com.example</groupId><artifactId>app</artifactId><dependencies><dependency>"
                        "<groupId>com.example</groupId><artifactId>lib</artifactId>" + exc + "</dependency></dependencies></project>"),
        "lib/pom.xml": ("<project><groupId>com.example</groupId><artifactId>lib</artifactId><dependencies><dependency>"
                        f"<groupId>{_XG}</groupId><artifactId>{_XA}</artifactId></dependency></dependencies></project>")})
    assert mods["app"].edge_exclusions == {"com.example:lib": [_x(_XG, _XA)]} and mods["app"].global_exclusions == []
    # 4: an optional starter
    mods = _gmods(tmp_path / "m4", {
        "app/pom.xml": ("<project><groupId>com.example</groupId><artifactId>app</artifactId><dependencies><dependency>"
                        "<groupId>com.example</groupId><artifactId>lib</artifactId></dependency></dependencies></project>"),
        "lib/pom.xml": ("<project><groupId>com.example</groupId><artifactId>lib</artifactId><dependencies><dependency>"
                        f"<groupId>{_XG}</groupId><artifactId>{_XA}</artifactId><optional>true</optional></dependency>"
                        "</dependencies></project>")})
    assert mods["lib"].optional_dependencies == [(_XG, _XA)] and _XA in _arts(mods["lib"].dependencies)
    assert mods["app"].optional_dependencies == []


_CONF = "exclude group: 'g', module: 'm'"
_GLOBAL_FORMS = {
    "all": ("configurations.all { %s }", "build.gradle", [_x("g", "m")]),
    "configureEach": ("configurations.configureEach { %s }", "build.gradle", [_x("g", "m")]),
    "container-all": ("configurations { all { %s } }", "build.gradle", [_x("g", "m")]),
    "container-implementation": ("configurations { implementation { %s } }", "build.gradle", [_x("g", "m")]),
    "dotted-runtimeClasspath": ("configurations.runtimeClasspath { %s }", "build.gradle", [_x("g", "m")]),
    "dotted-api": ("configurations.api { %s }", "build.gradle", [_x("g", "m")]),
    "dotted-compile": ("configurations.compile { %s }", "build.gradle", [_x("g", "m")]),
    "dotted-runtime": ("configurations.runtime { %s }", "build.gradle", [_x("g", "m")]),
    "dotted-runtimeOnly": ("configurations.runtimeOnly { %s }", "build.gradle", [_x("g", "m")]),
    "statement-all": ("configurations.all.exclude group: 'g', module: 'm'", "build.gradle", [_x("g", "m")]),
    "statement-spread": ("configurations.all*.exclude group: 'g', module: 'm'", "build.gradle", [_x("g", "m")]),
    "statement-implementation": ("configurations.implementation.exclude group: 'g', module: 'm'", "build.gradle", [_x("g", "m")]),
    "statement-runtimeClasspath": ("configurations.runtimeClasspath.exclude(group: 'g', module: 'm')", "build.gradle",
                                   [_x("g", "m")]),
    "kotlin-all": ('configurations.all { exclude(group = "g", module = "m") }', "build.gradle.kts", [_x("g", "m")]),
    "kotlin-container": ('configurations { all { exclude(group = "g", module = "m") } }', "build.gradle.kts", [_x("g", "m")]),
    "kotlin-implementation": ('configurations.implementation { exclude("g", "m") }', "build.gradle.kts", [_x("g", "m")]),
    "config-transitive": ("configurations.all { transitive = false }", "build.gradle", [_x(None, None)]),
    "kotlin-config-transitive": ("configurations.all { isTransitive = false }", "build.gradle.kts", [_x(None, None)]),
    "other-name": ("configurations.developmentOnly { %s }", "build.gradle", [_x("g", "m", False)]),
    "kotlin-other-name": ('configurations["custom"].exclude(group = "g", module = "m")', "build.gradle.kts", [_x("g", "m", False)]),
    "named-call": ("configurations.named('implementation') { %s }", "build.gradle", [_x("g", "m", False)]),
    "matching": ("configurations.matching { it.name == 'x' }.all { %s }", "build.gradle", [_x("g", "m", False)]),
    "non-literal": ("configurations.all { exclude group: grp, module: 'm' }", "build.gradle", [_x(None, "m", False)]),
    "if": ("if (x) { configurations.all { %s } }", "build.gradle", [_x("g", "m", False)]),
    "afterEvaluate": ("afterEvaluate { configurations.all { %s } }", "build.gradle", [_x("g", "m", False)]),
    "unplaceable": ("foo { %s }", "build.gradle", [_x("g", "m", False)]),
    "receiver-unknown": ("something.exclude group: 'g', module: 'm'", "build.gradle", [_x("g", "m", False)]),
    "plugin-callback": ("plugins.withType(JavaPlugin) { configurations.all { %s } }", "build.gradle", [_x("g", "m", False)]),
    # near misses: test-only and compile-only configurations never reach the runtime classpath
    "near-testImplementation": ("configurations.testImplementation { %s }", "build.gradle", []),
    "near-testRuntimeClasspath": ("configurations.testRuntimeClasspath.exclude group: 'g', module: 'm'", "build.gradle", []),
    "near-container-test": ("configurations { testImplementation { %s } }", "build.gradle", []),
    "near-compileOnly": ("configurations.compileOnly { %s }", "build.gradle", []),
    "near-compileClasspath": ("configurations.compileClasspath { %s }", "build.gradle", []),
    "near-kotlin-test": ('configurations.testImplementation { exclude(group = "g", module = "m") }', "build.gradle.kts", []),
    # near misses that are not dependency exclusions at all
    "near-file-pattern": ("jar { exclude '**/*.properties' }", "build.gradle", []),
    "near-kotlin-file-pattern": ('tasks.jar { exclude("META-INF/*.SF") }', "build.gradle.kts", []),
    "near-excludes-name": ("configurations.all { excludes group: 'g', module: 'm' }", "build.gradle", []),
    "near-excludeTags": ("test { excludeTags 'slow' }", "build.gradle", []),
    "near-transitive-true": ("configurations.all { transitive = true }", "build.gradle", []),
}


@pytest.mark.parametrize("name", sorted(_GLOBAL_FORMS))
def test_module_wide_exclusions(tmp_path, name):
    body, fname, expected = _GLOBAL_FORMS[name]
    build = body % _CONF if "%s" in body else body
    app = _edge_of(tmp_path, build, fname)
    assert app.global_exclusions == expected, build
    assert app.edge_exclusions == {}


def test_global_exclusion_lines_are_one_based_per_token(tmp_path):
    app = _edge_of(tmp_path, "\n\nconfigurations.all {\n  exclude group: 'g', module: 'm'\n  exclude module: 'n'\n}")
    assert app.global_exclusions == [_x("g", "m", line=4), _x(None, "n", line=5)]


_REPLACE_FORMS = {
    "groovy-substitute": ("configurations.all { resolutionStrategy.dependencySubstitution { substitute module('g:m') using module('h:n:1') } }",
                          "build.gradle", [_x("g", "m", False)]),
    "kotlin-substitute": ('configurations.all { resolutionStrategy.dependencySubstitution { substitute(module("g:m")).using(module("h:n:1")) } }',
                          "build.gradle.kts", [_x("g", "m", False)]),
    "substitute-with-project": ("configurations.all { resolutionStrategy.dependencySubstitution { substitute module('g:m') using project(':lib') } }",
                                "build.gradle", [_x("g", "m", False)]),
    "substitute-project-side": ("configurations.all { resolutionStrategy.dependencySubstitution { substitute project(':lib') using module('h:n:1') } }",
                                "build.gradle", [_x(None, None, False)]),
    "substitute-non-literal": ("configurations.all { resolutionStrategy.dependencySubstitution { substitute module(x) using module('h:n:1') } }",
                               "build.gradle", [_x(None, None, False)]),
    "substitute-elsewhere": ("foo { substitute module('g:m') using module('h:n:1') }", "build.gradle", [_x("g", "m", False)]),
    "eachDependency": ("configurations.all { resolutionStrategy.eachDependency { d -> if (d.requested.name == 'x') d.useTarget 'h:n:1' } }",
                       "build.gradle", [_x(None, None, False)]),
    "eachDependency-kotlin": ('configurations.all { resolutionStrategy.eachDependency { if (requested.name == "x") useTarget("h:n:1") } }',
                              "build.gradle.kts", [_x(None, None, False)]),
    "near-eachDependency-without-useTarget": ("configurations.all { resolutionStrategy.eachDependency { d -> println d } }",
                                              "build.gradle", []),
    "near-force": ("configurations.all { resolutionStrategy.force 'h:n:1' }", "build.gradle", []),
}


@pytest.mark.parametrize("name", sorted(_REPLACE_FORMS))
def test_replacement_is_an_uncertain_global_exclusion(tmp_path, name):
    build, fname, expected = _REPLACE_FORMS[name]
    app = _edge_of(tmp_path, build, fname)
    assert app.global_exclusions == expected, build


def test_a_project_reference_in_substitute_is_an_uncertain_edge_never_excluded(tmp_path):
    for k, (build, fname) in enumerate([
            ("configurations.all { resolutionStrategy.dependencySubstitution { substitute module('g:m') using project(':lib') } }",
             "build.gradle"),
            ("configurations.all { resolutionStrategy.dependencySubstitution { substitute project(':lib') using module('g:m:1') } }",
             "build.gradle"),
            ('configurations.all { resolutionStrategy.dependencySubstitution { substitute(module("g:m")).using(project(":lib")) } }',
             "build.gradle.kts")]):
        app = _gmods(tmp_path / str(k), _gtree(build, name=fname))["app"]
        assert app.project_deps == [] and app.uncertain_project_deps == ["lib"], build
    row = {r.name: r for r in _gradle.EXCLUSIONS}["substitute statement"]
    assert "project" in row.shape.lower() and "uncertain" in row.shape.lower()


_OWNERS = {
    "allprojects": ("allprojects { configurations.all { %s } }", {"": [_x("g", "m")], "app": [_x("g", "m")], "lib": [_x("g", "m")]}),
    "subprojects": ("subprojects { configurations.all { %s } }", {"": [], "app": [_x("g", "m")], "lib": [_x("g", "m")]}),
    "project-block": ("project(':app') { configurations.all { %s } }", {"": [], "app": [_x("g", "m")], "lib": []}),
    "project-block-dotted": ("project(':app') { configurations.runtimeClasspath.exclude group: 'g', module: 'm' }",
                             {"": [], "app": [_x("g", "m")], "lib": []}),
    "conditional": ("if (x) { configurations.all { %s } }", {"": [_x("g", "m", False)], "app": [_x("g", "m", False)],
                                                              "lib": [_x("g", "m", False)]}),
    "other-block": ("foo { configurations.all { %s } }", {"": [_x("g", "m", False)], "app": [_x("g", "m", False)],
                                                          "lib": [_x("g", "m", False)]}),
    "plain": ("configurations.all { %s }", {"": [_x("g", "m")], "app": [], "lib": []}),
}


@pytest.mark.parametrize("name", sorted(_OWNERS))
def test_module_wide_exclusions_follow_ownership(tmp_path, name):
    body, expected = _OWNERS[name]
    mods = _gmods(tmp_path, _gtree("", root=body % _CONF if "%s" in body else body))
    assert {d: m.global_exclusions for d, m in mods.items()} == expected


def test_an_applied_script_makes_its_exclusions_uncertain(tmp_path):
    mods = _gmods(tmp_path, _gtree("", root="apply from: 'gradle/x.gradle'",
                                   extra={"gradle/x.gradle": "configurations.all { exclude group: 'g', module: 'm' }"}))
    assert mods[""].global_exclusions == [_x("g", "m", False)]
    assert mods["app"].global_exclusions == []


def test_an_applied_script_makes_edge_exclusions_uncertain(tmp_path):
    mods = _gmods(tmp_path, _gtree("", root="apply from: 'gradle/x.gradle'",
                                   extra={"gradle/x.gradle": "dependencies { implementation(project(':lib')) { exclude group: 'g', module: 'm' } }"}))
    assert mods[""].edge_exclusions == {"lib": [_x("g", "m", False)]}


def test_allprojects_and_subprojects_deliver_edge_exclusions(tmp_path):
    mods = _gmods(tmp_path, _gtree("", root=(
        "subprojects { dependencies { implementation('k:art:1') { exclude group: 'g', module: 'm' } } }\n"
        "allprojects { dependencies { implementation('j:art:1') { transitive = false } } }")))
    assert mods["app"].edge_exclusions == {"k:art": [_x("g", "m", line=1)], "j:art": [_x(None, None, line=2)]}
    assert mods["lib"].edge_exclusions == mods["app"].edge_exclusions
    assert mods[""].edge_exclusions == {"j:art": [_x(None, None, line=2)]}


def test_a_project_block_delivers_edge_exclusions_to_its_module(tmp_path):
    mods = _gmods(tmp_path, _gtree("", root=(
        "project(':app') { dependencies { implementation(project(':lib')) { exclude group: 'g', module: 'm' } } }")))
    assert mods["app"].edge_exclusions == {"lib": [_x("g", "m")]}
    assert mods["lib"].edge_exclusions == {} and mods[""].edge_exclusions == {}


def test_a_conditional_block_makes_edge_exclusions_uncertain(tmp_path):
    app = _edge_of(tmp_path, "if (x) { dependencies { implementation(project(':lib')) { exclude group: 'g', module: 'm' } } }")
    assert app.edge_exclusions == {"lib": [_x("g", "m", False)]}
    assert app.uncertain_project_deps == ["lib"] and app.project_deps == []


def test_unbalanced_text_turns_every_exclude_token_into_an_entry(tmp_path):
    root = ("configurations.all {\n  exclude group: 'g', module: 'm'\n  exclude module: 'n'\n"
            "  transitive = false\n  foo.isTransitive = true\n")
    mods = _gmods(tmp_path, _gtree("", root=root))
    entries = mods[""].global_exclusions
    assert [e.line for e in entries] == [2, 3, 4, 5]
    assert all((e.group, e.artifact, e.certain) == (None, None, False) for e in entries)
    assert mods[""].build_unreadable


def test_unbalanced_text_counts_tokens_not_strings_or_comments(tmp_path):
    root = "// exclude in a comment\nx = 'exclude in a string'\nfoo {\n  exclude group: 'g'\n"
    entries = _gmods(tmp_path, _gtree("", root=root))[""].global_exclusions
    assert [e.line for e in entries] == [4]


def test_an_edge_exclusion_in_unbalanced_text_is_not_lost(tmp_path):
    app = _edge_of(tmp_path, "dependencies { implementation(project(':lib')) { exclude group: 'g', module: 'm' ")
    assert app.global_exclusions and all(not e.certain for e in app.global_exclusions)
    assert app.build_unreadable


def test_two_declarations_of_one_edge_with_different_exclusions_are_uncertain(tmp_path):
    app = _edge_of(tmp_path, "dependencies {\n implementation(project(':lib')) { exclude group: 'g', module: 'm' }\n"
                             " runtimeOnly project(':lib')\n}")
    assert app.edge_exclusions == {"lib": [_x("g", "m", False, 2)]}
    app = _edge_of(tmp_path / "same", "dependencies {\n implementation(project(':lib')) { exclude group: 'g', module: 'm' }\n"
                                      " runtimeOnly(project(':lib')) { exclude group: 'g', module: 'm' }\n}")
    assert [(e.group, e.artifact, e.certain) for e in app.edge_exclusions["lib"]] == [("g", "m", True)]


def test_an_unresolved_project_edge_keeps_its_exclusions_as_uncertain_global(tmp_path):
    app = _edge_of(tmp_path, "dependencies { implementation(project(':nope')) { exclude group: 'g', module: 'm' } }")
    assert app.unresolved_project_deps == [":nope"]
    assert app.global_exclusions == [_x("g", "m", False)] and app.edge_exclusions == {}


def test_test_configuration_bodies_and_unknown_dependencies_are_handled(tmp_path):
    app = _edge_of(tmp_path, "dependencies { testImplementation(project(':lib')) { exclude group: 'g', module: 'm' } }")
    assert app.edge_exclusions == {} and app.global_exclusions == []
    app = _edge_of(tmp_path / "unk", "dependencies { implementation(libs.x) { exclude group: 'g', module: 'm' } }")
    assert app.edge_exclusions == {} and app.global_exclusions == [_x("g", "m", False)]


# -- Maven ------------------------------------------------------------------------------------------------------------------

def _mdep(g, a, extra=""):
    return f"<dependency><groupId>{g}</groupId><artifactId>{a}</artifactId>{extra}</dependency>"


def _mpom(art, deps="", parent="", extra=""):
    return (f"<project>{parent}<groupId>com.example</groupId><artifactId>{art}</artifactId>{extra}"
            f"<dependencies>{deps}</dependencies></project>")


def _mexc(*pairs):
    inner = "".join("<exclusion>" + (f"<groupId>{g}</groupId>" if g is not None else "")
                    + (f"<artifactId>{a}</artifactId>" if a is not None else "") + "</exclusion>" for g, a in pairs)
    return f"<exclusions>{inner}</exclusions>"


_MAVEN_FORMS = {
    "plain": ([("g", "m")], [("g", "m", True)]),
    "wildcard-group": ([("*", "m")], [(None, "m", True)]),
    "wildcard-artifact": ([("g", "*")], [("g", None, True)]),
    "wildcard-both": ([("*", "*")], [(None, None, True)]),
    "placeholder-group": ([("${grp}", "m")], [(None, "m", False)]),
    "placeholder-artifact": ([("g", "${art}")], [("g", None, False)]),
    "missing-group": ([(None, "m")], [(None, "m", False)]),
    "missing-artifact": ([("g", None)], [("g", None, False)]),
    "missing-both": ([(None, None)], [(None, None, False)]),
    "two": ([("g", "m"), ("h", "n")], [("g", "m", True), ("h", "n", True)]),
}


@pytest.mark.parametrize("name", sorted(_MAVEN_FORMS))
def test_maven_exclusion_forms(tmp_path, name):
    pairs, expected = _MAVEN_FORMS[name]
    mods = _gmods(tmp_path, {"app/pom.xml": _mpom("app", _mdep("com.example", "lib", _mexc(*pairs))),
                             "lib/pom.xml": _mpom("lib")})
    got = mods["app"].edge_exclusions["com.example:lib"]
    assert [(e.group, e.artifact, e.certain) for e in got] == expected
    assert mods["app"].global_exclusions == []


def test_maven_exclusion_lines_follow_the_pom(tmp_path):
    pom = ("<project>\n<groupId>com.example</groupId><artifactId>app</artifactId>\n<dependencies>\n<dependency>\n"
           "<groupId>com.example</groupId><artifactId>lib</artifactId>\n<exclusions>\n<exclusion><groupId>g</groupId>"
           "<artifactId>m</artifactId></exclusion>\n<exclusion><groupId>h</groupId><artifactId>n</artifactId></exclusion>\n"
           "</exclusions>\n</dependency>\n</dependencies>\n</project>")
    mods = _gmods(tmp_path, {"app/pom.xml": pom, "lib/pom.xml": _mpom("lib")})
    assert [(e.group, e.artifact, e.line) for e in mods["app"].edge_exclusions["com.example:lib"]] == [("g", "m", 7), ("h", "n", 8)]


def test_maven_exclusions_in_a_comment_do_not_shift_lines(tmp_path):
    pom = ("<project>\n<!-- <exclusion> -->\n<dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId>\n"
           "<exclusions>\n<exclusion><groupId>x</groupId><artifactId>y</artifactId></exclusion></exclusions></dependency>"
           "</dependencies></project>")
    mods = _gmods(tmp_path, {"app/pom.xml": pom})
    assert [e.line for e in mods["app"].edge_exclusions["g:a"]] == [5]


def test_maven_parent_dependencies_carry_their_edge_exclusions(tmp_path):
    parent = ("<parent><groupId>com.example</groupId><artifactId>top</artifactId><version>1</version>"
              "<relativePath>../pom.xml</relativePath></parent>")
    mods = _gmods(tmp_path, {
        "pom.xml": ("<project><groupId>com.example</groupId><artifactId>top</artifactId><modules><module>app</module>"
                    "<module>lib</module></modules><dependencies>" + _mdep("com.example", "lib", _mexc(("g", "m")))
                    + "</dependencies></project>"),
        "app/pom.xml": _mpom("app", parent=parent), "lib/pom.xml": _mpom("lib", parent=parent)})
    assert [(e.group, e.artifact, e.certain) for e in mods["app"].edge_exclusions["com.example:lib"]] == [("g", "m", True)]
    assert mods["app"].inherited_dependencies and list(mods[""].edge_exclusions) == ["com.example:lib"]


def test_maven_profile_and_special_type_exclusions_are_uncertain_and_test_scope_is_dropped(tmp_path):
    pom = ("<project><groupId>com.example</groupId><artifactId>app</artifactId><profiles><profile><dependencies>"
           + _mdep("com.example", "lib", _mexc(("g", "m"))) + "</dependencies></profile></profiles><dependencies>"
           + _mdep("k", "other", "<type>pom</type>" + _mexc(("g", "m"))) + _mdep("t", "tested", "<scope>test</scope>" + _mexc(("g", "m")))
           + "</dependencies></project>")
    app = _gmods(tmp_path, {"app/pom.xml": pom})["app"]
    assert {k: [(e.group, e.artifact, e.certain) for e in v] for k, v in app.edge_exclusions.items()} == {
        "k:other": [("g", "m", False)], "com.example:lib": [("g", "m", False)]}


def test_maven_dependency_management_exclusions_may_apply_to_a_declaration(tmp_path):
    pom = ("<project><groupId>com.example</groupId><artifactId>app</artifactId><dependencyManagement><dependencies>"
           + _mdep("com.example", "lib", _mexc(("g", "m"))) + "</dependencies></dependencyManagement><dependencies>"
           + _mdep("com.example", "lib") + "</dependencies></project>")
    app = _gmods(tmp_path, {"app/pom.xml": pom})["app"]
    # round 1 (I3): an exact match in the same POM is certain
    assert [(e.group, e.artifact, e.certain) for e in app.edge_exclusions["com.example:lib"]] == [("g", "m", True)]


def test_maven_optional_forms(tmp_path):
    deps = (_mdep("a", "yes", "<optional>true</optional>") + _mdep("a", "no", "<optional>false</optional>")
            + _mdep("a", "holder", "<optional>${opt}</optional>") + _mdep("a", "none")
            + _mdep("a", "upper", "<optional> TRUE </optional>") + _mdep("a", "testy", "<optional>true</optional><scope>test</scope>"))
    app = _gmods(tmp_path, {"app/pom.xml": _mpom("app", deps)})["app"]
    assert app.optional_dependencies == [("a", "yes"), ("a", "holder"), ("a", "upper")]
    assert {"yes", "no", "holder", "none"} <= set(_arts(app.dependencies))


def test_maven_optional_is_inherited_with_the_dependency(tmp_path):
    parent = "<parent><groupId>com.example</groupId><artifactId>top</artifactId><version>1</version></parent>"
    mods = _gmods(tmp_path, {
        "pom.xml": ("<project><groupId>com.example</groupId><artifactId>top</artifactId><modules><module>app</module></modules>"
                    "<dependencies>" + _mdep("a", "opt", "<optional>true</optional>") + "</dependencies></project>"),
        "app/pom.xml": _mpom("app", parent=parent)})
    assert mods[""].optional_dependencies == [("a", "opt")] and mods["app"].optional_dependencies == [("a", "opt")]


def test_new_module_fields_have_defaults():
    from checks.javaengine.project import Module
    m = Module(name="x", dir="x", source_roots=[], build_file=None, dependencies=[])
    assert m.edge_exclusions == {} and m.global_exclusions == [] and m.optional_dependencies == []
    e = _Ex(None, None, False, 1)
    assert (e.group, e.artifact, e.certain, e.line) == (None, None, False, 1)


# == Task 1b, section B: relative project paths ===================================================================================

_REL_BOTH = {"settings.gradle": "include 'a', 'b', 'a:b'", "b/build.gradle": "", "a/b/build.gradle": ""}
_REL_ROOT_ONLY = {"settings.gradle": "include 'a', 'b'", "a/build.gradle": "", "b/build.gradle": ""}


def _rel(tmp_path, base, build, name="a/build.gradle", **extra):
    files = dict(base)
    files[name] = build
    files.update(extra)
    write_tree(tmp_path, files)
    return _mods(tmp_path)


def test_a_relative_project_path_resolves_from_the_declaring_project(tmp_path):
    a = _rel(tmp_path, _REL_BOTH, "dependencies { implementation project('b') }")["a"]
    assert a.project_deps == ["a/b"] and a.unresolved_project_deps == [] and a.uncertain_project_deps == []


def test_in_a_root_build_file_a_relative_path_is_the_absolute_one(tmp_path):
    mods = _rel(tmp_path, _REL_BOTH, "dependencies { implementation project('b') }", name="build.gradle")
    assert mods[""].project_deps == ["b"]
    mods = _rel(tmp_path / "multi", _REL_BOTH, "dependencies { implementation project('a:b') }", name="build.gradle")
    assert mods[""].project_deps == ["a/b"]


def test_a_relative_path_in_kotlin_and_in_the_map_forms(tmp_path):
    files = dict(_REL_BOTH)
    files["a/build.gradle.kts"] = 'dependencies { implementation(project("b")) }'
    write_tree(tmp_path / "k", files)
    assert _mods(tmp_path / "k")["a"].project_deps == ["a/b"]
    a = _rel(tmp_path / "m", _REL_BOTH, "dependencies { implementation project(path: 'b') }")["a"]
    assert a.project_deps == ["a/b"]


def test_near_miss_an_absolute_path_in_a_subproject_stays_absolute(tmp_path):
    a = _rel(tmp_path, _REL_BOTH, "dependencies { implementation project(':b') }")["a"]
    assert a.project_deps == ["b"]


def test_a_relative_path_that_matches_no_module_is_unresolved_never_the_root_one(tmp_path):
    a = _rel(tmp_path, _REL_ROOT_ONLY, "dependencies { implementation project('b') }")["a"]
    assert a.project_deps == [] and a.uncertain_project_deps == [] and a.unresolved_project_deps == ["b"]


def test_a_typed_accessor_is_always_absolute(tmp_path):
    a = _rel(tmp_path, _REL_BOTH, "dependencies { implementation projects.b }")["a"]
    assert a.project_deps == ["b"]


def test_allprojects_with_two_candidates_makes_the_edges_uncertain(tmp_path):
    mods = _rel(tmp_path, _REL_BOTH, "allprojects { dependencies { implementation project('b') } }", name="build.gradle")
    assert mods[""].project_deps == ["b"]
    assert mods["a"].project_deps == [] and mods["a"].uncertain_project_deps == ["a/b", "b"]


def test_allprojects_with_one_candidate_keeps_the_normal_certainty(tmp_path):
    mods = _rel(tmp_path, _REL_ROOT_ONLY, "subprojects { dependencies { implementation project('b') } }", name="build.gradle")
    assert mods["a"].project_deps == ["b"] and mods["a"].uncertain_project_deps == []


def test_a_project_block_with_two_candidates_is_uncertain_with_one_it_is_normal(tmp_path):
    both = _rel(tmp_path / "both", _REL_BOTH, "project(':a') { dependencies { implementation project('b') } }", name="build.gradle")
    assert both["a"].project_deps == [] and both["a"].uncertain_project_deps == ["a/b", "b"]
    one = _rel(tmp_path / "one", _REL_ROOT_ONLY, "project(':a') { dependencies { implementation project('b') } }", name="build.gradle")
    assert one["a"].project_deps == ["b"]


def test_an_applied_script_resolves_relative_paths_from_the_applying_project_and_stays_uncertain(tmp_path):
    mods = _rel(tmp_path, _REL_BOTH, "apply from: '../gradle/x.gradle'",
                **{"gradle/x.gradle": "dependencies { implementation project('b') }"})
    assert mods["a"].project_deps == [] and mods["a"].uncertain_project_deps == ["a/b"]


def test_a_relative_block_head_and_receiver_follow_the_declaring_project(tmp_path):
    mods = _rel(tmp_path, _REL_BOTH, "project('b') { dependencies { implementation 'g:headed:1' } }\n"
                                     "project('b').dependencies.add('implementation', 'g:recv:1')")
    assert _arts(mods["a/b"].dependencies) == ["headed"] and _arts(mods["a/b"].uncertain_dependencies) == ["recv"]
    assert mods["b"].dependencies == [] and mods["b"].uncertain_dependencies == []
    near = _rel(tmp_path / "abs", _REL_BOTH, "project(':b') { dependencies { implementation 'g:headed:1' } }")
    assert _arts(near["b"].dependencies) == ["headed"] and near["a/b"].dependencies == []


def test_find_project_and_evaluation_depends_on_make_no_edge(tmp_path):
    a = _rel(tmp_path, _REL_BOTH, "evaluationDependsOn('b')\ndependencies { implementation findProject('b') }")["a"]
    assert a.project_deps == [] and a.unresolved_project_deps == ["findProject('b')"]


def test_settings_paths_are_always_resolved_from_the_build_root(tmp_path):
    mods = _rel(tmp_path, {"settings.gradle": "include 'a', 'b', 'a:b'\nproject('b').projectDir = file('moved/b')",
                           "moved/b/build.gradle": "", "a/b/build.gradle": ""},
                "dependencies { implementation project(':b') }")
    assert mods["a"].project_deps == ["moved/b"] and "b" not in mods


def test_a_relative_edge_with_exclusions_carries_them_to_the_resolved_module(tmp_path):
    a = _rel(tmp_path, _REL_BOTH, "dependencies { implementation(project('b')) { exclude group: 'g', module: 'm' } }")["a"]
    assert a.edge_exclusions == {"a/b": [_x("g", "m")]}


# == Task 1b, section C: war packaging ============================================================================================

def _war_mods(tmp_path, build, name="build.gradle", extra=None):
    files = dict(_SETTINGS)
    files[name] = build
    files.update(extra or {})
    write_tree(tmp_path, files)
    return _mods(tmp_path)


_WAR_CERTAIN_RECEIVERS = {
    "top-level-project": ("project(':lib').apply plugin: 'war'", "lib"),
    "top-level-project-paren": ("project(':lib').apply(plugin: 'war')", "lib"),
    "top-level-project-manager": ("project(':lib').pluginManager.apply('war')", "lib"),
    "top-level-block": ("project(':lib').apply { plugin 'war' }", "lib"),
    "in-allprojects": ("allprojects { project(':lib').apply plugin: 'war' }", "lib"),
    "in-subprojects": ("subprojects { rootProject.apply plugin: 'war' }", ""),
    "in-project-block": ("project(':a') { project(':lib').apply plugin: 'war' }", "lib"),
    "in-project-block-root": ("project(':a') { rootProject.apply(plugin: 'war') }", ""),
    "plain-root-project": ("rootProject.apply plugin: 'war'", ""),
}


@pytest.mark.parametrize("name", sorted(_WAR_CERTAIN_RECEIVERS))
def test_a_receiver_sets_war_certain_only_at_the_top_or_directly_in_a_block(tmp_path, name):
    build, owner = _WAR_CERTAIN_RECEIVERS[name]
    mods = _war_mods(tmp_path, build)
    assert mods[owner].packaging == "war" and not mods[owner].packaging_uncertain, name


_WAR_UNCERTAIN_RECEIVERS = {
    "after-evaluate": "afterEvaluate { project(':lib').apply plugin: 'war' }",
    "if": "if (x) { rootProject.apply plugin: 'war' }",
    "task": "tasks.register('t') { project(':lib').apply plugin: 'war' }",
    "allprojects-after-evaluate": "allprojects { afterEvaluate { project(':lib').apply plugin: 'war' } }",
    "subprojects-if": "subprojects { if (x) { rootProject.apply plugin: 'war' } }",
    "project-block-closure": "project(':a') { doLast { project(':lib').apply plugin: 'war' } }",
    "other-block": "foo { project(':lib').apply plugin: 'war' }",
    "nested-allprojects": "foo { allprojects { rootProject.apply plugin: 'war' } }",
    "each": "[1].each { project(':lib').apply plugin: 'war' }",
    "unreadable-receiver": "findProject(':lib').apply plugin: 'war'",
}


@pytest.mark.parametrize("name", sorted(_WAR_UNCERTAIN_RECEIVERS))
def test_a_receiver_anywhere_else_leaves_packaging_unknown(tmp_path, name):
    mods = _war_mods(tmp_path, _WAR_UNCERTAIN_RECEIVERS[name])
    assert all(m.packaging != "war" for m in mods.values()), name
    assert any(m.packaging_uncertain for m in mods.values()), name


def test_a_relative_receiver_with_two_candidates_is_uncertain(tmp_path):
    base = {"settings.gradle": "include 'a', 'b', 'a:b'", "b/build.gradle": "", "a/b/build.gradle": ""}
    write_tree(tmp_path / "both", dict(base, **{"build.gradle": "allprojects { project('b').apply plugin: 'war' }"}))
    mods = _mods(tmp_path / "both")
    assert mods["b"].packaging != "war" or mods["b"].packaging_uncertain
    assert mods["a/b"].packaging != "war" and mods["a/b"].packaging_uncertain
    write_tree(tmp_path / "one", dict(base, **{"a/build.gradle": "project('b').apply plugin: 'war'"}))
    mods = _mods(tmp_path / "one")
    assert mods["a/b"].packaging == "war" and mods["b"].packaging is None


@pytest.mark.parametrize("build,name", [
    ("plugins { id 'org.gradle.war' }", "build.gradle"),
    ("apply plugin: 'org.gradle.war'", "build.gradle"),
    ("apply(plugin = \"org.gradle.war\")", "build.gradle.kts"),
    ("plugins { id(\"org.gradle.war\") }", "build.gradle.kts"),
    ("plugins { id 'org.gradle.war' version '1' }", "build.gradle"),
    ("apply { plugin 'org.gradle.war' }", "build.gradle"),
    ("pluginManager.apply('org.gradle.war')", "build.gradle"),
    ("project(':lib').apply plugin: 'org.gradle.war'", "build.gradle"),
])
def test_the_qualified_war_plugin_id_counts(tmp_path, build, name):
    mods = _war_mods(tmp_path, build, name=name)
    assert "war" in {m.packaging for m in mods.values()}, build
    assert not any(m.packaging_uncertain for m in mods.values()), build


@pytest.mark.parametrize("build", [
    "plugins { id 'org.gradle.war.extra' }", "apply plugin: 'warx'", "plugins { id 'org.war' }", "apply plugin: 'org.gradle.war.x'",
    "plugins { id 'org.gradle.ear' }", "apply plugin: 'java-war'",
])
def test_near_miss_plugin_ids_are_not_war(tmp_path, build):
    mods = _war_mods(tmp_path, build)
    assert all(m.packaging is None and not m.packaging_uncertain for m in mods.values()), build


def test_an_unreadable_build_with_unknown_packaging_is_marked_uncertain(tmp_path):
    mods = _war_mods(tmp_path, "dependencies {", name="a/build.gradle")
    assert mods["a"].build_unreadable and mods["a"].packaging is None and mods["a"].packaging_uncertain
    mods = _war_mods(tmp_path / "missing", "apply from: 'nowhere.gradle'", name="a/build.gradle")
    assert mods["a"].build_unreadable and mods["a"].packaging_uncertain


def test_an_unreadable_build_with_certain_war_keeps_it_and_a_readable_one_is_not_uncertain(tmp_path):
    mods = _war_mods(tmp_path, "plugins { id 'war' }\napply from: 'nowhere.gradle'", name="a/build.gradle")
    assert mods["a"].build_unreadable and mods["a"].packaging == "war" and not mods["a"].packaging_uncertain
    mods = _war_mods(tmp_path / "ok", "dependencies { implementation 'g:a:1' }", name="a/build.gradle")
    assert mods["a"].build_unreadable is None and not mods["a"].packaging_uncertain and mods["a"].packaging is None


def test_an_unparseable_pom_is_uncertain_in_packaging(tmp_path):
    write_tree(tmp_path, {"pom.xml": "<project><broken></project>"})
    m = _mods(tmp_path)[""]
    assert m.build_unreadable and m.packaging is None and m.packaging_uncertain


# == Task 1b, section D: shared scripts that ordinary builds use =================================================================

_SHARED = "dependencies { implementation 'g:shared:1' }"
_SHARED_KTS = 'dependencies { implementation("g:shared:1") }'


def _shared_mods(tmp_path, build, name="build.gradle", script="gradle/common.gradle", body=_SHARED, extra=None):
    files = dict(_SETTINGS)
    files[name] = build
    files[script] = body
    files.update(extra or {})
    write_tree(tmp_path, files)
    model = fresh_model(tmp_path)
    return model, {m.dir: m for m in model.modules}


_ROOT_FORMS = [
    'apply from: "$rootDir/gradle/common.gradle"',
    'apply from: "${rootDir}/gradle/common.gradle"',
    'apply from: "$rootProject.projectDir/gradle/common.gradle"',
    'apply from: "${rootProject.projectDir}/gradle/common.gradle"',
    'apply from: "$project.rootDir/gradle/common.gradle"',
    'apply from: "${project.rootProject.projectDir}/gradle/common.gradle"',
    "apply from: rootProject.file('gradle/common.gradle')",
    'apply from: file("$rootDir/gradle/common.gradle")',
    "apply from: new File(rootDir, 'gradle/common.gradle')",
    "apply from: new File(rootProject.projectDir, 'gradle/common.gradle')",
    "apply from: rootDir.resolve('gradle/common.gradle')",
    "apply from: rootProject.projectDir.resolve('gradle/common.gradle')",
    'apply(from: "$rootDir/gradle/common.gradle")',
    'project.apply from: "$rootDir/gradle/common.gradle"',
    'apply { from "$rootDir/gradle/common.gradle" }',
    'apply { from("$rootDir/gradle/common.gradle") }',
    "apply from: rootProject.file(\"gradle/common.gradle\")",
]


@pytest.mark.parametrize("build", _ROOT_FORMS)
def test_groovy_root_relative_apply_forms_are_followed(tmp_path, build):
    model, mods = _shared_mods(tmp_path, build)
    assert _arts(mods[""].uncertain_dependencies) == ["shared"], build
    assert mods[""].build_unreadable is None and not any("apply from" in n for n in model.notes), build


_KOTLIN_ROOT_FORMS = [
    'apply(from = "$rootDir/gradle/common.gradle.kts")',
    'apply(from = "${rootDir}/gradle/common.gradle.kts")',
    'apply(from = "${rootProject.projectDir}/gradle/common.gradle.kts")',
    'apply(from = rootProject.file("gradle/common.gradle.kts"))',
    'apply(from = File(rootDir, "gradle/common.gradle.kts"))',
    'apply(from = rootDir.resolve("gradle/common.gradle.kts"))',
    'apply(from = file("$rootDir/gradle/common.gradle.kts"))',
    'apply { from("$rootDir/gradle/common.gradle.kts") }',
    'project.apply(from = "$rootDir/gradle/common.gradle.kts")',
]


@pytest.mark.parametrize("build", _KOTLIN_ROOT_FORMS)
def test_kotlin_root_relative_apply_forms_are_followed(tmp_path, build):
    model, mods = _shared_mods(tmp_path, build, name="build.gradle.kts", script="gradle/common.gradle.kts", body=_SHARED_KTS)
    assert _arts(mods[""].uncertain_dependencies) == ["shared"], build
    assert mods[""].build_unreadable is None and not any("apply from" in n for n in model.notes), build


_PROJECT_FORMS = [
    'apply from: "$projectDir/gradle/common.gradle"',
    'apply from: "${projectDir}/gradle/common.gradle"',
    'apply from: "$project.projectDir/gradle/common.gradle"',
    "apply from: file('gradle/common.gradle')",
    "apply from: project.file('gradle/common.gradle')",
    "apply from: new File(projectDir, 'gradle/common.gradle')",
    "apply from: projectDir.resolve('gradle/common.gradle')",
]


@pytest.mark.parametrize("build", _PROJECT_FORMS)
def test_project_relative_apply_forms_resolve_in_the_applying_module(tmp_path, build):
    model, mods = _shared_mods(tmp_path, build, name="a/build.gradle", script="a/gradle/common.gradle")
    assert _arts(mods["a"].uncertain_dependencies) == ["shared"] and mods["a"].build_unreadable is None, build
    assert mods[""].uncertain_dependencies == [] and mods["lib"].uncertain_dependencies == [], build


_NEAR_MISSES = [
    'apply from: "$rootDir/gradle/${name}.gradle"',          # a second interpolation
    'apply from: "$buildDir/gradle/common.gradle"',          # another directory
    'apply from: "${rootDir.parent}/gradle/common.gradle"',  # a member of rootDir, not rootDir
    'apply from: "$rootDirs/gradle/common.gradle"',          # another name
    "apply from: new File(someDir, 'gradle/common.gradle')",
    "apply from: rootDir.resolve(name)",
    'apply from: "${rootDir}"',                               # the directory itself
    "apply from: \"$rootDir/gradle/\" + name",
    "apply from: new File(rootDir, name)",
    'apply from: "$rootDir\\\\gradle\\\\common.gradle"',
    "apply from: rootProject.file(name)",
    "apply from: uri('gradle/common.gradle')",
]


@pytest.mark.parametrize("build", _NEAR_MISSES)
def test_apply_forms_we_cannot_follow_keep_the_note_and_the_flag(tmp_path, build):
    model, mods = _shared_mods(tmp_path, build)
    assert mods[""].build_unreadable and mods[""].uncertain_dependencies == [], build
    assert any("apply from" in n for n in model.notes), build


def test_a_single_quoted_dollar_string_is_a_literal_path_not_an_interpolation(tmp_path):
    model, mods = _shared_mods(tmp_path, "apply from: '$rootDir/gradle/common.gradle'")
    assert mods[""].build_unreadable and any("file not found" in n for n in model.notes)


def test_a_path_that_leaves_the_scan_root_is_never_followed(tmp_path):
    for k, build in enumerate(['apply from: "$rootDir/../gradle/common.gradle"', "apply from: rootProject.file('../x.gradle')",
                               "apply from: new File(rootDir, '../x.gradle')"]):
        model, mods = _shared_mods(tmp_path / str(k), build)
        assert mods[""].build_unreadable and any("outside the scan root" in n for n in model.notes), build


def test_a_missing_shared_script_keeps_the_note_and_the_flag(tmp_path):
    model, mods = _shared_mods(tmp_path, 'apply from: "$rootDir/gradle/gone.gradle"')
    assert mods[""].build_unreadable and any("gone.gradle' not followed (file not found)" in n for n in model.notes)


def test_subprojects_apply_a_root_script_once_for_every_module_below(tmp_path):
    model, mods = _shared_mods(tmp_path, 'subprojects { apply from: "$rootDir/gradle/common.gradle" }')
    assert all(m.build_unreadable is None for m in mods.values()) and not any("apply from" in n for n in model.notes)
    assert _arts(mods["a"].uncertain_dependencies) == ["shared"] and _arts(mods["lib"].uncertain_dependencies) == ["shared"]
    assert mods[""].uncertain_dependencies == [] and mods["a"].inherited_dependencies == []


def test_subprojects_resolve_a_project_dir_script_separately_for_each_module(tmp_path):
    model, mods = _shared_mods(tmp_path, 'subprojects { apply from: "$projectDir/local.gradle" }',
                               script="a/local.gradle")
    assert _arts(mods["a"].uncertain_dependencies) == ["shared"] and mods["a"].build_unreadable is None
    assert mods["lib"].uncertain_dependencies == [] and "local.gradle" in (mods["lib"].build_unreadable or "")
    assert mods[""].build_unreadable is None
    assert any("lib/local.gradle' not followed (file not found)" in n for n in model.notes)


def test_a_nested_build_resolves_root_dir_against_its_own_settings(tmp_path):
    files = {"settings.gradle": "include 'a'", "a/build.gradle": "", "x/settings.gradle": "include 'y'",
             "x/build.gradle": 'apply from: "$rootDir/common.gradle"', "x/common.gradle": _SHARED,
             "x/y/build.gradle": 'apply from: "$rootDir/common.gradle"'}
    write_tree(tmp_path, files)
    model = fresh_model(tmp_path)
    mods = {m.dir: m for m in model.modules}
    assert _arts(mods["x"].uncertain_dependencies) == ["shared"] and mods["x"].build_unreadable is None
    assert _arts(mods["x/y"].uncertain_dependencies) == ["shared"] and mods["x/y"].build_unreadable is None


def test_a_module_listed_by_two_builds_needs_every_candidate_script(tmp_path):
    files = {"settings.gradle": "include 'x:y'", "x/settings.gradle": "include 'y'", "x/y/build.gradle":
             'apply from: "$rootDir/common.gradle"', "x/common.gradle": _SHARED}
    write_tree(tmp_path / "one", files)
    model = fresh_model(tmp_path / "one")
    m = {m.dir: m for m in model.modules}["x/y"]
    assert m.build_unreadable and any("common.gradle' not followed (file not found)" in n for n in model.notes)
    assert _arts(m.uncertain_dependencies) == ["shared"]
    write_tree(tmp_path / "two", dict(files, **{"common.gradle": "dependencies { implementation 'g:outer:1' }"}))
    model = fresh_model(tmp_path / "two")
    m = {m.dir: m for m in model.modules}["x/y"]
    assert m.build_unreadable is None and sorted(_arts(m.uncertain_dependencies)) == ["outer", "shared"]


def test_without_settings_the_root_dir_is_the_scan_root(tmp_path):
    write_tree(tmp_path, {"build.gradle": 'apply from: "$rootDir/gradle/common.gradle"', "gradle/common.gradle": _SHARED})
    m = _mods(tmp_path)[""]
    assert _arts(m.uncertain_dependencies) == ["shared"] and m.build_unreadable is None


def test_an_applied_script_applies_a_further_root_script(tmp_path):
    model, mods = _shared_mods(tmp_path, 'apply from: "$rootDir/gradle/outer.gradle"', script="gradle/outer.gradle",
                               body='apply from: "$rootDir/gradle/common.gradle"',
                               extra={"gradle/common.gradle": _SHARED})
    assert _arts(mods[""].uncertain_dependencies) == ["shared"] and mods[""].build_unreadable is None


def test_the_200_module_build_is_fast_and_no_module_is_unreadable_by_the_apply_line(tmp_path):
    import time
    files = {"settings.gradle": "include " + ", ".join(f"'m{k}'" for k in range(200)),
             "build.gradle": 'subprojects { apply from: "$rootDir/gradle/common.gradle" }',
             "gradle/common.gradle": "dependencies { implementation 'g:shared:1' }"}
    for k in range(200):
        files[f"m{k}/build.gradle"] = f"dependencies {{ implementation 'g:own{k}:1' }}"
    write_tree(tmp_path, files)
    start = time.perf_counter()
    model = fresh_model(tmp_path)
    took = time.perf_counter() - start
    assert took < 5, took
    mods = {m.dir: m for m in model.modules}
    assert len(mods) == 201 and all(m.build_unreadable is None for m in mods.values())
    assert all("shared" in _arts(m.uncertain_dependencies) for d, m in mods.items() if d)
    assert not any("apply from" in n for n in model.notes)


def test_every_module_applying_the_same_root_script_reads_it_once(tmp_path):
    from checks.javaengine import gradle as g
    files = {"settings.gradle": "include " + ", ".join(f"'m{k}'" for k in range(30)), "gradle/common.gradle": _SHARED}
    for k in range(30):
        files[f"m{k}/build.gradle"] = 'apply from: "$rootDir/gradle/common.gradle"'
    write_tree(tmp_path, files)
    reads = []
    real = g.scan_build

    def counting(text, *a, **kw):
        if "g:shared:1" in text:
            reads.append(1)
        return real(text, *a, **kw)
    g.scan_build = counting
    try:
        mods = _mods(tmp_path)
    finally:
        g.scan_build = real
    assert all(_arts(m.uncertain_dependencies) == ["shared"] for d, m in mods.items() if d)
    assert len(reads) == 1


def test_the_old_non_literal_note_still_covers_a_real_non_literal_target(tmp_path):
    write_tree(tmp_path, dict(_SETTINGS, **{"build.gradle": 'project.apply from: "$rootDir/$name.gradle"'}))
    m = fresh_model(tmp_path)
    assert any("apply from with a non-literal target not followed" in n for n in m.notes)
    assert {x.dir: x for x in m.modules}[""].build_unreadable


# == Task 1b, section E: other gaps ===============================================================================================

# -- E1: apply in a settings file ---------------------------------------------------------------------------------

def _settings_tree(settings, name="settings.gradle", extra=None):
    # b and x are directories without a build file: they are modules only when settings includes them
    files = {name: settings, "a/build.gradle": "", "b/p.txt": "", "x/p.txt": "",
             "gradle/extra.gradle": "include 'x'\nproject(':a').projectDir = file('a')"}
    files.update(extra or {})
    return files


_SETTINGS_APPLIES = {
    "from": ("include 'a', 'b'\napply from: 'gradle/extra.gradle'", "settings.gradle", True),
    "from-root": ("include 'a', 'b'\napply from: \"$rootDir/gradle/extra.gradle\"", "settings.gradle", True),
    "from-settings-dir": ("include 'a', 'b'\napply from: \"$settingsDir/gradle/extra.gradle\"", "settings.gradle", True),
    "from-file": ("include 'a', 'b'\napply from: file('gradle/extra.gradle')", "settings.gradle", True),
    "from-parens": ("include 'a', 'b'\napply(from: 'gradle/extra.gradle')", "settings.gradle", True),
    "from-block": ("include 'a', 'b'\napply { from 'gradle/extra.gradle' }", "settings.gradle", True),
    "kotlin-from": ('include("a", "b")\napply(from = "gradle/extra.gradle")', "settings.gradle.kts", True),
    "kotlin-block": ('include("a", "b")\napply { from("gradle/extra.gradle") }', "settings.gradle.kts", True),
    "kotlin-root": ('include("a", "b")\napply(from = "$rootDir/gradle/extra.gradle")', "settings.gradle.kts", True),
    "plugin": ("include 'a', 'b'\napply plugin: 'com.example.plugin'", "settings.gradle", False),
    "kotlin-plugin": ('include("a", "b")\napply<SomePlugin>()', "settings.gradle.kts", False),
    "non-literal": ("include 'a', 'b'\napply from: scriptName", "settings.gradle", False),
    "missing": ("include 'a', 'b'\napply from: 'gradle/gone.gradle'", "settings.gradle", False),
    "conditional": ("include 'a', 'b'\nif (x) { apply from: 'gradle/extra.gradle' }", "settings.gradle", True),
}


@pytest.mark.parametrize("name", sorted(_SETTINGS_APPLIES))
def test_an_apply_in_settings_is_a_note_and_flags_every_module_of_the_build(tmp_path, name):
    settings, fname, followed = _SETTINGS_APPLIES[name]
    write_tree(tmp_path, _settings_tree(settings, fname))
    model = fresh_model(tmp_path)
    mods = {m.dir: m for m in model.modules}
    assert any(n.startswith(fname) and "apply" in n for n in model.notes), model.notes
    assert all(m.build_unreadable for m in mods.values()), {d: m.build_unreadable for d, m in mods.items()}
    assert ("x" in mods) == followed        # the includes of a followable script are added, the flag is kept


def test_a_nested_build_is_not_flagged_by_the_settings_of_another_build(tmp_path):
    files = _settings_tree("include 'a'\napply plugin: 'p'")
    files.update({"n/settings.gradle": "include 'm'", "n/m/build.gradle": "", "n/build.gradle": ""})
    write_tree(tmp_path, files)
    mods = _mods(tmp_path)
    assert mods["a"].build_unreadable and mods[""].build_unreadable
    assert mods["n"].build_unreadable is None and mods["n/m"].build_unreadable is None


def test_the_remaps_of_an_applied_settings_script_are_additions(tmp_path):
    files = _settings_tree("include 'a', 'b'\napply from: 'gradle/extra.gradle'",
                           extra={"gradle/extra.gradle": "project(':b').projectDir = file('moved/b')\ninclude 'x'",
                                  "moved/b/p.txt": "", "build.gradle": "dependencies { implementation project(':b') }"})
    write_tree(tmp_path, files)
    mods = _mods(tmp_path)
    assert {"a", "moved/b", "x"} <= set(mods) and "b" not in mods
    assert mods[""].project_deps == ["moved/b"]
    assert all(m.build_unreadable for m in mods.values())


def test_applied_settings_scripts_that_apply_each_other_are_read_once(tmp_path):
    files = _settings_tree("include 'a'\napply from: 'gradle/one.gradle'",
                           extra={"gradle/one.gradle": "apply from: 'gradle/two.gradle'\ninclude 'x'",
                                  "gradle/two.gradle": "apply from: 'gradle/one.gradle'\ninclude 'b'"})
    write_tree(tmp_path, files)
    model = fresh_model(tmp_path)
    mods = {m.dir: m for m in model.modules}
    assert {"a", "x"} <= set(mods) and all(m.build_unreadable for m in mods.values())


@pytest.mark.parametrize("settings", [
    "include 'a', 'b'\n// apply from: 'gradle/extra.gradle'",
    "include 'a', 'b'\nrootProject.name = 'apply from: x'",
    "include 'a', 'b'\napplyFoo()",
    "include 'a', 'b'\nplugins { id 'com.example.settings' }",
    "include 'a', 'b'\n/* apply plugin: 'x' */",
])
def test_near_miss_settings_without_an_apply_are_not_flagged(tmp_path, settings):
    write_tree(tmp_path, _settings_tree(settings))
    model = fresh_model(tmp_path)
    assert all(m.build_unreadable is None for m in model.modules), settings
    assert "x" not in {m.dir for m in model.modules}


# -- E2: a local parent POM that cannot be parsed ---------------------------------------------------------------------------

_KID = ("<project><parent><groupId>com.example</groupId><artifactId>top</artifactId><version>1</version>"
        "<relativePath>../pom.xml</relativePath></parent><artifactId>kid</artifactId></project>")


def test_children_of_an_unparseable_local_parent_are_unreadable_with_a_note_naming_it(tmp_path):
    write_tree(tmp_path, {"pom.xml": "<project><artifactId>top</artifactId><modules><module>kid</module></modules>",
                          "kid/pom.xml": _KID})
    model = fresh_model(tmp_path)
    kid = {m.dir: m for m in model.modules}["kid"]
    assert kid.build_unreadable and "pom.xml" in kid.build_unreadable and "could not be parsed" in kid.build_unreadable
    assert any(n.startswith("kid/pom.xml") and "parent" in n and "pom.xml could not be parsed" in n for n in model.notes)
    assert not any("kid/pom.xml: parent" in n and "is not in the scan" in n for n in model.notes)
    assert kid.packaging_uncertain


def test_a_broken_grandparent_makes_the_grandchild_unreadable(tmp_path):
    mid = ("<project><parent><groupId>com.example</groupId><artifactId>top</artifactId><version>1</version>"
           "<relativePath>../pom.xml</relativePath></parent><artifactId>mid</artifactId>"
           "<modules><module>kid</module></modules></project>")
    kid = _KID.replace("<artifactId>top</artifactId>", "<artifactId>mid</artifactId>")
    write_tree(tmp_path, {"pom.xml": "<project><artifactId>top</artifactId><modules><module>mid</module></modules>",
                          "mid/pom.xml": mid, "mid/kid/pom.xml": kid.replace("../pom.xml", "../pom.xml")})
    mods = _mods(tmp_path)
    assert mods["mid"].build_unreadable and mods["mid/kid"].build_unreadable


def test_near_miss_a_missing_or_good_parent_is_not_a_parse_failure(tmp_path):
    write_tree(tmp_path / "gone", {"kid/pom.xml": _KID.replace("../pom.xml", "../missing/pom.xml")})
    model = fresh_model(tmp_path / "gone")
    assert {m.dir: m for m in model.modules}["kid"].build_unreadable is None
    assert any("is not in the scan" in n for n in model.notes)
    write_tree(tmp_path / "good", {"pom.xml": "<project><artifactId>top</artifactId><modules><module>kid</module></modules></project>",
                                   "kid/pom.xml": _KID})
    mods = _mods(tmp_path / "good")
    assert mods["kid"].build_unreadable is None and mods[""].build_unreadable is None


def test_near_miss_an_unrelated_broken_pom_does_not_flag_a_sibling(tmp_path):
    write_tree(tmp_path, {"pom.xml": "<project><artifactId>top</artifactId><modules><module>kid</module><module>bad</module></modules></project>",
                          "kid/pom.xml": _KID, "bad/pom.xml": "<project><x>"})
    mods = _mods(tmp_path)
    assert mods["bad"].build_unreadable and mods["kid"].build_unreadable is None


# -- E3: allprojects { p -> ... } ---------------------------------------------------------------------------------------------

_PARAM_FORMS = {
    "allprojects-param": ("allprojects { p -> p.dependencies { implementation 'g:x:1' } }", "build.gradle",
                          {"": "dependencies", "a": "inherited", "lib": "inherited"}),
    "subprojects-param": ("subprojects { project -> project.dependencies { implementation 'g:x:1' } }", "build.gradle",
                          {"": None, "a": "inherited", "lib": "inherited"}),
    "param-then-plain": ("subprojects { p -> dependencies { implementation 'g:x:1' } }", "build.gradle",
                         {"": None, "a": "inherited", "lib": "inherited"}),
    "multi-line": ("allprojects { p ->\n  p.dependencies {\n    implementation 'g:x:1'\n  }\n}", "build.gradle",
                   {"": "dependencies", "a": "inherited", "lib": "inherited"}),
    "kotlin": ('allprojects { p -> p.dependencies { implementation("g:x:1") } }', "build.gradle.kts",
               {"": "dependencies", "a": "inherited", "lib": "inherited"}),
    "kotlin-plain": ('subprojects { p -> dependencies { implementation("g:x:1") } }', "build.gradle.kts",
                     {"": None, "a": "inherited", "lib": "inherited"}),
}


@pytest.mark.parametrize("name", sorted(_PARAM_FORMS))
def test_a_block_with_one_parameter_counts_as_the_plain_block(tmp_path, name):
    build, fname, expect = _PARAM_FORMS[name]
    write_tree(tmp_path, dict(_SETTINGS, **{fname: build}))
    mods = _mods(tmp_path)
    for d, where in expect.items():
        m = mods[d]
        assert m.uncertain_dependencies == [], (name, d)
        if where == "dependencies":
            assert _arts(m.dependencies) == ["x"] and m.inherited_dependencies == [], (name, d)
        elif where == "inherited":
            assert _arts(m.inherited_dependencies) == ["x"] and m.dependencies == [], (name, d)
        else:
            assert m.dependencies == [] and m.inherited_dependencies == [], (name, d)


_PARAM_UNCERTAIN = {
    "reassigned": "allprojects { p -> p = other\n p.dependencies { implementation 'g:x:1' } }",
    "reassigned-later": "allprojects { p -> p.dependencies { implementation 'g:x:1' }\n p = other }",
    "reassigned-nested": "allprojects { p -> if (c) { p = other }\n p.dependencies { implementation 'g:x:1' } }",
    "typed": "allprojects { Project p -> p.dependencies { implementation 'g:x:1' } }",
    "two-params": "allprojects { p, q -> p.dependencies { implementation 'g:x:1' } }",
    "parenthesised": "allprojects { (p) -> p.dependencies { implementation 'g:x:1' } }",
    "another-name": "allprojects { q -> p.dependencies { implementation 'g:x:1' } }",
    "implicit-it": "allprojects { it.dependencies { implementation 'g:x:1' } }",
    "param-in-a-call": "allprojects { p -> foo(p).dependencies { implementation 'g:x:1' } }",
    "other-receiver": "allprojects { p -> p.parent.dependencies { implementation 'g:x:1' } }",
    "arrow-in-an-argument": "allprojects { foo(a -> b)\n dependencies { implementation 'g:x:1' } }",
}


@pytest.mark.parametrize("name", sorted(_PARAM_UNCERTAIN))
def test_any_other_block_form_keeps_its_contents_uncertain(tmp_path, name):
    write_tree(tmp_path, dict(_SETTINGS, **{"build.gradle": _PARAM_UNCERTAIN[name]}))
    mods = _mods(tmp_path)
    if name == "arrow-in-an-argument":      # not a parameter at all: the plain block, certain
        assert _arts(mods["a"].inherited_dependencies) == ["x"]
        return
    for d, m in mods.items():
        assert m.dependencies == [] and m.inherited_dependencies == [], (name, d)
    assert any(_arts(m.uncertain_dependencies) == ["x"] for m in mods.values()), name


# -- E4: caps and flat reading ----------------------------------------------------------------------------------------------

def test_a_statement_with_more_than_200_apply_tokens_is_read_flat_and_noted(tmp_path):
    many = "x = [" + ", ".join(["apply"] * 201) + "]"
    write_tree(tmp_path, dict(_SETTINGS, **{"build.gradle": many + "\ndependencies { implementation 'g:x:1' }"}))
    model = fresh_model(tmp_path)
    m = {x.dir: x for x in model.modules}[""]
    assert any("more than 200 apply" in n for n in model.notes) and m.build_unreadable
    assert _arts(m.dependencies) == ["x"]       # the rest of the file is still read


def test_exactly_200_apply_tokens_are_read_normally(tmp_path):
    many = "x = [" + ", ".join(["apply"] * 200) + "]"
    write_tree(tmp_path, dict(_SETTINGS, **{"build.gradle": many}))
    model = fresh_model(tmp_path)
    assert not any("more than 200 apply" in n for n in model.notes)


def test_an_apply_argument_that_is_cut_short_is_noted_and_flags_the_module(tmp_path):
    args = ", ".join(f"k{k}: {k}" for k in range(150))
    write_tree(tmp_path, dict(_SETTINGS, **{"build.gradle": f"apply({args})"}))
    model = fresh_model(tmp_path)
    m = {x.dir: x for x in model.modules}[""]
    assert m.build_unreadable and any("apply" in n and "not followed" in n for n in model.notes)
    short = ", ".join(f"k{k}: {k}" for k in range(5))
    write_tree(tmp_path / "ok", dict(_SETTINGS, **{"build.gradle": f"apply({short})"}))
    assert {x.dir: x for x in fresh_model(tmp_path / "ok").modules}[""].build_unreadable is None


def test_past_the_script_read_cap_the_rest_are_noted_and_flag_the_module(tmp_path, monkeypatch):
    from checks.javaengine import project
    monkeypatch.setattr(project, "_MAX_SCRIPT_READS", 3)
    files = dict(_SETTINGS)
    files["build.gradle"] = "\n".join(f"apply from: 'gradle/s{k}.gradle'" for k in range(5))
    for k in range(5):
        files[f"gradle/s{k}.gradle"] = f"dependencies {{ implementation 'g:s{k}:1' }}"
    write_tree(tmp_path, files)
    model = fresh_model(tmp_path)
    m = {x.dir: x for x in model.modules}[""]
    assert sorted(_arts(m.uncertain_dependencies)) == ["s0", "s1", "s2"]
    assert m.build_unreadable and any("more than 3 scripts read" in n for n in model.notes)
    monkeypatch.setattr(project, "_MAX_SCRIPT_READS", 5)
    model = fresh_model(tmp_path)
    assert {x.dir: x for x in model.modules}[""].build_unreadable is None


# -- E5: the exclusion table has no row that can never match ------------------------------------------------------------------------

def test_every_exclusion_row_can_match_and_the_ledger_names_a_table_row():
    from checks.javaengine import gradle
    names = {r.name for r in gradle.EXCLUSIONS}
    assert "classpath" not in names and "pluginManagement" not in names
    assert set(gradle._MATCH) == names
    s = gradle.scan_build("buildscript { dependencies { classpath 'a:b:1' } }\n"
                          "dependencies { classpath 'a:c:1' }\npluginManagement { plugins { id 'a:d:1' } }")
    reasons = {v.split(":", 1)[1] for v in s.ledger.values() if v.startswith("excluded:")}
    assert reasons == {"buildscript"} and reasons <= names
    assert {c.dep[1] for c in s.claims} == {"c", "d"}      # outside a buildscript they are uncertain dependencies


# == Task 1b fix round 1 ===========================================================================================================

# -- C1: `resolutionStrategy { }` is a transparent head ---------------------------------------------------------------------------

_RS_BODIES = {
    "eachDependency": ("resolutionStrategy { eachDependency { d -> d.useTarget 'h:n:1' } }", [(None, None, False)]),
    "substitute": ("resolutionStrategy { dependencySubstitution { substitute module('g:m') using module('h:n:1') } }",
                   [("g", "m", False)]),
    "substitute-all-useTarget": ("resolutionStrategy { dependencySubstitution { all { d -> d.useTarget 'h:n:1' } } }",
                                 [(None, None, False)]),
    "mixed-dotted-substitute": ("resolutionStrategy.dependencySubstitution { substitute module('g:m') using module('h:n:1') }",
                                [("g", "m", False)]),
    "mixed-dotted-each": ("resolutionStrategy.eachDependency { d -> d.useTarget 'h:n:1' }", [(None, None, False)]),
    "block-with-force-too": ("resolutionStrategy { force 'h:f:1'\n eachDependency { d -> d.useTarget 'h:n:1' } }",
                             [(None, None, False)]),
}
_RS_CONTEXTS = {
    "all": "configurations.all { %s }",
    "container-all": "configurations { all { %s } }",
    "named": "configurations.runtimeClasspath { %s }",
    "container-named": "configurations { implementation { %s } }",
}


@pytest.mark.parametrize("body", sorted(_RS_BODIES))
@pytest.mark.parametrize("ctx", sorted(_RS_CONTEXTS))
def test_resolution_strategy_block_forms_record_replacements(tmp_path, ctx, body):
    text, expected = _RS_BODIES[body]
    app = _edge_of(tmp_path, _RS_CONTEXTS[ctx] % text)
    assert [(e.group, e.artifact, e.certain) for e in app.global_exclusions] == expected
    assert "h:f" not in str(app.dependencies) and _arts(app.dependencies) == []


@pytest.mark.parametrize("build", [
    "configurations.all.resolutionStrategy { eachDependency { d -> d.useTarget 'h:n:1' } }",
    "configurations.runtimeClasspath.resolutionStrategy { eachDependency { d -> d.useTarget 'h:n:1' } }",
    "configurations.all { resolutionStrategy.eachDependency { d -> d.useTarget 'h:n:1' } }",
])
def test_dotted_and_mixed_spellings_still_record(tmp_path, build):
    app = _edge_of(tmp_path, build)
    assert [(e.group, e.artifact, e.certain) for e in app.global_exclusions] == [(None, None, False)]


_RS_KOTLIN = [
    ('configurations.all { resolutionStrategy { eachDependency { useTarget("h:n:1") } } }', [(None, None, False)]),
    ('configurations.all { resolutionStrategy { dependencySubstitution { substitute(module("g:m")).using(module("h:n:1")) } } }',
     [("g", "m", False)]),
    ('configurations { all { resolutionStrategy { dependencySubstitution { all { useTarget("h:n:1") } } } } }', [(None, None, False)]),
    ('configurations.implementation { resolutionStrategy { eachDependency { useTarget("h:n:1") } } }', [(None, None, False)]),
]


@pytest.mark.parametrize("build,expected", _RS_KOTLIN)
def test_resolution_strategy_block_forms_record_replacements_in_kotlin(tmp_path, build, expected):
    app = _edge_of(tmp_path, build, "build.gradle.kts")
    assert [(e.group, e.artifact, e.certain) for e in app.global_exclusions] == expected


def test_a_substitute_with_a_project_inside_the_block_keeps_the_edge_uncertain(tmp_path):
    for k, (build, name) in enumerate([
            ("configurations.all { resolutionStrategy { dependencySubstitution { substitute module('g:m') using project(':lib') } } }",
             "build.gradle"),
            ('configurations.all { resolutionStrategy { dependencySubstitution { substitute(module("g:m")).using(project(":lib")) } } }',
             "build.gradle.kts")]):
        app = _gmods(tmp_path / str(k), _gtree(build, name=name))["app"]
        assert app.uncertain_project_deps == ["lib"] and app.project_deps == [], build


_RS_OWNERS = {
    "allprojects": "allprojects { configurations.all { %s } }",
    "subprojects": "subprojects { configurations.all { %s } }",
    "project-block": "project(':app') { configurations.all { %s } }",
}


@pytest.mark.parametrize("name", sorted(_RS_OWNERS))
def test_resolution_strategy_block_under_an_owner(tmp_path, name):
    body = _RS_BODIES["eachDependency"][0]
    mods = _gmods(tmp_path, _gtree("", root=_RS_OWNERS[name] % body))
    assert [(e.group, e.artifact, e.certain) for e in mods["app"].global_exclusions] == [(None, None, False)] or \
        [(e.group, e.artifact, e.certain) for e in mods["app"].global_exclusions] == [(None, None, True)] is False
    assert all(not e.certain for e in mods["app"].global_exclusions) and mods["app"].global_exclusions


def test_resolution_strategy_block_in_an_applied_script(tmp_path):
    body = _RS_BODIES["substitute"][0]
    mods = _gmods(tmp_path, _gtree("", root="apply from: 'gradle/x.gradle'",
                                   extra={"gradle/x.gradle": "configurations.all { %s }" % body}))
    assert [(e.group, e.artifact, e.certain) for e in mods[""].global_exclusions] == [("g", "m", False)]


def test_force_stays_excluded_inside_the_block_and_near_misses_stay_uncertain(tmp_path):
    ok = _edge_of(tmp_path / "ok", "configurations.all { resolutionStrategy { force '%s'\n forcedModules = ['%s'] } }" % (_SEC, _SEC))
    assert _arts(ok.dependencies + ok.uncertain_dependencies) == []
    for k, b in enumerate(["resolutionStrategy { force '%s' }" % _SEC,
                           "configurations.all { if (c) { resolutionStrategy { force '%s' } } }" % _SEC,
                           "configurations.all { resolutionStrategy { foo { force '%s' } } }" % _SEC]):
        app = _edge_of(tmp_path / f"n{k}", b)
        assert _ART in _arts(app.dependencies + app.uncertain_dependencies), b


def test_the_table_has_no_resolution_strategy_block_row():
    assert "resolutionStrategy" not in {r.name for r in _gradle.EXCLUSIONS}


# -- I2: facts inside `${...}` ------------------------------------------------------------------------------------------------

def test_an_exclude_in_interpolated_code_is_an_uncertain_global_exclusion(tmp_path):
    for k, build in enumerate([
            'def s = "${configurations.all { exclude group: \'g\', module: \'m\' }}"',
            'def s = "${x.useTarget(\'h:n:1\')}"',
            'def s = "${y.transitive = false}"',
            'def s = "${z.substitute(module(\'g:m\'))}"']):
        app = _edge_of(tmp_path / str(k), build)
        assert app.global_exclusions and all(not e.certain for e in app.global_exclusions), build


def test_project_references_in_interpolated_code_stay_accounted_for(tmp_path):
    app = _edge_of(tmp_path, 'def s = "${project(\':lib\').name} ${exclude(group: \'g\')}"')
    assert app.global_exclusions and app.unresolved_project_deps == [] and app.uncertain_project_deps == ["lib"]


# -- M2: modules { module(...) { replacedBy(...) } } --------------------------------------------------------------------------

def test_a_module_replacement_is_an_uncertain_global_exclusion(tmp_path):
    app = _edge_of(tmp_path, "dependencies { modules { module('g:a') { replacedBy('x:y') } } }")
    assert [(e.group, e.artifact, e.certain) for e in app.global_exclusions] == [("g", "a", False)]
    k = _edge_of(tmp_path / "k", 'dependencies { modules { module("g:a") { replacedBy("x:y", "because") } } }', "build.gradle.kts")
    assert [(e.group, e.artifact, e.certain) for e in k.global_exclusions] == [("g", "a", False)]
    odd = _edge_of(tmp_path / "odd", "dependencies { modules { module(name) { replacedBy('x:y') } } }")
    assert [(e.group, e.artifact, e.certain) for e in odd.global_exclusions] == [(None, None, False)]


def test_near_misses_of_module_replacement(tmp_path):
    for k, b in enumerate(["dependencies { modules { module('g:a') { } } }",
                           "dependencies { constraints { implementation('g:a') { because 'x' } } }",
                           "dependencies { components { withModule('g:a') { } } }"]):
        assert _edge_of(tmp_path / str(k), b).global_exclusions == [], b
    other = _edge_of(tmp_path / "x", "dependencies { foo { module('g:a') { replacedBy('x:y') } } }")
    assert other.global_exclusions == [] or all(not e.certain for e in other.global_exclusions)


# -- M1: file filters are not dependency exclusions -----------------------------------------------------------------------------

_SPRING_BUILD = """plugins { id 'org.springframework.boot' version '3.2.0'\n id 'java'\n id 'jacoco' }
jar { exclude 'application-local.yml' }
bootJar { exclude 'BOOT-INF/lib/dev.jar'
  exclude '*.tmp' }
test { exclude '**/Slow*'
  useJUnitPlatform() }
processResources { exclude 'secrets.properties' }
tasks.named('jar') { exclude 'a.txt' }
tasks.withType(Jar) { exclude 'b.txt' }
task bundle(type: Copy) { exclude 'c.txt' }
sourceSets { main { java { exclude '**/Gen*.java' } } }
jacocoTestReport { afterEvaluate { classDirectories.setFrom(files(classDirectories.files.collect {
  fileTree(dir: it, exclude: ['**/config/**', 'com/example/App.class']) })) } }
javadoc { exclude 'internal' }
dependencies { implementation 'org.springframework.boot:spring-boot-starter-web'
  implementation 'org.springframework.boot:spring-boot-starter-security' }
"""
_SPRING_KTS = """plugins { id("org.springframework.boot") version "3.2.0"\n java\n jacoco }
tasks.jar { exclude("application-local.yml") }
tasks.bootJar { exclude("BOOT-INF/lib/dev.jar") }
tasks.test { exclude("**/Slow*") }
tasks.processResources { exclude("secrets.properties") }
tasks.withType<Jar> { exclude("b.txt") }
tasks.named<Jar>("jar") { exclude("a.txt") }
tasks.jacocoTestReport { classDirectories.setFrom(files(classDirectories.files.map { fileTree(it) { exclude("**/config/**") } })) }
dependencies { implementation("org.springframework.boot:spring-boot-starter-security") }
"""


def test_an_ordinary_spring_boot_build_has_no_global_exclusions(tmp_path):
    app = _edge_of(tmp_path, _SPRING_BUILD)
    assert app.global_exclusions == [] and app.build_unreadable is None
    assert _XA in _arts(app.dependencies)
    kts = _edge_of(tmp_path / "k", _SPRING_KTS, "build.gradle.kts")
    assert kts.global_exclusions == [] and _XA in _arts(kts.dependencies)


_FILTER_RECORDED = {
    "map-args": "jar { exclude group: 'g', module: 'm' }",
    "kotlin-map-args": "jar { exclude(group = \"g\", module = \"m\") }",
    "unknown-head": "foo { exclude 'a.txt' }",
    "top-level": "exclude 'a.txt'",
    "dependencies-head": "dependencies { exclude 'a.txt' }",
    "configurations-head": "configurations.all { jar { exclude 'a.txt' } }",
    "resolution-head": "configurations.all { resolutionStrategy { exclude 'a.txt' } }",
    "in-a-dependencies-inside-jar": "jar { dependencies { exclude 'a.txt' } }",
    "map-literal": "jar { exclude([group: 'g']) }",
    "mapOf": "jar { exclude(mapOf(\"group\" to \"g\")) }",
}


@pytest.mark.parametrize("name", sorted(_FILTER_RECORDED))
def test_an_exclude_that_is_not_clearly_a_file_filter_is_recorded(tmp_path, name):
    app = _edge_of(tmp_path, _FILTER_RECORDED[name], "build.gradle.kts" if name.startswith("kotlin") or name == "mapOf" else "build.gradle")
    assert app.global_exclusions and all(not e.certain for e in app.global_exclusions), name


def test_a_slash_or_star_no_longer_decides(tmp_path):
    for k, b in enumerate(["foo { exclude '**/*.xml' }", "exclude 'META-INF/*.SF'"]):
        assert _edge_of(tmp_path / str(k), b).global_exclusions, b


def test_a_map_key_named_exclude_is_ignored_outside_dependencies_and_configurations(tmp_path):
    app = _edge_of(tmp_path, "def t = fileTree(dir: d, exclude: ['**/x/**'])\nfoo(exclude: x)")
    assert app.global_exclusions == []
    inside = _edge_of(tmp_path / "in", "configurations.all { foo(exclude: x) }")
    assert inside.global_exclusions and all(not e.certain for e in inside.global_exclusions)
    deps = _edge_of(tmp_path / "dep", "dependencies { foo(exclude: x) }")
    assert deps.global_exclusions


def test_shadow_exclude_of_a_dependency_is_recorded_with_its_coordinate(tmp_path):
    app = _edge_of(tmp_path, "shadowJar { dependencies { exclude(dependency('g:a:1')) } }")
    # round 5: `dependencies { }` is not on the list of a packaging block, so the wildcard comes with the coordinate
    assert [(e.group, e.artifact, e.certain) for e in app.global_exclusions] == [(None, None, False), ("g", "a", False)]
    k = _edge_of(tmp_path / "k", 'tasks.shadowJar { dependencies { exclude(dependency("g:a")) } }', "build.gradle.kts")
    assert [(e.group, e.artifact, e.certain) for e in k.global_exclusions] == [(None, None, False), ("g", "a", False)]


def test_a_positional_kotlin_exclude_in_an_alias_dependency_body_is_recorded(tmp_path):
    app = _edge_of(tmp_path, 'dependencies { implementation(libs.sec) { exclude("g", "*") } }', "build.gradle.kts")
    assert [(e.group, e.artifact, e.certain) for e in app.global_exclusions] == [("g", None, False)]
    keyed = _edge_of(tmp_path / "keyed", 'dependencies { implementation("k:art:1") { exclude("g", "*") } }', "build.gradle.kts")
    assert keyed.edge_exclusions == {"k:art": [_x("g", None)]}


# -- I1: a plain relative script inside allprojects/subprojects/project blocks, per target project -------------------------------------

_EXC_SCRIPT = "configurations.all { exclude group: 'g', module: 'm' }"
_DEP_SCRIPT = "dependencies { implementation 'g:plain:1' }"


@pytest.mark.parametrize("apply_text", [
    "apply from: 'gradle/x.gradle'", "apply from: file('gradle/x.gradle')", "apply(from: 'gradle/x.gradle')",
    "apply { from 'gradle/x.gradle' }", "project.apply from: 'gradle/x.gradle'"])
@pytest.mark.parametrize("wrapper", ["subprojects { %s }", "allprojects { %s }", "project(':app') { %s }"])
def test_a_relative_script_is_read_from_the_target_and_from_the_declaring_script(tmp_path, wrapper, apply_text):
    root = wrapper % apply_text
    # only the module's own script has the exclude
    mods = _gmods(tmp_path / "mod", _gtree("", root=root, extra={"gradle/x.gradle": _DEP_SCRIPT, "app/gradle/x.gradle": _EXC_SCRIPT,
                                                              "lib/gradle/x.gradle": _DEP_SCRIPT}))
    assert [(e.group, e.artifact, e.certain) for e in mods["app"].global_exclusions] == [("g", "m", False)]
    assert "plain" in _arts(mods["app"].uncertain_dependencies)       # the declaring script too: both exist and differ
    assert mods["app"].build_unreadable is None
    # the reverse: only the declaring script has the exclude
    rev = _gmods(tmp_path / "rev", _gtree("", root=root, extra={"gradle/x.gradle": _EXC_SCRIPT, "app/gradle/x.gradle": _DEP_SCRIPT,
                                                              "lib/gradle/x.gradle": _DEP_SCRIPT}))
    assert [(e.group, e.artifact, e.certain) for e in rev["app"].global_exclusions] == [("g", "m", False)]
    assert "plain" in _arts(rev["app"].uncertain_dependencies) and rev["app"].build_unreadable is None


def test_only_one_script_exists_it_is_read_and_neither_is_a_note_and_a_flag(tmp_path):
    mods = _gmods(tmp_path / "decl", _gtree("", root="subprojects { apply from: 'gradle/x.gradle' }",
                                            extra={"gradle/x.gradle": _EXC_SCRIPT}))
    assert mods["app"].build_unreadable is None and mods["lib"].build_unreadable is None
    assert [e.certain for e in mods["app"].global_exclusions] == [False]
    own = _gmods(tmp_path / "own", _gtree("", root="subprojects { apply from: 'gradle/x.gradle' }",
                                          extra={"app/gradle/x.gradle": _EXC_SCRIPT, "lib/gradle/x.gradle": _DEP_SCRIPT}))
    assert [e.certain for e in own["app"].global_exclusions] == [False] and own["lib"].global_exclusions == []
    none = _gmods(tmp_path / "none", _gtree("", root="subprojects { apply from: 'gradle/x.gradle' }",
                                            extra={"app/gradle/x.gradle": _EXC_SCRIPT}))
    assert none["app"].build_unreadable is None and none["lib"].build_unreadable and none[""].build_unreadable is None


def test_a_relative_script_at_the_top_of_a_build_file_is_unchanged(tmp_path):
    mods = _gmods(tmp_path, _gtree("apply from: 'gradle/x.gradle'", extra={"app/gradle/x.gradle": _EXC_SCRIPT,
                                                                           "gradle/x.gradle": _DEP_SCRIPT}))
    assert mods["app"].global_exclusions and "plain" not in _arts(mods["app"].uncertain_dependencies)


def test_a_root_file_script_in_a_block_is_still_the_root_one(tmp_path):
    mods = _gmods(tmp_path, _gtree("", root="subprojects { apply from: rootProject.file('gradle/x.gradle') }",
                                   extra={"gradle/x.gradle": _DEP_SCRIPT, "app/gradle/x.gradle": _EXC_SCRIPT}))
    assert mods["app"].global_exclusions == [] and "plain" in _arts(mods["app"].uncertain_dependencies)


# -- I3 / M4: Maven dependencyManagement -------------------------------------------------------------------------------------------

def _mgmt(g, a, extra="", typ=None, cls=None):
    return _mdep(g, a, (f"<type>{typ}</type>" if typ else "") + (f"<classifier>{cls}</classifier>" if cls else "") + extra)


def _mpom2(art, deps="", mgmt="", parent="", props="", profiles="", group="com.example"):
    return (f"<project>{parent}<groupId>{group}</groupId><artifactId>{art}</artifactId>"
            + (f"<properties>{props}</properties>" if props else "")
            + (f"<dependencyManagement><dependencies>{mgmt}</dependencies></dependencyManagement>" if mgmt else "")
            + f"<dependencies>{deps}</dependencies>{profiles}</project>")


def _edge(m, key):
    return [(e.group, e.artifact, e.certain) for e in m.edge_exclusions.get(key, [])]


_EXC_GM = _mexc(("g", "m"))
_TOP_PARENT = ("<parent><groupId>com.example</groupId><artifactId>top</artifactId><version>1</version>"
               "<relativePath>../pom.xml</relativePath></parent>")


def test_managed_exclusions_apply_to_a_dependency_with_none_of_its_own(tmp_path):
    pom = _mpom2("app", deps=_mdep("k", "lib"), mgmt=_mgmt("k", "lib", _EXC_GM))
    assert _edge(_gmods(tmp_path / "a", {"app/pom.xml": pom})["app"], "k:lib") == [("g", "m", True)]
    own = _mpom2("app", deps=_mdep("k", "lib", _mexc(("h", "n"))), mgmt=_mgmt("k", "lib", _EXC_GM))
    assert _edge(_gmods(tmp_path / "b", {"app/pom.xml": own})["app"], "k:lib") == [("h", "n", True)]


def test_managed_matching_uses_type_and_classifier_with_jar_as_the_default(tmp_path):
    cases = [
        (_mgmt("k", "lib", _EXC_GM, typ="jar"), "", [("g", "m", True)]),
        (_mgmt("k", "lib", _EXC_GM, typ="test-jar"), "", []),
        (_mgmt("k", "lib", _EXC_GM, cls="tests"), "", []),
        (_mgmt("k", "lib", _EXC_GM, cls="tests"), "<classifier>tests</classifier>", [("g", "m", False)]),   # (a tests classifier is itself uncertain)
        (_mgmt("k", "other", _EXC_GM), "", []),
    ]
    for k, (mg, dep_extra, expect) in enumerate(cases):
        pom = _mpom2("app", deps=_mdep("k", "lib", dep_extra), mgmt=mg)
        m = _gmods(tmp_path / str(k), {"app/pom.xml": pom})["app"]
        assert _edge(m, "k:lib") == expect, (k, _edge(m, "k:lib"))


def test_managed_group_placeholders_are_resolved(tmp_path):
    for k, g in enumerate(["${project.groupId}", "${groupId}", "${pom.groupId}", "${my.group}"]):
        pom = _mpom2("app", deps=_mdep("com.example", "lib"), mgmt=_mgmt(g, "lib", _EXC_GM),
                     props="<my.group>com.example</my.group>")
        assert _edge(_gmods(tmp_path / str(k), {"app/pom.xml": pom})["app"], "com.example:lib") == [("g", "m", True)], g
    parent = ("<parent><groupId>org.top</groupId><artifactId>top</artifactId><version>1</version>"
              "<relativePath>../pom.xml</relativePath></parent>")
    mods = _gmods(tmp_path / "pg", {
        "pom.xml": ("<project><groupId>org.top</groupId><artifactId>top</artifactId><modules><module>app</module></modules>"
                    "<dependencyManagement><dependencies>" + _mgmt("${project.parent.groupId}", "lib", _EXC_GM)
                    + "</dependencies></dependencyManagement></project>"),
        "app/pom.xml": _mpom2("app", deps=_mdep("org.top", "lib"), parent=parent, group="org.top")})
    assert _edge(mods["app"], "org.top:lib") == [("g", "m", True)]


def test_an_unresolved_placeholder_matches_on_the_other_parts_and_is_uncertain(tmp_path):
    pom = _mpom2("app", deps=_mdep("k", "lib"), mgmt=_mgmt("${nowhere}", "lib", _EXC_GM))
    assert _edge(_gmods(tmp_path, {"app/pom.xml": pom})["app"], "k:lib") == [("g", "m", False)]
    declared = _mpom2("app", deps=_mdep("${nowhere}", "lib"), mgmt=_mgmt("k", "lib", _EXC_GM))
    assert _edge(_gmods(tmp_path / "d", {"app/pom.xml": declared})["app"], "${nowhere}:lib") == [("g", "m", False)]


def test_managed_entries_in_a_profile_are_uncertain(tmp_path):
    prof = ("<profiles><profile><dependencyManagement><dependencies>" + _mgmt("k", "lib", _EXC_GM)
            + "</dependencies></dependencyManagement></profile></profiles>")
    pom = _mpom2("app", deps=_mdep("k", "lib"), profiles=prof)
    assert _edge(_gmods(tmp_path, {"app/pom.xml": pom})["app"], "k:lib") == [("g", "m", False)]


def test_the_nearest_managed_entry_wins_along_the_parent_chain(tmp_path):
    top = ("<project><groupId>com.example</groupId><artifactId>top</artifactId><modules><module>app</module></modules>"
           "<dependencyManagement><dependencies>" + _mgmt("k", "lib", _mexc(("far", "away")))
           + "</dependencies></dependencyManagement></project>")
    mods = _gmods(tmp_path, {"pom.xml": top, "app/pom.xml": _mpom2("app", deps=_mdep("k", "lib"), parent=_TOP_PARENT,
                                                                    mgmt=_mgmt("k", "lib", _mexc(("near", "by"))))})
    assert _edge(mods["app"], "k:lib") == [("near", "by", True)]
    only_parent = _gmods(tmp_path / "p", {"pom.xml": top, "app/pom.xml": _mpom2("app", deps=_mdep("k", "lib"), parent=_TOP_PARENT)})
    assert _edge(only_parent["app"], "k:lib") == [("far", "away", True)]


def test_an_imported_bom_in_the_scan_applies_uncertainly_and_an_external_one_adds_nothing(tmp_path):
    bom_dep = _mdep("com.example", "bom", "<type>pom</type><scope>import</scope>")
    files = {"bom/pom.xml": _mpom2("bom", mgmt=_mgmt("k", "lib", _EXC_GM)),
             "app/pom.xml": _mpom2("app", deps=_mdep("k", "lib"), mgmt=bom_dep)}
    mods = _gmods(tmp_path / "in", files)
    assert _edge(mods["app"], "k:lib") == [("g", "m", False)]
    ext = _mdep("org.springframework.boot", "spring-boot-dependencies", "<type>pom</type><scope>import</scope>")
    out = _gmods(tmp_path / "ext", {"app/pom.xml": _mpom2("app", deps=_mdep("k", "lib"), mgmt=ext)})
    assert out["app"].edge_exclusions == {} and out["app"].global_exclusions == []
    assert not any("spring-boot-dependencies" in n for n in fresh_model(tmp_path / "ext").notes)


def _scoped(tmp_path, name, scope, deps=None, **kw):
    pom = _mpom2("app", deps=deps or _mdep("k", "lib"), mgmt=_mgmt("k", "lib", f"<scope>{scope}</scope>"), **kw)
    return _gmods(tmp_path / name, {"app/pom.xml": pom})["app"]


def test_a_managed_test_scope_drops_the_dependency_and_other_scopes_are_uncertain(tmp_path):
    m = _scoped(tmp_path, "t", "test")
    assert "lib" not in _arts(m.dependencies + m.uncertain_dependencies)
    for name, scope in (("prov", "provided"), ("sys", "system"), ("imp", "import"), ("ph", "${s}")):
        m = _scoped(tmp_path, name, scope)
        assert "lib" in _arts(m.uncertain_dependencies) and "lib" not in _arts(m.dependencies), scope
    assert "lib" in _arts(_scoped(tmp_path, "ok", "compile").dependencies)
    declared = _scoped(tmp_path, "decl", "test", deps=_mdep("k", "lib", "<scope>compile</scope>"))
    assert "lib" in _arts(declared.dependencies)       # the declared scope wins over the managed one


def test_a_managed_scope_from_a_profile_a_bom_or_a_partial_match_is_uncertain_not_dropped(tmp_path):
    prof = ("<profiles><profile><dependencyManagement><dependencies>" + _mgmt("k", "lib", "<scope>test</scope>")
            + "</dependencies></dependencyManagement></profile></profiles>")
    m = _gmods(tmp_path / "p", {"app/pom.xml": _mpom2("app", deps=_mdep("k", "lib"), profiles=prof)})["app"]
    assert "lib" in _arts(m.uncertain_dependencies) and "lib" not in _arts(m.dependencies)
    bom_dep = _mdep("com.example", "bom", "<type>pom</type><scope>import</scope>")
    b = _gmods(tmp_path / "b", {"bom/pom.xml": _mpom2("bom", mgmt=_mgmt("k", "lib", "<scope>test</scope>")),
                                "app/pom.xml": _mpom2("app", deps=_mdep("k", "lib"), mgmt=bom_dep)})["app"]
    assert "lib" in _arts(b.uncertain_dependencies) and "lib" not in _arts(b.dependencies)
    u = _gmods(tmp_path / "u", {"app/pom.xml": _mpom2("app", deps=_mdep("k", "lib"),
                                                        mgmt=_mgmt("${x}", "lib", "<scope>test</scope>"))})["app"]
    assert "lib" in _arts(u.uncertain_dependencies) and "lib" not in _arts(u.dependencies)


def test_managed_scope_follows_each_modules_own_parent_chain(tmp_path):
    files = {"pom.xml": ("<project><groupId>com.example</groupId><artifactId>top</artifactId>"
                         "<modules><module>a</module><module>b</module></modules>"
                         "<dependencies>" + _mdep("k", "lib") + "</dependencies></project>"),
             "a/pom.xml": _mpom2("a", parent=_TOP_PARENT, mgmt=_mgmt("k", "lib", "<scope>test</scope>")),
             "b/pom.xml": _mpom2("b", parent=_TOP_PARENT)}
    mods = _gmods(tmp_path, files)
    assert "lib" not in _arts(mods["a"].inherited_dependencies + mods["a"].uncertain_dependencies)
    assert "lib" in _arts(mods["b"].inherited_dependencies) and "lib" in _arts(mods[""].dependencies)


def test_optional_is_not_managed(tmp_path):
    pom = _mpom2("app", deps=_mdep("k", "lib"), mgmt=_mgmt("k", "lib", "<optional>true</optional>"))
    assert _gmods(tmp_path, {"app/pom.xml": pom})["app"].optional_dependencies == []


# -- I4: in-repo convention plugins ----------------------------------------------------------------------------------------------

_CONV_EXC = "configurations.all { exclude group: 'g', module: 'm' }\ndependencies { implementation 'g:conv-dep:1' }"
_CONV_KTS = 'configurations.all { exclude(group = "g", module = "m") }\ndependencies { implementation("g:conv-dep:1") }'


def _conv(tmp_path, app, scripts=None, name="build.gradle", extra=None, root=""):
    files = _gtree(app, name=name, root=root)
    files.update(scripts or {})
    files.update(extra or {})
    write_tree(tmp_path, files)
    model = fresh_model(tmp_path)
    return model, {m.dir: m for m in model.modules}


def _has_conv_facts(m):
    return [(e.group, e.artifact, e.certain) for e in m.global_exclusions] == [("g", "m", False)] \
        and "conv-dep" in _arts(m.uncertain_dependencies) and m.build_unreadable is None


@pytest.mark.parametrize("app,name", [
    ("plugins { id 'my-conv' }", "build.gradle"),
    ("plugins { id 'my-conv' version '1' }", "build.gradle"),
    ("plugins { id 'my-conv' apply true }", "build.gradle"),
    ("apply plugin: 'my-conv'", "build.gradle"),
    ("apply(plugin: 'my-conv')", "build.gradle"),
    ("apply { plugin 'my-conv' }", "build.gradle"),
    ("pluginManager.apply('my-conv')", "build.gradle"),
    ('plugins { id("my-conv") }', "build.gradle.kts"),
    ('plugins { `my-conv` }', "build.gradle.kts"),
    ('apply(plugin = "my-conv")', "build.gradle.kts"),
    ('plugins { id("my-conv") version "1" }', "build.gradle.kts"),
])
def test_a_groovy_precompiled_script_plugin_in_buildsrc_is_an_applied_script(tmp_path, app, name):
    model, mods = _conv(tmp_path, app, {"buildSrc/src/main/groovy/my-conv.gradle": _CONV_EXC}, name=name)
    assert _has_conv_facts(mods["app"]), (app, mods["app"].global_exclusions)
    assert "conv-dep" not in _arts(mods["app"].dependencies + mods["app"].inherited_dependencies)


@pytest.mark.parametrize("app,name", [("plugins { id 'my-conv' }", "build.gradle"), ('plugins { id("my-conv") }', "build.gradle.kts"),
                                     ('plugins { `my-conv` }', "build.gradle.kts")])
def test_a_kotlin_precompiled_script_plugin_is_an_applied_script(tmp_path, app, name):
    model, mods = _conv(tmp_path, app, {"buildSrc/src/main/kotlin/my-conv.gradle.kts": _CONV_KTS}, name=name)
    assert _has_conv_facts(mods["app"])


def test_the_package_is_part_of_the_plugin_id(tmp_path):
    scripts = {"buildSrc/src/main/groovy/pk/my-conv.gradle": "package com.example\n" + _CONV_EXC}
    _, mods = _conv(tmp_path / "hit", "plugins { id 'com.example.my-conv' }", scripts)
    assert _has_conv_facts(mods["app"])
    _, near = _conv(tmp_path / "miss", "plugins { id 'my-conv' }", scripts)
    assert near["app"].global_exclusions == [] and near["app"].build_unreadable is None
    _, kt = _conv(tmp_path / "kt", 'plugins { `com.example.my-conv` }',
                  {"buildSrc/src/main/kotlin/my-conv.gradle.kts": "package com.example\n" + _CONV_KTS}, name="build.gradle.kts")
    assert _has_conv_facts(kt["app"])


def test_a_convention_plugin_applied_from_another_convention_plugin(tmp_path):
    scripts = {"buildSrc/src/main/groovy/outer.gradle": "plugins { id 'my-conv' }",
               "buildSrc/src/main/groovy/my-conv.gradle": _CONV_EXC}
    _, mods = _conv(tmp_path, "plugins { id 'outer' }", scripts)
    assert _has_conv_facts(mods["app"])
    cyc = {"buildSrc/src/main/groovy/a.gradle": "plugins { id 'b' }", "buildSrc/src/main/groovy/b.gradle": "plugins { id 'a' }\n" + _CONV_EXC}
    _, mods = _conv(tmp_path / "cycle", "plugins { id 'a' }", cyc)
    assert mods["app"].global_exclusions


def test_a_convention_plugin_of_an_included_build(tmp_path):
    files = {"settings.gradle": "include 'app', 'lib'\nincludeBuild('build-logic')", "build-logic/settings.gradle": "",
             "build-logic/src/main/kotlin/my-conv.gradle.kts": _CONV_KTS}
    _, mods = _conv(tmp_path, "plugins { id 'my-conv' }", extra=files)
    assert _has_conv_facts(mods["app"])
    pm = {"settings.gradle": "pluginManagement { includeBuild('build-logic') }\ninclude 'app', 'lib'",
          "build-logic/src/main/groovy/my-conv.gradle": _CONV_EXC}
    _, mods = _conv(tmp_path / "pm", "plugins { id 'my-conv' }", extra=pm)
    assert _has_conv_facts(mods["app"])


def test_a_plugin_script_outside_a_buildsrc_or_included_source_root_is_not_a_plugin(tmp_path):
    scripts = {"other/src/main/groovy/my-conv.gradle": _CONV_EXC, "buildSrc/src/test/groovy/my-conv.gradle": _CONV_EXC,
               "buildSrc/my-conv.gradle": _CONV_EXC, "buildSrc/src/main/resources/my-conv.gradle": _CONV_EXC}
    _, mods = _conv(tmp_path, "plugins { id 'my-conv' }", scripts)
    assert mods["app"].global_exclusions == [] and mods["app"].build_unreadable is None


@pytest.mark.parametrize("app,name", [
    ("plugins { id 'my-conv' apply false }", "build.gradle"),
    ('plugins { id("my-conv") apply false }', "build.gradle.kts"),
    ('plugins { id("my-conv") version "1" apply false }', "build.gradle.kts"),
    ("// plugins { id 'my-conv' }", "build.gradle"),
    ("def s = \"plugins { id 'my-conv' }\"", "build.gradle"),
    ("plugins { id 'my-conv-other' }", "build.gradle"),
])
def test_near_misses_do_not_apply_the_plugin(tmp_path, app, name):
    _, mods = _conv(tmp_path, app, {"buildSrc/src/main/groovy/my-conv.gradle": _CONV_EXC}, name=name)
    assert mods["app"].global_exclusions == [] and "conv-dep" not in _arts(mods["app"].uncertain_dependencies)


def test_a_convention_plugin_applied_in_subprojects_reaches_the_modules_below(tmp_path):
    _, mods = _conv(tmp_path, "", {"buildSrc/src/main/groovy/my-conv.gradle": _CONV_EXC},
                    root="subprojects { apply plugin: 'my-conv' }")
    assert _has_conv_facts(mods["app"]) and mods[""].global_exclusions == []


def test_buildsrc_dependencies_never_reach_the_app(tmp_path):
    files = {"buildSrc/build.gradle": f"dependencies {{ implementation '{_SEC}' }}"}
    _, mods = _conv(tmp_path, "plugins { id 'my-conv' }", {"buildSrc/src/main/groovy/my-conv.gradle": _CONV_EXC}, extra=files)
    assert _ART in _arts(mods["buildSrc"].dependencies)
    assert _ART not in _arts(mods["app"].dependencies + mods["app"].uncertain_dependencies + mods["app"].inherited_dependencies)


@pytest.mark.parametrize("scripts,app", [
    ({"buildSrc/build.gradle": "gradlePlugin { plugins { x { id = 'my.bin'\n implementationClass = 'p.X' } } }"},
     "plugins { id 'my.bin' }"),
    ({"buildSrc/build.gradle.kts": 'gradlePlugin { plugins { register("x") { id = "my.bin"\n implementationClass = "p.X" } } }'},
     "apply plugin: 'my.bin'"),
    ({"buildSrc/src/main/resources/META-INF/gradle-plugins/my.bin.properties": "implementation-class=p.X"},
     "plugins { id 'my.bin' }"),
    ({"buildSrc/src/main/java/p/MyPlugin.java": "package p; public class MyPlugin {}"}, "apply plugin: MyPlugin"),
    ({"buildSrc/src/main/groovy/p/MyPlugin.groovy": "package p\nclass MyPlugin {}"}, "apply plugin: p.MyPlugin"),
    ({"buildSrc/src/main/kotlin/p/MyPlugin.kt": "package p\nclass MyPlugin"}, "apply<MyPlugin>()"),
    ({"build-logic/build.gradle": "gradlePlugin { plugins { x { id = 'my.bin' } } }", "build-logic/settings.gradle": "",
      "settings.gradle": "include 'app', 'lib'\nincludeBuild('build-logic')"}, "plugins { id 'my.bin' }"),
])
def test_an_in_repo_binary_plugin_makes_the_applying_module_unreadable_with_a_note(tmp_path, scripts, app):
    extra = {k: v for k, v in scripts.items() if k == "settings.gradle"}
    model, mods = _conv(tmp_path, app, {k: v for k, v in scripts.items() if k != "settings.gradle"}, extra=extra)
    assert mods["app"].build_unreadable and "plugin" in mods["app"].build_unreadable
    assert any("plugin" in n and "app/build.gradle" in n for n in model.notes)
    assert mods["lib"].build_unreadable is None


def test_binary_plugin_near_misses(tmp_path):
    scripts = {"buildSrc/build.gradle": "gradlePlugin { plugins { x { id = 'my.bin' } } }"}
    for k, app in enumerate(["plugins { id 'my.bin' apply false }", "plugins { id 'other.bin' }", "apply plugin: 'java'"]):
        _, mods = _conv(tmp_path / str(k), app, scripts)
        assert mods["app"].build_unreadable is None, app


def test_version_catalog_plugin_aliases(tmp_path):
    toml = ('[plugins]\nconv = { id = "my-conv", version = "1" }\nspring-boot = { id = "org.springframework.boot", version = "3" }\n'
            'short = "other.id:1.0"\n')
    scripts = {"buildSrc/src/main/groovy/my-conv.gradle": _CONV_EXC, "gradle/libs.versions.toml": toml}
    _, mods = _conv(tmp_path / "ok", "plugins { alias(libs.plugins.conv) }", scripts)
    assert _has_conv_facts(mods["app"])
    _, ext = _conv(tmp_path / "ext", "plugins { alias(libs.plugins.spring.boot) }", scripts)
    assert ext["app"].build_unreadable is None and ext["app"].global_exclusions == []
    _, missing = _conv(tmp_path / "miss", "plugins { alias(libs.plugins.nope) }", scripts)
    assert missing["app"].build_unreadable and "libs.plugins.nope" in missing["app"].build_unreadable
    _, kt = _conv(tmp_path / "kt", "plugins { alias(libs.plugins.conv) }", scripts, name="build.gradle.kts")
    assert _has_conv_facts(kt["app"])
    _, off = _conv(tmp_path / "off", "plugins { alias(libs.plugins.nope) apply false }", scripts)
    assert off["app"].build_unreadable is None


def test_an_unresolved_alias_without_any_convention_plugin_is_just_an_external_plugin(tmp_path):
    _, mods = _conv(tmp_path, "plugins { alias(libs.plugins.nope) }", {"gradle/libs.versions.toml": "[plugins]\n"})
    assert mods["app"].build_unreadable is None
    _, none = _conv(tmp_path / "n", "plugins { id 'com.external.plugin' }")
    assert none["app"].build_unreadable is None and none["app"].global_exclusions == []


# == Task 1b fix round 2 ============================================================================================================

def _gx(m):
    return [(e.group, e.artifact, e.certain) for e in m.global_exclusions]


# -- 1: single-string excludes -----------------------------------------------------------------------------------------------------

_DM_FORMS = {
    "dependency": ("dependencyManagement { dependencies { dependency('x:y:1') { exclude 'g:a' } } }", "build.gradle",
                   {"x:y": [("g", "a", False)]}),
    "kotlin-dependency": ('dependencyManagement { dependencies { dependency("x:y:1") { exclude("g:a") } } }', "build.gradle.kts",
                          {"x:y": [("g", "a", False)]}),
    "dependencySet": ("dependencyManagement { dependencies { dependencySet(group: 'x', version: '1') { entry('y') { exclude 'g:a' } } } }",
                      "build.gradle", {"x:y": [("g", "a", False)]}),
    "kotlin-dependencySet": ('dependencyManagement { dependencies { dependencySet("x:1") { entry("y") { exclude("g:a") } } } }',
                             "build.gradle.kts", {"x:y": [("g", "a", False)]}),
    "unreadable-set": ("dependencyManagement { dependencies { dependencySet(group: grp, version: '1') { entry('y') { exclude 'g:a' } } } }",
                       "build.gradle", {}),
    "unreadable-entry": ("dependencyManagement { dependencies { dependencySet(group: 'x', version: '1') { entry(name) { exclude 'g:a' } } } }",
                         "build.gradle", {}),
}


@pytest.mark.parametrize("name", sorted(_DM_FORMS))
def test_single_string_excludes_of_the_dependency_management_plugin(tmp_path, name):
    build, fname, edge = _DM_FORMS[name]
    app = _edge_of(tmp_path, build, fname)
    assert {k: [(e.group, e.artifact, e.certain) for e in v] for k, v in app.edge_exclusions.items() if k in ("x:y",)} == edge
    assert ("g", "a", False) in _gx(app)


@pytest.mark.parametrize("text,expected", [("exclude 'g:a'", ("g", "a")), ("exclude('g:a')", ("g", "a")),
                                           ("exclude '*:a'", (None, "a")), ("exclude 'g:*'", ("g", None)),
                                           ("exclude 'g:'", ("g", None)), (" exclude ':a'", (None, "a"))])
def test_a_single_string_exclude_is_split_into_group_and_artifact(tmp_path, text, expected):
    app = _edge_of(tmp_path, "dependencies { implementation('k:art:1') { %s } }" % text)
    assert app.edge_exclusions == {"k:art": [_x(expected[0], expected[1])]}
    kts = _edge_of(tmp_path / "k", 'dependencies { implementation("k:art:1") { %s } }' % text.replace("'", '"'), "build.gradle.kts")
    assert kts.edge_exclusions == {"k:art": [_x(expected[0], expected[1])]}


def test_a_single_string_that_is_a_file_filter_stays_one(tmp_path):
    assert _edge_of(tmp_path, "jar { exclude 'g:a' }").global_exclusions == []


# -- 2/3/4: Maven management reaches transitive dependencies ------------------------------------------------------------------------

def _gm(m):
    return sorted((e.group or "", e.artifact or "", e.certain) for e in m.global_exclusions)


def test_a_managed_scope_that_is_not_compile_or_runtime_is_a_global_exclusion(tmp_path):
    for k, scope in enumerate(["provided", "system", "test", "import-ish", "${s}"]):
        mg = _mgmt("g", "x", f"<scope>{scope}</scope>")
        m = _gmods(tmp_path / str(k), {"app/pom.xml": _mpom2("app", mgmt=mg)})["app"]
        assert ("g", "x", False) in _gm(m), scope
    for k, scope in enumerate(["compile", "runtime", ""]):
        mg = _mgmt("g", "x", f"<scope>{scope}</scope>" if scope else "")
        assert _gmods(tmp_path / f"ok{k}", {"app/pom.xml": _mpom2("app", mgmt=mg)})["app"].global_exclusions == []


def test_every_managed_exclusion_is_a_global_exclusion_of_the_module(tmp_path):
    pom = _mpom2("app", mgmt=_mgmt("k", "lib", _mexc(("g", "m"), ("h", "n"))))
    m = _gmods(tmp_path, {"app/pom.xml": pom})["app"]
    assert _gm(m) == [("g", "m", False), ("h", "n", False)]
    parent = _gmods(tmp_path / "p", {
        "pom.xml": ("<project><groupId>com.example</groupId><artifactId>top</artifactId><modules><module>app</module></modules>"
                    "<dependencyManagement><dependencies>" + _mgmt("k", "lib", _mexc(("g", "m"))) + "</dependencies></dependencyManagement></project>"),
        "app/pom.xml": _mpom2("app", parent=_TOP_PARENT)})
    assert ("g", "m", False) in _gm(parent["app"])
    prof = ("<profiles><profile><dependencyManagement><dependencies>" + _mgmt("k", "lib", _mexc(("g", "m")))
            + "</dependencies></dependencyManagement></profile></profiles>")
    assert _gm(_gmods(tmp_path / "pr", {"app/pom.xml": _mpom2("app", profiles=prof)})["app"]) == [("g", "m", False)]


def test_unresolved_management_placeholders_count_as_any_with_one_wildcard_per_pom(tmp_path):
    mg = (_mgmt("${a}", "x", "<scope>provided</scope>") + _mgmt("${b}", "${c}", "<scope>provided</scope>")
          + _mgmt("${d}", "${e}", "<scope>test</scope>"))
    m = _gmods(tmp_path, {"app/pom.xml": _mpom2("app", mgmt=mg)})["app"]
    assert _gm(m) == [("", "", False), ("", "x", False)]    # entries merge only when they share a known part


def test_external_boms_add_nothing_to_the_global_exclusions(tmp_path):
    ext = _mdep("org.springframework.boot", "spring-boot-dependencies", "<type>pom</type><scope>import</scope>")
    m = _gmods(tmp_path, {"app/pom.xml": _mpom2("app", deps=_mdep("k", "lib"), mgmt=ext)})["app"]
    assert m.global_exclusions == []


def test_a_profile_entry_that_differs_from_the_base_entry_makes_the_result_uncertain(tmp_path):
    prof = ("<profiles><profile><dependencyManagement><dependencies>" + _mgmt("k", "lib", "<scope>test</scope>")
            + "</dependencies></dependencyManagement></profile></profiles>")
    m = _gmods(tmp_path / "scope", {"app/pom.xml": _mpom2("app", deps=_mdep("k", "lib"), mgmt=_mgmt("k", "lib"), profiles=prof)})["app"]
    assert "lib" in _arts(m.uncertain_dependencies) and "lib" not in _arts(m.dependencies)
    prof_x = ("<profiles><profile><dependencyManagement><dependencies>" + _mgmt("k", "lib", _mexc(("g", "m")))
              + "</dependencies></dependencyManagement></profile></profiles>")
    x = _gmods(tmp_path / "excl", {"app/pom.xml": _mpom2("app", deps=_mdep("k", "lib"), mgmt=_mgmt("k", "lib"), profiles=prof_x)})["app"]
    assert _edge(x, "k:lib") == [("g", "m", False)]
    base_test = _gmods(tmp_path / "base", {"app/pom.xml": _mpom2("app", deps=_mdep("k", "lib"),
                                                                 mgmt=_mgmt("k", "lib", "<scope>test</scope>"), profiles=prof.replace("test", "compile"))})["app"]
    assert "lib" in _arts(base_test.uncertain_dependencies) and "lib" not in _arts(base_test.dependencies)
    same = ("<profiles><profile><dependencyManagement><dependencies>" + _mgmt("k", "lib", "<scope>test</scope>")
            + "</dependencies></dependencyManagement></profile></profiles>")
    dropped = _gmods(tmp_path / "same", {"app/pom.xml": _mpom2("app", deps=_mdep("k", "lib"),
                                                               mgmt=_mgmt("k", "lib", "<scope>test</scope>"), profiles=same)})["app"]
    assert "lib" not in _arts(dropped.dependencies + dropped.uncertain_dependencies)


def test_boms_imported_by_a_bom_are_followed_and_a_cycle_ends(tmp_path):
    imp = lambda a: _mdep("com.example", a, "<type>pom</type><scope>import</scope>")
    files = {"bomb/pom.xml": _mpom2("bomb", mgmt=_mgmt("k", "lib", _EXC_GM) + imp("boma")),
             "boma/pom.xml": _mpom2("boma", mgmt=imp("bomb")),
             "app/pom.xml": _mpom2("app", deps=_mdep("k", "lib"), mgmt=imp("boma"))}
    m = _gmods(tmp_path, files)["app"]
    assert _edge(m, "k:lib") == [("g", "m", False)]


def test_two_poms_with_the_same_coordinates_are_both_used_uncertainly(tmp_path):
    imp = _mdep("com.example", "bom", "<type>pom</type><scope>import</scope>")
    files = {"one/pom.xml": _mpom2("bom", mgmt=_mgmt("k", "lib", _mexc(("g", "m")))),
             "two/pom.xml": _mpom2("bom", mgmt=_mgmt("k", "lib", _mexc(("h", "n")))),
             "app/pom.xml": _mpom2("app", deps=_mdep("k", "lib"), mgmt=imp)}
    m = _gmods(tmp_path, files)["app"]
    assert _edge(m, "k:lib") == [("g", "m", False), ("h", "n", False)]


# -- 5/6/10: convention plugin edge cases -------------------------------------------------------------------------------------------

_SOME_CONV = {"buildSrc/src/main/groovy/conv.gradle": "dependencies { }"}


def test_apply_plugin_with_a_variable_is_unreadable_when_the_repo_has_convention_plugins(tmp_path):
    model, mods = _conv(tmp_path / "v", "apply plugin: someVariable", _SOME_CONV)
    assert mods["app"].build_unreadable and "someVariable" in mods["app"].build_unreadable
    _, kt = _conv(tmp_path / "kt", "apply(plugin = pluginClass)", _SOME_CONV, name="build.gradle.kts")
    assert kt["app"].build_unreadable
    for k, b in enumerate(["apply plugin: JavaPlugin", "apply plugin: WarPlugin", "apply plugin: 'java'", "apply<JavaPlugin>()"]):
        _, ok = _conv(tmp_path / f"ok{k}", b, _SOME_CONV)
        assert ok["app"].build_unreadable is None, b
    _, bare = _conv(tmp_path / "none", "apply plugin: someVariable")
    assert bare["app"].build_unreadable is None


@pytest.mark.parametrize("gp,name", [
    ("gradlePlugin { plugins { x { id 'my.bin' } } }", "build.gradle"),
    ('gradlePlugin { plugins { x { id "my.bin" } } }', "build.gradle"),
    ('gradlePlugin { plugins { create("x") { id = "my.bin" } } }', "build.gradle.kts"),
    ('gradlePlugin { plugins { register("x") { id = "my.bin" } } }', "build.gradle.kts"),
    ("gradlePlugin { plugins { create('x') { id 'my.bin' } } }", "build.gradle"),
    ("gradlePlugin { plugins { register('x') { id 'my.bin' } } }", "build.gradle"),
])
def test_binary_plugin_ids_in_every_gradle_plugin_form(tmp_path, gp, name):
    model, mods = _conv(tmp_path, "plugins { id 'my.bin' }", {f"buildSrc/{name}": gp})
    assert mods["app"].build_unreadable and "my.bin" in mods["app"].build_unreadable


def test_a_plugin_block_of_the_buildsrc_build_is_not_a_binary_plugin(tmp_path):
    _, mods = _conv(tmp_path, "plugins { id 'java' }", {"buildSrc/build.gradle": "plugins { id 'java' }\ngradlePlugin { plugins { x { id 'my.bin' } } }"})
    assert mods["app"].build_unreadable is None


def test_a_non_literal_plugin_id_makes_every_unknown_applied_plugin_binary(tmp_path):
    scripts = {"buildSrc/build.gradle": "gradlePlugin { plugins { x { id = pluginId } } }",
               "buildSrc/src/main/groovy/conv.gradle": ""}
    _, mods = _conv(tmp_path / "ext", "plugins { id 'com.external.thing' }", scripts)
    assert mods["app"].build_unreadable
    for k, ok in enumerate(["plugins { id 'java' }", "plugins { id 'org.gradle.war' }", "plugins { id 'conv' }", "apply plugin: 'application'"]):
        _, m = _conv(tmp_path / f"ok{k}", ok, scripts)
        assert m["app"].build_unreadable is None, ok
    _, plain = _conv(tmp_path / "plain", "plugins { id 'com.external.thing' }", {"buildSrc/build.gradle": "gradlePlugin { plugins { x { id = 'lit' } } }"})
    assert plain["app"].build_unreadable is None


def test_the_script_read_cap_makes_unread_convention_plugins_unreadable(tmp_path, monkeypatch):
    from checks.javaengine import project
    monkeypatch.setattr(project, "_MAX_SCRIPT_READS", 2)
    scripts = {f"buildSrc/src/main/groovy/c{k}.gradle": "dependencies { }" for k in range(4)}
    model, mods = _conv(tmp_path, "plugins { id 'c3' }", scripts)
    assert mods["app"].build_unreadable and "c3" in mods["app"].build_unreadable
    assert any("convention" in n and "limit" in n for n in model.notes)
    _, read = _conv(tmp_path / "read", "plugins { id 'c0' }", scripts)
    assert read["app"].build_unreadable is None
    monkeypatch.setattr(project, "_MAX_SCRIPT_READS", 500)
    _, all_read = _conv(tmp_path / "all", "plugins { id 'c3' }", scripts)
    assert all_read["app"].build_unreadable is None


# -- 7/9: file filters ----------------------------------------------------------------------------------------------------------------

def test_a_declared_variable_named_like_a_file_spec_is_not_a_file_filter(tmp_path):
    kts = _edge_of(tmp_path / "k", 'val test = configurations.runtimeClasspath\ntest.exclude("g", "m")', "build.gradle.kts")
    assert _gx(kts) == [("g", "m", False)]
    groovy = _edge_of(tmp_path / "g", "def jar = configurations.runtimeClasspath\njar.exclude group: 'g', module: 'm'")
    assert _gx(groovy) == [("g", "m", False)]
    typed = _edge_of(tmp_path / "t", "Configuration copy = configurations.runtimeClasspath\ncopy.exclude 'g:m'")
    assert _gx(typed) and all(not c for _, _, c in _gx(typed))
    declared = _edge_of(tmp_path / "d", "def jar = foo\njar.exclude 'a.txt'")
    assert declared.global_exclusions


@pytest.mark.parametrize("build", [
    "jar.exclude 'a.txt'", "tasks.jar.exclude('a.txt')", "sourceSets.main.java.exclude '**/x/**'", "project.tasks.test.exclude 'x'",
    "tasks.named('jar') { exclude 'x' }", "bootJar.exclude('x')",
])
def test_the_projects_own_task_and_source_set_prefixes_are_file_filters(tmp_path, build):
    assert _edge_of(tmp_path, build).global_exclusions == [], build


def test_an_unknown_bare_prefix_is_not_a_file_filter(tmp_path):
    assert _edge_of(tmp_path, "foo.exclude 'a.txt'").global_exclusions


@pytest.mark.parametrize("build", [
    "bootJar { exclude 'BOOT-INF/lib/spring-security-core.jar' }",
    "bootWar { exclude '**/lib/*security*.jar' }",
    "war { exclude 'WEB-INF/lib/spring-security-web.jar' }",
    "shadowJar { exclude 'org/springframework/security/**' }",
    "jar { from(zipTree(x))\n exclude 'lib/spring-security-core.jar' }",
    "bootJar { exclude { it.name.contains('security') } }",
    "bootJar { exclude(patterns)\n // lib }",
    "jar { archiveFileName = 'app.jar'\n from(configurations.runtimeClasspath)\n exclude(patterns) }",
    "tasks.named('bootJar') { exclude { f -> f.path.startsWith('BOOT-INF/lib') } }",
])
def test_a_file_filter_that_removes_the_security_jar_from_the_packaged_app_is_recorded(tmp_path, build):
    assert _gx(_edge_of(tmp_path, build)) == [(None, None, False)], build


@pytest.mark.parametrize("build", [
    "bootJar { exclude 'BOOT-INF/lib/dev-tools.jar' }",
    "bootJar { exclude 'security.properties' }",
    "test { exclude '**/lib/security/**' }",
    "processResources { exclude 'lib/security.jar' }",
    "bootJar { exclude { it.name == 'x' } }",
    "bootJar { exclude '*.tmp' }",
    "jar { exclude 'application-local.yml' }",
])
def test_ordinary_file_filters_stay_empty(tmp_path, build):
    assert _edge_of(tmp_path, build).global_exclusions == [], build


# -- 8: module and component rules ---------------------------------------------------------------------------------------------------

def test_dotted_modules_replacement_is_recorded_like_the_block_form(tmp_path):
    app = _edge_of(tmp_path, "dependencies.modules { module('g:a') { replacedBy('x:y') } }")
    assert _gx(app) == [("g", "a", False)]
    k = _edge_of(tmp_path / "k", 'dependencies { modules { module("g:a") { replacedBy("x:y") } } }', "build.gradle.kts")
    assert _gx(k) == [("g", "a", False)]


@pytest.mark.parametrize("build", [
    "dependencies { components { withModule('g:a') { withDependencies { removeAll { it.name == 'x' } } } } }",
    "dependencies { components { all { withDependencies { clear() } } } }",
    "dependencies { components { withModule('g:a') { withDependencies { removeIf { true } } } } }",
    "dependencies { foo { withDependencies { clear() } } }",
    "dependencies { foo { withDependencies(action) } }",
])
def test_component_rules_that_can_remove_dependencies_are_recorded(tmp_path, build):
    assert _gx(_edge_of(tmp_path, build)) == [(None, None, False)], build


@pytest.mark.parametrize("build", [
    "dependencies { components { withModule('g:a') { withDependencies { add('x:y') } } } }",
    "dependencies { components { withModule('g:a') { allVariants { } } } }",
    "dependencies { components { all { belongsTo('x') } } }",
])
def test_other_component_rules_add_nothing(tmp_path, build):
    assert _edge_of(tmp_path, build).global_exclusions == [], build


# == Task 1b fix round 3 ============================================================================================================

# -- 6: in-repo plugin ids read from tokens ---------------------------------------------------------------------------------------

@pytest.mark.parametrize("gp,name", [
    ('gradlePlugin { plugins { x { id = "${pkg}.bin" } } }', "build.gradle"),
    ('gradlePlugin { plugins { x { id = "com.acme." + name } } }', "build.gradle"),
    ('gradlePlugin { plugins { create("x") { id = "com.acme." + n } } }', "build.gradle.kts"),
    ('gradlePlugin { plugins { register("x") { id.set(name) } } }', "build.gradle.kts"),
    ('gradlePlugin { plugins { create("x") { id("com.acme." + n) } } }', "build.gradle.kts"),
    ('gradlePlugin { plugins { x { id "$p.bin" } } }', "build.gradle"),
    ('gradlePlugin { plugins { x { id = pluginId } } }', "build.gradle"),
    ('gradlePlugin { plugins { x { id = \'a\' + "b" } } }', "build.gradle"),
])
def test_an_interpolated_or_concatenated_plugin_id_is_not_a_literal(tmp_path, gp, name):
    scripts = {f"buildSrc/{name}": gp, "buildSrc/src/main/groovy/conv.gradle": ""}
    _, mods = _conv(tmp_path, "plugins { id 'com.acme.bin' }", scripts)
    assert mods["app"].build_unreadable, gp


@pytest.mark.parametrize("gp,name", [
    ('gradlePlugin { plugins { x { id = "com.acme.bin" } } }', "build.gradle"),
    ("gradlePlugin { plugins { x { id 'com.acme.bin' } } }", "build.gradle"),
    ('gradlePlugin { plugins { x { id "com.acme.bin" } } }', "build.gradle"),
    ('gradlePlugin { plugins { create("x") { id("com.acme.bin") } } }', "build.gradle.kts"),
    ('gradlePlugin { plugins { register("x") { id.set("com.acme.bin") } } }', "build.gradle.kts"),
])
def test_literal_plugin_ids_in_every_form_are_not_wild(tmp_path, gp, name):
    scripts = {f"buildSrc/{name}": gp}
    _, mods = _conv(tmp_path / "ext", "plugins { id 'com.external.thing' }", scripts)
    assert mods["app"].build_unreadable is None, gp
    _, own = _conv(tmp_path / "own", "plugins { id 'com.acme.bin' }", scripts)
    assert own["app"].build_unreadable and "com.acme.bin" in own["app"].build_unreadable


_WILD = {"buildSrc/build.gradle": "gradlePlugin { plugins { x { id = \"${pkg}.bin\" } } }", "buildSrc/src/main/groovy/conv.gradle": ""}


@pytest.mark.parametrize("pid", ["org.springframework.boot", "io.spring.dependency-management", "org.jetbrains.kotlin.jvm",
                                 "com.github.johnrengelman.shadow", "com.gradleup.shadow", "com.diffplug.spotless", "io.freefair.lombok",
                                 "org.graalvm.buildtools.native", "com.google.protobuf", "io.quarkus", "org.sonarqube",
                                 "org.owasp.dependencycheck", "java", "org.gradle.war"])
def test_published_and_core_plugins_are_not_flagged_by_a_wild_id(tmp_path, pid):
    _, mods = _conv(tmp_path, "plugins { id '%s' }" % pid, _WILD)
    assert mods["app"].build_unreadable is None, pid


def test_an_unknown_plugin_is_flagged_by_a_wild_id_and_a_literal_in_repo_id_beats_the_table(tmp_path):
    _, mods = _conv(tmp_path / "u", "plugins { id 'com.acme.unknown' }", _WILD)
    assert mods["app"].build_unreadable
    own = dict(_WILD, **{"buildSrc/build.gradle": "gradlePlugin { plugins { x { id = 'org.springframework.boot.custom' } y { id = pid } } }"})
    _, mods = _conv(tmp_path / "t", "plugins { id 'org.springframework.boot.custom' }", own)
    assert mods["app"].build_unreadable


def test_a_wild_id_only_affects_the_builds_that_can_use_that_plugin_build(tmp_path):
    files = {"settings.gradle": "include 'app'", "app/build.gradle": "plugins { id 'com.external.thing' }",
             "buildSrc/build.gradle": "gradlePlugin { plugins { x { id = name } } }", "buildSrc/src/main/groovy/c.gradle": "",
             "other/settings.gradle": "include 'svc'", "other/svc/build.gradle": "plugins { id 'com.external.thing' }"}
    write_tree(tmp_path / "bs", files)
    mods = _mods(tmp_path / "bs")
    assert mods["app"].build_unreadable and mods["other/svc"].build_unreadable is None
    inc = {"settings.gradle": "include 'app'\nincludeBuild('build-logic')", "app/build.gradle": "plugins { id 'com.external.thing' }",
           "build-logic/settings.gradle": "", "build-logic/build.gradle": "gradlePlugin { plugins { x { id = name } } }",
           "other/settings.gradle": "include 'svc'", "other/svc/build.gradle": "plugins { id 'com.external.thing' }"}
    write_tree(tmp_path / "inc", inc)
    mods = _mods(tmp_path / "inc")
    assert mods["app"].build_unreadable and mods["other/svc"].build_unreadable is None


# -- 7: declarations come from tokens ----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("build,name", [
    ('val test by configurations.creating\ntest.exclude("g:m")', "build.gradle.kts"),
    ('val test by configurations.creating\ntest.exclude("g", "m")', "build.gradle.kts"),
    ("def jar\njar.exclude 'g:m'", "build.gradle"),
    ("var jar: Configuration? = null\njar!!.exclude(\"g:m\")", "build.gradle.kts"),
    ("Configuration copy\ncopy.exclude 'g:m'", "build.gradle"),
    ('val (test, other) = pair\ntest.exclude("g:m")', "build.gradle.kts"),
    ("def (jar, war) = pair\njar.exclude 'g:m'", "build.gradle"),
    ("list.each { jar -> jar.exclude 'g:m' }", "build.gradle"),
    ('list.forEach { test -> test.exclude("g:m") }', "build.gradle.kts"),
    ("list.each { a, jar -> jar.exclude 'g:m' }", "build.gradle"),
    ("jar.exclude 'g:m'\ndef jar = foo", "build.gradle"),
    ("foo { def jar = x }\njar.exclude 'g:m'", "build.gradle"),
    ("def f(jar) { jar.exclude 'g:m' }", "build.gradle"),
])
def test_a_declared_name_is_never_a_file_spec(tmp_path, build, name):
    app = _edge_of(tmp_path, build, name)
    assert [(e.group, e.artifact, e.certain) for e in app.global_exclusions] == [("g", "m", False)], build


def test_an_undeclared_file_spec_name_is_still_a_file_filter(tmp_path):
    for k, b in enumerate(["jar.exclude 'a.txt'", "val other = 1\njar.exclude 'a.txt'", "tasks.jar.exclude('a.txt')"]):
        assert _edge_of(tmp_path / str(k), b).global_exclusions == [], b


# -- N1: plugin classes ------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("build,flag", [
    ("apply plugin: org.springframework.boot.gradle.plugin.SpringBootPlugin", False),
    ("apply plugin: SpringBootPlugin", False),
    ("apply<io.spring.gradle.dependencymanagement.DependencyManagementPlugin>()", False),
    ("apply plugin: JavaPlugin", False),
    ("apply plugin: someVariable", True),
    ("apply plugin: pluginClass.class", True),
    ("apply plugin: MyBinary", True),
    ("apply plugin: com.other.pkg.MyBinary", True),
    ("apply<com.other.pkg.MyBinary>()", True),
])
def test_only_in_repo_classes_and_variables_are_flagged(tmp_path, build, flag):
    scripts = {"buildSrc/src/main/groovy/conv.gradle": "", "buildSrc/src/main/java/p/MyBinary.java": "package p; public class MyBinary {}"}
    _, mods = _conv(tmp_path, build, scripts)
    assert bool(mods["app"].build_unreadable) is flag, build


# -- N2: withDependencies -----------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("build,flag", [
    ("dependencies { components { withModule('g:a') { withDependencies { removeAll { true } } } } }", True),
    ("dependencies { components { withModule('g:a') { withDependencies { retainAll { true } } } } }", True),
    ("dependencies { components { withModule('g:a') { withDependencies { remove(x) } } } }", True),
    ("dependencies { components { withModule('g:a') { withDependencies(action) } } }", True),
    ("dependencies { components { withModule('g:a') { withDependencies(this::strip) } } }", True),
    ("dependencies { components { withModule('g:a') { withDependencies({ it.clear() }) } } }", True),
    ("foo { withDependencies { clear() } }", True),
    ("foo { withDependencies(action) }", True),
    ("foo { withDependencies { add('x:y') } }", False),
    ("withDependencies { }", False),
    ("dependencies { components { withModule('g:a') { withDependencies { add('x:y') } } } }", False),
    ("dependencies { components { withModule('g:a') { withDependencies { } } } }", False),
])
def test_with_dependencies_records_only_removal_or_an_unreadable_body(tmp_path, build, flag):
    got = _gx(_edge_of(tmp_path, build))
    assert got == ([(None, None, False)] if flag else []), build


def test_with_dependencies_in_unbalanced_text_is_recorded(tmp_path):
    assert _gx(_edge_of(tmp_path, "foo { withDependencies { add('x:y') }")) == [(None, None, False)]


# -- N3: management wildcards -------------------------------------------------------------------------------------------------------

def test_at_most_one_wildcard_like_management_entry_per_pom(tmp_path):
    mg = (_mgmt("${a}", "x", "<scope>provided</scope>") + _mgmt("g", "${c}", "<scope>provided</scope>")
          + _mgmt("k", "lit", "<scope>provided</scope>") + _mgmt("k", "lit2", _mexc(("h", "n"))))
    m = _gmods(tmp_path, {"app/pom.xml": _mpom2("app", mgmt=mg)})["app"]
    assert _gm(m) == [("", "x", False), ("g", "", False), ("h", "n", False), ("k", "lit", False)]
    one = _gmods(tmp_path / "one", {"app/pom.xml": _mpom2("app", mgmt=_mgmt("${a}", "x", "<scope>provided</scope>"))})["app"]
    assert _gm(one) == [("", "x", False)]


# -- N4/N5: the exclude string is not a dependency ----------------------------------------------------------------------------------

@pytest.mark.parametrize("build", [
    "dependencyManagement { dependencies { dependencySet(group: 'x', version: '1') { entry('y') { exclude 'g:art' } } } }",
    "dependencyManagement { dependencies { dependency('x:y:1') { exclude 'g:art' } } }",
    "dependencies { components { withModule('x:y') { exclude 'g:art' } } }",
    "implementation 'k:l:1' { exclude 'g:art' }",
    "jar { exclude 'g:art' }",
    "foo { bar { exclude('g:art') } }",
    "bootJar { } foo { exclude 'g:art' }",
])
def test_the_exclude_string_is_never_a_dependency(tmp_path, build):
    from checks.javaengine import gradle
    scan = gradle.scan_build(build)
    assert not [c for c in scan.claims if c.kind == "dep" and c.dep[1] == "art"], build
    pos = build.index("g:art") - 1
    assert scan.ledger.get(pos, "").startswith("excluded:"), (build, scan.ledger)
    if "components" not in build:
        assert scan.ledger.get(pos) == "excluded:exclude statement", (build, scan.ledger)
    app = _edge_of(tmp_path, build)
    assert "art" not in _arts(app.uncertain_dependencies + app.dependencies), build


@pytest.mark.parametrize("build,name", [
    ("dependencyManagement { dependencies { dependencySet(group: 'x', version: '1') { entry 'y' { exclude 'g:a' } } } }", "build.gradle"),
    ("dependencyManagement { dependencies { dependencySet group: 'x', version: '1', { entry 'y', { exclude 'g:a' } } } }", "build.gradle"),
])
def test_an_entry_without_parentheses_gets_its_edge_exclusion(tmp_path, build, name):
    app = _edge_of(tmp_path, build, name)
    assert app.edge_exclusions.get("x:y") == [_x("g", "a", False)], app.edge_exclusions
    assert ("g", "a", False) in _gx(app)


# -- N6: whole words ----------------------------------------------------------------------------------------------------------------------

# round 4: no word decides any more; a non-literal argument of a packaging filter always adds the wildcard (except the one-literal closure)
@pytest.mark.parametrize("build,flag", [
    ("bootJar { exclude(patterns)\n // libs\n }", True),
    ("bootJar { exclude(patterns)\n // library\n }", True),
    ("bootJar { exclude(patterns)\n // lib\n }", True),
    ("bootJar { exclude(patterns)\n // LIB\n }", True),
    ("bootJar { exclude(patterns)\n // Security\n }", True),
    ("bootJar { exclude(patterns)\n // a.jar\n }", True),
    ("bootJar { exclude(patterns)\n // securityx\n }", True),
    ("bootJar { exclude { it.name == 'libs' } }", False),   # a one-literal closure that matches no path
])
def test_the_non_literal_filter_check_uses_whole_words_ignoring_case(tmp_path, build, flag):
    assert bool(_edge_of(tmp_path, build).global_exclusions) is flag, build


def test_mixed_positional_and_named_exclude_arguments_widen_to_any(tmp_path):
    app = _edge_of(tmp_path, "dependencies { implementation('k:art:1') { exclude 'g:a', name: 'b' } }")
    assert app.edge_exclusions == {"k:art": [_x(None, None, False)]}


# == Task 1b close-out ===================================================================================================================

# -- 1: identifier words in non-literal packaged-artifact filters --------------------------------------------------------------------

# round 4: the identifier words no longer decide; every non-literal argument of a packaging filter adds the wildcard
@pytest.mark.parametrize("build,flag", [
    ("bootJar { exclude(securityJar) }", True),
    ("bootJar { exclude(libsDir + '/x') }", True),
    ("bootJar { exclude(mySecurityJars) }", True),
    ("bootJar { exclude(security_jars) }", True),
    ("bootJar { exclude(lib2) }", True),
    ("bootJar { exclude(jar-list) }", True),
    ("bootJar { exclude(patterns)\n val securityJar = 1\n }", True),
    ("bootJar { exclude(patterns)\n val libsDir = 1\n }", True),
    ("bootJar { exclude(patterns)\n val libraryPath = 1\n }", True),
    ("bootJar { exclude(patterns)\n val jarvis = 1\n }", True),
    ("bootJar { exclude(patterns) }", True),
    ("bootJar { exclude(libs) }", True),
    ("bootJar { exclude(library) }", True),
])
def test_identifier_words_decide_the_non_literal_packaged_filter(tmp_path, build, flag):
    assert bool(_edge_of(tmp_path, build).global_exclusions) is flag, build


# -- 2: withDependencies bodies -------------------------------------------------------------------------------------------------------

# round 4: a body is harmless only when it fits the grammar; a trailing closure, println, logger, each and if are no longer harmless
@pytest.mark.parametrize("body,flag", [
    ("add('x:y')", False), ("add 'x:y'", False), ("addLater(p)", False), ("addAll(list)", False),
    ("add('x:y') { because 'r' }", True), ("add(project(':p'))", False), ("add(module('x:y'))", False),
    ("add('x:y') { version { strictly '1' } }", True), ("println 'x'", True), ("logger.lifecycle('x')", True),
    ("it.each { d -> add(d.name) }", True), ("if (it.size() > 1) add('x:y')", True),
    ("helper(it)", True), ("it -= x", True), ("dependencies.set(x)", True), ("x = 1", True), ("it.clear()", True),
    ("it.removeIf { true }", True), ("mystery()", True), ("it << x", True), ("add('x:y'); strip(it)", True),
])
def test_a_with_dependencies_body_adds_the_wildcard_unless_it_only_adds_or_inspects(tmp_path, body, flag):
    if flag is None:
        return                                  # (size() is a call we do not know: the parametrisation keeps the shape visible)
    app = _edge_of(tmp_path, "dependencies { components { withModule('g:a') { withDependencies { %s } } } }" % body)
    assert bool(app.global_exclusions) is flag, body
    outside = _edge_of(tmp_path / "o", "foo { withDependencies { %s } }" % body)
    assert bool(outside.global_exclusions) is flag, body


# -- 3: in-repo plugin ids ------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("gp", [
    'configure<GradlePluginDevelopmentExtension> { plugins { register("x") { id = "${p}.bin" } } }',
    'configure<org.gradle.plugin.devel.GradlePluginDevelopmentExtension> { plugins { register("x") { id = name } } }',
    'extensions.configure<GradlePluginDevelopmentExtension> { plugins { create("x") { id = n } } }',
    'extensions.configure("gradlePlugin") { plugins { create("x") { id = n } } }',
    'extensions.configure(GradlePluginDevelopmentExtension::class.java) { plugins { create("x") { id = n } } }',
    'the<GradlePluginDevelopmentExtension>().plugins.register("x") { id = n }',
    'configure<GradlePluginDevelopmentExtension> { plugins { register("x") { implementationClass = "p.X" } } }',
    'configure<GradlePluginDevelopmentExtension> { }',
    'gradlePlugin { plugins { register("x") { implementationClass = "p.X" } } }',
])
def test_other_spellings_of_the_gradle_plugin_block_are_read_and_an_unreadable_one_is_wild(tmp_path, gp):
    _, mods = _conv(tmp_path, "plugins { id 'com.external.thing' }", {"buildSrc/build.gradle.kts": gp, "buildSrc/src/main/groovy/c.gradle": ""})
    assert mods["app"].build_unreadable, gp


@pytest.mark.parametrize("gp", [
    'configure<GradlePluginDevelopmentExtension> { plugins { register("x") { id = "com.acme.bin" } } }',
    'extensions.configure<GradlePluginDevelopmentExtension> { plugins { create("x") { id = "com.acme.bin" } } }',
    'extensions.configure("gradlePlugin") { plugins { create("x") { id("com.acme.bin") } } }',
    'the<GradlePluginDevelopmentExtension>().plugins.register("x") { id = "com.acme.bin" }',
])
def test_literal_ids_in_the_other_spellings_are_binary_ids_not_wild(tmp_path, gp):
    scripts = {"buildSrc/build.gradle.kts": "import org.gradle.plugin.devel.GradlePluginDevelopmentExtension\n" + gp}
    _, ext = _conv(tmp_path / "e", "plugins { id 'com.external.thing' }", scripts)
    assert ext["app"].build_unreadable is None, gp
    _, own = _conv(tmp_path / "o", "plugins { id 'com.acme.bin' }", scripts)
    assert own["app"].build_unreadable and "com.acme.bin" in own["app"].build_unreadable


@pytest.mark.parametrize("pid", ["nebula.release", "org.springframework.boot.custom", "org.jetbrains.kotlin.android", "io.spring.other",
                                 "com.google.other", "com.diffplug.other", "org.owasp.other", "io.quarkus.extension"])
def test_only_exact_published_ids_are_hidden_from_a_wild_id(tmp_path, pid):
    _, mods = _conv(tmp_path, "plugins { id '%s' }" % pid, _WILD)
    assert mods["app"].build_unreadable, pid


@pytest.mark.parametrize("pid", ["org.springframework.boot", "org.springframework.boot.aot", "io.spring.dependency-management",
                                 "org.jetbrains.kotlin.jvm", "org.jetbrains.kotlin.plugin.spring", "org.jetbrains.kotlin.plugin.jpa",
                                 "org.jetbrains.kotlin.kapt", "com.google.devtools.ksp", "com.github.johnrengelman.shadow",
                                 "com.gradleup.shadow", "com.diffplug.spotless", "io.freefair.lombok", "org.graalvm.buildtools.native",
                                 "com.google.protobuf", "com.google.cloud.tools.jib", "io.quarkus", "org.sonarqube",
                                 "org.owasp.dependencycheck"])
def test_the_exact_published_ids_are_not_flagged(tmp_path, pid):
    _, mods = _conv(tmp_path, "plugins { id '%s' }" % pid, _WILD)
    assert mods["app"].build_unreadable is None, pid


@pytest.mark.parametrize("src,path", [
    ("package p; import org.gradle.api.*; public class X implements Plugin<Project> { public void apply(Project p) {} }", "p/X.java"),
    ("package p\nimport org.gradle.api.*\nclass X : Plugin<Project> { override fun apply(p: Project) {} }", "p/X.kt"),
    ("package p\nclass X implements org.gradle.api.Plugin<org.gradle.api.Project> { void apply(p) {} }", "p/X.groovy"),
])
def test_an_in_repo_plugin_class_without_a_readable_id_counts_as_a_non_literal_id(tmp_path, src, path):
    ext = "plugins { id 'com.external.thing' }"
    lang = path.rsplit(".", 1)[1]
    root = {"java": "java", "kt": "kotlin", "groovy": "groovy"}[lang]
    _, mods = _conv(tmp_path / "n", ext, {f"buildSrc/src/main/{root}/{path}": src})
    assert mods["app"].build_unreadable
    _, readable = _conv(tmp_path / "r", ext, {f"buildSrc/src/main/{root}/{path}": src,
                                              "buildSrc/build.gradle": "gradlePlugin { plugins { x { id = 'com.acme.bin' } } }"})
    assert readable["app"].build_unreadable is None
    _, props = _conv(tmp_path / "p", ext, {f"buildSrc/src/main/{root}/{path}": src,
                                           "buildSrc/src/main/resources/META-INF/gradle-plugins/com.acme.bin.properties": "implementation-class=p.X"})
    assert props["app"].build_unreadable is None
    _, plain = _conv(tmp_path / "c", ext, {f"buildSrc/src/main/{root}/{path}": src.replace("Plugin<", "Other<").replace("Plugin<", "Other<")})
    assert plain["app"].build_unreadable is None


# -- 4: `exclude 'g'` --------------------------------------------------------------------------------------------------------------------

def test_a_single_string_without_a_colon_is_a_wildcard_dependency_exclusion(tmp_path):
    app = _edge_of(tmp_path, "dependencies { implementation('k:art:1') { exclude 'g' } }")
    assert app.edge_exclusions == {"k:art": [_x(None, None, False)]}
    kts = _edge_of(tmp_path / "k", 'dependencies { implementation("k:art:1") { exclude("g") } }', "build.gradle.kts")
    assert kts.edge_exclusions == {"k:art": [_x(None, None, False)]}
    assert _edge_of(tmp_path / "f", "jar { exclude 'g' }").global_exclusions == []
    glob = _edge_of(tmp_path / "g", "configurations.all { exclude 'g' }")
    assert _gx(glob) == [(None, None, False)]


# -- 5: Maven wildcards ------------------------------------------------------------------------------------------------------------------

def test_unrelated_partial_management_entries_stay_separate(tmp_path):
    mg = (_mgmt("${a}", "x", "<scope>provided</scope>") + _mgmt("g", "${c}", "<scope>provided</scope>")
          + _mgmt("${a2}", "x", "<scope>test</scope>") + _mgmt("k", "lit", "<scope>provided</scope>"))
    m = _gmods(tmp_path, {"app/pom.xml": _mpom2("app", mgmt=mg)})["app"]
    assert _gm(m) == [("", "x", False), ("g", "", False), ("k", "lit", False)]
    both = (_mgmt("${a}", "${b}", "<scope>provided</scope>") + _mgmt("${c}", "${d}", "<scope>test</scope>"))
    assert _gm(_gmods(tmp_path / "b", {"app/pom.xml": _mpom2("app", mgmt=both)})["app"]) == [("", "", False)]


# -- 6: the build-15 shape -----------------------------------------------------------------------------------------------------------------

def test_an_unknown_id_is_unreadable_in_the_owning_build_and_fine_in_an_independent_one(tmp_path):
    files = {"settings.gradle": "include 'app'", "app/build.gradle": "plugins { id 'com.acme.thing' }",
             "buildSrc/build.gradle": "gradlePlugin { plugins { x { id = \"${pkg}.bin\" } } }", "buildSrc/src/main/groovy/c.gradle": "",
             "other/settings.gradle": "include 'svc'", "other/svc/build.gradle": "plugins { id 'com.acme.thing' }"}
    write_tree(tmp_path, files)
    mods = _mods(tmp_path)
    assert mods["app"].build_unreadable and mods["other/svc"].build_unreadable is None


def test_a_coordinate_string_among_other_exclude_arguments_widens_to_any(tmp_path):
    app = _edge_of(tmp_path, "dependencies { implementation('k:art:1') { exclude 'g:a', foo } }")
    assert app.edge_exclusions == {"k:art": [_x(None, None, False)]}


# == Task 1b fix round 4 =================================================================================================================

# -- A: withDependencies is harmless only when every statement fits a short grammar ------------------------------------------------------

def _wd(tmp_path, body, kotlin=False, outside=False):
    head = "foo { withDependencies { %s } }" if outside else "dependencies { components { withModule('g:a') { withDependencies { %s } } } }"
    name = "build.gradle.kts" if kotlin else "build.gradle"
    return bool(_edge_of(tmp_path, head % body, name).global_exclusions)


_WD_HARMLESS = [
    "", "add('x:y')", "add 'x:y'", "it.add('x:y')", "it.add 'x:y'", "this.add('x:y')", "dependencies.add('x:y')",
    "addLater(p)", "it.addLater(provider(x))", "addAll(list)", "it.addAll(['a:b', 'c:d'])",
    "add(project(':p'))", "add(module('x:y'))", "add(platform('x:y'))", "add(enforcedPlatform('x:y'))",
    "add(create('x:y'))", "add(of('x:y'))", "add(a.b.c)", "add(\"${a.b}:y\")", "add 'x:y', 'z:w'", "add 'x:y'; add 'a:b'",
    "add('x:y')\n add('a:b')", "deps -> deps.add('x:y')", "DependencySet deps -> deps.addAll(x)", "deps ->\n deps.add('x:y')",
    "add(group: 'x', name: 'y')", "add project(':p')", "add('x:y' + v)", "add(\n'x:y'\n)", "addAll([\n'a:b',\n'c:d'\n])",
]


@pytest.mark.parametrize("body", _WD_HARMLESS)
def test_a_with_dependencies_body_that_fits_the_grammar_adds_nothing(tmp_path, body):
    assert _wd(tmp_path, body) is False, body
    assert _wd(tmp_path / "o", body, outside=True) is False, body


@pytest.mark.parametrize("body", [
    "add('x:y', \"a\")", "it.add(\"x:y\")", "add(project(\":p\"))", "deps -> deps.add(\"x:y\")", "dependencies.addAll(xs)",
    "add(platform(\"x:y\"))", "add(module(\"x:y\"))", "it.addLater(provider(x))",
])
def test_kotlin_bodies_that_fit_the_grammar_add_nothing(tmp_path, body):
    assert _wd(tmp_path, body, kotlin=True) is False, body


@pytest.mark.parametrize("body", [
    "it.remove dep", "it.remove(dep)", "remove(dep)", "d.remove 'x:y'", "it.each { d -> d.remove 'x:y' }", "it.forEach(it::remove)",
    "log.removeAll { true }", "it.removeAll { true }", "it.clear()", "it.removeIf { true }", "it.retainAll { false }",
    "helper(it)", "it -= x", "it << x", "dependencies.set(x)", "x = 1", "set(x)", "mystery()", "add('x:y'); strip(it)",
    "println 'x'", "logger.lifecycle('x')", "if (it.size() > 1) add('x:y')", "it.each { d -> add(d.name) }",
    "add('x:y') { because 'r' }", "add('x:y') { version { strictly '1' } }", "add(it::foo)", "add(x = 1)", "add(a += 1)",
    "add(foo())", "add(it.names())", "add(project(':p').remove())", "add(x) add(y)", "add('x:y') as Foo", "add(helper('x:y'))",
    "add(x -> y)", "add({ -> 1 })", "add({ it })", "foo.add('x:y')", "it.add('x:y').remove('a:b')", "it.add('x:y') = 1",
    "return it", "def d = it", "val d = it", "for (d in it) { }", "while (true) { }", "addAll(it.collect { it })",
    "add(\"${helper()}\")", "add(\"${a.remove()}\")", "it.addAll(it.findAll { true })", "add 'a'\n remove 'a'", "deps ->\n deps.remove(x)",
    "add\n", "it.add", "it.remove", "add (x) (y)", "add(a) { }", "add(a) ?: b", "add(a ? b : c)", "add(a!!)", "add(a, b::c)",
    "add(new Foo())", "add(a as String)", "add(a) if (b)", "add(a.b = c)", "add(a == b)", "add(!a)", "add(a && b)",
])
def test_a_with_dependencies_body_that_does_not_fit_the_grammar_adds_the_wildcard(tmp_path, body):
    assert _wd(tmp_path, body) is True, body
    assert _wd(tmp_path / "o", body, outside=True) is True, body


@pytest.mark.parametrize("kbody", [
    "it.remove(dep)", "it.forEach(it::remove)", "deps.removeAll { true }", "it.clear()", "x += 1", "add(\"x:y\") { because(\"r\") }",
    "add(foo())", "add(it::foo)", "println(\"x\")", "deps -> deps.remove(x)", "add(a!!)",
])
def test_kotlin_bodies_outside_the_grammar_add_the_wildcard(tmp_path, kbody):
    assert _wd(tmp_path, kbody, kotlin=True) is True, kbody


def test_a_with_dependencies_argument_that_is_not_a_closure_adds_the_wildcard(tmp_path):
    for k, b in enumerate(["withDependencies(action)", "withDependencies(this::strip)", "withDependencies(x, { it.add('a:b') })",
                           "withDependencies action", "withDependencies(Action { it.remove(x) })"]):
        got = _gx(_edge_of(tmp_path / str(k), "dependencies { components { all { %s } } }" % b))
        assert got == [(None, None, False)], b


def test_with_dependencies_comments_do_not_matter(tmp_path):
    assert _wd(tmp_path, "// it.remove(x)\n add('x:y') /* it.clear() */") is False
    assert _wd(tmp_path / "b", "add('x:y')\n // it.clear()\n it.clear()") is True


_WD_BASES = ["add('x:y')", "it.add 'x:y'", "addAll(list)", "add(project(':p'))", "this.addLater(p)", "dependencies.add(module('x:y'))",
             "add 'x:y', 'z:w'", "deps -> deps.add('x:y')", "add('x:y'); add('a:b')", "add('x:y')\n addAll(l)", "add(platform('x:y'))",
             "it.addAll(['a:b'])"]
_WD_EXTRAS = ["it.remove(dep)", "it.remove dep", "d.remove 'x:y'", "it.forEach(it::remove)", "log.removeAll { true }", "it.clear()",
              "it.removeIf { true }", "helper(it)", "it -= x", "x = 1", "println 'x'", "if (c) add('a:b')", "it.each { d -> add(d) }",
              "set(x)", "dependencies.retainAll { false }"]


def test_inserting_any_extra_statement_into_an_add_only_body_adds_the_wildcard(tmp_path):
    checked = 0
    for b, base in enumerate(_WD_BASES):
        assert _wd(tmp_path / f"base{b}", base) is False, base
        for e, extra in enumerate(_WD_EXTRAS):
            variants = [extra + "\n" + base, base + "\n" + extra, base + "; " + extra]
            parts = re.split(r"\n|; ", base)
            if len(parts) > 1:
                variants.append("\n".join([parts[0], extra, *parts[1:]]))
            if base.startswith(("add(", "addAll(")):      # inside: an argument that is a call the grammar does not know
                variants.append(base.replace("(", "(foo(), ", 1))
            for v, body in enumerate(variants):
                assert _wd(tmp_path / f"c{b}_{e}_{v}", body) is True, body
                checked += 1
    assert checked > 600


# -- B: file filters on the packaged app --------------------------------------------------------------------------------------------------

def _pk(tmp_path, build, kotlin=False):
    return bool(_edge_of(tmp_path, build, "build.gradle.kts" if kotlin else "build.gradle").global_exclusions)


_PK_HEADS = {
    "bootJar": "bootJar { %s }", "bootWar": "bootWar { %s }", "war": "war { %s }", "shadowJar": "shadowJar { %s }",
    "named": "tasks.named('bootJar') { %s }", "typed": "tasks.withType(BootJar) { %s }", "withType-closure": "tasks.withType(BootJar).configureEach { %s }",
}
_PK_HIT = [   # (head key or "*", pattern): the filter removes a security jar from the packaged app
    ("*", "BOOT-INF/lib/spring-security-core-6.2.0.jar"), ("*", "BOOT-INF/lib/*.jar"), ("*", "BOOT-INF/lib/**"), ("*", "BOOT-INF/lib/"),
    ("*", "**/*.jar"), ("*", "**/spring-security*"), ("*", "**/*security*"), ("*", "/BOOT-INF/lib/**"), ("*", "./BOOT-INF/lib/**"),
    ("*", "boot-inf/lib/**"), ("*", "BOOT-INF/**"), ("*", "**"), ("*", "*"), ("*", "spring-security-core*.jar"), ("*", "*.jar"),
    ("*", "BOOT-INF/lib/spring-boot-starter-security-6.2.0.jar"), ("*", "BOOT-INF/lib/spring-boot-starter-security-3.2.1.jar"),
    ("*", "BOOT-INF/lib/spring-boot-?utoconfigure*.jar"), ("*", "**/spring-boot-autoconfigure*.jar"), ("*", "BOOT-INF/lib"),
    ("*", "BOOT-INF/lib/spring-security-*.jar"), ("*", "**/spring-boot-security*.jar"), ("*", "lib/**"), ("*", "WEB-INF/lib/**"),
    ("*", "WEB-INF/lib-provided/**"), ("*", "WEB-INF/lib/spring-security-web-6.2.0.jar"), ("*", "spring-security-config.jar"),
    ("shadowJar", "org/springframework/security/web/FilterChainProxy.class"), ("shadowJar", "org/springframework/security/**"),
    ("shadowJar", "**/FilterChainProxy.class"), ("shadowJar", "**/SecurityAutoConfiguration.class"),
    ("shadowJar", "org/springframework/boot/autoconfigure/security/servlet/SecurityAutoConfiguration.class"),
    ("shadowJar", "org/springframework/boot/autoconfigure/security/**"), ("shadowJar", "**/security/**"),
]
_PK_MISS = [
    "META-INF/*.SF", "META-INF/*.RSA", "**/*.properties", "application-local.yml", "**/package-info.class",
    "BOOT-INF/lib/spring-boot-devtools*.jar", "LICENSE*", "BOOT-INF/classes/**", "*.tmp", "BOOT-INF/lib/*.zip", "WEB-INF/lib/h2-*.jar",
    "BOOT-INF/lib/dev-tools.jar", "security.properties", "**/lib/security/**", "META-INF/MANIFEST.MF", "**/*.txt", "docs/**",
    "lib/*.txt", "**/*.md", "static/**",
]


def _pk_keys(key):
    return list(_PK_HEADS) if key == "*" else [key]


@pytest.mark.parametrize("key,pat", _PK_HIT)
def test_a_literal_pattern_that_matches_a_security_jar_adds_the_wildcard(tmp_path, key, pat):
    for k in _pk_keys(key):
        assert _pk(tmp_path / k, _PK_HEADS[k] % f"exclude '{pat}'") is True, (k, pat)
    assert _pk(tmp_path / "kt", f'tasks.bootJar {{ exclude("{pat}") }}', True) is (key == "*"), pat
    assert _pk(tmp_path / "kts", f'tasks.named<ShadowJar>("shadowJar") {{ exclude("{pat}") }}', True) is True, pat


@pytest.mark.parametrize("pat", _PK_MISS)
def test_an_ordinary_literal_pattern_adds_nothing_on_every_packaging_head(tmp_path, pat):
    for k, head in _PK_HEADS.items():
        assert _pk(tmp_path / k, head % f"exclude '{pat}'") is False, (k, pat)
        assert _pk(tmp_path / (k + "p"), head % f"exclude('{pat}')") is False, (k, pat)
    assert _pk(tmp_path / "kt", f'tasks.bootJar {{ exclude("{pat}") }}', True) is False, pat
    assert _pk(tmp_path / "ks", f'tasks.named<ShadowJar>("shadowJar") {{ exclude("{pat}", "{pat}x") }}', True) is False, pat


def test_class_paths_are_only_compared_for_the_shadow_jar(tmp_path):
    assert _pk(tmp_path / "a", "bootJar { exclude 'org/springframework/security/**' }") is False
    assert _pk(tmp_path / "b", "shadowJar { exclude 'org/springframework/security/**' }") is True


def test_several_and_listed_patterns_are_all_compared(tmp_path):
    assert _pk(tmp_path / "a", "bootJar { exclude '*.tmp', 'BOOT-INF/lib/**' }") is True
    assert _pk(tmp_path / "b", "bootJar { exclude(['*.tmp', 'BOOT-INF/lib/**']) }") is True
    assert _pk(tmp_path / "c", "bootJar { exclude '*.tmp', '*.bak' }") is False
    assert _pk(tmp_path / "d", 'bootJar { exclude(listOf("*.tmp", "BOOT-INF/lib/**")) }', True) is True
    assert _pk(tmp_path / "e", "bootJar { exclude '*.tmp', pattern }") is True
    assert _pk(tmp_path / "f", "bootJar { exclude '*.tmp'\n exclude 'LICENSE*' }") is False


@pytest.mark.parametrize("build", [
    "bootJar { exclude(securityjar) }", "bootJar { exclude(jars) }", "bootJar { exclude { true } }", "bootJar { exclude \"${dir}/a\" }",
    "bootJar { exclude(*patterns) }", "bootJar { exclude(spec) }", "bootJar { exclude(it::foo) }", "bootJar { exclude({ true }) }",
    "bootJar { exclude { it.isDirectory() } }", "bootJar { exclude { !it.name.endsWith('.tmp') } }",
    "bootJar { exclude { it.name.endsWith('.jar') || it.name == 'x' } }", "bootJar { exclude { f -> f.name == 'x' && true } }",
    "bootJar { exclude { it.name.toLowerCase().contains('x') } }", "bootJar { exclude { it.name == 'a'\n println 'x' } }",
    "bootJar { exclude { it.name == other } }", "bootJar { exclude { it.name } }", "bootJar { exclude { it.size() > 1 } }",
    "bootJar { exclude patterns }", "bootJar { exclude(patterns) { } }", "bootJar { exclude(pats + ['x']) }", "bootJar { exclude(foo()) }",
    "shadowJar { exclude(patterns) }", "war { exclude(patterns) }", "bootWar { exclude { true } }", "tasks.named('bootJar') { exclude(x) }",
    "tasks.withType(BootJar) { exclude { true } }", "bootJar.exclude(x)", "tasks.bootJar.exclude(x)", "bootJar { exclude('a', pats) }",
])
def test_a_non_literal_argument_on_a_packaging_head_adds_the_wildcard(tmp_path, build):
    assert _pk(tmp_path, build) is True, build


@pytest.mark.parametrize("build", [
    'tasks.bootJar { exclude(patterns) }', 'tasks.named<BootJar>("bootJar") { exclude { true } }', 'tasks.withType<BootJar> { exclude(x) }',
    'tasks.withType<BootJar>().configureEach { exclude(*x) }', 'tasks.withType<ShadowJar> { exclude("${d}/x") }',
    'tasks.getByName<BootWar>("bootWar") { exclude(x) }', 'tasks.named("war") { exclude { true } }', 'bootJar { exclude(::foo) }',
    'tasks.shadowJar { exclude(spec) }', 'tasks.bootJar { exclude { it.name.endsWith(".jar") } }',
])
def test_kotlin_non_literal_arguments_on_a_packaging_head_add_the_wildcard(tmp_path, build):
    assert _pk(tmp_path, build, True) is True, build


@pytest.mark.parametrize("closure,flag", [
    ("it.name == 'libs'", False), ("it.name == 'spring-security-core-6.2.0.jar'", True), ("it.name.endsWith('.jar')", True),
    ("it.name.endsWith('.tmp')", False), ("it.name.startsWith('spring-security')", True), ("it.name.startsWith('docs')", False),
    ("it.name.contains('security')", True), ("it.name.contains('zzz')", False), ("it.path.startsWith('BOOT-INF/lib')", True),
    ("it.path.startsWith('docs/')", False), ("it.path == 'BOOT-INF/lib/spring-security-core.jar'", True), ("it.path == 'a/b'", False),
    ("it.file.name == 'spring-boot-autoconfigure-6.2.0.jar'", True), ("it.file.name == 'foo.jar'", False), ("name == 'foo.jar'", False),
    ("name.endsWith('.jar')", True), ("path.contains('lib')", True), ("f -> f.name.endsWith('.jar')", True), ("f -> f.name == 'nope'", False),
    ("f -> f.path.contains('nope')", False), ("it.name.matches('.*security.*')", True), ("it.name.matches('.*zzz.*')", False),
    ("it.name =~ /security/", True), ("it.name =~ /zzz/", False), ("it.name =~ 'sec.*'", True), ("it.name =~ '^sec.*'", False),
    ("it.name == 'x' || it.name == 'y'", True), ("!(it.name == 'x')", True), ("it.name.endsWith('.jar') && it.path.contains('x')", True),
    ("it.name == 'x'\n it.name == 'y'", True), ("it.name.equals('x')", True), ("it.name.toLowerCase() == 'x'", True),
    ("it.name == \"${x}\"", True), ("it.name == x", True), ("it.relativePath.pathString == 'x'", True), ("it.name.endsWith('.JAR')", True),
])
def test_a_closure_that_compares_the_name_or_path_with_one_literal_is_evaluated(tmp_path, closure, flag):
    assert _pk(tmp_path, "bootJar { exclude { %s } }" % closure) is flag, closure
    assert _pk(tmp_path / "w", "bootJar { exclude({ %s }) }" % closure) is flag, closure


def test_kotlin_closures_that_compare_one_literal_are_evaluated(tmp_path):
    assert _pk(tmp_path / "a", 'tasks.bootJar { exclude { it.name == "libs" } }', True) is False
    assert _pk(tmp_path / "b", 'tasks.bootJar { exclude { it.name.endsWith(".jar") } }', True) is True
    assert _pk(tmp_path / "c", 'tasks.bootJar { exclude { it.file.name.startsWith("docs") } }', True) is False
    assert _pk(tmp_path / "d", 'tasks.bootJar { exclude { it.path.contains("BOOT-INF/lib") } }', True) is True
    assert _pk(tmp_path / "e", 'tasks.bootJar { exclude { it.name == "x" || it.name == "y" } }', True) is True


def test_the_older_closure_expectation_still_adds_nothing_because_the_comparison_matches_no_path(tmp_path):
    assert _pk(tmp_path, "bootJar { exclude { it.name == 'libs' } }") is False


_PK_WORD = ("from { configurations.runtimeClasspath.collect { zipTree(it) } }", "from(zipTree(x))", "from(sourceSets.main.runtimeClasspath)",
            "from(configurations.compileClasspath)", "from(configurations.foo)")


@pytest.mark.parametrize("packs", _PK_WORD)
def test_the_plain_jar_counts_only_when_the_same_block_packs_dependencies(tmp_path, packs):
    assert _pk(tmp_path / "a", "jar { %s\n exclude 'BOOT-INF/lib/**' }" % packs) is True, packs
    assert _pk(tmp_path / "b", "jar { %s\n exclude(patterns) }" % packs) is True, packs
    assert _pk(tmp_path / "c", "jar { %s\n exclude 'LICENSE*' }" % packs) is False, packs
    assert _pk(tmp_path / "d", "jar { exclude 'BOOT-INF/lib/**' }\n jar { %s }" % packs) is False, packs
    assert _pk(tmp_path / "e", "tasks.named('jar') { %s\n exclude '**/*.jar' }" % packs) is True, packs
    assert _pk(tmp_path / "f", "task fatJar(type: Jar) { exclude 'BOOT-INF/lib/**' }") is False    # round 5: nothing packed
    assert _pk(tmp_path / "g", "task fatJar(type: Jar) { %s\n exclude 'BOOT-INF/lib/**' }" % packs) is True, packs


@pytest.mark.parametrize("build", [
    "jar { exclude 'BOOT-INF/lib/**' }", "jar { exclude(patterns) }", "jar { exclude { true } }", "jar { archiveFileName = 'app.jar'\n exclude(patterns) }",
    "jar { exclude 'lib/security-x.jar' }", "tasks.jar { exclude '**/*.jar' }", "jar.exclude(x)", "tasks.named('jar') { exclude(spec) }",
    "jar { include 'x' }", "jar { exclude(libs) }",
])
def test_the_plain_jar_without_packed_dependencies_adds_nothing(tmp_path, build):
    assert _pk(tmp_path, build) is False, build


@pytest.mark.parametrize("build", [
    "bootJar { include 'x' }", "bootJar { include('x') }", "bootJar { include '**/*.class' }", "bootJar { setIncludes(['x']) }",
    "bootJar { includes = ['x'] }", "bootJar { includes = [] }", "shadowJar { include(patterns) }", "war { include 'WEB-INF/classes/**' }",
    "bootWar { include 'x' }", "tasks.named('bootJar') { include 'x' }", "bootJar.include 'x'", "tasks.bootJar.include('x')",
    "bootJar { setIncludes(x) }", "bootJar { includes = patterns }", "jar { from(zipTree(x))\n include 'x' }",
])
def test_include_on_a_packaging_head_adds_the_wildcard(tmp_path, build):
    assert _pk(tmp_path, build) is True, build


@pytest.mark.parametrize("build", [
    'tasks.bootJar { include("x") }', 'tasks.bootJar { setIncludes(listOf("x")) }', 'tasks.named<BootJar>("bootJar") { include("a") }',
    'tasks.bootJar { includes = listOf("x") }',
])
def test_kotlin_include_on_a_packaging_head_adds_the_wildcard(tmp_path, build):
    assert _pk(tmp_path, build, True) is True, build


@pytest.mark.parametrize("build,flag", [
    ("bootJar { excludes = ['BOOT-INF/lib/**'] }", True), ("bootJar { excludes = ['*.tmp'] }", False), ("bootJar { setExcludes(['x.tmp']) }", False),
    ("bootJar { setExcludes(['BOOT-INF/lib/**']) }", True), ("bootJar { excludes = patterns }", True), ("bootJar { setExcludes(patterns) }", True),
    ("bootJar { excludes += ['**/*.jar'] }", True), ("bootJar { excludes += ['*.tmp'] }", False), ("bootJar { excludes.add('**/*.jar') }", True),
    ("bootJar { excludes.add('*.tmp') }", False), ("bootJar { excludes << '**/*.jar' }", True), ("bootJar { excludes.addAll(x) }", True),
    ("bootJar { rootSpec.exclude('BOOT-INF/lib/**') }", True), ("bootJar { rootSpec.exclude('*.tmp') }", False),
    ("bootJar { rootSpec.exclude(x) }", True), ("bootJar.rootSpec.exclude('*.tmp')", False), ("bootJar.rootSpec.exclude('**/*.jar')", True),
    ("shadowJar { excludes = ['org/springframework/security/**'] }", True),
    ("bootJar { excludes = [] }", False),
])
def test_excludes_and_the_root_spec_follow_the_exclude_rules(tmp_path, build, flag):
    assert _pk(tmp_path, build) is flag, build


@pytest.mark.parametrize("build,flag", [
    ('tasks.bootJar { setExcludes(listOf("BOOT-INF/lib/**")) }', True), ('tasks.bootJar { setExcludes(listOf("*.tmp")) }', False),
    ('tasks.bootJar { excludes = mutableListOf("**/*.jar") }', True), ('tasks.bootJar { rootSpec.exclude("*.tmp") }', False),
    ('tasks.bootJar { rootSpec.exclude("**/*.jar") }', True), ('tasks.bootJar { excludes = setOf(x) }', True),
])
def test_kotlin_excludes_and_the_root_spec_follow_the_exclude_rules(tmp_path, build, flag):
    assert _pk(tmp_path, build, True) is flag, build


@pytest.mark.parametrize("build,flag", [
    ("bootJar { filesMatching('**/*.jar') { exclude() } }", True), ("bootJar { filesMatching('**/x') { it.exclude() } }", True),
    ("bootJar { eachFile { exclude() } }", True), ("bootJar { eachFile { if (name.contains('security')) exclude() } }", True),
    ("bootJar { eachFile { it.exclude() } }", True), ("bootJar { eachFile { d -> d.exclude() } }", True), ("bootJar { eachFile(action) }", True),
    ("bootJar { filesMatching('**') { d -> if (x) { d.exclude() } } }", True), ("shadowJar { eachFile { exclude() } }", True),
    ("war { eachFile { exclude() } }", True), ("tasks.named('bootJar') { eachFile { exclude() } }", True),
    ("bootJar { filesMatching('**/*.properties') { filteringCharset = 'UTF-8' } }", False),
    ("bootJar { eachFile { it.duplicatesStrategy = 'EXCLUDE' } }", True), ("bootJar { eachFile { println name } }", True),
    ("jar { eachFile { exclude() } }", True), ("processResources { eachFile { exclude() } }", True),   # off the packaged app: the old, uncertain record
    ("jar { from(zipTree(x))\n eachFile { exclude() } }", True),
])
def test_per_file_exclusion_on_a_packaging_head_adds_the_wildcard(tmp_path, build, flag):
    assert _pk(tmp_path, build) is flag, build


@pytest.mark.parametrize("build", [
    'tasks.bootJar { eachFile { exclude() } }', 'tasks.bootJar { filesMatching("**/*.jar") { exclude() } }',
    'tasks.bootJar { eachFile { if (name.contains("security")) exclude() } }',
])
def test_kotlin_per_file_exclusion_on_a_packaging_head_adds_the_wildcard(tmp_path, build):
    assert _pk(tmp_path, build, True) is True, build


@pytest.mark.parametrize("build,flag", [
    ("bootJar { classpath = files() }", True), ("bootJar { classpath = classpath.filter { true } }", True), ("bootJar { classpath -= configurations.x }", True),
    ("bootJar { setClasspath(files(x)) }", True), ("bootJar { classpath = classpath - files() }", True), ("bootJar { classpath = x }", True),
    ("bootJar { classpath = sourceSets.main.runtimeClasspath.filter { true } }", True), ("bootJar { setClasspath(x) }", True),
    ("war { classpath = files() }", True), ("bootWar { classpath -= x }", True), ("shadowJar { classpath = x }", True),
    ("bootJar.classpath = files()", True), ("tasks.bootJar.classpath -= x", True), ("tasks.named('bootJar') { classpath = files() }", True),
    ("bootJar { classpath = classpath }", True), ("bootJar { classpath = sourceSets.main.runtimeClasspath }", True),
    ("bootJar { setClasspath(classpath) }", True), ("bootJar { setClasspath(sourceSets.main.runtimeClasspath) }", True),
    ("bootJar { classpath += files('x') }", True), ("bootJar { classpath files('x') }", True),
    ("test { classpath = files() }", False), ("javadoc { classpath = files() }", False), ("jar { classpath = files() }", False),
    ("bootJar { classpath = sourceSets.main.runtimeClasspath + files('x') }", True),
])
def test_changing_the_classpath_of_a_packaging_head_adds_the_wildcard(tmp_path, build, flag):
    assert _pk(tmp_path, build) is flag, build


@pytest.mark.parametrize("build,flag", [
    ('tasks.bootJar { classpath = files() }', True), ('tasks.bootJar { classpath -= files("x") }', True), ('tasks.bootJar { setClasspath(files("x")) }', True),
    ('tasks.bootJar { classpath = classpath }', True), ('tasks.bootJar { classpath = sourceSets.main.get().runtimeClasspath }', True),
    ('tasks.bootJar { setClasspath(sourceSets.main.runtimeClasspath) }', True), ('tasks.test { classpath = files() }', False),
])
def test_kotlin_changing_the_classpath_of_a_packaging_head(tmp_path, build, flag):
    assert _pk(tmp_path, build, True) is flag, build


@pytest.mark.parametrize("build", [
    "bootJar { exclude { it.name == 'x' }.foo }", "bootWar { providedClasspath = files() }", "bootWar { providedClasspath -= x }",
    "war { setProvidedClasspath(files(x)) }", "bootJar { exclude('a'); exclude(foo) }", "bootJar { exclude 'a'\n exclude(foo) }",
    "bootJar { into('BOOT-INF/lib') { exclude 'spring-security*' } }", "bootJar { from('x') { exclude(foo) } }",
    "afterEvaluate { bootJar { exclude(x) } }", "allprojects { bootJar { exclude(x) } }", "bootJar { exclude(\"BOOT-INF/lib/$n\") }",
    "bootJar { exclude 'BOOT-INF/lib/spring-security-core-6.2.0.jar'.toUpperCase() }", "bootJar { exclude '**/spring-security-?ore*.jar' }",
    "war { exclude 'WEB-INF' }", "war { exclude 'WEB-INF/lib-provided' }", "bootJar { exclude '**/*.JAR' }",
])
def test_more_shapes_of_packaging_filters_that_may_drop_the_security_jar(tmp_path, build):
    assert _pk(tmp_path, build) is True, build


@pytest.mark.parametrize("build", [
    "bootJar { exclude 'META-INF/*.SF', 'META-INF/*.DSA', 'META-INF/*.RSA' }", "shadowJar { exclude 'META-INF/*.SF'\n mergeServiceFiles() }",
    "bootJar { archiveFileName = 'app.jar'\n mainClass = 'x.Y'\n launchScript() }", "bootJar { layered { enabled = true } }",
    "bootJar { filesMatching('**/*.yml') { expand(x) } }", "tasks.named('bootJar') { exclude '**/*.md' }",
])
def test_ordinary_packaging_blocks_add_nothing(tmp_path, build):
    assert _pk(tmp_path, build) is False, build


# == Task 1b fix round 5 =================================================================================================================

# -- A: a call on a string or on the result of a call is not a readable argument ---------------------------------------------------------

@pytest.mark.parametrize("body", [
    'add(it."clear"())', "add(it.'clear'())", "add((it.clear)())", "add(x.y[0](it))", "add 'x', it.\"clear\"()",
    'add(it."removeAll"(x))', 'add(create(it."pop"()))', "add(it.clear\n())", "add(it.\"clear\"\n())",
])
def test_a_call_after_a_string_or_a_bracket_adds_the_wildcard(tmp_path, body):
    assert _wd(tmp_path, body) is True, body
    assert _wd(tmp_path / "o", body, outside=True) is True, body


# -- C: smaller items --------------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("pid", [
    "org.jetbrains.kotlin.plugin.allopen", "org.jetbrains.kotlin.plugin.noarg", "org.jetbrains.kotlin.plugin.serialization",
    "org.jetbrains.kotlin.plugin.lombok", "org.jetbrains.kotlin.plugin.compose", "org.jetbrains.kotlin.multiplatform",
    "io.freefair.aspectj.post-compile-weaving",
])
def test_more_published_plugins_are_not_flagged_by_a_wild_id(tmp_path, pid):
    _, mods = _conv(tmp_path, "plugins { id '%s' }" % pid, _WILD)
    assert mods["app"].build_unreadable is None, pid


@pytest.mark.parametrize("path,src,flag", [
    ("java/p/A.java", "package p; public class A implements Plugin<Project> {}", True),
    ("java/p/A.java", "package p; public class A implements Plugin {}", True),
    ("java/p/A.java", "package p; public class A implements org.gradle.api.Plugin<Object> {}", True),
    ("java/p/A.java", "package p; public class A implements Plugin<ExtensionAware> {}", True),
    ("java/p/A.java", "package p; public class A implements java.io.Serializable, Plugin<PluginAware> {}", True),
    ("java/p/A.java", "package p; public interface A extends Plugin<Project> {}", True),
    ("java/p/A.java", "package p; public abstract class A<T extends Project> implements Plugin<T> {}", True),
    ("kotlin/p/A.kt", "package p\nclass A : Plugin<Any> {}", True),
    ("kotlin/p/A.kt", "package p\nclass A @Inject constructor(val x: Factory) : Base(), org.gradle.api.Plugin<Project>", True),
    ("groovy/p/A.groovy", "package p\nclass A implements Plugin {}", True),
    ("java/p/A.java", "package p; public class A implements Plugin<Settings> {}", False),
    ("java/p/A.java", "package p; public class A implements Plugin<org.gradle.api.invocation.Gradle> {}", False),
    ("java/p/A.java", "package p; import org.gradle.api.Plugin; public class A {}", False),
    ("java/p/A.java", "package p; public class A extends PluginBase {}", False),
])
def test_every_plugin_type_but_settings_and_gradle_counts(tmp_path, path, src, flag):
    scripts = {f"buildSrc/src/main/{path}": src, "buildSrc/src/main/groovy/conv.gradle": ""}
    _, mods = _conv(tmp_path, "plugins { id 'com.external.thing' }", scripts)
    assert bool(mods["app"].build_unreadable) is flag, src


@pytest.mark.parametrize("head", [
    "compileJava", "compileTestJava", "compileKotlin", "compileGroovy", "compileIntegrationTestJava", "compileFooKotlin",
    "compileFooGroovy", "checkstyleMain", "pmdTest", "spotbugsMain", "jacocoFooReport",
])
def test_compile_and_analysis_tasks_are_file_specs(tmp_path, head):
    for k, b in enumerate(["%s { exclude '**/Gen*.java' }", "tasks.%s { exclude '**/Gen*.java' }", "%s.exclude '**/Gen*.java'"]):
        assert _edge_of(tmp_path / str(k), b % head).global_exclusions == [], (head, b)
    assert _edge_of(tmp_path / "n", "tasks.named('%s') { exclude '**/Gen*.java' }" % head).global_exclusions == [], head


@pytest.mark.parametrize("head", ["compileOnly", "compilefooJava", "compileJavaX", "xcompileJava", "checkstylemain", "pmdfoo"])
def test_a_name_that_only_looks_like_such_a_task_is_not_a_file_spec(tmp_path, head):
    assert _edge_of(tmp_path, "%s { exclude 'a.txt' }" % head).global_exclusions, head


@pytest.mark.parametrize("build,name", [
    ("dependencies { implementation('k:art:1') { exclude 'g', foo } }", "build.gradle"),
    ('dependencies { implementation("k:art:1") { exclude("g", foo) } }', "build.gradle.kts"),
])
def test_an_unread_module_beside_a_group_widens_to_any_module_on_the_edge_and_globally(tmp_path, build, name):
    assert _edge_of(tmp_path, build, name).edge_exclusions == {"k:art": [_x("g", None, False)]}
    glob = _edge_of(tmp_path / "g", "configurations.all { exclude 'g', foo }")
    assert _gx(glob) == [("g", None, False)]


# -- B: a statement of a packaging block is harmless only when it is on the list ---------------------------------------------------------

_WILDCARD = (None, None, False)


def _adds_wildcard(tmp_path, build, kotlin=False):
    app = _edge_of(tmp_path, build, "build.gradle.kts" if kotlin else "build.gradle")
    assert app.build_unreadable is None, build
    return _WILDCARD in _gx(app)


@pytest.mark.parametrize("build", [
    # version-specific patterns
    "bootJar { exclude '**/spring-security-core-7*.jar' }", "bootJar { exclude '**/spring-security-*-6.5*.jar' }",
    "bootJar { exclude 'spring-security-core-6.5.?.jar' }", "bootJar { exclude '**/spring-security-core-6.5*' }",
    "bootJar { exclude '**/spring-security*-7.?.?.jar' }", "bootJar { exclude { it.name == 'spring-security-core-6.4.1.jar' } }",
    "bootJar { exclude { it.name == 'spring-security-web-6.5.1.jar' } }", "bootJar { exclude { it.name.startsWith('spring-security-core-7') } }",
    "bootJar { exclude '**/spring-security-core-5.7.11.jar' }", "bootJar { exclude 'BOOT-INF/lib/*-10.1.0.jar' }",
    # prefixes and nested blocks
    "bootJar { it.classpath = files() }", "bootJar { this.classpath = files() }", "bootJar { this.setClasspath(files()) }",
    "bootJar { it.include 'x' }", "bootJar { this.include 'x' }", "bootJar { it.setIncludes(['x']) }",
    "tasks.named('bootJar') { it.include 'x' }", "tasks.withType(BootJar).configureEach { it.include '**/*.class' }",
    "bootJar.configure { it.classpath = files() }", "[bootJar, bootWar].each { t -> t.include 'x' }",
    "war { this.classpath = files() }", "bootWar { it.providedClasspath = files() }",
    "bootJar { doFirst { classpath = files() } }", "bootJar { if (x) { classpath = files() } }", "bootJar { if (x) { include 'y' } }",
    "bootJar { project.afterEvaluate { classpath = files() } }", "bootJar { doFirst { it.include 'x' } }",
    # less common forms
    "bootJar { getExcludes().add('**/*.jar') }", "bootJar { getClasspath().clear() }", "bootJar { setProperty('classpath', files()) }",
    # previously out of scope
    "shadowJar { configurations = [project.configurations.compileOnly] }", "shadowJar { minimize() }",
    "tasks.withType(Zip) { exclude '**/*.jar' }",
    # other packaging heads
    "tasks.withType(AbstractArchiveTask) { exclude '**/*.jar' }", "tasks.withType(AbstractCopyTask).configureEach { include 'x' }",
    "tasks.matching { it.name == 'bootJar' }.configureEach { include 'x' }", "tasks.all { exclude '**/*.jar' }",
    "tasks.configureEach { if (it.name == 'bootJar') { classpath = files() } }", "tasks { withType<Jar> { include 'x' } }",
    "task fat(type: Jar) { from { configurations.runtimeClasspath.collect { zipTree(it) } }\n include 'x' }",
    "tasks.register('fat', Jar) { from(configurations.runtimeClasspath)\n exclude '**/*.jar' }",
    # anything else
    "for (t in [bootJar, war]) { t.include 'x' }", "for (t in [bootJar, war]) t.include 'x'",
    "def both = [bootJar, war]\nboth.each { it.include 'x' }", "def t = tasks.getByName('bootJar')\nt.include 'x'",
    "bootJar { setIncludes(x) }", "bootJar { classpath sourceSets.main.output }", "bootJar { providedClasspath files() }",
    "bootJar { getExcludes() }", "bootJar { eachFile { println name } }", "bootJar { mystery() }", "bootJar { mystery = true }",
    "shadowJar { dependencies { include(dependency('x:y')) } }", "bootJar { copy { from 'x'\n into 'y' } }",
    "bootJar { from('x').exclude('**/*.jar') }", "bootJar { from 'x' exclude '**/*.jar' }", "bootJar { from(configurations.foo) { include 'x' } }",
    "bootJar { into('BOOT-INF/lib') { from(configurations.foo)\n include 'x' } }", "bootJar { println include('x') }",
    "bootJar { archiveFileName = exclude('**/*.jar') }", "bootJar { dependsOn include('x') }",
    "bootJar { filesMatching('**/*.jar') { exclude() } }", "bootJar.include 'x'", "tasks.getByName('bootJar').classpath = files()",
])
def test_a_statement_that_is_not_on_the_list_adds_the_wildcard(tmp_path, build):
    assert _adds_wildcard(tmp_path, build) is True, build


@pytest.mark.parametrize("build", [
    'tasks.bootJar { this.classpath = files() }', 'tasks.named<BootJar>("bootJar") { this.include("x") }',
    'tasks.bootJar { it.setClasspath(files()) }', 'tasks.bootJar { exclude { it.name == "spring-security-web-6.5.1.jar" } }',
    'tasks.withType<BootJar> { include("x") }', 'tasks.withType<Jar>().configureEach { exclude("**/*.jar") }',
])
def test_kotlin_statements_that_are_not_on_the_list_add_the_wildcard(tmp_path, build):
    assert _adds_wildcard(tmp_path, build, True) is True, build


def test_a_packaging_statement_that_is_not_read_is_named_in_a_note(tmp_path):
    files = _gtree("bootJar {\n  minimize(\n  )\n}")
    write_tree(tmp_path, files)
    from checks.javaengine import project
    _, notes = project._discover_modules(tmp_path, {p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*") if p.is_file()})
    assert any("packaging block statement not read: minimize(" in n for n in notes), notes


_ORDINARY = [
    "bootJar { exclude 'META-INF/*.SF', 'META-INF/*.RSA', 'META-INF/*.DSA' }", "bootJar { exclude '**/*.properties' }",
    "bootJar { exclude 'application-local.yml' }", "bootJar { exclude '**/package-info.class' }",
    "bootJar { exclude 'BOOT-INF/lib/spring-boot-devtools*.jar' }", "bootJar { exclude 'LICENSE*', 'NOTICE*' }",
    "bootJar { exclude 'module-info.class', 'static/**' }", "bootJar { manifest { attributes('Start-Class': 'x.Y') } }",
    "bootJar { manifest { attributes 'Implementation-Version': project.version } }", "bootJar { manifest.attributes('a': 'b') }",
    "bootJar { archiveClassifier = 'boot' }", "jar { enabled = false }", "jar.enabled = false",
    "bootJar { layered { application { intoLayer('deps') { include '**' } } } }",
    "bootJar { layered { dependencies { intoLayer('deps') { exclude 'com.example:*:*' } } } }",
    "shadowJar { mergeServiceFiles()\n relocate('a', 'b') }", "bootJar { from('docs') { include '*.md' } }",
    "task sourcesJar(type: Jar) { from sourceSets.main.allSource\n include '**/*.java' }",
    "tasks.register('apiJar', Jar) { from sourceSets.main.output\n include 'com/x/api/**' }",
    "tasks.register('javadocJar', Jar) { from javadoc\n include '**/*.html' }",
    "bootJar { archiveBaseName = 'a'\n archiveVersion = '1'\n archiveExtension = 'jar'\n archiveAppendix = 'x'\n"
    " destinationDirectory = file('x')\n mainClass = 'x.Y'\n duplicatesStrategy = DuplicatesStrategy.EXCLUDE\n zip64 = true\n"
    " preserveFileTimestamps = false\n reproducibleFileOrder = true\n launchScript()\n requiresUnpack '**/x-*.jar'\n"
    " dependsOn 'a', processResources\n mustRunAfter test\n finalizedBy 'x'\n group = 'build'\n description = 'x'\n"
    " onlyIf { true }\n outputs.upToDateWhen { false }\n inputs.files('a')\n rename 'a', 'b'\n into('x') { from 'y' }\n"
    " filesMatching('**/*.yml') { expand(project.properties) }\n webInf { from 'x' }\n loaderImplementation = 'CLASSIC'\n"
    " doLast { println 'done'\n logger.lifecycle('ok') } }",
    "bootJar { // include 'x'\n }", "war { archiveFileName = 'a.war'\n enabled = false }",
    "springBoot { mainClass = 'x.Y' }", "plugins.withId('war') { dependencies { providedRuntime 'a:b' } }",
    "publishing { publications { m(MavenPublication) { artifact(bootJar) { classifier = 'boot' } } } }",
    "artifacts { archives bootJar }", "assemble.dependsOn(bootJar)", "def f = bootJar.archiveFile",
    "task copyJar(type: Copy, dependsOn: bootJar) { from bootJar\n into 'x' }",
    "jar { from { configurations.runtimeClasspath.collect { it.isDirectory() ? it : zipTree(it) } }\n exclude 'META-INF/*.SF'\n"
    " duplicatesStrategy = DuplicatesStrategy.EXCLUDE\n manifest { attributes 'Main-Class': 'x.Y' } }",
    "tasks.withType(Jar) { duplicatesStrategy = DuplicatesStrategy.EXCLUDE\n manifest { attributes('a': 'b') } }",
    "test { exclude '**/lib/security/**' }",
]


@pytest.mark.parametrize("build", _ORDINARY)
def test_an_ordinary_packaging_build_adds_nothing(tmp_path, build):
    app = _edge_of(tmp_path, build)
    assert app.global_exclusions == [] and app.build_unreadable is None, (build, app.global_exclusions)


@pytest.mark.parametrize("build", [
    'tasks.bootJar { archiveClassifier.set("boot") }', 'tasks.named<Jar>("jar") { enabled = false }',
    'tasks.getByName<BootJar>("bootJar") { mainClass.set("x.Y")\n manifest { attributes["a"] = "b" } }',
    'tasks.bootJar { layered { application { intoLayer("a") { include("**") } } } }',
    'tasks.shadowJar { mergeServiceFiles()\n relocate("a", "b") }', 'tasks.register<Jar>("sourcesJar") { from(sourceSets.main.get().allSource)\n include("**/*.java") }',
    'val apiJar by tasks.registering(Jar::class) { from(sourceSets.main.get().output)\n include("com/x/**") }',
])
def test_an_ordinary_kotlin_packaging_build_adds_nothing(tmp_path, build):
    app = _edge_of(tmp_path, build, "build.gradle.kts")
    assert app.global_exclusions == [] and app.build_unreadable is None, (build, app.global_exclusions)
