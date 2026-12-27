import time

import pytest
from javaengine_util import write_tree, fresh_model
from checks.javaengine import routes_spring, rules_auth, units

CTL = 'package x; @RestController class C { @PostMapping("/admin") public void a() {} }'
STARTER = "implementation 'org.springframework.boot:spring-boot-starter-security:3.2.0'"
MAIN = "package %s; @SpringBootApplication class App { public static void main(String[] a) {} }"


def chain(pkg, tail):
    return (f"package {pkg}; class Sec {{ @Bean SecurityFilterChain c(HttpSecurity http) {{ "
            f"http.authorizeHttpRequests(a -> a.anyRequest().{tail}()); return http.build(); }} }}")


def auth_of(root):
    m = fresh_model(root)
    rs = routes_spring.discover(m)
    fs = rules_auth.check(m, rs)
    return rs[0].meta["auth"], fs


def test_library_route_uses_the_deploying_apps_chain(tmp_path):
    write_tree(tmp_path, {
        "settings.gradle": "include 'app', 'web'",
        "app/build.gradle": "dependencies { implementation project(':web') }",
        "web/build.gradle": f"dependencies {{ {STARTER} }}",
        "web/src/main/java/x/C.java": CTL,
        "app/src/main/java/y/Sec.java": chain("y", "permitAll")})
    auth, fs = auth_of(tmp_path)
    assert auth["state"] == "public" and "Sec.java" in auth["source"]
    assert [f.severity for f in fs if f.check_id == "JAVA-AUTHZ-001"] == ["info"]


def test_least_protected_unit_decides(tmp_path):
    write_tree(tmp_path, {
        "settings.gradle": "include 'a', 'b', 'web'",
        "a/build.gradle": f"dependencies {{ implementation project(':web')\n {STARTER} }}",
        "b/build.gradle": "dependencies { implementation project(':web') }",
        "web/build.gradle": "", "web/src/main/java/x/C.java": CTL,
        "a/src/main/java/a/App.java": MAIN % "a", "b/src/main/java/b/App.java": MAIN % "b"})
    auth, fs = auth_of(tmp_path)
    assert auth["state"] == "unprotected" and "[deployed by b]" in auth["reason"]
    assert [u["unit"] for u in auth["units"]] == ["a", "b"]


def test_gradle_root_starter_is_not_inherited(tmp_path):
    write_tree(tmp_path, {"settings.gradle": "include 'app'", "build.gradle": f"dependencies {{ {STARTER} }}",
                          "app/build.gradle": "", "app/src/main/java/x/C.java": CTL})
    assert auth_of(tmp_path)[0]["state"] == "unprotected"


def test_same_named_module_does_not_leak_its_chain(tmp_path):
    write_tree(tmp_path, {
        "settings.gradle": "include 'app', 'common:util', 'other:util'",
        "app/build.gradle": "dependencies { implementation project(':common:util') }",
        "common/util/build.gradle": "", "other/util/build.gradle": f"dependencies {{ {STARTER} }}",
        "app/src/main/java/x/C.java": CTL, "other/util/src/main/java/o/Sec.java": chain("o", "authenticated")})
    assert auth_of(tmp_path)[0]["state"] == "unprotected"


def test_unresolved_project_reference_is_unknown_when_a_chain_could_apply(tmp_path):
    write_tree(tmp_path, {
        "settings.gradle": "include 'app', 'sec'",
        "app/build.gradle": f"dependencies {{ implementation project(':gone')\n {STARTER} }}",
        "sec/build.gradle": "", "app/src/main/java/x/C.java": CTL,
        "sec/src/main/java/s/Sec.java": chain("s", "permitAll")})
    auth, _ = auth_of(tmp_path)
    assert auth["state"] == "unknown" and ":gone" in auth["reason"]


def test_same_artifact_id_in_another_group_is_not_an_edge(tmp_path):
    pom = "<project><groupId>%s</groupId><artifactId>%s</artifactId><dependencies>%s</dependencies></project>"
    dep = "<dependency><groupId>org.other</groupId><artifactId>common</artifactId></dependency>"
    write_tree(tmp_path, {"app/pom.xml": pom % ("com.example", "app", dep),
                          "common/pom.xml": pom % ("com.example", "common", "")})
    assert units.closure(fresh_model(tmp_path), "app").dirs == ["app"]


def test_dependency_cycle_terminates_with_a_unit(tmp_path):
    write_tree(tmp_path, {"settings.gradle": "include 'a', 'b'",
                          "a/build.gradle": "dependencies { implementation project(':b') }",
                          "b/build.gradle": "dependencies { implementation project(':a') }",
                          "a/src/main/java/x/C.java": CTL})
    assert units.units_for(fresh_model(tmp_path), "a/src/main/java/x/C.java") == ["a", "b"]


# -- exclusions, optional dependencies, unreadable builds, external parents -----

_BOOT = "org.springframework.boot"


def _gradle(app_build, lib_build=None):
    return {"settings.gradle": "include 'app', 'lib'", "app/build.gradle": app_build,
            "lib/build.gradle": lib_build or f"dependencies {{ {STARTER} }}",
            "app/src/main/java/x/C.java": CTL}


def _edge(excl):
    return _gradle(f"dependencies {{ implementation(project(':lib')) {{ {excl} }} }}")


def _global(excl):
    return _gradle("configurations.all { " + excl + " }\ndependencies { implementation project(':lib') }")


def _dep(group, artifact, extra=""):
    return f"<dependency><groupId>{group}</groupId><artifactId>{artifact}</artifactId>{extra}</dependency>"


def _pom(artifact, deps="", extra=""):
    return (f"<project><groupId>com.example</groupId><artifactId>{artifact}</artifactId>{extra}"
            f"<dependencies>{deps}</dependencies></project>")


def _maven(app_extra="", lib_extra="", parent=""):
    return {"app/pom.xml": _pom("app", _dep("com.example", "lib", app_extra), parent),
            "lib/pom.xml": _pom("lib", _dep(_BOOT, "spring-boot-starter-security", lib_extra)),
            "app/src/main/java/x/C.java": CTL}


def _exclusion(group, artifact):
    return (f"<exclusions><exclusion><groupId>{group}</groupId><artifactId>{artifact}</artifactId>"
            "</exclusion></exclusions>")


_SEC_EXCL = f"exclude group: '{_BOOT}', module: 'spring-boot-starter-security'"
_OTHER_EXCL = "exclude group: 'com.example.other', module: 'unrelated'"
_VAR_EXCL = "exclude group: someGroup, module: someModule"

CASES = {
    "edge-exclude": (_edge(_SEC_EXCL), "unprotected"),
    "global-exclude": (_global(_SEC_EXCL), "unprotected"),
    "group-exclude": (_global("exclude group: 'org.springframework.security'"), "unprotected"),
    "maven-exclusion": (_maven(_exclusion(_BOOT, "spring-boot-starter-security")), "unprotected"),
    "maven-optional": (_maven(lib_extra="<optional>true</optional>"), "unprotected"),
    "edge-exclude-nonliteral": (_edge(_VAR_EXCL), "unknown"),
    "global-exclude-nonliteral": (_global(_VAR_EXCL), "unknown"),
    "maven-exclusion-nonliteral": (_maven(_exclusion("${some.group}", "${some.artifact}")), "unknown"),
    "maven-optional-nonliteral": (_maven(lib_extra="<optional>${maybe}</optional>"), "unprotected"),
    "autoconfigure": (_global(f"exclude group: '{_BOOT}', module: 'spring-boot-autoconfigure'"), "unknown"),
    "unreadable-lib": (_gradle("dependencies { implementation project(':lib') }",
                               f"dependencies {{ {STARTER} }}\n}}}}"), "unknown"),
    "external-parent": ({"pom.xml": _pom("app", "", "<parent><groupId>com.example.corp</groupId>"
                                                   "<artifactId>corp-parent</artifactId></parent>"),
                         "src/main/java/x/C.java": CTL}, "unknown"),
    "external-parent-with-starter": ({
        "pom.xml": _pom("app", _dep(_BOOT, "spring-boot-starter-security"),
                        "<parent><groupId>com.example.corp</groupId><artifactId>corp-parent</artifactId></parent>"),
        "src/main/java/x/C.java": CTL}, "unknown"),
    # near misses
    "boot-parent": ({
        "pom.xml": _pom("app", _dep(_BOOT, "spring-boot-starter-security"),
                        f"<parent><groupId>{_BOOT}</groupId><artifactId>spring-boot-starter-parent</artifactId></parent>"),
        "src/main/java/x/C.java": CTL}, "protected"),
    "edge-exclude-unrelated": (_edge(_OTHER_EXCL), "protected"),
    "global-exclude-unrelated": (_global(_OTHER_EXCL), "protected"),
    "maven-exclusion-unrelated": (_maven(_exclusion("com.example.other", "unrelated")), "protected"),
    "maven-plain": (_maven(), "protected"),
    "maven-optional-unrelated": ({**_maven(), "lib/pom.xml": _pom(
        "lib", _dep(_BOOT, "spring-boot-starter-security")
        + _dep("com.example.other", "unrelated", "<optional>true</optional>"))}, "protected"),
}


@pytest.mark.parametrize("name", list(CASES))
def test_build_facts(tmp_path, name):
    files, expected = CASES[name]
    write_tree(tmp_path, files)
    auth, _ = auth_of(tmp_path)
    assert auth["state"] == expected, auth


def test_uncertain_deployer_lowers_protected_to_unknown(tmp_path):
    write_tree(tmp_path, {
        "settings.gradle": "include 'a', 'b', 'web'",
        "a/build.gradle": f"dependencies {{ implementation project(':web')\n {STARTER} }}",
        "b/build.gradle": "if (x) { dependencies { implementation project(':web') } }",
        "web/build.gradle": "", "web/src/main/java/x/C.java": CTL,
        "b/src/main/java/b/App.java": MAIN % "b"})
    auth, _ = auth_of(tmp_path)
    assert auth["state"] == "unknown" and "may deploy" in auth["reason"]


def test_method_security_off_in_one_unit_is_reported(tmp_path):
    ctl = ('package x; @RestController class C { @PreAuthorize("isAuthenticated()") '
           '@PostMapping("/admin") public void a() {} }')
    write_tree(tmp_path, {
        "settings.gradle": "include 'a', 'b', 'web'",
        "a/build.gradle": "dependencies { implementation project(':web') }",
        "b/build.gradle": "dependencies { implementation project(':web') }",
        "web/build.gradle": "", "web/src/main/java/x/C.java": ctl,
        "a/src/main/java/a/App.java": "package a; @EnableMethodSecurity class App {}"})
    auth, fs = auth_of(tmp_path)
    assert auth["state"] == "unprotected"
    found = [f for f in fs if f.check_id == "JAVA-AUTHZ-003"]
    assert len(found) == 1 and " in b," in found[0].description


def test_application_module_in_another_language_is_its_own_unit(tmp_path):
    write_tree(tmp_path, {
        "settings.gradle": "include 'app', 'harness'",
        "app/build.gradle": "", "app/src/main/java/x/C.java": CTL,
        "app/src/main/kotlin/x/App.kt": "fun main() {}",
        "harness/build.gradle": f"dependencies {{ implementation project(':app')\n {STARTER} }}"})
    assert auth_of(tmp_path)[0]["state"] == "unprotected"


def test_unresolved_artifact_id_may_be_any_module(tmp_path):
    files = _maven()
    files["app/pom.xml"] = _pom("app", _dep("com.example", "${which}") + _dep(_BOOT, "spring-boot-starter-security"))
    files["lib/pom.xml"] = _pom("lib")
    files["lib/src/main/java/s/Sec.java"] = chain("s", "permitAll")
    write_tree(tmp_path, files)
    auth, _ = auth_of(tmp_path)
    assert auth["state"] == "unknown" and "${which}" in auth["reason"]


# -- an exclusion on an edge never removes the edge's own target ----------------


def _wide(app_build, lib_build=None, extra=None):
    files = _gradle(app_build, lib_build)
    del files["app/src/main/java/x/C.java"]
    files["lib/src/main/java/x/C.java"] = CTL
    files["app/src/main/java/a/App.java"] = MAIN % "a"
    files.update(extra or {})
    return files


def _wide_maven(app_extra):
    files = _maven(app_extra)
    del files["app/src/main/java/x/C.java"]
    files["lib/src/main/java/x/C.java"] = CTL
    files["app/src/main/java/a/App.java"] = MAIN % "a"
    return files


def _beyond_maven(app_extra):
    """app -> lib -> starter-lib; only starter-lib declares the starter."""
    files = _wide_maven(app_extra)
    files["lib/pom.xml"] = _pom("lib", _dep("com.example", "starter-lib"))
    files["starter-lib/pom.xml"] = _pom("starter-lib", _dep(_BOOT, "spring-boot-starter-security"))
    return files


def _beyond_gradle(app_build):
    return _wide(app_build, "dependencies { implementation project(':starter-lib') }",
                 {"settings.gradle": "include 'app', 'lib', 'starter-lib'",
                  "starter-lib/build.gradle": f"dependencies {{ {STARTER} }}"})


_LIB = "dependencies {{ implementation(project(':lib')) {{ {} }} }}"
_PLAIN_LIB = "dependencies { implementation project(':lib') }"
_NOT_TRANSITIVE = _LIB.format("transitive = false")

EDGE_CASES = {
    "edge-transitive-false": (_wide(_NOT_TRANSITIVE), "unprotected"),
    "global-transitive-false": (_wide("configurations.all { transitive = false }\n" + _PLAIN_LIB), "unprotected"),
    "maven-all": (_wide_maven(_exclusion("*", "*")), "unprotected"),
    # the starter is org.springframework.boot's, so a com.example exclusion leaves it in the app
    "maven-group-keeps-starter": (_wide_maven(_exclusion("com.example", "*")), "protected"),
    "edge-group-keeps-starter": (_wide(_LIB.format("exclude group: 'com.example'")), "protected"),
    "maven-group-cuts-beyond": (_beyond_maven(_exclusion("com.example", "*")), "unprotected"),
    # a Gradle module's group is not known, so the module beyond may or may not be cut
    "edge-group-beyond": (_beyond_gradle(_LIB.format("exclude group: 'com.example'")), "unknown"),
    "transitive-false-cuts-beyond": (_beyond_gradle(_NOT_TRANSITIVE), "unprotected"),
    "edge-names-its-target": (_wide(_LIB.format("exclude module: 'lib'")), "protected"),
    "starter-edge-names-itself": (_wide(
        _PLAIN_LIB, f"dependencies {{ implementation('{_BOOT}:spring-boot-starter-security:3.2.0') "
                    f"{{ {_SEC_EXCL} }} }}"), "protected"),
}


@pytest.mark.parametrize("name", list(EDGE_CASES))
def test_edge_exclusion_keeps_its_target(tmp_path, name):
    files, expected = EDGE_CASES[name]
    write_tree(tmp_path, files)
    auth, fs = auth_of(tmp_path)
    assert auth["state"] == expected, auth
    assert units.units_for(fresh_model(tmp_path), "lib/src/main/java/x/C.java") == ["app"]
    if expected == "unprotected":
        assert [f for f in fs if f.check_id == "JAVA-AUTHZ-001"]


@pytest.mark.parametrize("files", ["gradle", "maven"])
def test_non_transitive_dependency_still_brings_its_own_classes(tmp_path, files):
    if files == "gradle":
        tree = _gradle(f"dependencies {{ {STARTER}\n implementation(project(':lib')) {{ transitive = false }} }}")
    else:
        tree = _maven()
        tree["app/pom.xml"] = _pom("app", _dep(_BOOT, "spring-boot-starter-security")
                                   + _dep("com.example", "lib", _exclusion("*", "*")))
    tree["lib/src/main/java/s/Sec.java"] = chain("s", "permitAll")
    write_tree(tmp_path, tree)
    auth, _ = auth_of(tmp_path)
    assert auth["state"] == "public" and "Sec.java" in auth["source"], auth


def test_named_module_wide_exclusion_still_cuts_a_direct_module(tmp_path):
    write_tree(tmp_path, _wide("configurations.all { exclude group: 'com.example', module: 'lib' }\n" + _PLAIN_LIB))
    assert units.closure(fresh_model(tmp_path), "app").dirs == ["app"]


def test_many_distinct_edge_exclusions_stay_fast(tmp_path):
    n = 300
    files = {"settings.gradle": "include " + ", ".join(f"'m{i}'" for i in range(n))}
    edge = 0
    for i in range(n):
        lines = []
        for k in range(i + 1, min(i + 4, n)):
            edge += 1
            if edge % 3 == 0:
                lines.append(f"implementation(project(':m{k}')) {{ exclude group: 'org.unrelated{edge}' }}")
            else:
                lines.append(f"implementation project(':m{k}')")
        if i == n - 1:
            lines.append(STARTER)
        files[f"m{i}/build.gradle"] = "dependencies {\n" + "\n".join(lines) + "\n}"
        files[f"m{i}/src/main/java/x{i}/C.java"] = (
            f'package x{i}; @RestController class C{i} {{ @PostMapping("/a{i}") public void a() {{}} }}')
    write_tree(tmp_path, files)
    started = time.monotonic()
    m = fresh_model(tmp_path)
    rules_auth.check(m, routes_spring.discover(m))
    assert time.monotonic() - started < 20


# -- a module-wide exclusion of an intermediate module is uncertain for its consumers --

_LIB_DEP = "dependencies { implementation project(':lib') }"


def _through(lib_config, app_starter=True, lib_edge="implementation project(':M')"):
    """app -> lib -> M -> D, D holds a permitAll chain."""
    return {"settings.gradle": "include 'app', 'lib', 'M', 'D'",
            "app/build.gradle": f"dependencies {{ {STARTER if app_starter else ''}\n implementation project(':lib') }}",
            "lib/build.gradle": f"{lib_config}\ndependencies {{ {lib_edge} }}",
            "M/build.gradle": "dependencies { implementation project(':D') }", "D/build.gradle": "",
            "app/src/main/java/x/C.java": CTL, "D/src/main/java/com/example/Sec.java": chain("com.example", "permitAll")}


@pytest.mark.parametrize("config", [
    "configurations.all { transitive = false }",
    "configurations.all { exclude group: 'com.example' }",
])
def test_intermediate_module_wide_exclusion_is_not_a_certain_cut(tmp_path, config):
    write_tree(tmp_path, _through(config))
    auth, _ = auth_of(tmp_path)
    assert auth["state"] == "unknown", auth
    assert "line 1 of the build of module lib" in auth["reason"], auth


def test_intermediate_module_wide_exclusion_of_the_starter_is_uncertain(tmp_path):
    write_tree(tmp_path, {
        "settings.gradle": "include 'app', 'lib', 'starter-lib'",
        "app/build.gradle": _LIB_DEP,
        "lib/build.gradle": f"configurations.all {{ {_SEC_EXCL} }}\n"
                            "dependencies { implementation project(':starter-lib') }",
        "starter-lib/build.gradle": f"dependencies {{ {STARTER} }}",
        "app/src/main/java/x/C.java": CTL})
    auth, _ = auth_of(tmp_path)
    assert auth["state"] == "unknown", auth
    assert "line 1 of the build of module lib" in auth["reason"], auth


@pytest.mark.parametrize("config", [f"configurations.all {{ {_SEC_EXCL} }}",
                                    "configurations.all { exclude module: 'starter-lib' }"])
def test_own_module_wide_exclusion_still_applies(tmp_path, config):
    write_tree(tmp_path, {
        "settings.gradle": "include 'lib', 'starter-lib'",
        "lib/build.gradle": f"{config}\ndependencies {{ implementation project(':starter-lib') }}",
        "starter-lib/build.gradle": f"dependencies {{ {STARTER} }}",
        "lib/src/main/java/x/C.java": CTL, "lib/src/main/java/a/App.java": MAIN % "a"})
    assert auth_of(tmp_path)[0]["state"] == "unprotected"


def test_own_non_transitive_configuration_still_cuts_beyond(tmp_path):
    files = _through("configurations.all { transitive = false }")
    files["lib/build.gradle"] = ("configurations.all { transitive = false }\n"
                                 f"dependencies {{ {STARTER}\n implementation project(':M') }}")
    del files["app/build.gradle"], files["app/src/main/java/x/C.java"]
    files["settings.gradle"] = "include 'lib', 'M', 'D'"
    files["lib/src/main/java/x/C.java"] = CTL
    write_tree(tmp_path, files)
    assert units.closure(fresh_model(tmp_path), "lib").dirs == ["lib", "M"]


def test_intermediate_edge_non_transitive_still_cuts(tmp_path):
    write_tree(tmp_path, _through("", lib_edge="implementation(project(':M')) { transitive = false }"))
    assert auth_of(tmp_path)[0]["state"] == "protected"
