"""The switch-over: the Java engine's analyzers are live, with the older Spring checks inside the
`spring` one."""
from pathlib import Path

import pytest

import main
from checks.javaengine import project
from core.html_report import render_html
from core.registry import get_analyzer
from enumerator import enumerate_target
from javaengine_util import write_tree
from languages.java import detector, spring_analyzer
from languages.java.engine_analyzers import (JavaEngineAnalyzer, JaxRsEngineAnalyzer,
                                             ServletEngineAnalyzer, WebFluxEngineAnalyzer)
from languages.java.spring_combined import SpringCombinedAnalyzer

FIXTURES = Path(__file__).parent / "fixtures" / "java"


def _dep(group, artifact):
    return f"<dependency><groupId>{group}</groupId><artifactId>{artifact}</artifactId></dependency>"


def _pom(*deps):
    return f"<project><dependencies>{''.join(deps)}</dependencies></project>"


_WEB = _dep("org.springframework.boot", "spring-boot-starter-web")


def _java(results):
    return {r.framework: r for r in results if r.language == "java"}


# -- detection and registration ------------------------------------------------

@pytest.mark.parametrize("name, frameworks", [
    ("boot3_app", ["spring"]),
    ("jersey_app", ["jaxrs"]),
    ("mixed_units", ["spring"]),
    ("newer_syntax_app", ["spring"]),
    ("quarkus_app", ["jaxrs"]),
    ("servlet_app", ["servlet"]),
    ("unknown_fw_app", ["java"]),
])
def test_detection_per_fixture(name, frameworks):
    assert detector.detect_frameworks(FIXTURES / name) == frameworks


@pytest.mark.parametrize("files, frameworks", [
    ({"pom.xml": "<project/>", "src/main/java/A.java": "class A {}"}, ["java"]),
    ({"A.java": "class A {}"}, ["java"]),
    # a Spring project without a web layer keeps the older Spring checks
    ({"pom.xml": _pom(_dep("org.springframework.boot", "spring-boot-starter")),
      "src/main/java/A.java": "class A {}"}, ["spring", "java"]),
    ({"pom.xml": _pom(_dep("org.apache.camel", "camel-core")), "src/main/java/A.java": "class A {}"}, ["java"]),
    ({"notes.txt": "x"}, []),
])
def test_detection_fallback(tmp_path, files, frameworks):
    write_tree(tmp_path, files)
    assert detector.detect_frameworks(tmp_path) == frameworks


@pytest.mark.parametrize("framework, cls", [
    ("spring", SpringCombinedAnalyzer), ("webflux", WebFluxEngineAnalyzer), ("jaxrs", JaxRsEngineAnalyzer),
    ("servlet", ServletEngineAnalyzer), ("java", JavaEngineAnalyzer)])
def test_registration(framework, cls):
    assert get_analyzer("java", framework) is cls
    assert (cls.language, cls.framework) == ("java", framework)


@pytest.mark.parametrize("name", sorted(p.name for p in FIXTURES.iterdir() if p.is_dir()))
def test_every_fixture_scans_cleanly(name, monkeypatch, capsys):
    results = enumerate_target(FIXTURES / name)
    for r in _java(results).values():
        assert not any("failed" in n for n in r.notes), r.notes
        assert r.degraded is None
    listed = [(r.file, r.line, r.path, tuple(r.methods)) for res in results for r in res.routes]
    assert len(listed) == len(set(listed))
    monkeypatch.setattr("sys.argv", ["main.py", str(FIXTURES / name)])
    assert main.main() == 0


# -- the combined Spring analyzer ----------------------------------------------

_APP = """package com.example;
import org.springframework.web.bind.annotation.*;
@RestController
class C {
    @GetMapping("/items/{id}")
    String get(@PathVariable Long id) { return ""; }

    @PostMapping("/run")
    void run(@RequestBody Object body, String c) throws Exception { Runtime.getRuntime().exec(c); }
}
"""
_CSRF = """package com.example;
class S { void c(HttpSecurity http) throws Exception { http.csrf().disable(); } }
"""


def test_combined_drops_the_replaced_auth_rules_and_keeps_the_others(tmp_path):
    write_tree(tmp_path, {"pom.xml": _pom(_WEB), "src/main/java/C.java": _APP, "src/main/java/S.java": _CSRF})
    old = spring_analyzer.SpringAnalyzer(tmp_path).analyze()
    project.clear_cache()
    new = SpringCombinedAnalyzer(tmp_path).analyze()
    old_ids = {f.check_id for f in old.findings}
    assert {"AUTH-001", "AUTH-003", "CMD-001", "IDOR-001", "VALID-002"} <= old_ids
    new_ids = {f.check_id for f in new.findings}
    assert not {"AUTH-001", "AUTH-002"} & new_ids
    key = lambda f: (f.check_id, f.file, f.line)  # noqa: E731
    kept = sorted(key(f) for f in old.findings if f.check_id not in ("AUTH-001", "AUTH-002"))
    assert kept == sorted(key(f) for f in new.findings if not f.check_id.startswith("JAVA-"))
    assert "JAVA-AUTHZ-001" in new_ids


def test_route_findings_move_to_the_engine_route(tmp_path):
    write_tree(tmp_path, {"pom.xml": _pom(_WEB), "src/main/java/C.java": _APP})
    result = SpringCombinedAnalyzer(tmp_path).analyze()
    idor = next(f for f in result.findings if f.check_id == "IDOR-001")
    assert idor.route in result.routes and idor.route.path == "/items/{id}"
    assert idor.route.meta["kind"] == "spring"
    body = next(f for f in result.findings if f.check_id == "VALID-002")
    assert body.route in result.routes and body.route.methods == ["POST"]


def test_route_is_cleared_when_no_engine_route_matches(tmp_path):
    write_tree(tmp_path, {"pom.xml": _pom(_WEB), "src/main/java/C.java": _APP,
                          "src/main/resources/application.properties": "server.servlet.context-path=/shop\n"})
    result = SpringCombinedAnalyzer(tmp_path).analyze()
    idor = next(f for f in result.findings if f.check_id == "IDOR-001")
    assert idor.route is None and "Not linked to a route" in idor.description


def test_route_findings_of_a_webflux_app_stay_visible(tmp_path):
    write_tree(tmp_path, {"pom.xml": _pom(_dep("org.springframework.boot", "spring-boot-starter-webflux")),
                          "src/main/java/C.java": _APP})
    results = _java(enumerate_target(tmp_path))
    assert set(results) == {"spring", "webflux"}
    linked = [(name, f) for name, r in results.items() for f in r.findings if f.check_id == "IDOR-001"]
    ((name, idor),) = linked
    assert name == "webflux" and idor.route in results["webflux"].routes


def test_forced_spring_on_webflux_clears_the_route(tmp_path):
    write_tree(tmp_path, {"pom.xml": _pom(_dep("org.springframework.boot", "spring-boot-starter-webflux")),
                          "src/main/java/C.java": _APP})
    project.clear_cache()
    ((result),) = enumerate_target(tmp_path, force_language="java", force_framework="spring")
    idor = next(f for f in result.findings if f.check_id == "IDOR-001")
    assert idor.route is None


def test_engine_verdicts_reach_the_html_report(tmp_path):
    # @PreAuthorize without @EnableMethodSecurity protects nothing: the report must not show it as clean
    write_tree(tmp_path, {"pom.xml": _pom(_WEB), "src/main/java/C.java": (
        "import org.springframework.web.bind.annotation.*;\n"
        '@RestController class C { @PreAuthorize("hasRole(\'A\')") @GetMapping("/a") String a() '
        '{ return ""; } }')})
    results = enumerate_target(tmp_path)
    (route,) = _java(results)["spring"].routes
    assert route.meta["auth_state"] == route.meta["auth"]["state"] != "protected"
    row = render_html(results, tmp_path).split('<tr class="auth-row', 2)[1]
    assert "sev-clean" not in row


def test_unreadable_file_gives_one_review_finding(tmp_path):
    bad = "package com.example;\nclass %s { int f(int i) { return switch (i) { default -> 0; }; } }\n"
    write_tree(tmp_path, {"pom.xml": _pom(_WEB), "src/main/java/B.java": bad % "B",
                          "src/main/java/A.java": bad % "A", "src/main/java/C.java": _APP})
    result = SpringCombinedAnalyzer(tmp_path).analyze()
    unread = [f for f in result.findings if f.check_id == "JAVA-PARSE-002"]
    assert [f.file for f in unread] == ["src/main/java/A.java", "src/main/java/B.java"]
    for f in unread:
        assert f.confidence == "REVIEW" and f.line == 1 and f.file in f.description
        for check in ("IDOR", "mass assignment", "validation", "SQL", "path traversal", "SSRF", "redirect",
                      "CORS", "deserialization", "self-invocation", "XML", "sort"):
            assert check in f.description, check


def test_old_analyzer_crash_is_reported_and_engine_results_stay(tmp_path, monkeypatch):
    write_tree(tmp_path, {"pom.xml": _pom(_WEB), "src/main/java/C.java": _APP})
    monkeypatch.setattr(spring_analyzer.SpringAnalyzer, "analyze", lambda self: 1 / 0)
    result = SpringCombinedAnalyzer(tmp_path).analyze()
    (finding,) = [f for f in result.findings if f.check_id == "JAVA-PARSE-002"]
    assert finding.confidence == "REVIEW" and "ZeroDivisionError" in finding.description
    for check in ("IDOR", "mass assignment", "CSRF", "SQL", "command", "cookie", "actuator"):
        assert check in finding.description, check
    assert "ZeroDivisionError" in result.degraded
    assert {r.path for r in result.routes} == {"/items/{id}", "/run"}
    assert any(f.check_id == "JAVA-AUTHZ-001" for f in result.findings)


def test_non_spring_scan_says_the_other_checks_did_not_run():
    result = _java(enumerate_target(FIXTURES / "jersey_app"))["jaxrs"]
    assert any("Spring projects only" in n for n in result.notes)


# -- large expressions -----------------------------------------------------------

_LONG = " + ".join(['"a"'] * 5000)
_CONCAT = {
    "servlet": ('import jakarta.servlet.http.*;\nimport jakarta.servlet.annotation.WebServlet;\n'
                '@WebServlet("/s") public class S extends HttpServlet {\n'
                f'  protected void doGet(HttpServletRequest q, HttpServletResponse r) {{ String x = {_LONG}; }} }}'),
    "servlet_field": ('import jakarta.servlet.http.*;\nimport jakarta.servlet.annotation.WebServlet;\n'
                      '@WebServlet("/s") public class S extends HttpServlet {\n'
                      f'  static final String X = {_LONG};\n'
                      '  public void init() { getServletContext().addServlet("n", X); }\n'
                      '  protected void doGet(HttpServletRequest q, HttpServletResponse r) { } }'),
    "jaxrs": f'import jakarta.ws.rs.*;\n@Path("/s") public class S {{ @GET public String g() {{ return {_LONG}; }} }}',
    "spring": ('import org.springframework.web.bind.annotation.*;\n'
               f'@RestController public class S {{ @GetMapping("/s") String g() {{ return {_LONG}; }} }}'),
}


@pytest.mark.parametrize("shape", list(_CONCAT))
def test_long_concatenation_keeps_the_routes(tmp_path, shape):
    write_tree(tmp_path, {"src/main/java/S.java": _CONCAT[shape]})
    results = _java(enumerate_target(tmp_path))
    assert any(r.path == "/s" for res in results.values() for r in res.routes)
    for res in results.values():
        assert not any("failed" in n for n in res.notes), res.notes
    if shape == "spring":
        # the older parser's own walk is recursive: it says which checks did not run
        assert any(f.check_id == "JAVA-PARSE-002" for f in results["spring"].findings)


# -- newer syntax ------------------------------------------------------------------

def test_newer_syntax_routes_have_a_login_state():
    result = _java(enumerate_target(FIXTURES / "newer_syntax_app"))["spring"]
    got = {r.path: r.meta["auth"]["state"] for r in result.routes}
    assert sorted(got) == ["/pattern", "/record", "/sealed/{id}", "/switch/{id}", "/textblock"]
    assert all(s in ("protected", "public", "unprotected", "unknown") for s in got.values())
    unread = [f.file for f in result.findings if f.check_id == "JAVA-PARSE-002"]
    assert "src/main/java/com/example/SwitchController.java" in unread
    assert len(unread) == len(set(unread))


def test_forced_spring_keeps_the_entry_points_of_a_project_without_a_web_layer(tmp_path):
    write_tree(tmp_path, {"J.java": 'class J { @Scheduled(cron = "0 0 * * * *") void run() {} }'})
    project.clear_cache()
    (result,) = enumerate_target(tmp_path, force_language="java", force_framework="spring")
    assert [e.kind for e in result.entry_points] == ["Scheduled"]
