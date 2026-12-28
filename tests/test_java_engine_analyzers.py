from pathlib import Path
from core.registry import all_registered
from languages.java.engine_analyzers import SpringEngineAnalyzer, WebFluxEngineAnalyzer
from checks.javaengine import project

FIXTURE = Path(__file__).parent / "fixtures" / "java" / "boot3_app"


def test_not_registered_yet():
    assert ("java", "spring") in all_registered()          # the old analyzer
    from core.registry import get_analyzer
    assert get_analyzer("java", "spring").__name__ == "SpringAnalyzer"


def test_fixture_app_end_to_end():
    project.clear_cache()
    result = SpringEngineAnalyzer(FIXTURE).analyze()
    assert result.framework == "spring" and result.api_surface is True
    states = {r.path: (r.meta["auth"]["state"], r.meta["auth"]["source"]) for r in result.routes}
    # context path /shop is excluded from matcher paths; apiChain owns /api/**, webChain the rest
    assert states["/shop/api/public/ping"][0] == "public" and "apiChain" in states["/shop/api/public/ping"][1]
    assert states["/shop/api/items/{id}"][0] == "protected" and "apiChain" in states["/shop/api/items/{id}"][1]
    assert states["/shop/api/items"][0] == "protected" and "apiChain" in states["/shop/api/items"][1]
    assert states["/shop/broken"][0] == "unknown"
    assert any(e.kind == "KafkaListener" for e in result.entry_points)
    assert any("syntax errors" in n for n in result.notes)
    assert all(f.check_id.startswith("JAVA-") for f in result.findings)


def test_webflux_analyzer_gets_only_webflux_routes(tmp_path):
    (tmp_path / "pom.xml").write_text("<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-webflux</artifactId></dependency></dependencies></project>", encoding="utf-8")
    src = tmp_path / "src/main/java/com/x"; src.mkdir(parents=True)
    (src / "R.java").write_text('package com.x; @RestController class R { @GetMapping("/r") Mono<String> r() { return null; } }', encoding="utf-8")
    project.clear_cache()
    assert [r.path for r in WebFluxEngineAnalyzer(tmp_path).find_routes()] == ["/r"]
    assert SpringEngineAnalyzer(tmp_path).find_routes() == []


def test_failing_rule_module_becomes_a_note(tmp_path, monkeypatch):
    from checks.javaengine import rules_auth
    (tmp_path / "A.java").write_text('@RestController class A { @GetMapping("/a") String a() { return ""; } }', encoding="utf-8")
    project.clear_cache()
    monkeypatch.setattr(rules_auth, "check", lambda *a: 1 / 0)
    result = SpringEngineAnalyzer(tmp_path).analyze()
    assert any("rules_auth failed (ZeroDivisionError" in n for n in result.notes)


def test_missing_grammar_is_reported(tmp_path, monkeypatch):
    from checks.javaengine import ts
    (tmp_path / "A.java").write_text("class A {}", encoding="utf-8")
    monkeypatch.setattr(ts, "unavailable_reason", lambda: "tree-sitter-java not installed")
    project.clear_cache()
    result = SpringEngineAnalyzer(tmp_path).analyze()
    assert result.routes == [] and result.degraded and any("Java not analyzed" in n for n in result.notes)


def test_entry_points_follow_the_owning_analyzer(tmp_path):
    (tmp_path / "pom.xml").write_text("<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-webflux</artifactId></dependency></dependencies></project>", encoding="utf-8")
    (tmp_path / "J.java").write_text('class J { @Scheduled(cron = "0 0 * * * *") void run() {} }', encoding="utf-8")
    project.clear_cache()
    assert WebFluxEngineAnalyzer(tmp_path).analyze().entry_points != []
    assert SpringEngineAnalyzer(tmp_path).analyze().entry_points == []


_FLUX_POM = "<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-webflux</artifactId></dependency></dependencies></project>"
_WEB_POM = _FLUX_POM.replace("<dependencies>", "<dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency>")
_SELF = ("package com.x;\n"
         "class S { @Transactional void b() {} void a() { b(); } }\n"
         "class M { @PreAuthorize(\"hasRole('A')\") String m() { return \"\"; } }\n")


def _route_less(tmp_path, pom):
    (tmp_path / "pom.xml").write_text(pom, encoding="utf-8")
    (tmp_path / "S.java").write_text(_SELF, encoding="utf-8")
    project.clear_cache()
    ids = lambda r: {f.check_id for f in r.findings}  # noqa: E731
    return ids(SpringEngineAnalyzer(tmp_path).analyze()), ids(WebFluxEngineAnalyzer(tmp_path).analyze())


def test_route_less_findings_go_to_webflux_in_a_webflux_only_project(tmp_path):
    spring, flux = _route_less(tmp_path, _FLUX_POM)
    assert "JAVA-AUTHZ-005" in flux and "JAVA-AUTHZ-005" not in spring
    assert "JAVA-AUTHZ-003" in flux and "JAVA-AUTHZ-003" not in spring


def test_route_less_findings_go_to_spring_when_both_artifacts_are_present(tmp_path):
    spring, flux = _route_less(tmp_path, _WEB_POM)
    assert "JAVA-AUTHZ-005" in spring and "JAVA-AUTHZ-005" not in flux
    assert "JAVA-AUTHZ-003" in spring and "JAVA-AUTHZ-003" not in flux


_TWO = ('@RestController class A {\n'
        '  @GetMapping("/a") String a() { return ""; }\n'
        '  @GetMapping("/b") String b() { return ""; }\n}\n')


def test_one_failing_route_resolution_is_unknown_and_degrades(tmp_path, monkeypatch):
    from checks.javaengine import auth
    (tmp_path / "A.java").write_text(_TWO, encoding="utf-8")
    project.clear_cache()
    real = auth.resolve

    def flaky(model, sec, route):
        if route.handler_name == "a":
            raise ValueError("boom")
        return real(model, sec, route)
    monkeypatch.setattr(auth, "resolve", flaky)
    result = SpringEngineAnalyzer(tmp_path).analyze()
    by = {r.handler_name: r for r in result.routes}
    assert by["a"].meta["auth"]["state"] == "unknown"
    assert by["a"].meta["auth"]["reason"] == "auth resolution failed: ValueError"
    review = [f for f in result.findings if f.check_id == "JAVA-AUTHZ-001" and f.route is by["a"]]
    assert review and review[0].confidence == "REVIEW"
    assert any(f.route is by["b"] for f in result.findings)  # the other route still reports
    assert result.degraded and "auth resolution" in result.degraded
    assert any("auth resolution of a" in n and "ValueError" in n for n in result.notes)


def test_failing_method_security_and_self_invocation_are_separate_notes(tmp_path, monkeypatch):
    from checks.javaengine import rules_auth
    (tmp_path / "A.java").write_text(_TWO, encoding="utf-8")
    project.clear_cache()
    monkeypatch.setattr(rules_auth, "_method_security_findings", lambda *a: 1 / 0)
    monkeypatch.setattr(rules_auth, "check_self_invocation", lambda *a: [][0])
    result = SpringEngineAnalyzer(tmp_path).analyze()
    assert any("method security check failed (ZeroDivisionError" in n for n in result.notes)
    assert any("self-invocation check failed (IndexError" in n for n in result.notes)
    assert any(f.check_id == "JAVA-AUTHZ-001" for f in result.findings)  # routes still resolved
    assert result.degraded


def test_failing_discovery_degrades_both_analyzers(tmp_path, monkeypatch):
    from checks.javaengine import routes_spring
    (tmp_path / "A.java").write_text(_TWO, encoding="utf-8")
    project.clear_cache()
    monkeypatch.setattr(routes_spring, "discover", lambda m: 1 / 0)
    spring = SpringEngineAnalyzer(tmp_path).analyze()
    flux = WebFluxEngineAnalyzer(tmp_path).analyze()
    assert spring.degraded and "routes_spring failed" in spring.degraded
    assert flux.degraded and "routes_spring failed" in flux.degraded


def test_late_entry_point_failure_note_is_reported(tmp_path, monkeypatch):
    from checks.javaengine import entry_points
    (tmp_path / "A.java").write_text(_TWO, encoding="utf-8")
    project.clear_cache()
    monkeypatch.setattr(entry_points, "find", lambda m: 1 / 0)
    first = WebFluxEngineAnalyzer(tmp_path).analyze()   # not the owner: takes the notes first
    second = SpringEngineAnalyzer(tmp_path).analyze()   # the owner: its entry-point crash is late
    assert not any("entry_points failed" in n for n in first.notes)
    assert any("entry_points failed" in n for n in second.notes)
    assert second.degraded and "entry_points failed" in second.degraded
