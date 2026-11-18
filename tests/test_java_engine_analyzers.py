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
    (tmp_path / "pom.xml").write_text("<project><dependencies><dependency><artifactId>spring-boot-starter-webflux</artifactId></dependency></dependencies></project>", encoding="utf-8")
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
    (tmp_path / "pom.xml").write_text("<project><dependencies><dependency><artifactId>spring-boot-starter-webflux</artifactId></dependency></dependencies></project>", encoding="utf-8")
    (tmp_path / "J.java").write_text('class J { @Scheduled(cron = "0 0 * * * *") void run() {} }', encoding="utf-8")
    project.clear_cache()
    assert WebFluxEngineAnalyzer(tmp_path).analyze().entry_points != []
    assert SpringEngineAnalyzer(tmp_path).analyze().entry_points == []


_FLUX_POM = "<project><dependencies><dependency><artifactId>spring-boot-starter-webflux</artifactId></dependency></dependencies></project>"
_WEB_POM = _FLUX_POM.replace("<dependencies>", "<dependencies><dependency><artifactId>spring-boot-starter-web</artifactId></dependency>")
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
