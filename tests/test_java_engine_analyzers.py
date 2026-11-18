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
    assert {r.meta["auth"]["state"] for r in result.routes} >= {"protected", "public", "unknown"}
    assert any(e.kind == "KafkaListener" for e in result.entry_points)
    assert any("syntax errors" in n for n in result.notes)
    assert all(f.check_id.startswith("JAVA-") for f in result.findings)


def test_webflux_analyzer_gets_only_webflux_routes(tmp_path):
    (tmp_path / "pom.xml").write_text("<project><dependencies><dependency><artifactId>spring-boot-starter-webflux</artifactId></dependency></dependencies></project>")
    src = tmp_path / "src/main/java/com/x"; src.mkdir(parents=True)
    (src / "R.java").write_text('package com.x; @RestController class R { @GetMapping("/r") Mono<String> r() { return null; } }')
    project.clear_cache()
    assert [r.path for r in WebFluxEngineAnalyzer(tmp_path).find_routes()] == ["/r"]
    assert SpringEngineAnalyzer(tmp_path).find_routes() == []


def test_failing_rule_module_becomes_a_note(tmp_path, monkeypatch):
    from checks.javaengine import rules_auth
    (tmp_path / "A.java").write_text('@RestController class A { @GetMapping("/a") String a() { return ""; } }')
    project.clear_cache()
    monkeypatch.setattr(rules_auth, "check", lambda *a: 1 / 0)
    result = SpringEngineAnalyzer(tmp_path).analyze()
    assert any("rules_auth failed (ZeroDivisionError" in n for n in result.notes)


def test_missing_grammar_is_reported(tmp_path, monkeypatch):
    from checks.javaengine import ts
    (tmp_path / "A.java").write_text("class A {}")
    monkeypatch.setattr(ts, "unavailable_reason", lambda: "tree-sitter-java not installed")
    project.clear_cache()
    result = SpringEngineAnalyzer(tmp_path).analyze()
    assert result.routes == [] and result.degraded and any("Java not analyzed" in n for n in result.notes)


def test_entry_points_follow_the_owning_analyzer(tmp_path):
    (tmp_path / "pom.xml").write_text("<project><dependencies><dependency><artifactId>spring-boot-starter-webflux</artifactId></dependency></dependencies></project>")
    (tmp_path / "J.java").write_text('class J { @Scheduled(cron = "0 0 * * * *") void run() {} }')
    project.clear_cache()
    assert WebFluxEngineAnalyzer(tmp_path).analyze().entry_points != []
    assert SpringEngineAnalyzer(tmp_path).analyze().entry_points == []
