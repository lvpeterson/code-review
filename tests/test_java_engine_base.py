import pytest
from checks.javaengine import ts
from checks.javaengine.findings import java_finding
from core.owasp_web import owasp_for
from core.allowlist import MISSING_AUTH_IDS

def test_parser_available_and_parses_records():
    assert ts.unavailable_reason() is None
    tree = ts.parse(b"public record Dto(String a) {}")
    assert not tree.root_node.has_error

def test_unavailable_reason_when_grammar_missing(monkeypatch):
    import builtins
    real = builtins.__import__
    def fake(name, *a, **k):
        if name == "tree_sitter_java":
            raise ModuleNotFoundError("No module named 'tree_sitter_java'")
        return real(name, *a, **k)
    monkeypatch.setattr(builtins, "__import__", fake)
    ts._reset_for_tests()
    assert "tree-sitter-java" in ts.unavailable_reason()
    ts._reset_for_tests()

def test_java_finding_rejects_unmapped_ids():
    with pytest.raises(AssertionError):
        java_finding("JAVA-NOPE-001", "low", "t", "d", "a.java", 1)

def test_plan1_ids_are_mapped_and_allowlisted():
    assert owasp_for("JAVA-AUTHZ-001", api_surface=True)["api2023"].startswith("API5")
    assert "JAVA-AUTHZ-001" in MISSING_AUTH_IDS
