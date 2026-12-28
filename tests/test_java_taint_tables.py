"""Data tables of the Java taint engine and the OWASP rows of its four rules."""
from __future__ import annotations

import pytest

from checks.javaengine import taint_tables as tt
from core.owasp_web import RULES, owasp_for

JDBC = "org.springframework.jdbc.core.JdbcTemplate"


def test_sink_lookup_by_supertype():
    assert tt.lookup_sinks(JDBC, "query", [], False)
    assert tt.lookup_sinks("com.example.ReportTemplate", "query", [JDBC], False)
    assert not tt.lookup_sinks("com.example.ReportTemplate", "query", [], False)
    hit = tt.lookup_sinks("java.sql.PreparedStatement", "executeQuery", ["java.sql.Statement"], False)
    assert [s.cls for s in hit] == ["sql"]


def test_prepared_statement_setters_are_not_sinks():
    for name in ("setString", "setInt", "setLong", "setObject"):
        assert not tt.lookup_sinks("java.sql.PreparedStatement", name, ["java.sql.Statement"], False)


def test_ids_are_mapped():
    expected = {
        "JAVA-INJ-001": ("A05", "A03", "API8"),
        "JAVA-INJ-003": ("A05", "A03", "API8"),
        "JAVA-PATH-001": ("A01", "A01", None),
        "JAVA-SSRF-001": ("A01", "A10", "API7"),
    }
    for rule, (c25, c21, api) in expected.items():
        assert rule in RULES
        tags = owasp_for(rule, api_surface=True)
        assert tags["2025"].startswith(c25 + ":") and tags["2021"].startswith(c21 + ":")
        assert tags.get("api2023", "").split(":")[0] == (api or "")
    assert "api2023" in owasp_for("JAVA-SSRF-001")


def test_simple_name_matches_only_when_unambiguous():
    assert tt.lookup_sinks("Runtime", "exec", [], False)
    assert tt.lookup_sinks("Request.Builder", "url", [], False)
    assert not tt.lookup_sinks("Builder", "url", [], False)
    assert not tt.lookup_sinks("com.example.Runtime", "exec", [], False)


@pytest.mark.parametrize("type_q", [
    "jakarta.servlet.http.HttpServletRequest", "javax.servlet.http.HttpServletRequest", "HttpServletRequest"])
def test_javax_and_jakarta_are_one_type(type_q):
    assert tt.lookup_source(type_q, "getParameter", [])


@pytest.mark.parametrize("type_q", [
    "org.apache.http.client.methods.HttpGet", "org.apache.hc.client5.http.classic.methods.HttpGet", "HttpGet"])
def test_both_apache_clients_are_sinks(type_q):
    assert tt.lookup_sinks(type_q, "<init>", [], True)


def test_constructor_sinks_are_separate_from_calls():
    assert tt.lookup_sinks("java.io.FileInputStream", "<init>", [], True)
    assert tt.lookup_sinks("java.io.FileInputStream", "FileInputStream", [], True)
    assert not tt.lookup_sinks("java.io.FileInputStream", "read", [], False)
    assert not tt.lookup_sinks("java.lang.Runtime", "exec", [], True)


def test_path_construction_propagates_and_access_is_the_sink():
    for type_q, method, ctor in [("java.nio.file.Paths", "get", False), ("java.nio.file.Path", "of", False),
                                 ("java.nio.file.Path", "resolve", False),
                                 ("java.nio.file.Path", "resolveSibling", False), ("java.io.File", "<init>", True),
                                 ("java.io.File", "toPath", False)]:
        assert not tt.lookup_sinks(type_q, method, [], ctor), method
        assert tt.lookup_propagators(type_q, method, []), method
    assert tt.lookup_sinks("java.nio.file.Files", "readString", [], False)[0].args == (0,)
    assert tt.lookup_sinks("java.nio.file.Files", "copy", [], False)[0].args == (0, 1)
    assert tt.lookup_sinks("java.io.File", "delete", [], False)[0].args == (tt.RECV,)
    assert tt.lookup_sinks("java.net.URL", "openStream", [], False)[0].args == (tt.RECV,)


def test_command_severities():
    assert tt.lookup_sinks("java.lang.Runtime", "exec", [], False)[0].severity == "high"
    builder = tt.lookup_sinks("java.lang.ProcessBuilder", "<init>", [], True)[0]
    assert (builder.args, builder.severity) == (None, "medium")


def test_sources_sanitizers_propagators_and_unknown_calls():
    assert tt.lookup_source("java.util.zip.ZipEntry", "getName", [])[0].kind == "archive"
    assert tt.lookup_source("jakarta.servlet.http.Cookie", "getValue", [])[0].kind == "request"
    assert tt.lookup_sanitizer("Integer", "parseInt", [])[0].cleans == tt.ALL
    assert tt.lookup_sanitizer("java.nio.file.Path", "getFileName", [])[0].cleans == frozenset({"path"})
    flows = {(p.src, p.dst) for p in tt.lookup_propagators("java.lang.StringBuilder", "append", [])}
    assert flows == {("args", "recv"), ("args", "ret"), ("recv", "ret")}
    assert tt.is_unknown_call("java.lang.reflect.Method", "invoke", [])
    assert not tt.is_unknown_call("com.example.Method", "invoke", [])


def test_rows_are_well_formed():
    for sink in tt.SINKS:
        assert sink.cls in tt.ALL and sink.severity in ("high", "medium") and "." in sink.type
        assert sink.ctor == (sink.method == "<init>")
    assert {s.rule for s in tt.SINKS} == {"JAVA-INJ-001", "JAVA-INJ-003", "JAVA-PATH-001", "JAVA-SSRF-001"}
    for p in tt.PROPAGATORS:
        assert p.src in ("recv", "args") or p.src.startswith("arg")
        assert p.dst in ("ret", "recv")
