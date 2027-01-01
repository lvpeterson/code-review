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
    assert tt.lookup_sanitizer("java.lang.Integer", "parseInt", [])[0].cleans == tt.ALL
    assert tt.lookup_sanitizer("java.nio.file.Path", "getFileName", [])[0].cleans == frozenset({"path"})
    flows = {(p.src, p.dst) for p in tt.lookup_propagators("java.lang.StringBuilder", "append", [])}
    assert flows == {("args", "recv"), ("args", "ret"), ("recv", "ret")}
    assert tt.is_unknown_call("java.lang.reflect.Method", "invoke", [])
    assert not tt.is_unknown_call("com.example.Method", "invoke", [])


def test_rows_are_well_formed():
    for sink in tt.SINKS:
        assert sink.cls in tt.ALL and sink.severity in ("high", "medium", "low") and "." in sink.type
        assert sink.ctor == (sink.method == "<init>")
    assert {s.rule for s in tt.SINKS} == {f"JAVA-INJ-00{n}" for n in range(1, 9)} | {
        "JAVA-PATH-001", "JAVA-SSRF-001", "JAVA-REDIR-001", "JAVA-XSS-002", "JAVA-DESER-001", "JAVA-XXE-001"}
    for p in tt.PROPAGATORS:
        assert p.src in ("recv", "args") or p.src.startswith("arg")
        assert p.dst in ("ret", "recv")


@pytest.mark.parametrize("template", [
    "JdbcTemplate", "JdbcOperations", "namedparam.NamedParameterJdbcTemplate",
    "namedparam.NamedParameterJdbcOperations"])
def test_batch_update_checks_every_string_argument(template):
    hit, = tt.lookup_sinks("org.springframework.jdbc.core." + template, "batchUpdate", [], False)
    assert (hit.cls, hit.args, hit.detail) == ("sql", None, "strings")


@pytest.mark.parametrize("method", ["copy", "move"])
def test_copy_and_move_check_paths_only(method):
    hit, = tt.lookup_sinks("java.nio.file.Files", method, [], False)
    assert (hit.args, hit.detail) == ((0, 1), "paths")


def test_files_writes_and_reads_are_sinks():
    for method in ("setPosixFilePermissions", "setAttribute", "setOwner", "setLastModifiedTime"):
        assert tt.lookup_sinks("java.nio.file.Files", method, [], False)[0].args == (0,), method
    assert tt.lookup_sinks("java.nio.file.Files", "mismatch", [], False)[0].args == (0, 1)


def test_archive_entry_and_argument_positions():
    assert tt.lookup_source("org.apache.commons.compress.archivers.ArchiveEntry", "getName", [])[0].kind == "archive"
    assert tt.lookup_sinks("org.apache.commons.exec.CommandLine", "parse", [], False)[0].args == (0, 1)
    simple = "org.apache.hc.client5.http.async.methods.SimpleHttpRequest"
    assert tt.lookup_sinks(simple, "create", [], False)[0].args == (1, 2)
    assert tt.lookup_sinks(simple, "<init>", [], True)[0].args == (1, 2)
    assert tt.lookup_sinks("org.apache.hc.core5.http.message.BasicClassicHttpRequest", "<init>", [], True)[0].args == (1, 2)


def test_sanitizers_need_a_qualified_name():
    for type_q, method in [("Integer", "parseInt"), ("UUID", "fromString"), ("FilenameUtils", "getName"),
                           ("Path", "getFileName")]:
        assert not tt.lookup_sanitizer(type_q, method, []), type_q
    assert tt.lookup_sanitizer("com.example.SafeNames", "getName", ["org.apache.commons.io.FilenameUtils"])
    # Sinks, sources and propagators keep the unique-simple-name fallback.
    assert tt.lookup_sinks("JdbcTemplate", "query", [], False)
    assert tt.lookup_source("ZipEntry", "getName", [])
    assert tt.lookup_propagators("StringBuilder", "append", [])


_W = "org.springframework.web."
_JAXRS = "jakarta.ws.rs."
_HC = "org.apache.hc.client5.http."


@pytest.mark.parametrize("type_q,method,ctor,cls", [
    # Sources.
    ("jakarta.servlet.http.HttpServletRequest", "getParameter", False, "source"),
    ("jakarta.servlet.http.HttpServletRequest", "getHeader", False, "source"),
    ("jakarta.servlet.http.HttpServletRequest", "getCookies", False, "source"),
    ("jakarta.servlet.http.HttpServletRequest", "getReader", False, "source"),
    ("jakarta.servlet.http.Cookie", "getValue", False, "source"),
    (_W + "multipart.MultipartFile", "getOriginalFilename", False, "source"),
    (_W + "reactive.function.server.ServerRequest", "pathVariable", False, "source"),
    (_W + "reactive.function.server.ServerRequest", "bodyToMono", False, "source"),
    ("org.springframework.http.server.reactive.ServerHttpRequest", "getQueryParams", False, "source"),
    (_W + "server.ServerWebExchange", "getFormData", False, "source"),
    (_JAXRS + "core.UriInfo", "getQueryParameters", False, "source"),
    (_JAXRS + "core.HttpHeaders", "getHeaderString", False, "source"),
    (_JAXRS + "container.ContainerRequestContext", "getEntityStream", False, "source"),
    ("java.util.jar.JarEntry", "getName", False, "source"),
    # SQL.
    ("java.sql.Statement", "addBatch", False, "sql"),
    ("java.sql.Connection", "prepareCall", False, "sql"),
    (JDBC, "update", False, "sql"),
    ("org.springframework.jdbc.core.simple.JdbcClient", "sql", False, "sql"),
    ("jakarta.persistence.EntityManager", "createNativeQuery", False, "sql"),
    ("org.hibernate.Session", "createSQLQuery", False, "sql"),
    ("org.jooq.impl.DSL", "condition", False, "sql"),
    ("org.jooq.DSLContext", "fetch", False, "sql"),
    ("org.jooq.DSLContext", "fetchOne", False, "sql"),
    ("org.jooq.DSLContext", "fetchAny", False, "sql"),
    ("org.jooq.DSLContext", "fetchSingle", False, "sql"),
    ("org.jooq.DSLContext", "fetchOptional", False, "sql"),
    ("org.jooq.DSLContext", "fetchStream", False, "sql"),
    ("org.jooq.DSLContext", "fetchLazy", False, "sql"),
    ("org.jooq.DSLContext", "fetchValue", False, "sql"),
    ("org.jooq.DSLContext", "fetchMany", False, "sql"),
    # Command.
    ("java.lang.Runtime", "exec", False, "cmd"),
    ("java.lang.ProcessBuilder", "<init>", True, "cmd"),
    ("java.lang.ProcessBuilder", "command", False, "cmd"),
    ("org.apache.commons.exec.CommandLine", "parse", False, "cmd"),
    # Path.
    ("java.io.FileOutputStream", "<init>", True, "path"),
    ("java.io.RandomAccessFile", "<init>", True, "path"),
    ("java.nio.file.Files", "newInputStream", False, "path"),
    ("java.io.File", "delete", False, "path"),
    ("java.io.File", "listFiles", False, "path"),
    ("java.io.File", "renameTo", False, "path"),
    ("org.springframework.core.io.ResourceLoader", "getResource", False, "path"),
    ("org.springframework.core.io.FileSystemResource", "<init>", True, "path"),
    ("jakarta.servlet.ServletContext", "getResourceAsStream", False, "path"),
    (_W + "multipart.MultipartFile", "transferTo", False, "path"),
    # SSRF.
    (_W + "client.RestTemplate", "getForObject", False, "ssrf"),
    (_W + "reactive.function.client.WebClient.RequestHeadersUriSpec", "uri", False, "ssrf"),
    (_W + "reactive.function.client.WebClient.Builder", "baseUrl", False, "ssrf"),
    ("java.net.URL", "openConnection", False, "ssrf"),
    ("java.net.URL", "openStream", False, "ssrf"),
    ("java.net.http.HttpRequest", "newBuilder", False, "ssrf"),
    (_HC + "classic.methods.HttpGet", "<init>", True, "ssrf"),
    (_HC + "classic.methods.HttpPost", "<init>", True, "ssrf"),
    ("okhttp3.Request.Builder", "url", False, "ssrf"),
    (_JAXRS + "client.Client", "target", False, "ssrf"),
    (_HC + "async.methods.SimpleRequestBuilder", "get", False, "ssrf"),
    (_HC + "async.methods.SimpleRequestBuilder", "post", False, "ssrf"),
    (_HC + "async.methods.SimpleRequestBuilder", "put", False, "ssrf"),
    (_HC + "async.methods.SimpleRequestBuilder", "delete", False, "ssrf"),
    (_HC + "async.methods.SimpleRequestBuilder", "patch", False, "ssrf"),
    (_HC + "async.methods.SimpleRequestBuilder", "head", False, "ssrf"),
    (_HC + "async.methods.SimpleRequestBuilder", "options", False, "ssrf"),
    (_HC + "async.methods.SimpleHttpRequest", "create", False, "ssrf"),
    (_HC + "async.methods.SimpleHttpRequest", "<init>", True, "ssrf"),
    ("org.apache.hc.core5.http.message.BasicClassicHttpRequest", "<init>", True, "ssrf"),
])
def test_spec_shapes_have_rows(type_q, method, ctor, cls):
    if cls == "source":
        assert tt.lookup_source(type_q, method, [])
    else:
        assert [s.cls for s in tt.lookup_sinks(type_q, method, [], ctor)] == [cls]
