from pathlib import Path

import pytest

from checks.javaengine import project
from core.owasp_web import tag_results
from core.registry import all_registered, get_analyzer
from languages.java import engine_analyzers as E
from tests.javaengine_util import write_tree

FIX = Path(__file__).parent / "fixtures" / "java"
ALL = (E.SpringEngineAnalyzer, E.WebFluxEngineAnalyzer, E.JaxRsEngineAnalyzer, E.ServletEngineAnalyzer,
       E.JavaEngineAnalyzer)


def scan(name):
    project.clear_cache()
    res = {c.framework: c(FIX / name).analyze() for c in ALL}
    tag_results(res.values())
    return res


def scan_tree(root, files):
    write_tree(root, files)
    project.clear_cache()
    return {c.framework: c(root).analyze() for c in ALL}


def states(result):
    return {(r.methods[0], r.path): r.meta["auth"]["state"] for r in result.routes}


def test_registered_for_every_framework():
    assert get_analyzer("java", "spring").__name__ == "SpringCombinedAnalyzer"
    assert [f for lang, f in all_registered() if lang == "java"] == ["java", "jaxrs", "servlet", "spring", "webflux"]


@pytest.mark.parametrize("app,framework,want", [
    ("quarkus_app", "jaxrs", {("GET", "/api/public/ping"): "public", ("POST", "/api/orders"): "protected",
                              ("GET", "/api/reports"): "protected", ("GET", "/api/status"): "unprotected"}),
    ("jersey_app", "jaxrs", {("GET", "/rest/admin"): "unknown", ("GET", "/rest/me"): "protected",
                             ("GET", "/rest/open"): "unprotected"}),
    ("servlet_app", "servlet", {("GET", "/admin/users"): "protected", ("POST", "/admin/users"): "unprotected",
                                ("GET", "/account"): "unknown", ("GET", "/health"): "unprotected"}),
    ("mixed_units", "spring", {("GET", "/catalog"): "unprotected"}),
])
def test_app_states(app, framework, want):
    res = scan(app)
    assert states(res[framework]) == want
    assert all(not res[f].routes for f in res if f != framework)


def test_servlet_app_findings_and_tags():
    fs = [f for r in scan("servlet_app").values() for f in r.findings]
    by = {f.check_id: f for f in fs}
    assert by["JAVA-AUTHZ-007"].file.endswith("WEB-INF/web.xml") and by["JAVA-AUTHZ-007"].line > 1
    assert "JAVA-AUTHZ-002" in by and all(f.owasp.get("2025") and f.owasp.get("2021") for f in fs)


def _code(findings):
    """The findings about code: a build with dependencies also says that advisories were not checked."""
    return [f.check_id for f in findings if not f.check_id.startswith("JAVA-SCA-")]


def test_unknown_framework_app_is_never_empty():
    res = scan("unknown_fw_app")
    assert _code(res["java"].findings) == ["JAVA-FW-001"]
    assert all(not r.findings for n, r in res.items() if n != "java")


def test_apps_without_routes_of_their_own_say_so():
    fw = [f for f in scan("mixed_units")["spring"].findings if f.check_id == "JAVA-FW-001"]
    assert [f.file.split("/")[0] for f in fw] == ["admin-app", "public-app"]
    assert all(f.confidence == "REVIEW" and "Other modules of this scan have routes" in f.description for f in fw)


def test_each_finding_and_entry_point_is_reported_once():
    for app in ("quarkus_app", "jersey_app", "servlet_app", "mixed_units", "boot3_app"):
        res = scan(app).values()
        keys = [(f.check_id, f.file, f.line, f.route.path if f.route else "",
                 tuple(f.route.methods) if f.route else ()) for r in res for f in r.findings]
        eps = [(e.kind, e.file, e.line) for r in res for e in r.entry_points]
        assert len(keys) == len(set(keys)) and len(eps) == len(set(eps)), app


def test_output_is_deterministic():
    def snap():
        return [[(f.check_id, f.file, f.line, f.description) for f in r.findings] + [r.path for r in r.routes]
                + r.notes for r in scan("mixed_units").values()]
    assert snap() == snap()


def test_filters_are_entry_points():
    eps = [e for r in scan("servlet_app").values() for e in r.entry_points]
    assert [(e.kind, e.detail, e.handler_name) for e in eps] == [("Filter", "urlPatterns=/legacy/*", "doFilter")]
    eps = [e for r in scan("jersey_app").values() for e in r.entry_points]
    assert [(e.kind, e.detail, e.handler_name) for e in eps] == [
        ("ContainerRequestFilter", "nameBinding=SignedIn", "filter")]


def test_filter_detail_from_servlet_names_and_server_request_filter(tmp_path):
    res = scan_tree(tmp_path, {
        "src/main/webapp/WEB-INF/web.xml":
            "<web-app><filter><filter-name>f</filter-name><filter-class>com.example.F</filter-class></filter>"
            "<filter-mapping><filter-name>f</filter-name><servlet-name>api</servlet-name></filter-mapping></web-app>",
        "src/main/java/com/example/F.java":
            "package com.example;\nimport jakarta.servlet.http.HttpFilter;\n"
            "public class F extends HttpFilter {\n  public void doFilter(Object a, Object b, Object c) {}\n}\n",
        "src/main/java/com/example/G.java":
            "package com.example;\nimport org.jboss.resteasy.reactive.server.ServerRequestFilter;\n"
            "public class G {\n  @ServerRequestFilter\n  public void check() {}\n}\n",
    })
    eps = [(e.kind, e.detail, e.handler_name) for r in res.values() for e in r.entry_points]
    assert eps == [("Filter", "servletNames=api", "doFilter"), ("ContainerRequestFilter", "", "check")]


def test_unresolved_route_is_never_protected(tmp_path):
    res = scan_tree(tmp_path, {
        "src/main/webapp/WEB-INF/web.xml":
            "<web-app><security-constraint><web-resource-collection><url-pattern>/*</url-pattern>"
            "</web-resource-collection><auth-constraint><role-name>a</role-name></auth-constraint>"
            "</security-constraint><login-config><auth-method>BASIC</auth-method></login-config></web-app>",
        "src/main/java/com/example/R.java":
            "package com.example;\nimport jakarta.ws.rs.*;\nimport jakarta.annotation.security.RolesAllowed;\n"
            "@Path(Unknown.BASE)\n@RolesAllowed(\"a\")\npublic class R {\n  @GET\n  public String g() { return \"\"; }\n}\n",
        "src/main/java/com/example/S.java":
            "package com.example;\nimport jakarta.servlet.annotation.WebServlet;\n"
            "import jakarta.servlet.http.*;\n@WebServlet(Unknown.PATH)\npublic class S extends HttpServlet {\n"
            "  protected void doGet(HttpServletRequest q, HttpServletResponse s) {}\n}\n",
    })
    routes = [r for x in res.values() for r in x.routes]
    assert {r.meta["kind"] for r in routes} == {"jaxrs", "servlet"} and all("auth" in r.meta for r in routes)
    unsure = [r for r in routes if r.meta.get("auth_unresolved") or r.meta.get("path_unresolved")]
    assert unsure and all(r.meta["auth"]["state"] in ("unknown", "unprotected") for r in unsure)


def test_crashing_auth_rules_leave_every_route_unknown(monkeypatch):
    from checks.javaengine import rules_auth
    monkeypatch.setattr(rules_auth, "check", lambda *a: 1 / 0)
    res = scan("quarkus_app")
    assert set(states(res["jaxrs"]).values()) == {"unknown"}
    assert all("rules_auth" in r.degraded for r in res.values())


def test_crashing_route_step_degrades_every_result(monkeypatch):
    from checks.javaengine import routes_jaxrs
    monkeypatch.setattr(routes_jaxrs, "discover", lambda m: 1 / 0)
    res = scan("servlet_app")
    assert all("routes_jaxrs" in r.degraded for r in res.values())
    assert res["servlet"].routes       # the other extractors are still listed


def test_crashing_detection_keeps_an_owner(monkeypatch):
    from checks.javaengine import frameworks
    monkeypatch.setattr(frameworks, "detect", lambda m: 1 / 0)
    res = scan("unknown_fw_app")
    assert _code(res["java"].findings) == ["JAVA-FW-001"]


def test_kotlin_only_tree_without_a_build_file_keeps_its_finding(tmp_path):
    res = scan_tree(tmp_path, {"src/main/kotlin/com/example/C.kt":
                               "package com.example\nimport org.springframework.web.bind.annotation.GetMapping\n"
                               "class C { @GetMapping(\"/a\") fun a() = 1 }\n"})
    assert [f.check_id for f in res["java"].findings] == ["JAVA-FW-001"]


def test_missing_grammar_is_one_parse_finding_in_the_owner(tmp_path, monkeypatch):
    from checks.javaengine import ts
    monkeypatch.setattr(ts, "unavailable_reason", lambda: "tree-sitter-java not installed")
    res = scan_tree(tmp_path, {"A.java": "class A {}"})
    assert [f.check_id for f in res["java"].findings] == ["JAVA-PARSE-001"]
    assert all(not r.findings for n, r in res.items() if n != "java")
    assert all(r.degraded and not r.routes and not r.entry_points for r in res.values())
