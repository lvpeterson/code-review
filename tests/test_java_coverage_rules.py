import pytest
from javaengine_util import write_tree, fresh_model
from checks.javaengine import frameworks, routes_spring, rules_coverage
from core.owasp_web import owasp_for


def pom(group, art):
    return f"<project>\n<dependencies><dependency><groupId>{group}</groupId>\n<artifactId>{art}</artifactId></dependency></dependencies></project>"


def run(root, files):
    write_tree(root, files)
    m = fresh_model(root)
    return m, rules_coverage.check(m, routes_spring.discover(m))


def ids(fs):
    return [(f.check_id, f.severity, f.confidence) for f in fs]


@pytest.mark.parametrize("files,want", [
    ({"src/main/java/A.java": "import org.springframework.web.bind.annotation.*; class A {}"}, ["spring"]),
    ({"pom.xml": pom("org.springframework.boot", "spring-boot-starter-webflux")}, ["webflux", "deps"]),
    ({"src/main/java/A.java": "import jakarta.ws.rs.Path; class A {}"}, ["jaxrs"]),
    ({"pom.xml": pom("io.quarkus", "quarkus-rest")}, ["jaxrs", "deps"]),
    ({"src/main/java/A.java": "import javax.servlet.http.HttpServlet; class A {}"}, ["servlet"]),
    ({"src/main/webapp/WEB-INF/web.xml": "<web-app/>", "src/main/java/A.java": "class A {}"}, ["servlet"]),
    ({"pom.xml": "<project/>", "src/main/java/A.java": "class A {}"}, ["java", "deps"]),
])
def test_detection(tmp_path, files, want):
    write_tree(tmp_path, files)
    assert frameworks.detect(fresh_model(tmp_path)) == want


@pytest.mark.parametrize("files,want", [
    # clients, comments, strings and test scope are not server frameworks
    ({"src/main/java/A.java": "import org.springframework.web.reactive.function.client.WebClient; class A {}"}, ["java"]),
    ({"src/main/java/A.java": "import javax.ws.rs.client.Client; class A {}"}, ["java"]),
    ({"src/main/java/A.java": "// import jakarta.ws.rs.Path;\nclass A { String s = \"jakarta.ws.rs.Path\"; }"}, ["java"]),
    ({"src/main/java/A.java": "import javax.servlet.http.HttpServletRequest; class A {}"}, ["java"]),
    ({"pom.xml": pom("io.quarkus", "quarkus-rest-client")}, ["java", "deps"]),
    ({"src/main/java/A.java": "import javax.servlet.*; class A {}"}, ["servlet"]),
    ({"src/main/java/A.java": "@javax.ws.rs.Path(\"/a\") class A {}"}, ["jaxrs"]),
    ({"lib/x.jar": "", "src/main/java/A.java": "class A {}"}, ["java", "deps"]),
    ({"README.txt": "x"}, []),
])
def test_detection_edges(tmp_path, files, want):
    write_tree(tmp_path, files)
    assert frameworks.detect(fresh_model(tmp_path)) == want


def test_unmodelled_framework_is_reported_beside_spring(tmp_path):
    _, fs = run(tmp_path, {"pom.xml": pom("org.apache.struts", "struts2-core"),
                           "src/main/java/x/C.java": 'package x; import org.springframework.web.bind.annotation.*; @RestController class C { @GetMapping("/a") void a() {} }'})
    assert ids(fs) == [("JAVA-FW-001", "low", "REVIEW")]
    assert (fs[0].file, fs[0].line) == ("pom.xml", 3) and "Struts" in fs[0].description
    assert owasp_for("JAVA-FW-001")["api2023"].startswith("API9")


@pytest.mark.parametrize("name,imp", [
    ("Micronaut", "io.micronaut.http.annotation.Controller"),
    ("Struts 1", "org.apache.struts.action.Action"),
    ("Struts 2", "com.opensymphony.xwork2.ActionSupport"),
    ("JSF", "jakarta.faces.bean.ManagedBean"),
    ("Vaadin", "com.vaadin.flow.router.Route"),
    ("Play", "play.mvc.Controller"),
    ("Vert.x Web", "io.vertx.ext.web.Router"),
    ("Spark", "static spark.Spark.get"),
    ("Spark", "spark.*"),
    ("Javalin", "io.javalin.Javalin"),
    ("Ktor", "io.ktor.server.engine.EmbeddedServer"),
    ("Netty server", "io.netty.bootstrap.*"),
    ("Undertow server", "io.undertow.Undertow"),
    ("gRPC", "io.grpc.stub.StreamObserver"),
    ("com.sun.net.httpserver", "com.sun.net.httpserver.HttpServer"),
    ("Akka/Pekko HTTP", "org.apache.pekko.http.javadsl.Http"),
    ("Helidon SE", "io.helidon.webserver.WebServer"),
    ("JAX-WS", "jakarta.jws.WebService"),
    ("WebSocket endpoint", "jakarta.websocket.server.ServerEndpoint"),
])
def test_unmodelled_by_import(tmp_path, name, imp):
    _, fs = run(tmp_path, {"src/main/java/A.java": f"package x;\nimport {imp};\nclass A {{}}"})
    assert [(f.check_id, f.file, f.line) for f in fs] == [("JAVA-FW-001", "src/main/java/A.java", 2)]
    assert name in fs[0].description


@pytest.mark.parametrize("src", [
    "import io.vertx.ext.web.client.WebClient; class A {}",
    "import io.micronaut.http.client.HttpClient; class A {}",
    "import org.apache.spark.sql.SparkSession; class A { void f(Object spark) { spark.toString(); } }",
    "// import io.javalin.Javalin;\nclass A { String s = \"com.vaadin.flow\"; }",
])
def test_unmodelled_non_matches(tmp_path, src):
    assert run(tmp_path, {"src/main/java/A.java": src})[1] == []


def test_unmodelled_web_xml_and_kotlin(tmp_path):
    _, fs = run(tmp_path / "a", {"src/main/webapp/WEB-INF/web.xml":
        "<web-app>\n<servlet><servlet-name>f</servlet-name>\n<servlet-class>javax.faces.webapp.FacesServlet</servlet-class></servlet></web-app>"})
    assert [(f.check_id, f.line) for f in fs] == [("JAVA-FW-001", 3)]
    _, fs = run(tmp_path / "b", {"src/main/kotlin/A.kt": "import io.ktor.server.engine.*\nfun main() {}"})
    assert [(f.check_id, f.line) for f in fs] == [("JAVA-FW-001", 1)]
    _, fs = run(tmp_path / "c", {"src/test/java/A.java": "import io.javalin.Javalin; class A {}"})
    assert fs == []


def test_unmodelled_dependency_scopes(tmp_path):
    scoped = pom("io.javalin", "javalin").replace("</artifactId>", "</artifactId><scope>test</scope>")
    assert run(tmp_path / "a", {"pom.xml": scoped})[1] == []
    profile = ("<project>\n<profiles><profile><id>p</id><dependencies><dependency><groupId>io.javalin</groupId>\n"
               "<artifactId>javalin</artifactId></dependency></dependencies></profile></profiles></project>")
    _, fs = run(tmp_path / "b", {"pom.xml": profile})
    assert [(f.check_id, f.line) for f in fs] == [("JAVA-FW-001", 3)]
    parent = ("<project><parent><groupId>io.micronaut.platform</groupId><artifactId>micronaut-parent</artifactId>"
              "<version>4</version></parent></project>")
    _, fs = run(tmp_path / "c", {"pom.xml": parent})
    assert [f.check_id for f in fs] == ["JAVA-FW-001"] and "Micronaut" in fs[0].description


def test_main_without_framework_and_plain_library(tmp_path):
    _, fs = run(tmp_path / "a", {"src/main/java/A.java": "class A {\n public static void main(String[] a) {}\n}"})
    assert ids(fs) == [("JAVA-FW-001", "low", "REVIEW")] and fs[0].line == 2
    assert run(tmp_path / "b", {"src/main/java/A.java": "class A {}"})[1] == []
    _, fs = run(tmp_path / "c", {"src/main/java/A.java": "class A {\n void main() {}\n}"})
    assert [f.line for f in fs] == [2]


def test_parse_findings(tmp_path):
    _, fs = run(tmp_path / "a", {"src/main/java/G.java": "}}}} not java {{{{"})
    assert ids(fs) == [("JAVA-PARSE-001", "high", "REVIEW")]
    _, fs = run(tmp_path / "b", {"src/main/java/x/C.java":
        'package x; import org.springframework.web.bind.annotation.*;\n@RestController class C {\n @GetMapping("/bad") public String b() { return ((( ; }\n}'})
    got = [f for f in fs if f.check_id == "JAVA-PARSE-001"]
    assert len(got) == 1 and got[0].severity == "medium" and got[0].route is not None
    _, fs = run(tmp_path / "c", {"src/main/webapp/WEB-INF/web.xml": "<web-app>", "src/main/java/A.java": "class A {}"})
    assert ("JAVA-PARSE-001", "high", "REVIEW") in ids(fs)


def test_error_region_without_route(tmp_path):
    _, fs = run(tmp_path / "a", {"src/main/java/A.java": "class A {\n void f() {\n  int x = ;\n }\n}"})
    assert ids(fs) == [("JAVA-PARSE-001", "medium", "REVIEW")] and fs[0].line == 3
    _, fs = run(tmp_path / "b", {"src/main/java/A.java": "class A {\n int x = 1;\n @GetMapping(\"/a\") %%% ;\n}"})
    assert ids(fs) == [("JAVA-PARSE-001", "medium", "REVIEW")]
    _, fs = run(tmp_path / "c", {"src/main/java/A.java": "class A {\n int x = 1;\n int y = ;\n}"})
    assert fs == []


def test_missing_grammar_is_a_finding(tmp_path, monkeypatch):
    from checks.javaengine import ts
    monkeypatch.setattr(ts, "unavailable_reason", lambda: "tree-sitter-java not installed")
    _, fs = run(tmp_path / "a", {"src/main/java/A.java": "class A {}"})
    assert ids(fs) == [("JAVA-PARSE-001", "high", "REVIEW")] and "tree-sitter-java" in fs[0].description
    _, fs = run(tmp_path / "b", {"pom.xml": "<project/>"})
    assert [(f.check_id, f.file, f.line) for f in fs] == [("JAVA-PARSE-001", "pom.xml", 1)]


_VENDOR = ('package com.example.vendor; import org.springframework.web.bind.annotation.*; '
           '@RestController class C { @GetMapping("/v") void a() {} }')


@pytest.mark.parametrize("path", [
    "src/main/java/com/example/vendor/C.java",
    "app/src/main/java/com/example/dist/obj/venv/node_modules/C.java",
    "src/com/example/vendor/C.java",
])
def test_package_named_like_a_skipped_dir_is_listed(tmp_path, path):
    write_tree(tmp_path, {path: _VENDOR})
    m = fresh_model(tmp_path)
    assert [f.path for f in m.files] == [path]
    assert [r.path for r in routes_spring.discover(m)] == ["/v"]


def test_declared_source_dir_is_not_skipped(tmp_path):
    pom_xml = "<project><build><sourceDirectory>vendor/java</sourceDirectory></build></project>"
    write_tree(tmp_path, {"pom.xml": pom_xml, "vendor/java/com/example/C.java": _VENDOR})
    assert [f.path for f in fresh_model(tmp_path).files] == ["vendor/java/com/example/C.java"]


def test_vendored_trees_outside_sources_stay_skipped(tmp_path):
    write_tree(tmp_path, {p: "x" for p in (
        "vendor/a.java", "node_modules/a.java", "web/dist/a.js", "src/main/frontend/node_modules/a.js",
        "src/web/node_modules/a.js", "src/main/webapp/vendor/a.js", "keep.txt")})
    assert fresh_model(tmp_path).all_files == ["keep.txt", "src/main/webapp/vendor/a.js"]


@pytest.mark.parametrize("files,want", [
    ({"pom.xml": pom("io.dropwizard.metrics", "metrics-core")}, ["deps"]),
    ({"pom.xml": pom("io.dropwizard", "dropwizard-core")}, ["jaxrs", "deps"]),
    ({"pom.xml": pom("org.glassfish.jersey.containers", "jersey-container-servlet")}, ["jaxrs", "deps"]),
    ({"src/main/java/A.java": "import jakarta.ws.rs.core.MediaType; import javax.ws.rs.core.*; class A {}"}, []),
    ({"src/main/java/A.java": "import jakarta.ws.rs.GET; import jakarta.ws.rs.client.*; class A {}"}, []),
    ({"src/main/java/A.java": "import jakarta.ws.rs.core.Application; class A {}"}, ["jaxrs"]),
    ({"src/main/java/A.java": "import javax.ws.rs.core.*; class A extends Application {}"}, ["jaxrs"]),
    ({"src/main/java/A.java": "import org.glassfish.jersey.server.ResourceConfig; class A {}"}, ["jaxrs"]),
    ({"src/main/java/A.java": "import javax.ws.rs.container.ContainerRequestFilter; class A {}"}, ["jaxrs"]),
    ({"src/main/java/A.java": "import jakarta.ws.rs.*; class A {}"}, ["jaxrs"]),
])
def test_jaxrs_needs_server_signals(tmp_path, files, want):
    write_tree(tmp_path, files)
    got = frameworks.detect(fresh_model(tmp_path))
    assert [x for x in got if x != "java"] == want


def test_spring_mvc_servlet_package_is_spring(tmp_path):
    write_tree(tmp_path, {"src/main/java/A.java": "import org.springframework.web.servlet.mvc.Controller; class A {}"})
    assert frameworks.detect(fresh_model(tmp_path)) == ["spring"]


@pytest.mark.parametrize("name,files", [
    ("Grails", {"grails-app/controllers/com/example/BookController.groovy": "package com.example\nclass BookController {}"}),
    ("Grails", {"build.gradle": "dependencies {\n implementation 'org.grails:grails-web'\n}"}),
    ("Embedded Jetty", {"src/main/java/A.java": "import org.eclipse.jetty.server.Server; class A {}"}),
    ("Embedded Tomcat", {"src/main/java/A.java": "import org.apache.catalina.startup.Tomcat; class A {}"}),
    ("Embedded Tomcat", {"src/main/java/A.java": "import org.apache.catalina.startup.*; class A {}"}),
    ("http4k", {"src/main/kotlin/A.kt": "import org.http4k.routing.routes"}),
    ("http4k", {"build.gradle": "dependencies {\n implementation 'org.http4k:http4k-server-jetty:5.0'\n}"}),
])
def test_more_unmodelled_frameworks(tmp_path, name, files):
    _, fs = run(tmp_path, files)
    assert [f.check_id for f in fs] == ["JAVA-FW-001"] and name in fs[0].description


def test_http4k_client_is_not_a_server(tmp_path):
    src = "import org.http4k.client.OkHttp; class A {}"
    assert run(tmp_path, {"src/main/java/A.java": src})[1] == []


_MAIN = "package x;\npublic class App {\n public static void main(String[] a) {}\n}"
_PLAIN = "package x; class Plain {}"
_WAR = "<project><packaging>war</packaging></project>"
_BOOT = pom("org.springframework.boot", "spring-boot-starter-web")


@pytest.mark.parametrize("files,at,says", [
    # a modelled framework, but no route: with a main, without one, and Kotlin `fun main`
    ({"pom.xml": _BOOT, "src/main/java/x/App.java": _MAIN}, ("src/main/java/x/App.java", 3), "spring"),
    ({"pom.xml": _BOOT, "src/main/java/x/Plain.java": _PLAIN}, ("pom.xml", 3), "spring"),
    ({"pom.xml": _BOOT, "src/main/kotlin/x/App.kt": "fun main() {}"}, ("pom.xml", 3), "spring"),
    ({"pom.xml": pom("io.quarkus", "quarkus-rest"), "src/main/java/x/Plain.java": _PLAIN}, ("pom.xml", 3), "jaxrs"),
    ({"src/main/java/x/A.java": "package x;\nimport org.springframework.web.servlet.mvc.Controller;\nclass A {}"},
     ("src/main/java/x/A.java", 2), "spring"),
    # web-app shape without a recognised framework
    ({"pom.xml": _WAR}, ("pom.xml", 1), "war packaging"),
    ({"pom.xml": _WAR, "src/main/java/x/Plain.java": _PLAIN}, ("pom.xml", 1), "war packaging"),
    ({"build.gradle": "plugins { id 'war' }", "src/main/java/x/Plain.java": _PLAIN}, ("build.gradle", 1), "war packaging"),
    ({"src/main/webapp/index.jsp": "<html/>"}, ("src/main/webapp/index.jsp", 1), "src/main/webapp"),
    ({"WebContent/WEB-INF/web.xml": "<web-app/>", "src/x/Plain.java": _PLAIN},
     ("WebContent/WEB-INF/web.xml", 1), "web.xml"),
])
def test_web_module_without_routes(tmp_path, files, at, says):
    _, fs = run(tmp_path, files)
    assert ids(fs) == [("JAVA-FW-001", "low", "REVIEW")]
    assert (fs[0].file, fs[0].line) == at and says in fs[0].description


@pytest.mark.parametrize("files", [
    {"pom.xml": _BOOT},                                             # aggregator or parent: no sources
    {"pom.xml": "<project/>", "src/main/java/x/Plain.java": _PLAIN},
    {"src/test/webapp/index.jsp": "x", "src/main/java/x/Plain.java": _PLAIN},
    {"pom.xml": _BOOT, "src/main/java/x/C.java": _VENDOR},          # routes were extracted
])
def test_no_coverage_finding(tmp_path, files):
    assert run(tmp_path, files)[1] == []


def test_main_only_module_says_other_modules_have_routes(tmp_path):
    _, fs = run(tmp_path / "a", {"api/pom.xml": "<project/>", "api/src/main/java/x/C.java": _VENDOR,
                                 "app/pom.xml": "<project/>", "app/src/main/java/x/App.java": _MAIN})
    assert [f.file for f in fs] == ["app/src/main/java/x/App.java"]
    assert "Other modules of this scan have routes" in fs[0].description
    _, fs = run(tmp_path / "b", {"src/main/java/x/App.java": _MAIN})
    assert "Other modules" not in fs[0].description


@pytest.mark.parametrize("path,src,lang", [
    ("src/main/kotlin/x/K.kt", "package x\nimport org.springframework.web.bind.annotation.*", "Kotlin"),
    ("src/main/groovy/x/G.groovy", "package x\nimport jakarta.ws.rs.Path", "Groovy"),
    ("src/main/scala/x/S.scala", "package x\nimport javax.servlet.http.HttpServlet", "Scala"),
    ("src/main/java/x/K.kt", "package x\n@GetMapping(\"/k\") fun k() = 1", "Kotlin"),
])
def test_other_language_web_code_is_reported_beside_java_routes(tmp_path, path, src, lang):
    _, fs = run(tmp_path, {"src/main/java/x/C.java": _VENDOR, path: src})
    assert [(f.check_id, f.file, f.line) for f in fs] == [("JAVA-FW-001", path, 2)]
    assert lang in fs[0].description and "not analysed" in fs[0].description


def test_other_language_without_routes_gets_one_finding(tmp_path):
    _, fs = run(tmp_path, {"pom.xml": _BOOT, "src/main/kotlin/x/K.kt":
                           "import org.springframework.web.bind.annotation.RestController\nfun main() {}"})
    assert [(f.check_id, f.file) for f in fs] == [("JAVA-FW-001", "src/main/kotlin/x/K.kt")]
    assert "no routes" in fs[0].description


@pytest.mark.parametrize("path,src", [
    ("src/main/kotlin/x/K.kt", "// import jakarta.ws.rs.Path\nval s = \"@GetMapping\""),
    ("src/main/kotlin/x/K.kt", "import javax.ws.rs.client.Client"),
    ("src/test/kotlin/x/K.kt", "import jakarta.ws.rs.Path"),
    ("build.gradle.kts", "import org.springframework.web.bind.annotation.RestController"),
])
def test_other_language_without_web_code_is_quiet(tmp_path, path, src):
    assert run(tmp_path, {"src/main/java/x/C.java": _VENDOR, path: src})[1] == []


@pytest.mark.parametrize("files,at", [
    ({"WebContent/index.jsp": "x", "build.xml": "<project/>"}, "WebContent/index.jsp"),
    ({"WebContent/index.jsp": "x", "src/x/A.java": _PLAIN}, "WebContent/index.jsp"),
    ({"WebContent/page.html": "x"}, "WebContent/page.html"),
    ({"WebContent/WEB-INF/lib/a.jar": "x", "src/x/A.java": _PLAIN}, "WebContent/WEB-INF/lib/a.jar"),
    ({"shop/WebContent/a.jsp": "x", "shop/WebContent/b.jsp": "x"}, "shop/WebContent/a.jsp"),
    ({"src/main/webapp/index.jsp": "x"}, "src/main/webapp/index.jsp"),
    ({"shop/src/main/webapp/index.jsp": "x"}, "shop/src/main/webapp/index.jsp"),
])
def test_web_content_shapes(tmp_path, files, at):
    _, fs = run(tmp_path, files)
    assert [(f.check_id, f.file, f.line) for f in fs] == [("JAVA-FW-001", at, 1)]
    assert "looks like a web application" in fs[0].description


@pytest.mark.parametrize("path,src", [
    ("src/main/java/x/A.java", "package x;\nclass A extends SpringBootServletInitializer {}"),
    ("src/main/java/x/A.java", "package x;\nclass A implements WebApplicationInitializer {}"),
    ("src/main/java/x/A.java", "package x;\nclass A implements java.io.Serializable,\n"
                               " jakarta.servlet.ServletContainerInitializer {}"),
    ("src/main/java/x/A.java", "package x;\nclass A extends AbstractSecurityWebApplicationInitializer {}"),
    ("src/main/kotlin/x/A.kt", "package x\nclass A : SpringBootServletInitializer()"),
])
def test_servlet_initializer_marks_a_web_module(tmp_path, path, src):
    _, fs = run(tmp_path, {"pom.xml": "<project/>", path: src})
    assert [(f.check_id, f.file) for f in fs] == [("JAVA-FW-001", path)]
    assert "looks like a web application" in fs[0].description


@pytest.mark.parametrize("artifact", [
    "camel-servlet", "camel-servlet-starter", "camel-platform-http-vertx", "camel-platform-http-starter",
    "camel-jetty", "camel-undertow-starter", "camel-netty-http", "camel-rest", "camel-rest-openapi-starter",
])
def test_camel_http_dependency(tmp_path, artifact):
    group = "org.apache.camel.springboot" if artifact.endswith("starter") else "org.apache.camel"
    _, fs = run(tmp_path, {"pom.xml": pom(group, artifact), "src/main/java/x/A.java": _PLAIN})
    assert [(f.check_id, f.file) for f in fs] == [("JAVA-FW-001", "pom.xml")]
    assert "Apache Camel" in fs[0].description


@pytest.mark.parametrize("path,src", [
    ("src/main/java/x/A.java", "package x;\nclass A extends RouteBuilder { public void configure() {\n"
                               " rest(\"/a\").get(); } }"),
    ("src/main/java/x/A.java", "package x;\nclass A extends org.apache.camel.builder.RouteBuilder {\n"
                               " public void configure() { this.restConfiguration(); } }"),
    ("src/main/kotlin/x/A.kt", "package x\nclass A : RouteBuilder() {\n override fun configure() { rest(\"/a\") } }"),
])
def test_camel_rest_dsl_beside_java_routes(tmp_path, path, src):
    _, fs = run(tmp_path, {"src/main/java/x/C.java": _VENDOR, path: src})
    assert [(f.check_id, f.file) for f in fs] == [("JAVA-FW-001", path)]
    assert "Apache Camel" in fs[0].description


@pytest.mark.parametrize("files", [
    {"build.gradle": "dependencies { implementation 'org.springframework.boot:spring-boot-starter' }",
     "src/main/java/x/A.java": _PLAIN},
    {"pom.xml": pom("org.apache.camel", "camel-http"), "src/main/java/x/A.java": _PLAIN},
    {"src/main/java/x/A.java": "package x; class A extends RouteBuilder { public void configure() {\n"
                               " from(\"timer:a\").to(\"log:a\"); } }"},
    {"src/main/java/x/A.java": "package x; class A { void f(Api api) { api.rest(1); } } // RouteBuilder"},
    {"src/main/java/x/A.java": "package x; class A { void f() { rest(); } }"},
    {"src/main/java/x/A.java": "package x; class A { String s = \"SpringBootServletInitializer\"; }"},
    {"src/test/java/x/A.java": "package x; class A extends SpringBootServletInitializer {}"},
    {"WebContent/readme.txt": "x", "src/main/java/x/A.java": _PLAIN},
])
def test_round2_quiet(tmp_path, files):
    assert run(tmp_path, files)[1] == []
