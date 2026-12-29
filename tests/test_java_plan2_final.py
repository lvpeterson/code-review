"""Regressions from the final review of the JAX-RS / servlet plan."""
import pytest

from checks.javaengine import (frameworks, project, routes_jaxrs, routes_servlet, routes_spring)
from languages.java import engine_analyzers as E
from tests.javaengine_util import write_tree

ALL = (E.SpringEngineAnalyzer, E.WebFluxEngineAnalyzer, E.JaxRsEngineAnalyzer, E.ServletEngineAnalyzer,
       E.JavaEngineAnalyzer)
J = "src/main/java/com/example/"
WEB = "src/main/webapp/WEB-INF/web.xml"
BOOT_GROUP = "org.springframework.boot"
MAIN = ("package com.example;\nimport org.springframework.boot.autoconfigure.SpringBootApplication;\n"
        "@SpringBootApplication\npublic class App { public static void main(String[] a) {} }\n")
SPRING = ("package com.example;\nimport org.springframework.web.bind.annotation.*;\n@RestController\n"
          "public class C {\n  @GetMapping(\"/s\")\n  public String a() { return \"\"; }\n}\n")


def scan(tmp_path, files):
    write_tree(tmp_path, files)
    project.clear_cache()
    return [c(tmp_path).analyze() for c in ALL]


def pom(*deps, packaging="jar", extra=""):
    d = "".join(f"<dependency><groupId>{g}</groupId><artifactId>{a}</artifactId></dependency>" for g, a in deps)
    return ("<project><modelVersion>4.0.0</modelVersion><groupId>com.example</groupId><artifactId>x</artifactId>"
            f"<version>1</version><packaging>{packaging}</packaging>{extra}<dependencies>{d}</dependencies></project>")


def routes(results):
    return {r.path: r.meta["auth"] for res in results for r in res.routes}


def findings(results):
    return [f for res in results for f in res.findings]


def notes(results):
    return [n for res in results for n in res.notes]


# -- 1: exact ant/regex matchers and the trailing slash of Spring MVC 5 -------------

def _parent(version):
    return (f"<parent><groupId>{BOOT_GROUP}</groupId><artifactId>spring-boot-starter-parent</artifactId>"
            f"<version>{version}</version></parent>")


def _spring(tmp_path, rule, version="2.7.18", path="/admin"):
    sec = ("package com.example;\nimport org.springframework.context.annotation.*;\n"
           "import org.springframework.security.config.annotation.web.builders.HttpSecurity;\n"
           "import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;\n"
           "import org.springframework.security.web.SecurityFilterChain;\n"
           "import org.springframework.security.web.util.matcher.AntPathRequestMatcher;\n"
           "@Configuration @EnableWebSecurity\npublic class Sec {\n"
           "  @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {\n"
           f"    http.{rule};\n    return http.build();\n  }}\n}}\n")
    ctl = ("package com.example;\nimport org.springframework.web.bind.annotation.*;\n@RestController\n"
           f"public class C {{\n  @GetMapping(\"{path}\") public String a() {{ return \"\"; }}\n}}\n")
    deps = ((BOOT_GROUP, "spring-boot-starter-web"), (BOOT_GROUP, "spring-boot-starter-security"))
    return routes(scan(tmp_path, {"pom.xml": pom(*deps, extra=_parent(version) if version else ""),
                                  J + "App.java": MAIN, J + "Sec.java": sec, J + "C.java": ctl}))[path]


@pytest.mark.parametrize("rule", [
    'authorizeRequests().antMatchers("/admin").hasRole("ADMIN").anyRequest().permitAll()',
    'authorizeRequests().regexMatchers("/admin").hasRole("ADMIN").anyRequest().permitAll()',
    'authorizeRequests().antMatchers("/admin").hasRole("ADMIN")',
    'authorizeHttpRequests().requestMatchers(new AntPathRequestMatcher("/admin")).hasRole("ADMIN")'
    '.anyRequest().permitAll()',
    'authorizeRequests().antMatchers("/admin/*").permitAll().anyRequest().authenticated()',
    'antMatcher("/admin").authorizeRequests().anyRequest().hasRole("ADMIN")',
])
@pytest.mark.parametrize("version", ["2.7.18", None])
def test_exact_ant_matcher_leaves_the_trailing_slash_open(tmp_path, rule, version):
    assert _spring(tmp_path, rule, version)["state"] != "protected"


@pytest.mark.parametrize("rule", [
    'authorizeRequests().mvcMatchers("/admin").hasRole("ADMIN").anyRequest().permitAll()',
    'authorizeHttpRequests().requestMatchers("/admin").hasRole("ADMIN").anyRequest().permitAll()',
    'authorizeRequests().antMatchers("/admin/**").hasRole("ADMIN").anyRequest().permitAll()',
    'authorizeRequests().antMatchers("/admin", "/admin/").hasRole("ADMIN").anyRequest().permitAll()',
    'authorizeRequests().antMatchers("/admin").hasRole("ADMIN").anyRequest().authenticated()',
])
def test_matchers_that_cover_the_trailing_slash_stay_protected(tmp_path, rule):
    assert _spring(tmp_path, rule)["state"] == "protected"


@pytest.mark.parametrize("rule", [
    'authorizeHttpRequests().requestMatchers("/admin").hasRole("ADMIN").anyRequest().permitAll()',
    'authorizeHttpRequests().requestMatchers(new AntPathRequestMatcher("/admin")).hasRole("ADMIN")'
    '.anyRequest().permitAll()',
])
def test_a_proven_boot_3_build_does_not_serve_the_trailing_slash(tmp_path, rule):
    assert _spring(tmp_path, rule, "3.2.1")["state"] == "protected"


def _jersey(tmp_path, rule, version):
    sec = ("package com.example;\nimport org.springframework.context.annotation.*;\n"
           "import org.springframework.security.config.annotation.web.builders.HttpSecurity;\n"
           "import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;\n"
           "import org.springframework.security.web.SecurityFilterChain;\n"
           "@Configuration @EnableWebSecurity\npublic class Sec {\n"
           "  @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {\n"
           f"    http.{rule};\n    return http.build();\n  }}\n}}\n")
    res = ("package com.example;\nimport jakarta.ws.rs.*;\n@Path(\"/admin\")\n"
           "public class R {\n  @GET public String g() { return \"\"; }\n}\n")
    cfg = ("package com.example;\nimport org.glassfish.jersey.server.ResourceConfig;\n"
           "import org.springframework.stereotype.Component;\n"
           "@Component\npublic class JC extends ResourceConfig { public JC() { register(R.class); } }\n")
    deps = ((BOOT_GROUP, "spring-boot-starter-jersey"), (BOOT_GROUP, "spring-boot-starter-security"))
    return routes(scan(tmp_path, {"pom.xml": pom(*deps, extra=_parent(version)), J + "App.java": MAIN,
                                  J + "Sec.java": sec, J + "R.java": res, J + "JC.java": cfg}))["/admin"]


@pytest.mark.parametrize("rule, version", [
    ('authorizeRequests().antMatchers("/admin").hasRole("ADMIN").anyRequest().permitAll()', "2.7.18"),
    # without Spring MVC, Security 6 builds an ant matcher for requestMatchers(String)
    ('authorizeHttpRequests().requestMatchers("/admin").hasRole("ADMIN").anyRequest().permitAll()', "3.2.1"),
])
def test_jax_rs_also_serves_the_trailing_slash(tmp_path, rule, version):
    got = _jersey(tmp_path, rule, version)
    assert got["state"] != "protected" and "JAX-RS also serves /admin/" in got["reason"]


@pytest.mark.parametrize("rule", [
    'authorizeHttpRequests().requestMatchers("/admin/**").hasRole("ADMIN").anyRequest().permitAll()',
    'authorizeHttpRequests().anyRequest().authenticated()',
])
def test_jax_rs_behind_a_rule_covering_the_slash_stays_protected(tmp_path, rule):
    assert _jersey(tmp_path, rule, "3.2.1")["state"] == "protected"


def test_an_older_framework_override_is_not_a_proven_spring_6(tmp_path):
    rule = ('authorizeHttpRequests().requestMatchers(new AntPathRequestMatcher("/admin")).hasRole("ADMIN")'
            '.anyRequest().permitAll()')
    got = _spring(tmp_path, rule, "3.2.1</version></parent><properties><spring-framework.version>5.3.1"
                                  "</spring-framework.version></properties><parent><groupId>x</groupId><version>1")
    assert got["state"] != "protected"


# -- 2: Spring Data REST ------------------------------------------------------------

@pytest.mark.parametrize("annotation", ["@PreAuthorize(\"hasRole('A')\")\n", ""])
def test_spring_data_rest_repository_without_the_method(tmp_path, annotation):
    got = scan(tmp_path, {
        "pom.xml": pom((BOOT_GROUP, "spring-boot-starter-data-rest")),  # no enabler, no default chain
        J + "Item.java": "package com.example;\npublic class Item { private Long id; }\n",
        J + "Repo.java": ("package com.example;\nimport org.springframework.data.repository.CrudRepository;\n"
                          "import org.springframework.security.access.prepost.PreAuthorize;\n"
                          f"{annotation}public interface Repo extends CrudRepository<Item, Long> {{}}\n")})
    assert not [r.degraded for r in got if r.degraded]
    assert not [n for n in notes(got) if "failed" in n]
    assert routes(got) and all(a["state"] != "protected" for a in routes(got).values())


# -- 3: a discovery crash ------------------------------------------------------------

@pytest.mark.parametrize("module, attribute, key, label", [
    (routes_spring, "_Discovery", "routes_spring", "Spring MVC"),
    (routes_spring, "_Functional", "routes_functional", "functional"),
    (routes_jaxrs, "_Discovery", "routes_jaxrs", "JAX-RS"),
    (routes_servlet, "_Discovery", "routes_servlet", "Servlet"),
])
def test_a_discovery_crash_is_contained(tmp_path, monkeypatch, module, attribute, key, label):
    def boom(self):
        raise ZeroDivisionError("boom")

    monkeypatch.setattr(getattr(module, attribute), "run", boom)
    got = scan(tmp_path, {
        "pom.xml": pom((BOOT_GROUP, "spring-boot-starter-web"), ("org.glassfish.jersey.containers",
                                                                 "jersey-container-servlet")),
        J + "C.java": SPRING.replace("  @GetMapping", "  @org.springframework.security.access.prepost."
                                     "PreAuthorize(\"hasRole('A')\")\n  @GetMapping"),
        J + "Svc.java": ("package com.example;\nimport org.springframework.security.access.prepost.PreAuthorize;\n"
                         "@org.springframework.stereotype.Service\npublic class Svc {\n"
                         "  @PreAuthorize(\"hasRole('A')\") public void f() {}\n}\n"),
        J + "R.java": ("package com.example;\nimport jakarta.ws.rs.*;\nimport jakarta.annotation.security.RolesAllowed;\n"
                       "@Path(\"/j\")\npublic class R {\n  @GET @RolesAllowed(\"a\") public String g() { return \"\"; }\n}\n")})
    text = notes(got)
    want = (f"route discovery ({label}) failed (ZeroDivisionError: boom): its routes are not listed and their "
            "authentication was not checked")
    assert want in text
    assert not [n for n in text if n.startswith(("frameworks failed", "rules_"))]
    assert project.get_model(tmp_path).cache[key] == []
    assert "JAVA-AUTHZ-003" in [f.check_id for f in findings(got)]


# -- 4: a jar with a leftover web.xml ------------------------------------------------

RESTEASY = (("org.jboss.resteasy", "resteasy-servlet-initializer"), ("jakarta.ws.rs", "jakarta.ws.rs-api"))
RES = ("package com.example;\nimport jakarta.ws.rs.*;\nimport jakarta.annotation.security.RolesAllowed;\n"
       "@Path(\"/admin\")\npublic class R {\n  @GET @RolesAllowed(\"admin\")\n  public String g() { return \"\"; }\n}\n")
APP = ("package com.example;\nimport jakarta.ws.rs.*;\nimport jakarta.ws.rs.core.Application;\n"
       "@ApplicationPath(\"/api\")\npublic class A extends Application {}\n")
ROLEXML = ("<web-app><context-param><param-name>resteasy.role.based.security</param-name>"
           "<param-value>true</param-value></context-param>%s</web-app>")
SERVLET = ("package com.example;\nimport jakarta.servlet.annotation.WebServlet;\nimport jakarta.servlet.http.*;\n"
           "@WebServlet(\"/admin\")\npublic class S extends HttpServlet {\n"
           "  protected void doGet(HttpServletRequest q, HttpServletResponse s) {}\n}\n")
CONSTRAINT = ("<web-app><security-constraint><web-resource-collection><url-pattern>/*</url-pattern>"
              "</web-resource-collection><auth-constraint><role-name>a</role-name></auth-constraint>"
              "</security-constraint><login-config><auth-method>BASIC</auth-method></login-config></web-app>")
SERVLET_API = ("jakarta.servlet", "jakarta.servlet-api")


def _leftover(case, packaging):
    if case == "resteasy":
        return {"pom.xml": pom(*RESTEASY, packaging=packaging), J + "R.java": RES, J + "A.java": APP,
                WEB: ROLEXML % ""}
    if case == "constraint":
        return {"pom.xml": pom(SERVLET_API, packaging=packaging), J + "S.java": SERVLET, WEB: CONSTRAINT}
    secured = SERVLET.replace("@WebServlet", "@jakarta.servlet.annotation.ServletSecurity("
                              "@jakarta.servlet.annotation.HttpConstraint(rolesAllowed = \"a\"))\n@WebServlet")
    return {"pom.xml": pom(SERVLET_API, packaging=packaging), J + "S.java": secured, WEB: "<web-app></web-app>"}


@pytest.mark.parametrize("case", ["resteasy", "constraint", "annotation"])
@pytest.mark.parametrize("packaging, want", [("jar", "unknown"), ("war", "protected")])
def test_web_xml_in_a_jar_may_not_be_deployed(tmp_path, case, packaging, want):
    got = routes(scan(tmp_path, _leftover(case, packaging)))
    assert got and {a["state"] for a in got.values()} == {want}


def test_jar_web_xml_filter_mapping_does_not_show_spring_security_is_registered(tmp_path):
    xml = ("<web-app><filter><filter-name>springSecurityFilterChain</filter-name><filter-class>"
           "org.springframework.web.filter.DelegatingFilterProxy</filter-class></filter><filter-mapping>"
           "<filter-name>springSecurityFilterChain</filter-name><url-pattern>/*</url-pattern>"
           "</filter-mapping></web-app>")
    write_tree(tmp_path, {"pom.xml": pom(("org.springframework", "spring-webmvc")), WEB: xml})
    project.clear_cache()
    assert routes_servlet.servlet_stack(project.get_model(tmp_path), "") == "unclear"


def test_web_content_without_a_build_file_stays_a_container(tmp_path):
    write_tree(tmp_path, {"WebContent/WEB-INF/web.xml": "<web-app></web-app>", "src/com/example/S.java": SERVLET})
    project.clear_cache()
    assert routes_servlet.servlet_stack(project.get_model(tmp_path), "") == "container"


# -- 5: Camel ------------------------------------------------------------------------

def _route_builder(uri, spring=True):
    head = ("package com.example;\nimport org.apache.camel.builder.RouteBuilder;\n"
            + ("import org.springframework.stereotype.Component;\n@Component\n" if spring else ""))
    return (head + "public class Routes extends RouteBuilder {\n  public void configure() {\n"
            f"    from(\"{uri}\").to(\"bean:orders\");\n  }}\n}}\n")


def _camel(results):
    return [f for f in findings(results) if f.check_id == "JAVA-FW-001" and "Apache Camel" in f.description]


BOOTC = ((BOOT_GROUP, "spring-boot-starter-web"), ("org.apache.camel.springboot", "camel-spring-boot-starter"))
REST_XML = ('<beans><camelContext xmlns="http://camel.apache.org/schema/spring"><rest path="/orders">'
            '<get><to uri="direct:list"/></get></rest></camelContext></beans>')

CAMEL = {
    "E1": {"pom.xml": pom(*BOOTC), J + "App.java": MAIN, J + "C.java": SPRING,
           J + "Routes.java": _route_builder("servlet:/orders")},
    "E2": {"pom.xml": pom(("org.apache.camel", "camel-spring-xml"), ("org.apache.camel", "camel-core"),
                          packaging="war"), "src/main/resources/camel-context.xml": REST_XML},
    "E4": {"pom.xml": pom(("org.apache.camel", "camel-core"), ("org.springframework", "spring-webmvc"),
                          packaging="war"), J + "C.java": SPRING,
           J + "Routes.java": _route_builder("jetty:http://0.0.0.0:8081/orders", False)},
    "E5": {"pom.xml": pom((BOOT_GROUP, "spring-boot-starter-web"),
                          ("org.apache.camel.springboot", "camel-cxf-rest-starter")),
           J + "App.java": MAIN, J + "C.java": SPRING, J + "Routes.java": _route_builder("cxfrs:bean:rsServer")},
    "xml-from": {"pom.xml": pom(("org.apache.camel", "camel-core")),
                 "src/main/resources/camel/r.xml": '<routes><route><from uri="platform-http:/x"/></route></routes>'},
    "yaml": {"pom.xml": pom(("org.apache.camel", "camel-core")),
             "src/main/resources/camel/r.yaml": "- from:\n    uri: \"undertow:http://0.0.0.0/x\"\n    steps: []\n"},
}


@pytest.mark.parametrize("name", sorted(CAMEL))
def test_camel_http_consumers_are_reported(tmp_path, name):
    assert _camel(scan(tmp_path, CAMEL[name]))


def test_camel_without_http_consumers_is_not_reported(tmp_path):
    got = scan(tmp_path, {
        "pom.xml": pom(*BOOTC), J + "App.java": MAIN, J + "C.java": SPRING,
        J + "Routes.java": _route_builder("timer:tick") + "// from(\"jetty:http://old\")\n",
        "src/main/resources/camel/r.xml": ('<routes xmlns="http://camel.apache.org/schema/spring">'
                                           '<!-- <from uri="jetty:x"/> --><restConfiguration/>'
                                           '<route><from uri="direct:a"/></route></routes>')})
    assert not _camel(got)


def test_a_war_without_sources_is_a_web_sign(tmp_path):
    write_tree(tmp_path, {"pom.xml": pom(("com.example", "lib"), packaging="war")})
    project.clear_cache()
    model = project.get_model(tmp_path)
    assert "war packaging" in frameworks.web_signs(model, model.modules[0])[0]


# -- 6: init-params naming the role key ----------------------------------------------

@pytest.mark.parametrize("kind", ["servlet", "filter"])
def test_an_init_param_leaves_the_role_setting_unread(tmp_path, kind):
    init = (f"<{kind}><{kind}-name>r</{kind}-name><{kind}-class>com.example.X</{kind}-class><init-param>"
            "<param-name>resteasy.role.based.security</param-name><param-value>false</param-value>"
            f"</init-param></{kind}>")
    got = routes(scan(tmp_path, {"pom.xml": pom(*RESTEASY, packaging="war"), J + "R.java": RES,
                                 J + "A.java": APP, WEB: ROLEXML % init}))
    assert got and {a["state"] for a in got.values()} == {"unknown"}
