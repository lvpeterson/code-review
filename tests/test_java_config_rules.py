"""Configuration rules: CORS, headers, actuator, dev features, CSRF, API inventory, HSTS and TLS."""
import pytest

from checks.javaengine import rules_auth, rules_config
from core.owasp_web import RULES
from javaengine_util import fresh_model, write_tree
from languages.java import engine_analyzers

SRC = "src/main/java/app/"
RES = "src/main/resources/application.properties"
SEC_IMPORTS = """
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
"""


def pom(*artifacts, parent=""):
    deps = "".join(f"<dependency><groupId>{g}</groupId><artifactId>{a}</artifactId></dependency>\n"
                   for g, a in (x.split(":") for x in artifacts))
    return ("<project><modelVersion>4.0.0</modelVersion><groupId>app</groupId><artifactId>app</artifactId>\n"
            f"<version>1</version>{parent}<dependencies>\n{deps}</dependencies></project>\n")


BOOT = "org.springframework.boot:spring-boot-starter-"
WEB, SECURITY, ACTUATOR = BOOT + "web", BOOT + "security", BOOT + "actuator"


def app(*artifacts):
    return {"pom.xml": pom(*artifacts),
            SRC + "App.java": "package app;\n@org.springframework.boot.autoconfigure.SpringBootApplication\n"
                              "public class App { public static void main(String[] a) {} }\n"}


def chain(body, name="Sec", extra="", head="@Configuration"):
    return (f"package app;\n{SEC_IMPORTS}{extra}\n{head}\nclass {name} {{\n@Bean\n"
            "SecurityFilterChain chain(HttpSecurity http) throws Exception {\n"
            f"{body}\nreturn http.build();\n}}\n}}\n")


def run(root, files):
    write_tree(root, files)
    m = fresh_model(root)
    routes = engine_analyzers._discover(m)
    rules_auth.check(m, routes)
    return rules_config.check(m, routes)


def got(findings, check_id):
    """[(confidence or CERTAIN, line)] of one rule."""
    return [(f.confidence or "CERTAIN", f.line) for f in findings if f.check_id == check_id]


def levels(findings, check_id):
    return [c for c, _ in got(findings, check_id)]


def test_ids_are_mapped():
    for i in ("CFG-001", "CFG-002", "CFG-003", "CFG-004", "CSRF-001", "INV-001", "INV-002", "CRY-002"):
        assert "JAVA-" + i in RULES
    assert RULES["JAVA-INV-001"][3] == "always"


def test_registered_as_a_rule_module():
    assert rules_config.check in [fn for _, fn, _ in engine_analyzers.RULE_MODULES]


# -- CSRF ---------------------------------------------------------------------

@pytest.mark.parametrize("body", [
    "http.csrf().disable().formLogin();",
    "http.csrf(c -> c.disable()).formLogin(f -> f.loginPage(\"/l\"));",
    "http.csrf(AbstractHttpConfigurer::disable);\nhttp.oauth2Login(o -> {});",
    "http.formLogin(f -> {}).csrf(c -> c.ignoringRequestMatchers(\"/**\"));",
    "http.csrf(c -> c.disable()).sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))"
    ".rememberMe(r -> {});",
])
def test_csrf_off_with_cookie_login_is_certain(tmp_path, body):
    out = run(tmp_path, {**app(WEB, SECURITY), SRC + "Sec.java": chain(body)})
    assert levels(out, "JAVA-CSRF-001") == ["CERTAIN"]


@pytest.mark.parametrize("body", [
    "http.csrf(c -> c.disable()).sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS));",
    "http.csrf().disable().sessionManagement().sessionCreationPolicy(SessionCreationPolicy.STATELESS).and()"
    ".addFilterBefore(null, UsernamePasswordAuthenticationFilter.class);",
    "http.csrf(c -> c.disable()).oauth2ResourceServer(o -> o.jwt(j -> {}));",
    "http.csrf(c -> c.disable()).formLogin(f -> f.disable()).httpBasic(AbstractHttpConfigurer::disable)"
    ".sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS));",
    "http.formLogin(f -> {});",
    "http.formLogin(f -> {}).csrf(c -> c.ignoringRequestMatchers(\"/api/hooks\"));",
])
def test_csrf_safe(tmp_path, body):
    out = run(tmp_path, {**app(WEB, SECURITY), SRC + "Sec.java": chain(body)})
    assert not got(out, "JAVA-CSRF-001")


@pytest.mark.parametrize("body", [
    "http.csrf(c -> c.disable());",
    "http.csrf(c -> c.disable()).httpBasic(b -> {});",
    "http.csrf(c -> c.disable()).httpBasic(b -> {})"
    ".sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS));",
    "if (System.getenv(\"X\") != null) { http.csrf().disable(); }\nhttp.formLogin();",
])
def test_csrf_unknown_login_is_review(tmp_path, body):
    out = run(tmp_path, {**app(WEB, SECURITY), SRC + "Sec.java": chain(body)})
    assert levels(out, "JAVA-CSRF-001") == ["REVIEW"]


def test_csrf_line_is_the_csrf_line(tmp_path):
    src = chain("http\n  .formLogin(f -> {})\n  .csrf(c -> c.disable());")
    out = run(tmp_path, {**app(WEB, SECURITY), SRC + "Sec.java": src})
    (f,) = [f for f in out if f.check_id == "JAVA-CSRF-001"]
    assert ".csrf(" in src.split("\n")[f.line - 1]


def test_csrf_in_a_dev_profile_is_not_reported(tmp_path):
    src = chain("http.csrf().disable().formLogin();",
                head='@Configuration\n@org.springframework.context.annotation.Profile("dev")')
    assert not got(run(tmp_path, {**app(WEB, SECURITY), SRC + "Sec.java": src}), "JAVA-CSRF-001")


def test_csrf_reactive_and_adapter(tmp_path):
    reactive = """package app;
import org.springframework.context.annotation.Bean;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.web.server.SecurityWebFilterChain;
class Sec {
  @Bean SecurityWebFilterChain chain(ServerHttpSecurity http) {
    return http.csrf(ServerHttpSecurity.CsrfSpec::disable).formLogin(f -> {}).build();
  }
}
"""
    adapter = """package app;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.WebSecurityConfigurerAdapter;
class Old extends WebSecurityConfigurerAdapter {
  protected void configure(HttpSecurity http) throws Exception {
    http.csrf().disable().formLogin();
  }
}
"""
    out = run(tmp_path, {**app(SECURITY), SRC + "Sec.java": reactive, SRC + "Old.java": adapter})
    assert levels(out, "JAVA-CSRF-001") == ["CERTAIN", "CERTAIN"]


@pytest.mark.parametrize("inner,want", [
    ('<form-login/><csrf disabled="true"/>', ["CERTAIN"]),
    ('<csrf disabled="true"/>', ["REVIEW"]),
    ('<form-login/>', []),
])
def test_csrf_xml(tmp_path, inner, want):
    xml = ('<b:beans xmlns="http://www.springframework.org/schema/security" '
           f'xmlns:b="http://www.springframework.org/schema/beans">\n<http>{inner}</http>\n</b:beans>\n')
    out = run(tmp_path, {**app(SECURITY), "src/main/resources/security.xml": xml})
    assert levels(out, "JAVA-CSRF-001") == want


def test_session_login_without_any_csrf_mechanism_is_review(tmp_path):
    servlet = """package app;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.*;
@WebServlet("/login")
public class Login extends HttpServlet {
  protected void doPost(HttpServletRequest req, HttpServletResponse resp) {
    HttpSession s = req.getSession();
    s.setAttribute("user", req.getParameter("u"));
  }
}
"""
    files = {"pom.xml": pom("jakarta.servlet:jakarta.servlet-api"), SRC + "Login.java": servlet}
    assert levels(run(tmp_path, files), "JAVA-CSRF-001") == ["REVIEW"]
    safe = {**files, SRC + "F.java": "package app; class F { String token = \"csrfToken\"; }"}
    assert not got(run(tmp_path / "b", safe), "JAVA-CSRF-001")


# -- CORS ---------------------------------------------------------------------

def controller(annotation, name="C"):
    return ("package app;\nimport org.springframework.web.bind.annotation.*;\n"
            f"@RestController\n{annotation}\nclass {name} {{\n@GetMapping(\"/x\") String x() {{ return \"\"; }}\n}}\n")


@pytest.mark.parametrize("annotation,want", [
    ('@CrossOrigin(originPatterns = "*", allowCredentials = "true")', ["CERTAIN"]),
    ('@CrossOrigin(origins = "null", allowCredentials = "true")', ["CERTAIN"]),
    ('@CrossOrigin', ["REVIEW"]),
    ('@CrossOrigin("*")', ["REVIEW"]),
    ('@CrossOrigin(origins = "*", allowCredentials = "true")', ["REVIEW"]),
    ('@CrossOrigin(origins = "https://a.example", allowCredentials = "true")', []),
    ('@CrossOrigin(originPatterns = "https://*.example.com", allowCredentials = "true")', []),
])
def test_cross_origin(tmp_path, annotation, want):
    out = run(tmp_path, {**app(WEB), SRC + "C.java": controller(annotation)})
    assert levels(out, "JAVA-CFG-001") == want


def mvc(body, extra=""):
    return ("package app;\nimport java.util.*;\nimport org.springframework.web.cors.CorsConfiguration;\n"
            "import org.springframework.web.servlet.config.annotation.CorsRegistry;\n"
            "import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;\n"
            f"class W implements WebMvcConfigurer {{\n{extra}\n"
            f"public void addCorsMappings(CorsRegistry registry) {{\n{body}\n}}\n}}\n")


@pytest.mark.parametrize("body,want", [
    ('registry.addMapping("/**").allowedOriginPatterns("*").allowCredentials(true);', ["CERTAIN"]),
    ('CorsConfiguration c = new CorsConfiguration();\nc.setAllowedOriginPatterns(List.of("*"));\n'
     'c.setAllowCredentials(true);', ["CERTAIN"]),
    ('CorsConfiguration c = new CorsConfiguration();\nc.addAllowedOriginPattern("*");\n'
     'c.setAllowCredentials(Boolean.TRUE);', ["CERTAIN"]),
    ('registry.addMapping("/**").allowedOrigins("*");', ["REVIEW"]),
    ('CorsConfiguration c = new CorsConfiguration();\nc.setAllowedOrigins(Arrays.asList("*"));', ["REVIEW"]),
    ('registry.addMapping("/**").allowedOrigins(load()).allowCredentials(true);', ["REVIEW"]),
    ('registry.addMapping("/**").allowedOrigins("https://a.example").allowCredentials(true);', []),
    ('CorsConfiguration c = new CorsConfiguration();\nc.setAllowedOrigins(List.of("https://a.example"));\n'
     'c.setAllowCredentials(true);', []),
])
def test_programmatic_cors(tmp_path, body, want):
    out = run(tmp_path, {**app(WEB), SRC + "W.java": mvc(body)})
    assert levels(out, "JAVA-CFG-001") == want


@pytest.mark.parametrize("config,want", [
    ("cors.origins=*\n", ["CERTAIN"]),
    ("cors.origins=https://a.example\n", []),
    ("cors.origins=*\nspring.profiles.active=x\n#---\nspring.config.activate.on-profile=prod\n"
     "cors.origins=https://a.example\n", []),
])
def test_cors_origins_from_configuration(tmp_path, config, want):
    extra = '@org.springframework.beans.factory.annotation.Value("${cors.origins}") private String[] origins;'
    body = 'registry.addMapping("/**").allowedOriginPatterns(origins).allowCredentials(true);'
    out = run(tmp_path, {**app(WEB), SRC + "W.java": mvc(body, extra), RES: config})
    assert levels(out, "JAVA-CFG-001") == want


def filter_source(body):
    return ("package app;\nimport jakarta.servlet.http.*;\nimport java.util.*;\nclass F {\n"
            "static final Set<String> ALLOWED = Set.of(\"https://a.example\");\n"
            f"void f(HttpServletRequest req, HttpServletResponse res) {{\n{body}\n}}\n}}\n")


CRED = 'res.setHeader("Access-Control-Allow-Credentials", "true");'


@pytest.mark.parametrize("body,want", [
    (f'res.setHeader("Access-Control-Allow-Origin", req.getHeader("Origin"));\n{CRED}', ["CERTAIN"]),
    (f'String o = req.getHeader("origin");\nif (o != null) res.addHeader("Access-Control-Allow-Origin", o);\n{CRED}',
     ["CERTAIN"]),
    (f'String o = req.getHeader("Origin");\nif (ALLOWED.contains(o)) res.setHeader("Access-Control-Allow-Origin", o);'
     f'\n{CRED}', []),
    (f'String o = req.getHeader("Origin");\nif (o.endsWith("example.com")) '
     f'res.setHeader("Access-Control-Allow-Origin", o);\n{CRED}', ["REVIEW"]),
    ('res.setHeader("Access-Control-Allow-Origin", req.getHeader("Origin"));', ["REVIEW"]),
    (f'res.setHeader("Access-Control-Allow-Origin", "https://a.example");\n{CRED}', []),
])
def test_reflected_origin(tmp_path, body, want):
    out = run(tmp_path, {**app(WEB), SRC + "F.java": filter_source(body)})
    assert levels(out, "JAVA-CFG-001") == want


@pytest.mark.parametrize("config,want", [
    ("quarkus.http.cors=true\nquarkus.http.cors.origins=/.*/\n"
     "quarkus.http.cors.access-control-allow-credentials=true\n", ["CERTAIN"]),
    ("quarkus.http.cors=true\nquarkus.http.cors.origins=*\n", ["REVIEW"]),
    ("quarkus.http.cors.origins=*\n", []),
    ("management.endpoints.web.cors.allowed-origin-patterns=*\n"
     "management.endpoints.web.cors.allow-credentials=true\n", ["CERTAIN"]),
    ("%dev.quarkus.http.cors=true\n%dev.quarkus.http.cors.origins=*\n", []),
])
def test_cors_config(tmp_path, config, want):
    assert levels(run(tmp_path, {**app(WEB), RES: config}), "JAVA-CFG-001") == want


def test_cors_static_import_and_shared_names(tmp_path):
    src = mvc('registry.addMapping("/**").allowedOriginPatterns(asList("*")).allowCredentials(true);')
    src = src.replace("import java.util.*;", "import static java.util.Arrays.asList;")
    assert levels(run(tmp_path, {**app(WEB), SRC + "W.java": src}), "JAVA-CFG-001") == ["CERTAIN"]


def test_csrf_custom_matcher_with_form_login_is_review(tmp_path):
    body = "http.csrf().requireCsrfProtectionMatcher(matcher());\nhttp.formLogin();"
    out = run(tmp_path, {**app(WEB, SECURITY), SRC + "Sec.java": chain(body)})
    assert levels(out, "JAVA-CSRF-001") == ["REVIEW"]


@pytest.mark.parametrize("parent,want", [("1.5.1.RELEASE", ["CERTAIN"]), ("2.7.0", ["REVIEW"])])
def test_boot_1_actuator_without_its_login(tmp_path, parent, want):
    parent = ("<parent><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-parent</artifactId>"
              f"<version>{parent}</version></parent>")
    out = run(tmp_path, {**app(WEB, ACTUATOR), "pom.xml": pom(WEB, ACTUATOR, parent=parent),
                         RES: "management.security.enabled=false\n"})
    assert levels(out, "JAVA-CFG-003") == want


def test_another_security_library_keeps_access_unknown(tmp_path):
    out = run(tmp_path, {**app(WEB, DOC, "org.apache.shiro:shiro-spring"),
                         RES: "springdoc.swagger-ui.enabled=true\n"})
    assert levels(out, "JAVA-INV-001") == ["REVIEW"]


# -- headers and HSTS ---------------------------------------------------------

LOGIN = "http.formLogin(f -> {});\n"
HTML = {"src/main/resources/templates/a.html": "<p/>"}


@pytest.mark.parametrize("body,rule,want", [
    ("http.headers().disable();", "CFG-002", ["CERTAIN"]),
    ("http.headers(h -> h.disable());", "CFG-002", ["CERTAIN"]),
    ("http.headers(AbstractHttpConfigurer::disable);", "CFG-002", ["CERTAIN"]),
    ("http.headers().frameOptions().disable();", "CFG-002", ["CERTAIN"]),
    ("http.headers(h -> h.frameOptions(f -> f.sameOrigin()).contentSecurityPolicy(c -> c.policyDirectives(\"x\")));",
     "CFG-002", []),
    ("http.headers(h -> h.httpStrictTransportSecurity(t -> t.disable()));", "CRY-002", ["CERTAIN"]),
    ("http.headers().httpStrictTransportSecurity().disable();", "CRY-002", ["CERTAIN"]),
    ("http.headers(h -> h.httpStrictTransportSecurity(t -> t.includeSubDomains(true)));", "CRY-002", []),
    ("if (flag()) http.headers().httpStrictTransportSecurity().disable();", "CRY-002", ["REVIEW"]),
])
def test_headers(tmp_path, body, rule, want):
    out = run(tmp_path, {**app(WEB, SECURITY), SRC + "Sec.java": chain(LOGIN + body), **HTML})
    assert [f.confidence or "CERTAIN" for f in out
            if f.check_id == "JAVA-" + rule and "Content Security" not in f.title and "TLS" not in f.title] == want


def test_frame_options_without_html_is_review(tmp_path):
    out = run(tmp_path, {**app(WEB, SECURITY), SRC + "Sec.java": chain("http.headers().frameOptions().disable();")})
    assert levels(out, "JAVA-CFG-002") == ["REVIEW"]


def test_missing_csp_on_html_is_one_review(tmp_path):
    out = run(tmp_path, {**app(WEB, SECURITY), SRC + "Sec.java": chain(LOGIN), **HTML})
    assert levels(out, "JAVA-CFG-002") == ["REVIEW"]
    api = run(tmp_path / "b", {**app(WEB, SECURITY), SRC + "Sec.java": chain(LOGIN)})
    assert not got(api, "JAVA-CFG-002")


@pytest.mark.parametrize("config,body,want", [
    ("server.ssl.enabled=false\n", LOGIN, ["REVIEW"]),
    ("", "http.formLogin(f -> {});", ["REVIEW"]),
    ("server.ssl.key-store=a.p12\n", LOGIN, []),
    ("server.forward-headers-strategy=native\n", LOGIN, []),
    ("", "http.oauth2ResourceServer(o -> {});", []),
    ("server.ssl.enabled=true\n", LOGIN + "http.requiresChannel(c -> c.anyRequest().requiresInsecure());",
     ["CERTAIN"]),
])
def test_tls(tmp_path, config, body, want):
    out = run(tmp_path, {**app(WEB, SECURITY), SRC + "Sec.java": chain(body), RES: config})
    assert levels(out, "JAVA-CRY-002") == want


# -- actuator -----------------------------------------------------------------

EXPOSE = "management.endpoints.web.exposure.include=health,env,heapdump\n"


def actuator(root, config, *files, deps=(WEB, ACTUATOR)):
    out = {**app(*deps), RES: config}
    for f in files:
        out.update(f)
    return run(root, out)


def secured(rules):
    return {SRC + "Sec.java": chain(f"http.authorizeHttpRequests(a -> a{rules});")}


def test_exposed_actuator_without_security_is_certain(tmp_path):
    out = actuator(tmp_path, EXPOSE)
    assert got(out, "JAVA-CFG-003") == [("CERTAIN", 1)]
    (f,) = [f for f in out if f.check_id == "JAVA-CFG-003"]
    assert "env" in f.title + f.description and "heapdump" in f.title + f.description


@pytest.mark.parametrize("config", [
    "management.endpoints.web.exposure.include=health,info\n",
    "%dev.x=1\n#---\nspring.config.activate.on-profile=dev\n" + EXPOSE,
    "management.endpoints.web.exposure.include=*\n#---\nspring.config.activate.on-profile=prod\n"
    "management.endpoints.web.exposure.include=health\n",
])
def test_actuator_safe_config(tmp_path, config):
    assert not got(actuator(tmp_path, config), "JAVA-CFG-003")


def test_actuator_behind_login(tmp_path):
    rules = '.requestMatchers("/actuator/**").hasRole("ADMIN").anyRequest().permitAll()'
    assert not got(actuator(tmp_path, EXPOSE, secured(rules), deps=(WEB, ACTUATOR, SECURITY)), "JAVA-CFG-003")


def test_actuator_behind_boot_default_security(tmp_path):
    assert not got(actuator(tmp_path, EXPOSE, deps=(WEB, ACTUATOR, SECURITY)), "JAVA-CFG-003")


def test_actuator_permitted_is_certain(tmp_path):
    out = actuator(tmp_path, EXPOSE, secured(".anyRequest().permitAll()"), deps=(WEB, ACTUATOR, SECURITY))
    assert levels(out, "JAVA-CFG-003") == ["CERTAIN"]


@pytest.mark.parametrize("files,deps,config", [
    (secured(".requestMatchers(matcher()).hasRole(\"A\").anyRequest().permitAll()"),
     (WEB, ACTUATOR, SECURITY), EXPOSE),
    ({}, (WEB,), EXPOSE),
    ({}, (WEB, ACTUATOR), "management.endpoints.web.exposure.include=${EXPOSED:env}\n"),
    ({}, (WEB, ACTUATOR), EXPOSE + "management.server.port=9001\n"),
])
def test_actuator_uncertain_is_review(tmp_path, files, deps, config):
    assert levels(actuator(tmp_path, config, files, deps=deps), "JAVA-CFG-003") == ["REVIEW"]


def test_health_details(tmp_path):
    out = actuator(tmp_path, "management.endpoint.health.show-details=always\n")
    assert [(f.severity, f.confidence) for f in out if f.check_id == "JAVA-CFG-003"] == [("low", None)]


# -- dev features -------------------------------------------------------------

H2 = "com.h2database:h2"


@pytest.mark.parametrize("deps,config,want", [
    ((WEB, H2), "spring.h2.console.enabled=true\n", ["CERTAIN"]),
    ((WEB, H2), "spring.h2.console.enabled=false\n", []),
    ((WEB, H2), "#---\nspring.config.activate.on-profile=dev\nspring.h2.console.enabled=true\n", []),
    ((WEB,), "spring.h2.console.enabled=true\n", ["REVIEW"]),
    ((WEB,), "debug=true\n", ["CERTAIN"]),
    ((WEB,), "debug=${DEBUG:false}\n", []),
    ((WEB,), "debug=${DEBUG:true}\n", ["REVIEW"]),
    ((WEB, BOOT.replace("starter-", "devtools")), "", ["REVIEW"]),
])
def test_dev_features(tmp_path, deps, config, want):
    out = run(tmp_path, {**app(*deps), RES: config})
    assert levels(out, "JAVA-CFG-004") == want


def test_h2_web_allow_others_is_high(tmp_path):
    out = run(tmp_path, {**app(WEB, H2), RES: "spring.h2.console.enabled=true\n"
                                              "spring.h2.console.settings.web-allow-others=true\n"})
    assert [f.severity for f in out if f.check_id == "JAVA-CFG-004"] == ["high"]


# -- inventory ----------------------------------------------------------------

DOC = "org.springdoc:springdoc-openapi-starter-webmvc-ui"


@pytest.mark.parametrize("deps,config,want", [
    ((WEB, DOC), "", ["REVIEW"]),
    ((WEB, DOC), "springdoc.swagger-ui.enabled=true\n", ["CERTAIN"]),
    ((WEB, DOC), "springdoc.api-docs.enabled=false\n", []),
    ((WEB, DOC), "#---\nspring.config.activate.on-profile=prod\nspring.x=1\nspringdoc.api-docs.enabled=false\n", []),
    ((WEB, DOC, SECURITY), "", []),
    ((WEB,), "", []),
    ((WEB, BOOT + "graphql"), "", ["REVIEW"]),
    ((WEB, BOOT + "graphql"), "spring.graphql.schema.introspection.enabled=false\n", []),
    ((WEB, BOOT + "graphql"), "spring.graphql.graphiql.enabled=true\n"
                              "spring.graphql.schema.introspection.enabled=false\n", ["CERTAIN"]),
])
def test_api_docs(tmp_path, deps, config, want):
    out = run(tmp_path, {**app(*deps), RES: config})
    assert levels(out, "JAVA-INV-001") == want


def versioned(*paths, head="", name="C"):
    methods = "".join(f'@GetMapping("{p}") String m{i}() {{ return ""; }}\n' for i, p in enumerate(paths))
    return ("package app;\nimport org.springframework.web.bind.annotation.*;\n"
            f"@RestController\n{head}\nclass {name} {{\n{methods}}}\n")


@pytest.mark.parametrize("source,want", [
    (versioned("/api/v1/users", "/api/v2/users"), ["REVIEW"]),
    (versioned("/api/v1/users", "/api/v2/orders"), []),
    (versioned("/api/v2/users"), []),
    (versioned("/x", name="DebugController"), ["REVIEW"]),
    (versioned("/x", name="TestController", head='@org.springframework.context.annotation.Profile("dev")'), []),
    (versioned("/x", name="ContestController"), []),
])
def test_old_versions_and_debug_controllers(tmp_path, source, want):
    out = run(tmp_path, {**app(WEB), SRC + "C.java": source})
    assert levels(out, "JAVA-INV-002") == want


# -- the older checks ---------------------------------------------------------

def test_older_findings_on_the_same_line_are_dropped(tmp_path):
    from languages.java.spring_combined import SpringCombinedAnalyzer

    write_tree(tmp_path, {**app(WEB, ACTUATOR, SECURITY), RES: EXPOSE,
                          SRC + "Sec.java": chain("http\n.csrf().disable()\n.formLogin();\n"
                                                  "http.authorizeHttpRequests(a -> a.anyRequest().permitAll());"),
                          SRC + "C.java": controller("@CrossOrigin")})
    fresh_model(tmp_path)
    ids = [f.check_id for f in SpringCombinedAnalyzer(tmp_path).analyze().findings]
    assert {"JAVA-CSRF-001", "JAVA-CFG-001", "JAVA-CFG-003"} <= set(ids)
    assert not {"AUTH-003", "AUTH-004", "AUTH-005", "CONFIG-002"} & set(ids)


# -- CORS through library constants --------------------------------------------

HEADERS = "import org.springframework.http.HttpHeaders;"
TRUE = 'res.setHeader(HttpHeaders.ACCESS_CONTROL_ALLOW_CREDENTIALS, "true");'


@pytest.mark.parametrize("imports,body", [
    (HEADERS, f"res.setHeader(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, req.getHeader(HttpHeaders.ORIGIN));\n{TRUE}"),
    (HEADERS, "String o = req.getHeader(HttpHeaders.ORIGIN);\n"
              f"res.setHeader(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, o);\n{TRUE}"),
    ("import static org.springframework.http.HttpHeaders.*;",
     "res.setHeader(ACCESS_CONTROL_ALLOW_ORIGIN, req.getHeader(ORIGIN));\n"
     'res.setHeader(ACCESS_CONTROL_ALLOW_CREDENTIALS, "true");'),
])
def test_cors_header_names_from_library_constants(tmp_path, imports, body):
    src = filter_source(body).replace("import java.util.*;", "import java.util.*;\n" + imports)
    out = run(tmp_path, {**app(WEB), SRC + "F.java": src})
    assert [(f.confidence, f.severity) for f in out if f.check_id == "JAVA-CFG-001"] == [(None, "high")]


@pytest.mark.parametrize("files", [
    {SRC + "F.java": filter_source("res.setHeader(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, \"*\");")
     .replace("import java.util.*;", "import java.util.*;\n" + HEADERS)},
    {SRC + "W.java": mvc('CorsConfiguration c = new CorsConfiguration();\nc.addAllowedOrigin(CorsConfiguration.ALL);')},
    {SRC + "W.java": mvc('registry.addMapping("/**").allowedOrigins(o.split(","));',
                         '@org.springframework.beans.factory.annotation.Value("${cors.o}") private String o;'),
     RES: "cors.o=*\n"},
])
def test_cors_wildcard_through_a_constant_or_split(tmp_path, files):
    assert levels(run(tmp_path, {**app(WEB), **files}), "JAVA-CFG-001") == ["REVIEW"]


# -- reflected origin and its checks --------------------------------------------

SET = f'res.setHeader("Access-Control-Allow-Origin", o);\n{CRED}'
READ = 'String o = req.getHeader("Origin");\n'


@pytest.mark.parametrize("check", [
    'boolean ok = ALLOWED.contains(o);\nif (!ok) return;\n',
    'checkOrigin(o);\n',
    'if (!isAllowed(req)) return;\n',
    'String h = java.net.URI.create(o).getHost();\nif (!ALLOWED.contains(h)) return;\n',
])
def test_origin_with_an_unread_check_is_not_certain(tmp_path, check):
    out = run(tmp_path, {**app(WEB), SRC + "F.java": filter_source(READ + check + SET)})
    assert levels(out, "JAVA-CFG-001") in ([], ["REVIEW"])


@pytest.mark.parametrize("condition", [
    'o != null && !o.equals("")', '!"null".equals(o)', 'o != null && !o.isEmpty()',
    'org.apache.commons.lang3.StringUtils.isNotBlank(o)',
])
def test_presence_check_is_not_an_allow_list(tmp_path, condition):
    body = READ + f'log.debug(o);\nif ({condition}) {{ {SET} }}'
    out = run(tmp_path, {**app(WEB), SRC + "F.java": filter_source(body)})
    assert levels(out, "JAVA-CFG-001") == ["CERTAIN"]


# -- actuator endpoints that are off --------------------------------------------

STAR = "management.endpoints.web.exposure.include=*\n"
KEEP = "management.endpoint.health.enabled=true\nmanagement.endpoint.info.enabled=true\n"


@pytest.mark.parametrize("config", [
    STAR + "management.endpoints.enabled-by-default=false\n" + KEEP,
    STAR + "management.endpoints.access.default=none\nmanagement.endpoint.health.access=read-only\n",
    STAR + "management.endpoints.access.max-permitted=none\n",
    "management.endpoints.web.exposure.include=health,env\nmanagement.endpoint.env.enabled=false\n",
    "management.endpoints.web.exposure.include=health,env\nmanagement.endpoint.env.access=none\n",
])
def test_actuator_endpoints_that_are_off(tmp_path, config):
    assert not got(actuator(tmp_path, config), "JAVA-CFG-003")


def test_actuator_endpoint_turned_back_on_and_the_rest(tmp_path):
    out = actuator(tmp_path, STAR + "management.endpoints.access.default=none\n"
                                    "management.endpoint.env.access=read-only\n")
    (f,) = [f for f in out if f.check_id == "JAVA-CFG-003"]
    assert f.confidence is None and f.title.endswith(": env")
    more = actuator(tmp_path / "b", "management.endpoints.web.exposure.include=auditevents,conditions,flyway\n")
    assert levels(more, "JAVA-CFG-003") == ["CERTAIN"]
    heap = actuator(tmp_path / "c", "management.endpoints.web.exposure.include=heapdump\n")
    assert levels(heap, "JAVA-CFG-003") == ["REVIEW"]


def test_health_details_hidden_or_behind_the_default_chain(tmp_path):
    always = "management.endpoint.health.show-details=always\n"
    out = actuator(tmp_path, always, deps=(WEB, ACTUATOR, SECURITY))
    assert [f.severity for f in out if f.check_id == "JAVA-CFG-003"] == ["low"]
    hidden = actuator(tmp_path / "b", always + "management.endpoints.web.exposure.include=info\n")
    assert not got(hidden, "JAVA-CFG-003")


# -- other profiles -------------------------------------------------------------

@pytest.mark.parametrize("files", [
    {RES: "x=1\n", "src/main/resources/application-prd.properties": STAR},
    {RES: "spring.profiles.active=cloud\n", "src/main/resources/application-cloud.properties": STAR},
])
def test_other_profile_names_are_review(tmp_path, files):
    out = run(tmp_path, {**app(WEB, ACTUATOR), **files})
    assert levels(out, "JAVA-CFG-003") == ["REVIEW"]


def test_active_profile_that_takes_a_finding_away(tmp_path):
    out = run(tmp_path, {**app(WEB, ACTUATOR), RES: STAR + "spring.profiles.active=live\n",
                         "src/main/resources/application-live.properties":
                             "management.endpoints.web.exposure.include=health\n"})
    assert levels(out, "JAVA-CFG-003") == ["REVIEW"]


def test_dev_profile_names_stay_left_out(tmp_path):
    out = run(tmp_path, {**app(WEB, ACTUATOR), "src/main/resources/application-local-dev.properties": STAR,
                         "src/main/resources/application-it.properties": STAR})
    assert not got(out, "JAVA-CFG-003")


def test_code_of_another_profile_is_review(tmp_path):
    src = chain("http.csrf().disable().formLogin();",
                head='@Configuration\n@org.springframework.context.annotation.Profile("ldap")')
    out = run(tmp_path, {**app(WEB, SECURITY), SRC + "Sec.java": src})
    assert levels(out, "JAVA-CSRF-001") == ["REVIEW"]


# -- CSRF exemptions and XML ----------------------------------------------------

@pytest.mark.parametrize("matcher", [
    'new AntPathRequestMatcher("/**")', 'antMatcher("/**")', "AnyRequestMatcher.INSTANCE",
])
def test_csrf_exemption_of_everything_through_a_matcher(tmp_path, matcher):
    body = f"http.formLogin(f -> {{}}).csrf(c -> c.ignoringRequestMatchers({matcher}));"
    out = run(tmp_path, {**app(WEB, SECURITY), SRC + "Sec.java": chain(body)})
    assert levels(out, "JAVA-CSRF-001") == ["CERTAIN"]


XML = ('<b:beans xmlns="http://www.springframework.org/schema/security" '
       'xmlns:b="http://www.springframework.org/schema/beans"{}>\n<http{}>{}</http>\n</b:beans>\n')


@pytest.mark.parametrize("beans,http,inner,want", [
    (' profile="dev"', "", '<form-login/><csrf disabled="true"/>', []),
    (' profile="qa"', "", '<form-login/><csrf disabled="true"/>', ["REVIEW"]),
    ("", ' create-session="stateless"', '<x509/><csrf disabled="true"/>', ["REVIEW"]),
])
def test_csrf_xml_profile_and_certificates(tmp_path, beans, http, inner, want):
    out = run(tmp_path, {**app(SECURITY), "src/main/resources/security.xml": XML.format(beans, http, inner)})
    assert levels(out, "JAVA-CSRF-001") == want


# -- frames, channels, small ones -----------------------------------------------

OFF = "http.headers(h -> h.frameOptions(f -> f.disable())"


@pytest.mark.parametrize("body,want", [
    (OFF + ".contentSecurityPolicy(c -> c.policyDirectives(\"frame-ancestors 'self' https://a.example\")));", []),
    ("http.headers().frameOptions().disable().addHeaderWriter(new XFrameOptionsHeaderWriter("
     "XFrameOptionsHeaderWriter.XFrameOptionsMode.SAMEORIGIN));", []),
    (OFF + ".addHeaderWriter(writer()));", ["REVIEW"]),
    (OFF + ".contentSecurityPolicy(c -> c.policyDirectives(\"default-src 'self'\")));", ["CERTAIN"]),
])
def test_frame_options_replaced(tmp_path, body, want):
    out = run(tmp_path, {**app(WEB, SECURITY), SRC + "Sec.java": chain(LOGIN + body), **HTML})
    assert [f.confidence or "CERTAIN" for f in out if f.title == "Frame options are off"] == want


def test_insecure_channel_for_one_path_is_review(tmp_path):
    body = 'http.requiresChannel(c -> c.requestMatchers("/health").requiresInsecure().anyRequest().requiresSecure());'
    out = run(tmp_path, {**app(WEB, SECURITY), SRC + "Sec.java": chain(body)})
    assert levels(out, "JAVA-CRY-002") == ["REVIEW"]


def test_debug_in_quarkus_and_knife4j(tmp_path):
    out = run(tmp_path, {"pom.xml": pom("io.quarkus:quarkus-rest"), SRC + "A.java": "package app; class A {}",
                         RES: "debug=true\n"})
    assert not got(out, "JAVA-CFG-004")
    knife = app(WEB, "com.github.xiaoymin:knife4j-openapi3-jakarta-spring-boot-starter")
    assert levels(run(tmp_path / "b", knife), "JAVA-INV-001") == ["REVIEW"]


def test_login_on_a_condition_is_review(tmp_path):
    body = "http.csrf(c -> c.disable());\nif (flag()) { http.formLogin(f -> {}); }"
    out = run(tmp_path, {**app(WEB, SECURITY), SRC + "Sec.java": chain(body)})
    assert levels(out, "JAVA-CSRF-001") == ["REVIEW"]


def test_cors_on_a_token_only_application_is_review(tmp_path):
    body = 'registry.addMapping("/**").allowedOriginPatterns("*").allowCredentials(true);'
    sec = chain("http.csrf(c -> c.disable()).oauth2ResourceServer(o -> o.jwt(j -> {}))"
                ".sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS));")
    out = run(tmp_path, {**app(WEB, SECURITY), SRC + "W.java": mvc(body), SRC + "Sec.java": sec})
    assert levels(out, "JAVA-CFG-001") == ["REVIEW"]


def test_many_writes_and_csrf_calls_stay_fast(tmp_path):
    import time

    writes = "".join(f'if (a{i}()) {{ res.setHeader("Access-Control-Allow-Origin", o); }}\n' for i in range(1500))
    calls = "http.csrf(c -> c.disable()).formLogin(f -> {});\n" * 1500
    write_tree(tmp_path, {**app(WEB, SECURITY), SRC + "F.java": filter_source(READ + writes + CRED),
                          SRC + "Sec.java": chain(calls)})
    model = fresh_model(tmp_path)
    routes = engine_analyzers._discover(model)
    rules_auth.check(model, routes)
    start = time.time()
    rules_config.check(model, routes)
    assert time.time() - start < 15


# -- profile expressions --------------------------------------------------------

@pytest.mark.parametrize("expr,want", [
    ("dev", None), ("test", None), ("dev | test", None), ("!prod", None), ("local & dev", None),
    ("cloud & !prod", None), ("dev & eu", None), ("aws-dev", None), ("!prd", None), ("!live", None),
    ("!(prod | cloud)", None),
    ("prod", "sure"), ("production", "sure"), ("prod | prd", "sure"), ("prod | cloud", "sure"),
    ("!dev", "sure"), ("!test", "sure"), ("!dev & !test", "sure"), ("dev | !local", "sure"),
    ("(staging) | (!dev)", "sure"),
    ("cloud", "maybe"), ("prd", "maybe"), ("live", "maybe"), ("eu", "maybe"), ("not-dev", "maybe"),
    ("non-local", "maybe"), ("prod-it", "maybe"), ("cloud & !test", "maybe"), ("!test & cloud", "maybe"),
    ("!cloud", "maybe"), ("dev | (cloud & eu)", "maybe"), ("cloud & !dev", "maybe"), ("prod & eu", "maybe"),
    ("default", "maybe"), ("cloud &", "maybe"),
])
def test_profile_expression(expr, want):
    assert rules_config._profile_verdict(expr) == want


CSRF_OFF = "http.csrf(c -> c.disable()).formLogin(f -> {});"
PROFILE = '@Configuration\n@org.springframework.context.annotation.Profile(%s)'


@pytest.mark.parametrize("profile,want", [
    ('"cloud & !test"', ["REVIEW"]), ('"dev | (cloud & eu)"', ["REVIEW"]), ('"not-dev"', ["REVIEW"]),
    ('"prod-it"', ["REVIEW"]), ('"!cloud"', ["REVIEW"]), ('{"cloud","dev"}', ["REVIEW"]),
    ('"!dev"', ["CERTAIN"]), ('{"staging","!dev"}', ["CERTAIN"]), ('"!prod"', []), ('{"dev","test"}', []),
])
def test_code_under_a_profile_expression(tmp_path, profile, want):
    out = run(tmp_path, {**app(WEB, SECURITY), SRC + "Sec.java": chain(CSRF_OFF, head=PROFILE % profile)})
    assert levels(out, "JAVA-CSRF-001") == want


@pytest.mark.parametrize("profile,want", [
    ("not-dev", ["REVIEW"]), ("cloud &amp; !dev", ["REVIEW"]), ("!dev", ["CERTAIN"]), ("dev test", []),
])
def test_xml_profile_expression(tmp_path, profile, want):
    out = run(tmp_path, {**app(SECURITY), "src/main/resources/security.xml":
                         XML.format(f' profile="{profile}"', "", '<form-login/><csrf disabled="true"/>')})
    assert levels(out, "JAVA-CSRF-001") == want


@pytest.mark.parametrize("profile,want", [
    ("cloud & !test", ["REVIEW"]), ("not-dev", ["REVIEW"]), ("!cloud", ["REVIEW"]),
    ("!dev & !test", ["CERTAIN"]), ("!prd", []),
])
def test_settings_under_a_profile_expression(tmp_path, profile, want):
    config = f"x=1\n#---\nspring.config.activate.on-profile={profile}\n" + STAR
    out = run(tmp_path, {**app(WEB, ACTUATOR), RES: config})
    assert levels(out, "JAVA-CFG-003") == want


# -- the request handed to a call before the Origin is echoed --------------------

AGAIN = 'res.setHeader("Access-Control-Allow-Origin", req.getHeader("Origin"));\n' \
        'res.setHeader("Access-Control-Allow-Credentials", "true");\n'


@pytest.mark.parametrize("body,want", [
    (READ + 'if (!ALLOWED.contains(o)) { res.setStatus(403); return; }\n' + AGAIN, [[], ["REVIEW"]]),
    (READ + 'validate(req);\n' + SET, [["REVIEW"]]),
    (READ + 'boolean ok = allowed(req);\nif (!ok) { return; }\n' + SET, [["REVIEW"]]),
    ('boolean ok = allowed(req);\nif (!ok) { return; }\n' + AGAIN, [["REVIEW"]]),
    (READ + 'log.info("request {}", req);\nString h = req.getHeader("Host");\n' + SET, [["CERTAIN"]]),
    (READ + SET + 'audit(req);\n', [["CERTAIN"]]),
    (READ + 'if (!o.equals("*")) {\n' + SET + '}\n', [["CERTAIN"]]),
])
def test_request_handed_to_a_call(tmp_path, body, want):
    out = run(tmp_path, {**app(WEB), SRC + "F.java": filter_source(body)})
    assert levels(out, "JAVA-CFG-001") in want


@pytest.mark.parametrize("access", ["READ_ONLY", "read-only", "UNRESTRICTED"])
def test_endpoint_access_spellings(tmp_path, access):
    config = STAR.replace("*", "env") + "management.endpoints.access.default=none\n" \
        f"management.endpoint.env.access={access}\n"
    out = run(tmp_path, {**app(WEB, ACTUATOR), RES: config})
    assert levels(out, "JAVA-CFG-003") == ["CERTAIN"]


def test_exposure_that_only_a_missing_profile_would_end_is_review(tmp_path):
    config = STAR + "#---\nspring.config.activate.on-profile=!cloud\nmanagement.endpoints.web.exposure.include=health\n"
    out = run(tmp_path, {**app(WEB, ACTUATOR), RES: config})
    assert levels(out, "JAVA-CFG-003") == ["REVIEW"]


# -- certain with and without another profile ------------------------------------

def _block(profile: str, text: str) -> str:
    return f"#---\nspring.config.activate.on-profile={profile}\n{text}"


def _exposure(text: str) -> str:
    return "management.endpoints.web.exposure.include=" + text + "\n"


SHOW = "management.endpoint.env.show-values=always\n"
NO_BEANS = "management.endpoint.beans.enabled=false\n"
YAML = "src/main/resources/application.yml"


def cfg3(tmp_path, config: str, path: str = RES):
    out = run(tmp_path, {**app(WEB, ACTUATOR), path: config})
    return [(f.confidence or "CERTAIN", f.title.partition(": ")[2], f.line)
            for f in out if f.check_id == "JAVA-CFG-003"]


@pytest.mark.parametrize("config", [
    STAR + _block("!docker", SHOW),
    STAR + _block("!cloud", STAR),
    STAR + _block("!cloud", NO_BEANS),
    STAR + _block("!docker", SHOW) + _block("!cloud", STAR),
    STAR + _block("!docker", SHOW) + _block("cloud", STAR),
    STAR + _block("!docker", NO_BEANS) + _block("!cloud", SHOW),
])
def test_exposed_with_and_without_the_other_profile_stays_certain(tmp_path, config):
    assert "CERTAIN" in [c for c, _n, _l in cfg3(tmp_path, config)]


def test_exposed_both_ways_in_yaml_stays_certain(tmp_path):
    star = 'management:\n  endpoints:\n    web:\n      exposure:\n        include: "*"\n'
    config = star + "---\nspring:\n  config:\n    activate:\n      on-profile: '!docker'\n" + star
    assert [c for c, _n, _l in cfg3(tmp_path, config, YAML)] == ["CERTAIN"]


@pytest.mark.parametrize("config,want", [
    ("x=1\n" + _block("!docker", STAR), [("REVIEW", "*")]),
    (STAR + _block("!docker", "management.server.port=9001\n"), [("REVIEW", "*")]),
    (STAR + _block("!docker", "management.endpoints.web.exposure.exclude=*\n"), [("REVIEW", "*")]),
    (STAR + _block("!docker", _exposure("health")), [("REVIEW", "*")]),
    (_exposure("env") + _block("!docker", STAR), [("CERTAIN", "env"), ("REVIEW", "*")]),
    (STAR + _block("!docker", _exposure("env")), [("CERTAIN", "env"), ("REVIEW", "*")]),
    (_exposure("beans") + _block("!docker", _exposure("beans,env")), [("CERTAIN", "beans"), ("REVIEW", "beans, env")]),
])
def test_certain_on_one_side_only_is_review(tmp_path, config, want):
    assert sorted((c, n) for c, n, _l in cfg3(tmp_path, config)) == sorted(want)


def test_login_added_by_the_other_profile_is_review(tmp_path):
    src = chain("http.authorizeHttpRequests(a -> a.anyRequest().authenticated()).httpBasic(b -> {});",
                head='@Configuration\n@org.springframework.context.annotation.Profile("!docker")')
    out = run(tmp_path, {**app(WEB, ACTUATOR, SECURITY), RES: STAR, SRC + "Sec.java": src})
    assert "CERTAIN" not in levels(out, "JAVA-CFG-003")


@pytest.mark.parametrize("config", [
    STAR + _block("!docker", SHOW),
    STAR + _block("!cloud", STAR),
    _exposure("env") + _block("!docker", STAR),
])
def test_older_actuator_finding_gives_way_only_to_a_certain_one(tmp_path, config):
    from checks.javaengine import project
    from languages.java.spring_combined import SpringCombinedAnalyzer
    write_tree(tmp_path, {**app(WEB, ACTUATOR), RES: config})
    project.clear_cache()
    found = SpringCombinedAnalyzer(tmp_path).analyze().findings
    certain = {f.line for f in found if f.check_id == "JAVA-CFG-003" and f.confidence is None}
    older = {f.line for f in found if f.check_id == "AUTH-004"}
    assert 1 in certain | older


@pytest.mark.parametrize("config,count", [
    ("spring.profiles.include=monitoring\n" + _block("monitoring", STAR), 1),
    ("spring.profiles.include=monitoring\n", 0),
    (_block("monitoring", STAR), 0),
])
def test_note_when_the_base_settings_switch_on_a_profile(tmp_path, config, count):
    write_tree(tmp_path, {**app(WEB, ACTUATOR), RES: config})
    model = fresh_model(tmp_path)
    rules_config.check(model, [])
    assert len([n for n in model.notes if "spring.profiles.include" in n]) == count


@pytest.mark.parametrize("config,count", [
    (_exposure("env,beans") + _block("!docker", _exposure("env,mappings")), 1),
    (STAR + _block("!docker", SHOW), 0),
    ("x=1\n" + _block("!docker", STAR), 0),
])
def test_note_when_two_endpoint_lists_partly_overlap(tmp_path, config, count):
    write_tree(tmp_path, {**app(WEB, ACTUATOR), RES: config})
    model = fresh_model(tmp_path)
    found = [f for f in rules_config.check(model, []) if f.check_id == "JAVA-CFG-003"]
    assert found and (count == 0 or {f.confidence for f in found} == {"REVIEW"})
    assert len([n for n in model.notes if "not for the same names" in n]) == count
