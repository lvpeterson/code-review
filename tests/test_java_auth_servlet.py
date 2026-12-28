import pytest
from javaengine_util import write_tree, fresh_model
from checks.javaengine import auth_servlet, routes_servlet, routes_spring, rules_auth

WAR = "<project><packaging>war</packaging></project>"
BOOT = "<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>"
WEB = "src/main/webapp/WEB-INF/web.xml"
REQ = "(HttpServletRequest a, HttpServletResponse b)"
ADMIN = f'@WebServlet("/admin/x") class S extends HttpServlet {{ protected void doGet{REQ} {{}} protected void doPost{REQ} {{}} }}'

def con(pattern, auth="<auth-constraint><role-name>admin</role-name></auth-constraint>", methods=""):
    return (f"<security-constraint><web-resource-collection><url-pattern>{pattern}</url-pattern>{methods}"
            f"</web-resource-collection>{auth}</security-constraint>")

def run(root, web, src=ADMIN, pom=WAR, extra=None):
    write_tree(root, {"pom.xml": pom, "src/main/java/x/S.java": "package x; " + src,
                      **({WEB: f"<web-app>{web}</web-app>"} if web is not None else {}), **(extra or {})})
    m = fresh_model(root)
    rs = routes_servlet.discover(m) + routes_spring.discover(m)
    fs = rules_auth.check(m, rs)
    return {r.methods[0]: r.meta["auth"] for r in rs}, [f for f in fs if f.check_id == "JAVA-AUTHZ-007"], m

def test_roles_protect_and_empty_denies(tmp_path):
    assert run(tmp_path / "a", con("/admin/*"))[0]["POST"]["state"] == "protected"
    assert run(tmp_path / "b", con("/admin/*", "<auth-constraint/>"))[0]["GET"]["state"] == "protected"

def test_constraint_without_auth_constraint_wins(tmp_path):
    auth, _, _ = run(tmp_path, con("/admin/*") + con("/admin/*", ""))
    assert auth["GET"]["state"] == "unprotected" and "auth-constraint" in auth["GET"]["reason"]

def test_best_pattern_wins_over_wider_constraint(tmp_path):
    auth, _, _ = run(tmp_path, con("/*") + con("/admin/x", ""))
    assert auth["GET"]["state"] == "public"

@pytest.mark.parametrize("methods,bad,sev", [
    ("<http-method>GET</http-method>", "POST", "high"),
    ("<http-method-omission>GET</http-method-omission>", "GET", "medium"),
])
def test_verb_tampering(tmp_path, methods, bad, sev):
    auth, f7, _ = run(tmp_path, con("/admin/*", methods=methods))
    assert auth[bad]["state"] == "unprotected" and auth[{"GET": "POST", "POST": "GET"}[bad]]["state"] == "protected"
    assert [f.severity for f in f7] == [sev] and bad in f7[0].description

def test_deny_uncovered_and_complementary_constraints_are_clean(tmp_path):
    get, rest = "<http-method>GET</http-method>", "<http-method-omission>GET</http-method-omission>"
    auth, f7, _ = run(tmp_path / "a", con("/admin/*", methods=get) + "<deny-uncovered-http-methods/>")
    assert auth["POST"]["state"] == "protected" and f7 == []
    auth, f7, _ = run(tmp_path / "b", con("/admin/*", methods=get) + con("/admin/*", methods=rest))
    assert auth["POST"]["state"] == "protected" and f7 == []

def test_boot_jar_ignores_web_xml(tmp_path):
    ctl = '@RestController class S { @PostMapping("/admin/x") void a() {} }'
    auth, f7, m = run(tmp_path / "a", con("/admin/*"), src=ctl, pom=BOOT)
    assert auth["POST"]["state"] == "unprotected" and f7 == [] and any("web.xml" in n and "ignored" in n for n in m.notes)
    war = BOOT.replace("<project>", "<project><packaging>war</packaging>")
    assert run(tmp_path / "b", con("/admin/*"), src=ctl, pom=war)[0]["POST"]["state"] == "unknown"

def test_malformed_web_xml_is_unknown(tmp_path):
    assert run(tmp_path, "<security-constraint>")[0]["GET"]["state"] == "unknown"

def test_relations():
    rel = auth_servlet.relation
    assert rel("/admin/*", "/admin") == rel("/admin/*", "/admin/x") == rel("*.do", "/a/b.do") == rel("/*", "/a/*") == "full"
    assert rel("/a/admin/*", "/a/*") == rel("/a/x", "/") == rel("*.do", "/a/*") == "partial"
    assert rel("/items/1", "/items/{id}") == "maybe" and rel("/admin/*", "/administrator") == "none"

def test_partial_protection_and_carve_out(tmp_path):
    wide = ADMIN.replace("/admin/x", "/api/*")
    assert run(tmp_path / "a", con("/api/admin/*"), src=wide)[0]["GET"]["state"] == "unprotected"
    assert run(tmp_path / "b", con("/api/*") + con("/api/open/*", ""), src=wide)[0]["GET"]["state"] == "unknown"

def test_servlet_security_annotation(tmp_path):
    ann = '@ServletSecurity(value = @HttpConstraint(rolesAllowed = "admin"), httpMethodConstraints = @HttpMethodConstraint(value = "GET")) ' + ADMIN
    auth, _, _ = run(tmp_path / "a", None, src=ann)
    assert auth["POST"]["state"] == "protected" and auth["GET"]["state"] == "public"
    only = '@ServletSecurity(httpMethodConstraints = @HttpMethodConstraint(value = "GET", rolesAllowed = "admin")) ' + ADMIN
    auth, f7, _ = run(tmp_path / "b", None, src=only)
    assert auth["GET"]["state"] == "protected" and auth["POST"]["state"] != "protected" and len(f7) == 1
    complete = run(tmp_path / "c", None, src=ann, extra={WEB: '<web-app metadata-complete="true"/>'})[0]
    assert complete["POST"]["state"] != "protected"

def test_filters_handler_checks_and_external_filter(tmp_path):
    flt = ('@WebFilter("%s") class AuthFilter implements Filter { public void doFilter(ServletRequest a, ServletResponse b, '
           'FilterChain c) { if (x) return; c.doFilter(a, b); } } ')
    assert run(tmp_path / "a", None, src=flt % "/admin/*" + ADMIN)[0]["GET"]["state"] == "unknown"
    assert run(tmp_path / "b", None, src=flt % "/other/*" + ADMIN)[0]["GET"]["state"] == "unprotected"
    checked = ADMIN.replace("protected void doGet" + REQ + " {}", "protected void doGet" + REQ + ' { if (!a.isUserInRole("x")) return; }')
    auth = run(tmp_path / "c", None, src=checked)[0]
    assert auth["GET"]["state"] == "unknown" and "isUserInRole" in auth["GET"]["reason"] and auth["POST"]["state"] == "unprotected"
    ext = ("<filter><filter-name>f</filter-name><filter-class>com.example.ext.Sso</filter-class></filter>"
           "<filter-mapping><filter-name>f</filter-name><url-pattern>/*</url-pattern></filter-mapping>")
    assert run(tmp_path / "d", ext)[0]["GET"]["state"] == "unknown"

def test_war_spring_chain_needs_the_proxy_mapping(tmp_path):
    chain = ("class Sec { @Bean SecurityFilterChain c(HttpSecurity http) { http.authorizeHttpRequests(a -> "
             "a.anyRequest().authenticated()); return http.build(); } } ")
    proxy = ("<filter><filter-name>springSecurityFilterChain</filter-name><filter-class>org.springframework.web.filter."
             "DelegatingFilterProxy</filter-class></filter><filter-mapping><filter-name>springSecurityFilterChain"
             "</filter-name><url-pattern>%s</url-pattern></filter-mapping>")
    assert run(tmp_path / "a", proxy % "/*", src=chain + ADMIN)[0]["GET"]["state"] == "protected"
    assert run(tmp_path / "b", proxy % "/api/*", src=chain + ADMIN)[0]["GET"]["state"] != "protected"
    assert run(tmp_path / "c", "", src=chain + ADMIN)[0]["GET"]["state"] == "unknown"


# -- shapes aimed at a wrong "protected" ----------------------------------------

def test_a_route_that_serves_any_verb_is_not_protected_by_listed_methods(tmp_path):
    any_verb = f'@WebServlet("/admin/x") class S extends HttpServlet {{ protected void service{REQ} {{}} }}'
    listed = "".join(f"<http-method>{v}</http-method>" for v in ("GET", "POST", "PUT", "DELETE", "PATCH"))
    assert run(tmp_path, con("/admin/*", methods=listed), src=any_verb)[0]["GET"]["state"] == "unprotected"

def test_hidden_method_filter_lets_post_reach_delete(tmp_path):
    src = f'@WebServlet("/admin/x") class S extends HttpServlet {{ protected void doDelete{REQ} {{}} }}'
    flt = ("<filter><filter-name>h</filter-name><filter-class>org.springframework.web.filter.HiddenHttpMethodFilter"
           "</filter-class></filter><filter-mapping><filter-name>h</filter-name><url-pattern>/*</url-pattern></filter-mapping>")
    web = con("/admin/*", methods="<http-method>DELETE</http-method>")
    assert run(tmp_path / "a", web, src=src)[0]["DELETE"]["state"] == "protected"
    assert run(tmp_path / "b", web + flt, src=src)[0]["DELETE"]["state"] != "protected"

def test_proxy_for_forwards_only_does_not_cover_requests(tmp_path):
    chain = ("class Sec { @Bean SecurityFilterChain c(HttpSecurity http) { http.authorizeHttpRequests(a -> "
             "a.anyRequest().authenticated()); return http.build(); } } ")
    proxy = ("<filter><filter-name>springSecurityFilterChain</filter-name><filter-class>org.springframework.web.filter."
             "DelegatingFilterProxy</filter-class></filter><filter-mapping><filter-name>springSecurityFilterChain"
             "</filter-name><url-pattern>/*</url-pattern><dispatcher>FORWARD</dispatcher></filter-mapping>")
    assert run(tmp_path, proxy, src=chain + ADMIN)[0]["GET"]["state"] == "unknown"

def test_exact_constraint_does_not_fully_cover_a_spring_route(tmp_path):
    ctl = '@RestController class S { @PostMapping("/admin/x") void a() {} }'
    assert run(tmp_path / "a", con("/admin/x"), src=ctl)[0]["POST"]["state"] != "protected"
    assert run(tmp_path / "b", con("/*"), src=ctl)[0]["POST"]["state"] == "protected"
    assert run(tmp_path / "c", con("/admin/*"), src=ctl)[0]["POST"]["state"] != "protected"   # no mapping of the dispatcher read
    mapped = ("<servlet><servlet-name>d</servlet-name><servlet-class>org.springframework.web.servlet.DispatcherServlet"
              "</servlet-class></servlet><servlet-mapping><servlet-name>d</servlet-name><url-pattern>%s</url-pattern></servlet-mapping>")
    assert run(tmp_path / "d", mapped % "/" + con("/admin/*"), src=ctl)[0]["POST"]["state"] == "protected"
    assert run(tmp_path / "e", mapped % "/api/*" + con("/admin/*"), src=ctl)[0]["POST"]["state"] != "protected"

def test_web_xml_public_constraint_gives_the_info_finding(tmp_path):
    write_tree(tmp_path, {"pom.xml": WAR, "src/main/java/x/S.java": "package x; " + ADMIN,
                          WEB: f"<web-app>{con('/admin/*', '')}</web-app>"})
    m = fresh_model(tmp_path)
    fs = rules_auth.check(m, routes_servlet.discover(m))
    assert [(f.check_id, f.severity) for f in fs] == [("JAVA-AUTHZ-001", "info")] * 2

def test_unresolved_registration_is_never_protected(tmp_path):
    auth = run(tmp_path, con("/*", "<auth-constraint/>"),
               extra={"src/main/java/x/S.java": "package x; " + ADMIN.replace("@WebServlet", '@Profile("p") @WebServlet')})[0]
    assert auth["GET"]["state"] == "unknown"

def test_in_repo_filter_that_is_not_read_is_unknown(tmp_path):
    web = ("<filter><filter-name>f</filter-name><filter-class>x.F</filter-class></filter>"
           "<filter-mapping><filter-name>f</filter-name><url-pattern>/*</url-pattern></filter-mapping>")
    auth = run(tmp_path, web, src=ADMIN + " class F extends com.example.ext.BaseSso {}")[0]
    assert auth["GET"]["state"] == "unknown"

def test_boot_does_not_protect_by_the_annotation(tmp_path):
    src = ('@ServletSecurity(@HttpConstraint(rolesAllowed = "admin")) ' + ADMIN
           + " @ServletComponentScan @SpringBootApplication class App {}")
    assert run(tmp_path, None, src=src, pom=BOOT)[0]["GET"]["state"] == "unknown"
