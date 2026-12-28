import pytest
from javaengine_util import write_tree, fresh_model
from checks.javaengine import auth_servlet, routes_jaxrs, routes_servlet, routes_spring, rules_auth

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
    ("<http-method>GET</http-method><http-method>HEAD</http-method>", "POST", "high"),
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
    assert auth["GET"]["state"] == "unprotected" and "HEAD" in auth["GET"]["reason"]
    assert auth["POST"]["state"] != "protected" and len(f7) == 1
    both = ('@ServletSecurity(httpMethodConstraints = {@HttpMethodConstraint(value = "GET", rolesAllowed = "admin"), '
         '@HttpMethodConstraint(value = "HEAD", rolesAllowed = "admin")}) ' + ADMIN)
    assert run(tmp_path / "d", None, src=both)[0]["GET"]["state"] == "protected"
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


# -- HEAD runs the GET handler ----------------------------------------------------

GET_ONLY = "<http-method>GET</http-method>"
DISP = ("<servlet><servlet-name>d</servlet-name><servlet-class>org.springframework.web.servlet.DispatcherServlet"
        "</servlet-class></servlet><servlet-mapping><servlet-name>d</servlet-name><url-pattern>/</url-pattern>"
        "</servlet-mapping>")
APP = '@ApplicationPath("/api") class A extends Application {} '
PROXY = ("<filter><filter-name>springSecurityFilterChain</filter-name><filter-class>org.springframework.web.filter."
         "DelegatingFilterProxy</filter-class></filter><filter-mapping><filter-name>springSecurityFilterChain"
         "</filter-name><url-pattern>/*</url-pattern></filter-mapping>")
SERVLET_GET = f'@WebServlet("/a/x") class S extends HttpServlet {{ protected void doGet{REQ} {{}} %s}}'
SPRING_GET = '@RestController class C { @GetMapping("/a/x") void g() {} %s}'
JAXRS_GET = APP + '@Path("/a") class C { @GET public String g() { return ""; } %s}'


def verdicts(root, src, web, pom=WAR):
    write_tree(root, {"pom.xml": pom, "src/main/java/x/S.java": "package x; " + src,
                      **({WEB: f"<web-app>{web}</web-app>"} if web is not None else {})})
    m = fresh_model(root)
    rs = routes_servlet.discover(m) + routes_spring.discover(m) + routes_jaxrs.discover(m)
    rs += routes_spring.discover_functional(m)
    rules_auth.check(m, rs)
    return {",".join(r.methods): r.meta["auth"] for r in rs}


@pytest.mark.parametrize("src,web", [
    (SERVLET_GET % "", con("/a/*", methods=GET_ONLY)),
    (SPRING_GET % "", DISP + con("/*", methods=GET_ONLY)),
    (JAXRS_GET % "", con("/*", methods=GET_ONLY)),
    (SERVLET_GET.replace('"/a/x"', '"*.do"') % "", con("/*", methods=GET_ONLY)),
])
def test_get_only_constraint_does_not_protect_a_get_handler(tmp_path, src, web):
    got = verdicts(tmp_path, src, web)["GET"]
    assert got["state"] == "unprotected" and "HEAD" in got["reason"]


@pytest.mark.parametrize("src,web,own", [
    (SERVLET_GET, con("/a/*", methods=GET_ONLY), f"protected void doHead{REQ} {{}} "),
    (SPRING_GET, DISP + con("/*", methods=GET_ONLY),
     '@RequestMapping(value = "/a/x", method = RequestMethod.HEAD) void h() {} '),
    (JAXRS_GET, con("/*", methods=GET_ONLY), "@HEAD public void h() {} "),
])
def test_an_own_head_handler_is_judged_on_its_own_route(tmp_path, src, web, own):
    got = verdicts(tmp_path, src % own, web)
    assert got["GET"]["state"] == "protected" and got["HEAD"]["state"] != "protected"


@pytest.mark.parametrize("src,web,own", [
    (SERVLET_GET, con("/a/*", methods=GET_ONLY), "void doHead(String a) {} "),
    (SPRING_GET, DISP + con("/*", methods=GET_ONLY),
     '@RequestMapping(value = "/a/x", method = RequestMethod.HEAD, params = "p") void h() {} '),
    (SPRING_GET, DISP + con("/*", methods=GET_ONLY),
     '@RequestMapping(value = "/a/y", method = RequestMethod.HEAD) void h() {} '),
    ('class B { @RequestMapping(value = "/a/x", method = RequestMethod.HEAD) public void h() {} } '
     '@RestController @RequestMapping(params = "v") class C extends B { @GetMapping("/a/x") void g() {} %s}',
     DISP + con("/*", methods=GET_ONLY), ""),
])
def test_a_head_handler_that_may_not_take_the_request_does_not_count(tmp_path, src, web, own):
    assert verdicts(tmp_path, src % own, web)["GET"]["state"] != "protected"


def test_get_only_url_rule_does_not_protect_a_get_handler(tmp_path):
    chain = ("class Sec { @Bean SecurityFilterChain c(HttpSecurity http) { http.authorizeHttpRequests(a -> "
             'a.requestMatchers(HttpMethod.GET, "/**").authenticated().anyRequest().permitAll()); '
             "return http.build(); } } ")
    for i, (src, web, pom) in enumerate((
            (chain + SERVLET_GET % "", PROXY, WAR),
            (chain + SPRING_GET % "", None, BOOT),
            (chain + JAXRS_GET % "", PROXY, WAR))):
        got = verdicts(tmp_path / str(i), src, web, pom)["GET"]
        assert got["state"] in ("unknown", "unprotected") and "HEAD" in got["reason"], i


@pytest.mark.parametrize("sec", [
    ("class Sec { @Bean SecurityFilterChain c(HttpSecurity http) { http.authorizeHttpRequests(a -> "
     'a.requestMatchers(HttpMethod.GET, "/x").authenticated().anyRequest().permitAll()); return http.build(); } } '),
    ('@EnableWebSecurity class Sec extends WebSecurityConfigurerAdapter { protected void configure(HttpSecurity http) '
     'throws Exception { http.authorizeRequests().antMatchers(HttpMethod.GET, "/x/**").authenticated()'
     '.anyRequest().permitAll(); } } '),
])
def test_a_get_matcher_of_a_boot_app_does_not_protect_head(tmp_path, sec):
    ctl = '@RestController class C { @GetMapping("/x") void g() {} } '
    # a version is named: with none, suffix pattern matching may serve /x.json past the rule
    boot2 = BOOT.replace("<project>", "<project><parent><groupId>org.springframework.boot</groupId>"
                         "<artifactId>spring-boot-starter-parent</artifactId><version>2.7.18</version></parent>")
    got = verdicts(tmp_path / "a", ctl + sec, None, boot2)["GET"]
    assert got["state"] in ("unknown", "unprotected") and "HEAD" in got["reason"]
    either = sec.replace("HttpMethod.GET, ", "")
    assert verdicts(tmp_path / "b", ctl + either, None, boot2)["GET"]["state"] == "protected"


# -- WebFlux answers HEAD with the GET handler too --------------------------------

FLUX = BOOT.replace("starter-web<", "starter-webflux<")
FLUX_GET = '@RestController class C { @GetMapping("/x") String g() { return ""; } %s} '
FLUX_FN = ('class R { @Bean RouterFunction<ServerResponse> r() { return RouterFunctions.route()'
           '.GET("/x", q -> ServerResponse.ok().build()).build(); } } %s')
FLUX_CHAIN = ('class Sec { @Bean SecurityWebFilterChain c(ServerHttpSecurity http) { return http.authorizeExchange('
              'e -> e.pathMatchers(%s"/x").authenticated().anyExchange().permitAll()).build(); } } ')


@pytest.mark.parametrize("src", [FLUX_GET, FLUX_FN])
def test_a_webflux_get_matcher_does_not_protect_head(tmp_path, src):
    got = verdicts(tmp_path / "a", src % "" + FLUX_CHAIN % "HttpMethod.GET, ", None, FLUX)["GET"]
    assert got["state"] in ("unknown", "unprotected") and "HEAD" in got["reason"]
    assert verdicts(tmp_path / "b", src % "" + FLUX_CHAIN % "", None, FLUX)["GET"]["state"] == "protected"


def test_a_webflux_head_handler_of_its_own_is_judged_on_its_own_route(tmp_path):
    own = '@RequestMapping(value = "/x", method = RequestMethod.HEAD) void h() {} '
    got = verdicts(tmp_path, FLUX_GET % own + FLUX_CHAIN % "HttpMethod.GET, ", None, FLUX)
    assert got["GET"]["state"] == "protected" and got["HEAD"]["state"] != "protected"


# -- patterns that Spring MVC and JAX-RS may also match ---------------------------

@pytest.mark.parametrize("src,web", [
    (SPRING_GET % "", DISP + con("/") + con("*.json", "")),
    (SPRING_GET % "", DISP + con("/*") + con("/a/x/", "")),
    (JAXRS_GET % "", con("/*") + con("/api/a/", "")),
    (JAXRS_GET % "", con("/") + con("*.json", "")),
])
def test_suffix_and_trailing_slash_patterns_may_open_a_controller_route(tmp_path, src, web):
    assert verdicts(tmp_path, src, web)["GET"]["state"] == "unknown"


@pytest.mark.parametrize("src,under,exact", [
    (SPRING_GET % "", DISP + con("/*"), "/a/x.json"),
    (SPRING_GET % "", DISP + con("/a/*"), "/a/x.json"),
    (SPRING_GET % "", DISP + con("/*"), "/a/x.tar.gz"),
    (SPRING_GET.replace('"/a/x"', '"/a/{id}/y"') % "", DISP + con("/*"), "/a/1/y.json"),
    (JAXRS_GET % "", con("/*"), "/api/a.json"),
])
def test_a_public_suffixed_exact_pattern_may_open_a_controller_route(tmp_path, src, under, exact):
    assert verdicts(tmp_path / "a", src, under + con(exact, ""))["GET"]["state"] == "unknown"
    assert verdicts(tmp_path / "b", src, under + con(exact))["GET"]["state"] == "protected"


def test_a_public_dot_star_pattern_is_never_protected(tmp_path):
    assert verdicts(tmp_path, SPRING_GET % "", DISP + con("/*") + con("/a/x.*", ""))["GET"]["state"] == "unknown"


def test_a_suffixed_exact_pattern_does_not_open_a_servlet_mapping(tmp_path):
    got = verdicts(tmp_path, SERVLET_GET % "", con("/*") + con("/a/x.json", ""))["GET"]
    assert got["state"] == "protected"


def test_an_exact_servlet_mapping_is_not_opened_by_an_extension(tmp_path):
    assert verdicts(tmp_path, SERVLET_GET % "", con("/") + con("*.json", ""))["GET"]["state"] == "protected"


# -- minors -----------------------------------------------------------------------

def test_a_default_http_constraint_creates_no_constraint(tmp_path):
    ann = ('@ServletSecurity(value = @HttpConstraint(), httpMethodConstraints = '
           '@HttpMethodConstraint(value = "POST", rolesAllowed = "r")) ' + ADMIN)
    assert run(tmp_path / "a", "<deny-uncovered-http-methods/>", src=ann)[0]["GET"]["state"] == "protected"
    assert run(tmp_path / "b", None, src=ann)[0]["GET"]["state"] == "unprotected"


def test_two_constraints_on_one_line_both_report(tmp_path):
    web = con("/admin/*", methods=GET_ONLY) + con("/admin/*", methods="<http-method>PUT</http-method>")
    assert len(run(tmp_path, web)[1]) == 2


def test_a_constraint_that_is_not_read_gives_no_007(tmp_path):
    assert run(tmp_path, con("/admin/*", methods="<http-method>get</http-method>"))[1] == []
