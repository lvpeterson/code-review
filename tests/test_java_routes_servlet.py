from javaengine_util import write_tree, fresh_model
from checks.javaengine import routes_servlet, webxml

WEB = "src/main/webapp/WEB-INF/web.xml"
WAR = "<project><packaging>war</packaging></project>"
REQ = "(HttpServletRequest a, HttpServletResponse b)"
def routes(root, files):
    write_tree(root, {"pom.xml": WAR, **files})
    return routes_servlet.discover(fresh_model(root))

def test_annotation_verbs_constants_and_inherited_handlers(tmp_path):
    rs = routes(tmp_path, {"src/main/java/x/S.java":
        f'package x; abstract class Base extends HttpServlet {{\n protected void doGet{REQ} {{}} }}\n'
        f'@WebServlet(urlPatterns = {{S.P, "/b/*"}}) class S extends Base {{ static final String P = "/a";\n protected void doPost{REQ} {{}} }}\n'
        f'@WebServlet("/all") class All extends HttpServlet {{ protected void service{REQ} {{}} }}'})
    assert sorted((r.path, tuple(r.methods)) for r in rs) == [
        ("/a", ("GET",)), ("/a", ("POST",)), ("/all", ("GET", "POST", "PUT", "DELETE", "PATCH")),
        ("/b/*", ("GET",)), ("/b/*", ("POST",))]
    get = next(r for r in rs if r.path == "/a" and r.methods == ["GET"])
    assert (get.line, get.meta["handler"][0], get.meta["kind"], get.meta["api_surface"]) == (2, "x.Base", "servlet", False)

def test_web_xml_servlets_external_class_jsp_and_dispatcher(tmp_path):
    def s(n, body, p):
        return f"<servlet><servlet-name>{n}</servlet-name>{body}</servlet><servlet-mapping><servlet-name>{n}</servlet-name><url-pattern>{p}</url-pattern></servlet-mapping>"
    xml = ('<web-app xmlns="https://jakarta.ee/xml/ns/jakartaee">\n' + s("a", "<servlet-class>x.A</servlet-class>", "/a")
           + s("e", "<servlet-class>com.example.ext.Ext</servlet-class>", "/e") + s("j", "<jsp-file>/j.jsp</jsp-file>", "/j")
           + s("d", "<servlet-class>org.springframework.web.servlet.DispatcherServlet</servlet-class>", "/") + "</web-app>")
    rs = routes(tmp_path, {WEB: xml, "src/main/java/x/A.java": f"package x; class A extends HttpServlet {{ protected void doGet{REQ} {{}} }}"})
    assert sorted((r.path, r.handler_name, len(r.methods)) for r in rs) == [("/a", "doGet", 1), ("/e", "Ext", 5), ("/j", "/j.jsp", 5)]

def test_registration_bean_context_path_and_unresolved(tmp_path):
    rs = routes(tmp_path, {
        "src/main/resources/application.properties": "server.servlet.context-path=/app\n",
        "src/main/java/x/S.java": f"package x; class S extends HttpServlet {{ protected void doGet{REQ} {{}} }}\n"
            'class R { @Bean ServletRegistrationBean<S> r() { return new ServletRegistrationBean<>(new S(), "/s", Ext.PATH); } }'})
    by = {r.path: r for r in rs}
    assert by["/app/s"].meta["security_path"] == "/s" and by["<unresolved>"].meta["path_unresolved"] is True

def test_inactive_registrations_are_listed_with_a_reason(tmp_path):
    src = {"src/main/java/x/S.java": f'package x; @WebServlet("/s") class S extends HttpServlet {{ protected void doGet{REQ} {{}} }}'}
    rs = routes(tmp_path / "a", {**src, WEB: '<web-app metadata-complete="true"/>'})
    assert "metadata-complete" in rs[0].meta["registration_reason"]
    boot = "<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>"
    rs = routes(tmp_path / "b", {**src, "pom.xml": boot})
    assert "@ServletComponentScan" in rs[0].meta["registration_reason"]

def test_malformed_and_entity_web_xml_are_noted(tmp_path):
    for name, xml in {"a": "<web-app><servlet>", "b": '<!DOCTYPE w [<!ENTITY x "y">]><web-app>&x;</web-app>'}.items():
        write_tree(tmp_path / name, {"pom.xml": WAR, WEB: xml})
        m = fresh_model(tmp_path / name)
        w = webxml.load(m)[0]
        assert not w.parsed and w.reason and any("web.xml" in n for n in m.notes)

def test_constraint_shapes_and_lines(tmp_path):
    xml = ("<web-app><security-constraint>\n<web-resource-collection><url-pattern>/a/*</url-pattern><http-method>GET</http-method>"
           "</web-resource-collection><auth-constraint/></security-constraint>\n<security-constraint><web-resource-collection>"
           "<url-pattern>/b</url-pattern><http-method-omission>GET</http-method-omission></web-resource-collection>"
           "</security-constraint><deny-uncovered-http-methods/></web-app>")
    write_tree(tmp_path, {"pom.xml": WAR, WEB: xml})
    w = webxml.load(fresh_model(tmp_path))[0]
    assert [(c.patterns, c.methods, c.omissions, c.roles, c.line) for c in w.constraints] == [
        (["/a/*"], ["GET"], None, [], 1), (["/b"], None, ["GET"], None, 3)]
    assert w.deny_uncovered


S = f"package x; class S extends HttpServlet {{ protected void doGet{REQ} {{}} }}\n"
BOOT = ("<dependencies><dependency><groupId>org.springframework.boot</groupId>"
        "<artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>")


def xml(*patterns, attrs=""):
    urls = "".join(f"<url-pattern>{p}</url-pattern>" for p in patterns)
    return (f"<web-app{attrs}><servlet><servlet-name>s</servlet-name><servlet-class>x.S</servlet-class></servlet>"
            f"<servlet-mapping><servlet-name>s</servlet-name>{urls}</servlet-mapping></web-app>")


def states(rs):
    return sorted((r.path, "auth_unresolved" in r.meta, bool(r.meta.get("path_unresolved"))) for r in rs)


def test_only_spec_url_pattern_forms_are_certain(tmp_path):
    rs = routes(tmp_path / "a", {WEB: xml("/a", "/p/*", "*.do", "/", ""), "src/main/java/x/S.java": S})
    assert states(rs) == [("*.do", False, False), ("/", False, False), ("/", False, False),
                          ("/a", False, False), ("/p/*", False, False)]
    for i, bad in enumerate(("/a*", "/*.do", "${x}", "a/b", "*.", "/x%20y", "@p@")):
        rs = routes(tmp_path / str(i), {WEB: xml(bad), "src/main/java/x/S.java": S})
        assert states(rs) == [("<unresolved>", False, True)], bad


def test_web_xml_that_is_not_certainly_deployed_reads_unknown(tmp_path):
    src = {"src/main/java/x/S.java": S, WEB: xml("/a")}
    for name, pom in {"jar": "<project>" + BOOT, "war": "<project><packaging>war</packaging>" + BOOT}.items():
        rs = routes(tmp_path / name, {**src, "pom.xml": pom})
        assert states(rs) == [("/a", True, False)] and "web.xml" in rs[0].meta["auth_unresolved"]
    rs = routes(tmp_path / "stray", {"src/main/java/x/S.java": S, "docs/WEB-INF/web.xml": xml("/a")})
    assert states(rs) == [("/a", True, False)]


def test_unreadable_build_keeps_routes_as_unknown(tmp_path):
    write_tree(tmp_path, {"pom.xml": WAR, WEB: xml("/a"), "src/main/java/x/S.java": S})
    model = fresh_model(tmp_path)
    model.modules[0].packaging_uncertain = True
    assert states(routes_servlet.discover(model)) == [("/a", True, False)]


def test_fragment_and_stack(tmp_path):
    frag = xml("/f").replace("web-app", "web-fragment")
    rs = routes(tmp_path, {"src/main/java/x/S.java": S, "src/main/resources/META-INF/web-fragment.xml": frag})
    assert states(rs) == [("/f", True, True)]
    for name, pom, want in (("w", WAR, "container"), ("j", "<project/>", "embedded"),
                            ("b", "<project>" + BOOT, "embedded"),
                            ("u", "<project><packaging>war</packaging>" + BOOT, "unclear")):
        write_tree(tmp_path / name, {"pom.xml": pom})
        assert routes_servlet.servlet_stack(fresh_model(tmp_path / name), "") == want


def test_no_route_is_dropped(tmp_path):
    rs = routes(tmp_path / "a", {"src/main/java/x/S.java": S})
    assert states(rs) == [("<unresolved>", True, True)]
    rs = routes(tmp_path / "b", {WEB: '<!DOCTYPE web-app [<!ELEMENT web-app ANY>]>' + xml("/a")})
    assert states(rs) == [("<unresolved>", True, True)]
    code = ("class I { void on(ServletContext c, String p) {\n c.addServlet(\"s\", new S()).addMapping(\"/lit\");\n"
            " c.addServlet(\"t\", new S()).addMapping(p); } }")
    rs = routes(tmp_path / "c", {"src/main/java/x/S.java": S + code})
    assert states(rs) == [("/lit", True, False), ("<unresolved>", True, True)]


def test_bean_mappings_changed_out_of_sight_stay_listed(tmp_path):
    code = ("class R { @Bean ServletRegistrationBean r() { ServletRegistrationBean r = "
            "new ServletRegistrationBean(new S(), false, \"/c\");\n if (x) { r.addUrlMappings(\"/y\"); } return r; }\n"
            " @Bean ServletRegistrationBean n() { ServletRegistrationBean n = new ServletRegistrationBean(new S(), \"/old\");\n"
            " n.setUrlMappings(List.of(\"/new\")); n.addUrlMappings(new String[] {\"/arr\"}); return n; } }")
    rs = routes(tmp_path, {"pom.xml": "<project>" + BOOT, "src/main/java/x/S.java": S + code})
    assert sorted({r.path for r in rs}) == ["/arr", "/c", "/new", "/y", "<unresolved>"]


def test_jetty_holder_path_spec_and_registration_subclass(tmp_path):
    code = ('class I { void j(ServletContextHandler h) { h.addServlet(new ServletHolder(new S()), "/jh");\n'
            ' h.addServlet(S.class, "*.do"); } }\n'
            'class R extends ServletRegistrationBean { R() { super(new ExtServlet(), "/sub"); } }')
    rs = routes(tmp_path, {"src/main/java/x/S.java": S + code})
    assert sorted((r.path, r.handler_name) for r in rs) == [("<unresolved>", "R"), ("<unresolved>", "doGet")]


# -- fix round 1 ---------------------------------------------------------------

J = "src/main/java/x/"
TS = f"package x; class T extends HttpServlet {{ protected void doPost{REQ} {{}} }}"
SF = {J + "S.java": S}
EXT = "<servlet><servlet-name>e</servlet-name><servlet-class>com.example.ext.E</servlet-class></servlet>"


def ann(a, name="S"):
    return f"package x; {a} public class {name} extends HttpServlet {{ protected void doGet{REQ} {{}} }}"


def bean(body, head="@Configuration", tail=""):
    return {**SF, J + "R.java": f"package x; {head} class R {{ {body} }} {tail}"}


APP = "package x; @SpringBootApplication class App {}"


def boot(root, files, pom="<project>" + BOOT):
    return routes(root, {"pom.xml": pom, J + "App.java": APP, **files})


def marks(rs):
    """path -> (auth unknown, path unresolved)."""
    return {r.path: ("auth_unresolved" in r.meta, bool(r.meta.get("path_unresolved"))) for r in rs}


def srb(body, params=""):
    return f"@Bean ServletRegistrationBean r({params}) {{ {body} }}"


def two_modules(war_extra="", web=None, lib_extra=None):
    pom = "<project><groupId>g</groupId><artifactId>{}</artifactId><version>1</version>{}</project>"
    files = {"pom.xml": pom.format("p", "<packaging>pom</packaging><modules><module>lib</module><module>w</module></modules>"),
             "lib/pom.xml": pom.format("lib", ""),
             "w/pom.xml": pom.format("w", "<packaging>war</packaging><dependencies><dependency><groupId>g</groupId>"
                                     "<artifactId>lib</artifactId><version>1</version></dependency></dependencies>"),
             "lib/" + J + "S.java": ann('@WebServlet("/lib")'),
             "w/" + J + "W.java": ann('@WebServlet("/own")', "W")}
    if web:
        files["w/" + WEB] = web
    return {**files, **(lib_extra or {})}


def test_plain_registration_bean_is_certain(tmp_path):
    for i, body in enumerate((
            srb('return new ServletRegistrationBean(new S(), "/a");'),
            srb('ServletRegistrationBean b = new ServletRegistrationBean(new S(), "/old"); b.setName("n");\n'
                ' b.setUrlMappings(List.of("/a")); return b;'))):
        assert marks(boot(tmp_path / str(i), bean(body))) == {"/a": (False, False)}


def test_p8_conditional_set_url_mappings(tmp_path):
    rs = boot(tmp_path, bean(srb('ServletRegistrationBean b = new ServletRegistrationBean(new S(), "/old");\n'
                                 ' if (f) { b.setUrlMappings(List.of("/new")); } return b;', "boolean f")))
    assert marks(rs) == {"/old": (True, True), "/new": (True, True), "<unresolved>": (True, True)}


def test_p9_conditional_set_enabled(tmp_path):
    rs = boot(tmp_path, bean(srb('ServletRegistrationBean b = new ServletRegistrationBean(new S(), "/e");\n'
                                 ' if (f) { b.setEnabled(false); } return b;', "boolean f")))
    assert marks(rs)["/e"] == (True, True)


def test_p10_conditional_add_keeps_the_default(tmp_path):
    rs = boot(tmp_path, bean(srb('ServletRegistrationBean b = new ServletRegistrationBean(); b.setServlet(new S());\n'
                                 ' if (f) { b.addUrlMappings("/x"); } return b;', "boolean f")))
    assert marks(rs) == {"/*": (True, True), "/x": (True, True), "<unresolved>": (True, True)}


def test_p11_condition_on_an_enclosing_class(tmp_path):
    code = ('package x; @Profile("dev") class O { @Configuration static class R {\n'
            + srb('return new ServletRegistrationBean(new S(), "/dev");') + " } }")
    assert marks(boot(tmp_path / "a", {**SF, J + "O.java": code})) == {"/dev": (True, False)}
    one = srb('return new ServletRegistrationBean(new S(), "/dev");')
    for name, files in {"unknown": bean(one, "@Configuration @OnlyLocal"), "plain": bean(one, ""),
                        "method": bean("@Flagged " + one),
                        "inner": bean("@Configuration class In { " + one + " }")}.items():
        assert marks(boot(tmp_path / name, files)) == {"/dev": (True, False)}, name


def test_p12_bean_built_outside_a_bean_method(tmp_path):
    rs = boot(tmp_path, bean('ServletRegistrationBean unused() { return new ServletRegistrationBean(new S(), "/h"); }'))
    assert marks(rs) == {"/h": (True, False)} and "not shown to be registered" in rs[0].meta["auth_unresolved"]


def test_p30_bean_passed_to_a_helper(tmp_path):
    rs = boot(tmp_path, bean(srb('ServletRegistrationBean b = new ServletRegistrationBean(new S(), "/old");\n'
                                 ' customize(b); return b;')
                             + ' void customize(ServletRegistrationBean b) { b.setUrlMappings(List.of("/new")); }'))
    assert marks(rs)["/old"] == (True, True) and marks(rs)["<unresolved>"] == (True, True)


def test_p31_bean_stored_in_a_field(tmp_path):
    rs = boot(tmp_path, bean('ServletRegistrationBean reg; ' + srb(
        'reg = new ServletRegistrationBean(new S(), "/old"); reg.setEnabled(false); return reg;')))
    assert marks(rs)["/old"] == (True, True)


def test_p22_absolute_ordering_leaves_library_annotations_unknown(tmp_path):
    rs = routes(tmp_path, two_modules(web="<web-app><absolute-ordering/></web-app>"))
    assert marks(rs) == {"/lib": (True, False), "/own": (False, False)}
    assert "annotation scanning may be off" in next(r for r in rs if r.path == "/lib").meta["auth_unresolved"]


def test_p23_metadata_complete_fragment_in_a_library(tmp_path):
    frag = {"lib/src/main/resources/META-INF/web-fragment.xml": '<web-fragment metadata-complete="true"/>'}
    rs = routes(tmp_path, two_modules(lib_extra=frag))
    assert marks(rs) == {"/lib": (True, False), "/own": (False, False)}


def test_p34_metadata_complete_fragment_in_the_module(tmp_path):
    rs = routes(tmp_path, {J + "S.java": ann('@WebServlet("/s")'),
                           "src/main/resources/META-INF/web-fragment.xml": '<web-fragment metadata-complete="true"/>'})
    assert marks(rs) == {"/s": (True, False)}


def test_p21_web_app_directory_moved_by_a_parent(tmp_path):
    war = "<plugin><artifactId>maven-war-plugin</artifactId><configuration>{}</configuration></plugin>"
    parent = ("<project><groupId>g</groupId><artifactId>p</artifactId><version>1</version><packaging>pom</packaging>"
              "<modules><module>w</module></modules><build><pluginManagement><plugins>"
              + war.format("<warSourceDirectory>src/web</warSourceDirectory>")
              + "</plugins></pluginManagement></build></project>")
    child = ("<project><parent><groupId>g</groupId><artifactId>p</artifactId><version>1</version></parent>"
             "<artifactId>w</artifactId><packaging>war</packaging></project>")
    files = {"w/" + J + "S.java": S, "w/" + WEB: xml("/stale")}
    rs = routes(tmp_path / "a", {**files, "pom.xml": parent, "w/pom.xml": child})
    assert marks(rs) == {"/stale": (True, False)}
    outside = child.replace("<artifactId>p</artifactId>", "<artifactId>company-parent</artifactId>")
    rs = routes(tmp_path / "b", {**SF, WEB: xml("/a"), "pom.xml": outside.replace("<artifactId>w</artifactId>", "<artifactId>app</artifactId>")})
    assert marks(rs) == {"/a": (True, False)}
    gradle = {**SF, WEB: xml("/a"), "pom.xml": "<project/>"}
    for name, build in {"g": "plugins { id 'war' }\nwebAppDirName = 'src/web'\n",
                        "h": "plugins { id 'war' }\nwar { webAppDirectory = file('src/web') }\n"}.items():
        write_tree(tmp_path / name, {k: v for k, v in gradle.items() if k != "pom.xml"} | {"build.gradle": build})
        assert marks(routes_servlet.discover(fresh_model(tmp_path / name))) == {"/a": (True, False)}


def test_p24_doctype_without_internal_subset_is_read(tmp_path):
    dtd = ('<?xml version="1.0"?>\n<!-- c -->\n<!DOCTYPE web-app PUBLIC "-//Sun//DTD Web Application 2.3//EN"\n'
           ' "http://java.sun.com/dtd/web-app_2_3.dtd">\n')
    body = f"<web-app>{EXT}<servlet-mapping><servlet-name>e</servlet-name><url-pattern>/e</url-pattern></servlet-mapping></web-app>"
    rs = routes(tmp_path / "a", {WEB: dtd + body})
    assert [(r.path, r.line, "auth_unresolved" in r.meta) for r in rs] == [("/e", 5, False)]
    # an entity only the external DTD could define is never silently dropped from a path
    rs = routes(tmp_path / "b", {WEB: dtd + body.replace("/e", "/e&x;")})
    assert marks(rs) == {"<unresolved>": (True, True)}


def test_p18_instance_initializer(tmp_path):
    rs = routes(tmp_path, {J + "R.java": 'package x; class Q { ServletContext c; { c.addServlet("y", '
                                         'new com.example.ext.E()).addMapping("/init"); } }'})
    assert marks(rs) == {"/init": (True, False)}


def test_p32_static_initializer(tmp_path):
    rs = routes(tmp_path, {J + "R.java": 'package x; class Q { static ServletContext c; static { c.addServlet("y", '
                                         'new com.example.ext.E()).addMapping("/sinit"); } }'})
    assert marks(rs) == {"/sinit": (True, False)}


def test_p26_p33_unresolved_call_does_not_wrap_a_bean(tmp_path):
    files = {**bean("@Bean ExtServlet metrics() { return new ExtServlet(); }"),
             J + "Q.java": 'package x; @Configuration class Q { @Bean ServletRegistrationBean other(Cfg c) {'
                           ' return new ServletRegistrationBean(c.metrics(), "/q"); } }'}
    rs = boot(tmp_path / "a", files)
    assert marks(rs)["/metrics/"] == (True, True) and "/q" in marks(rs)
    own = bean("@Bean ExtServlet metrics() { return new ExtServlet(); }"
               ' @Bean ServletRegistrationBean other() { return new ServletRegistrationBean(metrics(), "/q"); }')
    assert set(marks(boot(tmp_path / "b", own))) == {"/q", "<unresolved>"}   # the latter is S, unmapped


def test_p29_bean_servlet_also_mapped_by_web_xml(tmp_path):
    rs = boot(tmp_path, {**bean("@Bean S myBean() { return new S(); }"), WEB: xml("/w")},
              "<project><packaging>war</packaging>" + BOOT)
    assert marks(rs) == {"/myBean/": (True, True), "/w": (True, False)}
    comp = {J + "S.java": "package x; @Component " + S.split(";", 1)[1], WEB: xml("/w")}
    assert set(marks(boot(tmp_path / "c", comp))) == {"/s/", "/w"}


def test_p3_web_xml_may_override_an_annotation_pattern(tmp_path):
    web = xml("/x").replace("x.S", "x.T")
    rs = routes(tmp_path, {J + "S.java": ann('@WebServlet({"/x", "/y"})'), J + "T.java": TS, WEB: web})
    got = sorted((r.path, r.handler_name, "auth_unresolved" in r.meta) for r in rs)
    assert got == [("/x", "doGet", True), ("/x", "doPost", False), ("/y", "doGet", False)]
    assert any("web.xml may override" in r.meta.get("auth_unresolved", "") for r in rs)


def test_p4_pattern_kind(tmp_path):
    rs = routes(tmp_path, {**SF, WEB: xml("/a", "/p/*", "/*", "*.do", "/", "", "/a*")})
    assert sorted((r.path, str(r.meta["pattern_kind"])) for r in rs) == [
        ("*.do", "extension"), ("/", "context_root"), ("/", "default"), ("/*", "prefix"), ("/a", "exact"),
        ("/p/*", "prefix"), ("<unresolved>", "None")]


def test_build_unreadable_keeps_every_source(tmp_path):
    write_tree(tmp_path, {"pom.xml": WAR, WEB: xml("/w"), J + "S.java": ann('@WebServlet("/s")')})
    model = fresh_model(tmp_path)
    model.modules[0].build_unreadable = "x"
    rs = routes_servlet.discover(model)
    assert marks(rs) == {"/s": (True, False), "/w": (True, False)}
    assert all("could not be fully read" in r.meta["auth_unresolved"] for r in rs)


# -- fix round 2 ---------------------------------------------------------------

PLAIN = srb('return new ServletRegistrationBean(new S(), "/a");')
EXTBEAN = "@Bean ExtServlet es() { return new ExtServlet(); } "
OWNBEAN = "@Bean S es() { return new S(); } "
WRAPS = '@Bean ServletRegistrationBean q() { return new ServletRegistrationBean(es(), "/q"); }'


def changed(root, extra="", files=None):
    rs = boot(root, {**bean(PLAIN + " " + extra), **(files or {})})
    return rs, next(r for r in rs if r.path == "/a")


def test_n8_disabled_from_another_bean_method(tmp_path):
    _, r = changed(tmp_path, "@Bean Object o() { r().setEnabled(false); return 1; }")
    assert "changed in code" in r.meta["auth_unresolved"]


def test_n8b_injected_bean_changed_elsewhere(tmp_path):
    for i, code in enumerate((
            "@Configuration class Z { @Autowired void off(ServletRegistrationBean r) { r.setEnabled(false); } }",
            "@Component class Z { @Autowired ServletRegistrationBean r; @PostConstruct void off() { r.setEnabled(false); } }",
            "@Component class Z implements BeanPostProcessor { public Object postProcessAfterInitialization(Object b, String n) {"
            " if (b instanceof ServletRegistrationBean s) { s.setEnabled(false); } return b; } }",
            "@Component class Z { @Autowired List<ServletRegistrationBean> all; @PostConstruct void off() {"
            " all.forEach(x -> x.setEnabled(false)); } }",
            "@Component class Z { @Autowired ServletRegistrationBean r; @PostConstruct void off() {"
            " r.getUrlMappings().clear(); } }")):
        _, r = changed(tmp_path / str(i), files={J + "Z.java": "package x; " + code})
        assert "changed in code" in r.meta["auth_unresolved"], i


def test_n8b_unrelated_setters_leave_the_registration_certain(tmp_path):
    code = ("package x; import com.example.acc.Account; @Component class Z { Account a; User u;\n"
            " void on(FilterRegistrationBean f) { a.setEnabled(false); u.setEnabled(true); f.setEnabled(false);"
            " setEnabled(true); } void setEnabled(boolean b) {} }\n class User { void setEnabled(boolean b) {} }")
    _, r = changed(tmp_path, files={J + "Z.java": code})
    assert "auth_unresolved" not in r.meta


def test_f4_servlet_replaced_from_elsewhere(tmp_path):
    rs, r = changed(tmp_path, "@Bean Object o() { r().setServlet(new T()); return 1; }", {J + "T.java": TS})
    assert "changed in code" in r.meta["auth_unresolved"] and r.handler_name == "servlet"
    assert any(x.meta["handler"][0] == "x.S" for x in rs)   # the class stays listed


def test_e1_e2_f1_wrapped_only_through_a_proxied_configuration(tmp_path):
    cases = {"e1": (OWNBEAN, "@Configuration(proxyBeanMethods = false)"), "e2": (EXTBEAN, "@Component"),
             "f1": (EXTBEAN, "@Configuration(proxyBeanMethods = false)")}
    for name, (servlet, head) in cases.items():
        assert "/es/" in marks(boot(tmp_path / name, bean(servlet + WRAPS, head))), name
    assert "/es/" not in marks(boot(tmp_path / "e0", bean(OWNBEAN + WRAPS)))
    assert "/es/" not in marks(boot(tmp_path / "sb", bean(EXTBEAN + WRAPS, "@SpringBootConfiguration")))
    assert "/es/" in marks(boot(tmp_path / "static", bean(EXTBEAN.replace("@Bean", "@Bean static") + WRAPS)))


def test_f2_f3_only_the_servlet_argument_itself_wraps(tmp_path):
    for name, args in {"f2": 'new Wrapper(es()), "/q"', "f3": "new Other(), es().path()"}.items():
        reg = "@Bean ServletRegistrationBean q() { return new ServletRegistrationBean(%s); }" % args
        assert "/es/" in marks(boot(tmp_path / name, bean(EXTBEAN + reg))), name


def test_n10_configuration_outside_the_scan(tmp_path):
    code = "package y; import x.S; @Configuration class R { " + PLAIN + " }"
    rs = boot(tmp_path, {**SF, "src/main/java/y/R.java": code})
    assert "configuration not shown to be scanned" in rs[0].meta["auth_unresolved"]


def test_n10b_narrowed_scan_and_no_main_class(tmp_path):
    for name, app in {"n": 'package x; @SpringBootApplication(scanBasePackages = "x.web") class App {}',
                      "none": "package x; class App {}"}.items():
        rs = boot(tmp_path / name, {**bean(PLAIN), J + "App.java": app})
        assert "configuration not shown to be scanned" in rs[0].meta["auth_unresolved"], name
    app = "package x.main; import x.R; @SpringBootApplication @Import(R.class) class App {}"
    rs = boot(tmp_path / "imported", {**bean(PLAIN, "@Configuration public"), J + "App.java": app})
    assert marks(rs) == {"/a": (False, False)}


def test_n10_component_servlet_outside_the_scan(tmp_path):
    code = "package y; @Component " + S.split(";", 1)[1]
    rs = boot(tmp_path, {"src/main/java/y/S.java": code})
    assert "configuration not shown to be scanned" in rs[0].meta["auth_unresolved"]


def test_n9_component_under_profile_names_it(tmp_path):
    rs = boot(tmp_path, {J + "S.java": 'package x; @Component @Profile("dev") ' + S.split(";", 1)[1]})
    assert "@Profile dev" in rs[0].meta["auth_unresolved"]


def test_n2_set_enabled_true_is_a_change_not_a_disable(tmp_path):
    body = 'ServletRegistrationBean b = new ServletRegistrationBean(new S(), "/a"); b.setEnabled(true); return b;'
    reason = boot(tmp_path, bean(srb(body)))[0].meta["auth_unresolved"]
    assert "registration changed in code" in reason and "disabled" not in reason


UNREAD = "registration through a type the scan cannot read"


def unread(rs):
    return sorted((r.path, bool(r.meta.get("path_unresolved"))) for r in rs
                  if r.meta.get("auth_unresolved") == UNREAD)


def test_r3_registration_through_an_unreadable_type_is_listed(tmp_path):
    cases = {
        "library": ('@Bean Mapped mm() { return new Mapped(new S(), "/m"); }', ["/m"]),
        "object": ('@Bean Object mm() { return new Mapped(new S(), "/m", "*.do", "x"); }', ["*.do", "/m"]),
        "builder": ('@Bean Mapped mm() { return Mapped.of(new S()).at("/m").build(); }', ["/m"]),
        "setters": ('@Bean Mapped mm() { Mapped m = new Mapped(); m.setServlet(new S()); return m; }', ["<unresolved>"]),
        "param": ('@Bean Mapped mm(S s) { return new Mapped(s); }', ["<unresolved>"]),
        "factory": ('@Bean ServletRegistrationBean mm() { return Regs.make(new S(), "/m"); }', ["/m"]),
        "cast": ('@Bean Mapped mm(Object o) { return new Mapped((Servlet) o, "x"); }', ["<unresolved>"]),
        "ternary": ('@Bean Mapped mm() { return new Mapped(f ? null : new S()); }', ["<unresolved>"]),
        "array": ('@Bean Mapped mm() { return new Mapped(new Servlet[] { new S() }); }', ["<unresolved>"]),
        "paths only": ('@Bean Mapped mm() { return new Mapped("com.example.Ext", "/m"); }', ["/m"]),
    }
    for name, (body, want) in cases.items():
        rs = boot(tmp_path / name, bean(body))
        assert [p for p, _ in unread(rs)] == want, name
        assert all(unresolved for _, unresolved in unread(rs)), name


def test_r3_in_repo_subclasses_of_a_registration_type_are_listed(tmp_path):
    for name, base in {"srb": "ServletRegistrationBean", "rb": "RegistrationBean",
                       "dyn": "DynamicRegistrationBean", "lib": "com.acme.Mapped"}.items():
        sub = f"package x; class Sub extends {base} {{ Sub(Object s, String p) {{ }} }}"
        rs = boot(tmp_path / name, {**bean('@Bean Sub mm() { return new Sub(new S(), "/m"); }'), J + "Sub.java": sub})
        assert [p for p, _ in unread(rs)] == ["/m"], name


def test_r3_known_unrelated_types_are_not_listed(tmp_path):
    body = ('@Bean SecurityFilterChain c(HttpSecurity h) { h.requestMatchers("/a/**"); return h.build(); }\n'
            '@Bean FilterRegistrationBean f() { FilterRegistrationBean b = new FilterRegistrationBean();\n'
            ' b.addUrlPatterns("/*"); return b; }\n'
            '@Bean String base() { return "/api"; }\n'
            '@Bean ServletContextInitializer i() { return c -> c.addServlet("a", new S()).addMapping("/a"); }\n'
            + srb('return new ServletRegistrationBean(new S(), "/b");'))
    assert not unread(boot(tmp_path, bean(body)))


def test_r3_component_web_servlet_reason_does_not_call_it_unknown(tmp_path):
    code = 'package x; @WebServlet("/w") @Component class S extends HttpServlet { protected void doGet' + REQ + " {} }"
    rs = boot(tmp_path, {J + "S.java": code})
    assert not [r for r in rs if "not a known annotation" in r.meta.get("auth_unresolved", "")]


# -- fix round 4 ---------------------------------------------------------------

def test_r4_servlet_component_scan_must_be_proven(tmp_path):
    w = {J + "W.java": ann('@WebServlet("/w")', "W")}
    scan = "package x; @ServletComponentScan %s @Configuration class C {}"
    main = "package x; @SpringBootApplication %s class App {}"
    ok = {"on main": {J + "App.java": main % "@ServletComponentScan"}, "component": {J + "C.java": scan % ""}}
    bad = {"main profile": {J + "App.java": main % '@ServletComponentScan @Profile("dev")'},
           "scan profile": {J + "C.java": scan % '@Profile("dev")'},
           "conditional": {J + "C.java": scan % '@ConditionalOnProperty("a")'},
           "unknown annotation": {J + "App.java": main % "@ServletComponentScan @Mystery"},
           "not scanned": {"src/main/java/y/C.java": "package y; @ServletComponentScan(\"x\") @Configuration class C {}"}}
    for name, files in {**ok, **bad}.items():
        r = next(r for r in boot(tmp_path / name, {**w, **files}) if r.path == "/w")
        assert ("auth_unresolved" in r.meta) == (name in bad), name
        if name in bad:
            assert "not shown to be scanned" in r.meta["auth_unresolved"], name


def with_r(extra, head="package x; import com.acme.Mapped; "):
    return {**SF, J + "R.java": f"{head}@Configuration class R {{ {PLAIN} {extra} }}",
            J + "Sub.java": "package x; class Sub extends com.acme.Mapped {}"}


def test_r4_change_through_another_registration_type_from_outside(tmp_path):
    cases = {
        "qualified": "@Autowired com.acme.Mapped m; @PostConstruct void off() { m.setEnabled(false); }",
        "imported": '@Autowired Mapped m; @PostConstruct void off() { m.addUrlMappings("/z"); }',
        "constructor": "private final Mapped m; R(Mapped x) { m = x; } void off() { this.m.setEnabled(false); }",
        "bean param": "@Bean Object o(Mapped m) { m.setEnabled(false); return 1; }",
        "cast": "@Bean Object o(Object b) { ((Mapped) b).setEnabled(false); return 1; }",
        "mref": "@Autowired Mapped m; void f() { g(m::setEnabled); }",
        "subclass of a library type": "@Autowired Sub m; void off() { m.setEnabled(false); }",
        "passed on": "@Autowired Mapped m; void off() { Regs.tune(m); }",
        "bean passed on": "@Bean Object o() { Regs.tune(r()); return 1; }",
        "container passed on": "@Autowired List<ServletRegistrationBean> p; void off() { Regs.tune(p); }",
        "looked up": "@Bean Object o(Ctx c) { c.each(ServletRegistrationBean.class); return 1; }",
    }
    for name, extra in cases.items():
        rs = boot(tmp_path / name, with_r(extra))
        r = next(r for r in rs if r.path == "/a")
        assert "changed in code" in r.meta.get("auth_unresolved", ""), name


def test_r4_a_bean_post_processor_leaves_registrations_unknown(tmp_path):
    z = "package x; @Component class Z implements BeanPostProcessor {}"
    r = next(r for r in boot(tmp_path, {**bean(PLAIN), J + "Z.java": z}) if r.path == "/a")
    assert "auth_unresolved" in r.meta


BUILT = "registration built where the scan cannot read it"


def test_r4_registration_built_out_of_sight_is_listed(tmp_path):
    cases = {
        "call": "@Bean ServletRegistrationBean mm() { return Regs.servlet(); }",
        "library": "@Bean Mapped mm() { return Regs.servlet(); }",
        "subclass": "@Bean Sub mm() { return Regs.servlet(); }",
        "object": "@Bean Object mm() { return Regs.servlet(); }",
        "param": "@Bean ServletRegistrationBean mm(ServletRegistrationBean x) { return x; }",
        "field": "ServletRegistrationBean f; @Bean ServletRegistrationBean mm() { return this.f; }",
        "local": "@Bean ServletRegistrationBean mm() { var b = Regs.servlet(); return b; }",
        "reassigned": "@Bean ServletRegistrationBean mm() { ServletRegistrationBean b = "
                      "new ServletRegistrationBean(); b = Regs.servlet(); return b; }",
        "one branch": '@Bean ServletRegistrationBean mm() { if (f) return new ServletRegistrationBean(new S(), "/b");'
                      " return Regs.servlet(); }",
    }
    for name, body in cases.items():
        rs = boot(tmp_path / name, with_r(body))
        found = [r for r in rs if BUILT in r.meta.get("auth_unresolved", "")]
        assert [(r.path, bool(r.meta.get("path_unresolved"))) for r in found] == [("<unresolved>", True)], name


def test_r4_known_unrelated_returns_are_not_listed(tmp_path):
    body = ("@Bean SecurityFilterChain c(HttpSecurity h) { return h.build(); }\n"
            "@Bean FilterRegistrationBean f() { return Regs.filter(); }\n"
            "@Bean ServletContextInitializer i() { return c -> {}; }")
    assert not [r for r in boot(tmp_path, bean(body)) if BUILT in r.meta.get("auth_unresolved", "")]


def test_r4_a_possible_registration_without_a_route_is_noted(tmp_path):
    for name, files in {"built": with_r("@Bean Mapped mm() { return new Mapped(); }"),
                        "change": {**SF, J + "Z.java": "package x; class Z { void on(com.acme.Mapped m)"
                                   " { m.setEnabled(false); } }"}}.items():
        root = tmp_path / name
        write_tree(root, {"pom.xml": "<project>" + BOOT, J + "App.java": APP, **files})
        model = fresh_model(root)
        routes_servlet.discover(model)
        assert [n for n in model.notes if "servlet registration" in n], name


def reg(url="/a", name="r", head="@Bean"):
    return f'{head} ServletRegistrationBean {name}() {{ return new ServletRegistrationBean(new S(), "{url}"); }} '


def named(var, url, name):
    return (f'@Bean ServletRegistrationBean {var}() {{ ServletRegistrationBean x = '
            f'new ServletRegistrationBean(new S(), "{url}"); x.setName("{name}"); return x; }} ')


def other(body):
    return {J + "Q.java": f"package x; @Configuration class Q {{ {body} }}"}


def z(body, head="@Component"):
    return {J + "Z.java": f"package x; {head} class Z {{ {body} }}"}


def certain(rs, path="/a"):
    return "auth_unresolved" not in next(r for r in rs if r.path == path).meta


def all_unknown(tmp_path, cases):
    for name, files in cases.items():
        rs = boot(tmp_path / name, {**SF, J + "T.java": TS, **files})
        sure = [r.path for r in rs if "auth_unresolved" not in r.meta]
        assert rs and not sure, (name, sure)


def test_r5_web_servlet_class_under_its_own_condition(tmp_path):
    app = {J + "App.java": "package x; @SpringBootApplication @ServletComponentScan class App {}"}
    for name, head in {"profile": '@Profile("dev")', "conditional": '@ConditionalOnProperty("a")',
                       "unknown": "@Mystery", "plain": ""}.items():
        rs = boot(tmp_path / name, {**app, J + "W.java": ann('@WebServlet("/w") ' + head, "W")})
        assert certain(rs, "/w") == (name == "plain"), name
    rs = routes(tmp_path / "war", {J + "W.java": ann('@WebServlet("/w") @Profile("dev")', "W")})
    assert not certain(rs, "/w")


def test_r5_plain_registrations_stay_certain(tmp_path):
    cases = {
        "control": bean(reg()),
        "two": bean(reg() + reg("/b", "q")),
        "not a candidate": bean(reg(head="@Bean(autowireCandidate = false)")),
        "lazy": bean(reg(), "@Configuration @Lazy"),
        "set name": bean(named("a", "/a", "n")),
        "filter bean": {**bean(reg()), **other("@Bean FilterRegistrationBean f() { return new FilterRegistrationBean(); }")},
        "request method": {**bean(reg()), **z("String f(HttpServletRequest q) { return q.getMethod(); }")},
        "comment": {**bean(reg()), **z('String u = "/a/*"; /* a BeanPostProcessor */ // getBean(')},
        "local variable": bean('@Bean ServletRegistrationBean<S> r() { ServletRegistrationBean<S> x = '
                               'new ServletRegistrationBean<>(new S(), "/a"); return x; }'),
        "test code": {**bean(reg()), "src/test/java/x/K.java": "package x; class K { RegistrationBean b; }"},
    }
    for name, files in cases.items():
        assert certain(boot(tmp_path / name, {**SF, **files})), name


def test_r5_reassigned_servlet_is_an_unknown_handler(tmp_path):
    u = "package x; class U extends HttpServlet {}"
    cases = {
        "local": '@Bean ServletRegistrationBean r() { HttpServlet s = new S(); if (f()) s = new T(); '
                 'return new ServletRegistrationBean(s, "/a"); }',
        "local typed": '@Bean ServletRegistrationBean r() { S s = new S(); s = other(); '
                       'return new ServletRegistrationBean(s, "/a"); }',
        "parameter": '@Bean ServletRegistrationBean r(S s) { s = other(); return new ServletRegistrationBean(s, "/a"); }',
        "constructor": 'HttpServlet s = new S(); R() { s = new T(); } @Bean ServletRegistrationBean r() '
                       '{ return new ServletRegistrationBean(s, "/a"); }',
        "method": 'S s = new S(); void set() { this.s = other(); } @Bean ServletRegistrationBean r() '
                  '{ return new ServletRegistrationBean(s, "/a"); }',
    }
    for name, body in cases.items():
        rs = boot(tmp_path / name, {**bean(body), J + "T.java": TS, J + "U.java": u})
        assert next(r for r in rs if r.path == "/a").handler_name == "servlet", name


def test_r5_no_web_server_leaves_registrations_unknown(tmp_path):
    app = "package x; @SpringBootApplication @ServletComponentScan class App {{ {} }}"
    w = {**bean(reg()), J + "W.java": ann('@WebServlet("/w")', "W"), J + "App.java": app.format("")}
    run = "public static void main(String[] a) {{ new SpringApplicationBuilder(App.class).{}.run(a); }}"
    cases = {
        "properties": {"src/main/resources/application.properties": "spring.main.web-application-type=none\n"},
        "profile yml": {"src/main/resources/application-batch.yml": "spring:\n  main:\n    web-application-type: NONE\n"},
        "builder": {J + "App.java": app.format(run.format("web(WebApplicationType.NONE)"))},
        "default properties": {J + "Z.java": 'package x; class Z { Object p = java.util.Map.of('
                                             '"spring.main.web-application-type", "none"); }'},
        "setter": {J + "Z.java": "package x; class Z { void f(SpringApplication s) { s.setWebApplicationType(NONE); } }"},
    }
    for name, files in cases.items():
        rs = boot(tmp_path / name, {**w, **files})
        assert not certain(rs) and not certain(rs, "/w"), name
        assert "may not start a web server" in next(r for r in rs if r.path == "/a").meta["auth_unresolved"], name


def test_r5_colliding_registrations_are_unknown(tmp_path):
    all_unknown(tmp_path, {
        "overload": bean(reg() + '@Bean ServletRegistrationBean r(Foo f) { return new ServletRegistrationBean(new S(), "/b"); }'),
        "two configs": {**bean(reg()), **other(reg("/b"))},
        "bean name": {**bean(reg()), **other(reg("/b", "o", '@Bean(name="r")'))},
        "bean of another type": {**bean(reg()), **other('@Bean String r() { return ""; }')},
        "component name": {**bean(reg()), **z("", '@Component("r")')},
        "xml bean id": {**bean(reg()), "src/main/resources/app.xml": '<beans><bean id="r" class="x.S"/></beans>'},
        "set name twice": bean(named("a", "/a", "n") + named("b", "/b", "n")),
        "set name of a bean": bean(named("a", "/a", "b") + reg("/b", "b")),
        "dispatcher": bean(named("a", "/a", "dispatcherServlet")),
        "unread name": bean('@Bean ServletRegistrationBean a() { ServletRegistrationBean x = '
                            'new ServletRegistrationBean(new S(), "/a"); x.setName(Ext.N); return x; }'),
        "same pattern": bean(reg() + '@Bean ServletRegistrationBean q() { return new ServletRegistrationBean(new T(), "/a"); }'),
        "same servlet and pattern": bean(reg() + reg("/a", "q")),
    })


def test_r5_registration_handling_elsewhere_leaves_plain_ones_unknown(tmp_path):
    plain = bean(reg())
    all_unknown(tmp_path, {
        "kotlin": {**plain, "src/main/kotlin/x/K.kt": "package x\nclass K(regs: List<RegistrationBean>) "
                                                      "{ init { regs.forEach { it.isEnabled = false } } }"},
        "list": {**plain, **z("@Autowired List<RegistrationBean> l;")},
        "cast": {**plain, **z("void f(Object o) { Lib.tune((ServletRegistrationBean<?>) o); }")},
        "static": {**plain, **z("static ServletRegistrationBean B;")},
        "object": {**plain, **z("@Autowired ServletRegistrationBean m; Object o; void f() { o = m; Lib.tune(o); }")},
        "stored call": bean(reg() + "Object o; @PostConstruct void f() { o = r(); }"),
        "method ref": bean(reg() + "@PostConstruct void f() { Lib.tune(this::r); }"),
        "collection": bean(reg() + "@Bean java.util.List<?> l() { return java.util.List.of(r()); }"),
        "initializer field": {**plain, **z("@Autowired ServletContextInitializer i; void f() { Lib.tune(i); }")},
        "declared as initializer": bean('@Bean ServletContextInitializer r() { return new ServletRegistrationBean(new S(), "/a"); }'),
        "adapter": {**plain, J + "Z.java": "package x; @Component class Z extends InstantiationAwareBeanPostProcessorAdapter {}"},
        "kotlin get bean": {**plain, "src/main/kotlin/x/K.kt": 'package x\nclass K(c: Ctx) { val x = c.getBean<Any>("r") }'},
        "get bean": {**plain, **z('@Autowired Ctx c; void f() { Lib.tune(c.getBean("r")); }')},
        "reflection": {**plain, **z('void f(Object o) throws Exception { o.getClass().getDeclaredMethod("x", int.class); }')},
        "registered by name": {**plain, **z("void f(Ctx c) { c.registerBeanDefinition(\"r\", d); }")},
    })


def test_r5_initializers_and_customizers_that_are_not_followed_are_noted(tmp_path):
    cases = {
        "mref": "@Bean ServletContextInitializer q() { return Regs::register; }",
        "lambda": "@Bean WebServerFactoryCustomizer q() { return f -> f.addInitializers(Regs::register); }",
        "registry": "@Bean BeanDefinitionRegistryPostProcessor q() { return Regs.processor(); }",
    }
    for name, body in cases.items():
        root = tmp_path / name
        write_tree(root, {"pom.xml": "<project>" + BOOT, J + "App.java": APP, **bean(reg() + body)})
        model = fresh_model(root)
        assert not certain(routes_servlet.discover(model)), name
        assert [n for n in model.notes if "@Bean q" in n], name
