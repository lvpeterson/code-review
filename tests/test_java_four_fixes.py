"""@PostAuthorize after the action, custom anonymous authorities, launch detection."""
import pytest

from javaengine_util import write_tree, fresh_model
from checks.javaengine import auth, routes_spring, rules_auth

J = "src/main/java/com/example/"
APP = ("package com.example; @SpringBootApplication "
       "@EnableMethodSecurity(securedEnabled = true, jsr250Enabled = true) class App {}")
POST_REASON = "@PostAuthorize runs after the action"


def _run(tmp_path, files):
    write_tree(tmp_path, files)
    m = fresh_model(tmp_path)
    routes = routes_spring.discover(m)
    rules_auth.check(m, routes)
    return {r.handler_name: r.meta["auth"] for r in routes}


def _states(got):
    return {k: v["state"] for k, v in got.items()}


def _ctl(body, cls=""):
    return f"package com.example; {cls} @RestController class C {{ {body} }}"


def _cfg(http):
    return ("package com.example; @Configuration class Sec { @Bean SecurityFilterChain c(HttpSecurity http) "
            f"throws Exception {{ {http} return http.build(); }} }}")


# -- @PostAuthorize ------------------------------------------------------------

POST_ONLY = '@PostAuthorize("hasRole(\'A\')")'


def test_post_authorize_alone_on_a_mutating_route(tmp_path):
    body = (POST_ONLY + ' @PostMapping("/a") public void post() {} '
            + POST_ONLY + ' @DeleteMapping("/a") public void delete() {} '
            + POST_ONLY + ' @RequestMapping("/b") public void any() {} '
            + POST_ONLY + ' @RequestMapping(value = "/c", method = {RequestMethod.GET, RequestMethod.PUT}) '
              'public void mixed() {} '
            + '@PostAuthorize("denyAll()") @PostMapping("/d") public void deny() {}')
    got = _run(tmp_path, {J + "App.java": APP, J + "C.java": _ctl(body)})
    for name in ("post", "delete", "any", "mixed", "deny"):
        assert got[name]["state"] == "unknown", name
        assert POST_REASON in got[name]["reason"], name


def test_post_authorize_on_a_get_keeps_its_verdict(tmp_path):
    body = (POST_ONLY + ' @GetMapping("/a") public String get() { return ""; } '
            + POST_ONLY + ' @RequestMapping(value = "/b", method = {RequestMethod.GET, RequestMethod.HEAD, '
              'RequestMethod.OPTIONS}) public void safe() {}')
    got = _run(tmp_path, {J + "App.java": APP, J + "C.java": _ctl(body)})
    assert _states(got) == {"get": "protected", "safe": "protected"}


def test_post_authorize_beside_a_check_that_runs_first(tmp_path):
    body = (POST_ONLY + " @PreAuthorize(\"hasRole('B')\") @PostMapping(\"/a\") public void pre() {} "
            + POST_ONLY + ' @Secured("ROLE_B") @PostMapping("/b") public void secured() {} '
            + POST_ONLY + ' @RolesAllowed("B") @PostMapping("/c") public void jsr() {} '
            + POST_ONLY + ' @PreAuthorize("permitAll()") @PostMapping("/d") public void open() {}')
    got = _run(tmp_path, {J + "App.java": APP, J + "C.java": _ctl(body)})
    for name in ("pre", "secured", "jsr"):
        assert got[name]["state"] == "protected", name
    assert got["open"]["state"] == "unknown" and POST_REASON in got["open"]["reason"]


def test_class_level_post_authorize(tmp_path):
    body = '@PostMapping("/a") public void post() {} @GetMapping("/a") public String get() { return ""; }'
    got = _run(tmp_path, {J + "App.java": APP, J + "C.java": _ctl(body, POST_ONLY)})
    assert _states(got) == {"post": "unknown", "get": "protected"}


def test_url_layer_still_protects_behind_post_authorize(tmp_path):
    body = POST_ONLY + ' @PostMapping("/a") public void post() {}'
    got = _run(tmp_path, {J + "App.java": APP, J + "C.java": _ctl(body), J + "Sec.java": _cfg(
        "http.authorizeHttpRequests(a -> a.anyRequest().authenticated());")})
    assert got["post"]["state"] == "protected"


def test_post_authorize_bean_check(tmp_path, monkeypatch):
    monkeypatch.setattr(auth, "TRUST_AUTHZ_MAY_DENY", True)
    bean = ('package com.example; @Component("g") class G { public boolean ok() '
            '{ return SecurityContextHolder.getContext().getAuthentication().getAuthorities().stream()'
            '.anyMatch(a -> a.getAuthority().equals("ROLE_A")); } }')
    body = ('@PostAuthorize("@g.ok()") @PostMapping("/a") public void post() {} '
            '@PreAuthorize("@g.ok()") @PostMapping("/b") public void pre() {}')
    got = _run(tmp_path, {J + "App.java": APP, J + "C.java": _ctl(body), J + "G.java": bean})
    assert got["pre"]["state"] == "protected"
    assert got["post"]["state"] == "unknown" and POST_REASON in got["post"]["reason"]


# -- custom anonymous authorities ----------------------------------------------

URLS = ('http.authorizeHttpRequests(a -> a.requestMatchers("/guest").hasRole("GUEST")'
        '.requestMatchers("/authority").hasAuthority("ROLE_GUEST")'
        '.requestMatchers("/any").hasAnyRole("ADMIN", "GUEST")'
        '.requestMatchers("/spel").access(new WebExpressionAuthorizationManager("hasRole(\'GUEST\')"))'
        '.requestMatchers("/admin").hasRole("ADMIN")'
        '.anyRequest().authenticated());')
URL_CTL = _ctl(" ".join(f'@PostMapping("/{n}") public void {n}() {{}}'
                        for n in ("guest", "authority", "any", "spel", "admin", "other")))


@pytest.mark.parametrize("setup", [
    'http.anonymous(a -> a.authorities("ROLE_GUEST"));',
    'http.anonymous(a -> { a.principal("x").authorities("ROLE_X", "ROLE_GUEST"); });',
    'http.anonymous().authorities("ROLE_GUEST").and();',
    'http.anonymous().principal("x").authorities(AuthorityUtils.createAuthorityList("ROLE_GUEST"));',
    'http.anonymous(a -> a.authorities(List.of(new SimpleGrantedAuthority("ROLE_GUEST"))));',
    'AnonymousConfigurer<HttpSecurity> an = http.anonymous(); an.authorities("ROLE_GUEST");',
])
def test_custom_anonymous_authority_is_not_evidence(tmp_path, setup):
    got = _run(tmp_path, {J + "C.java": URL_CTL, J + "Sec.java": _cfg(setup + URLS)})
    assert _states(got) == {"guest": "unknown", "authority": "unknown", "any": "unknown", "spel": "unknown",
                            "admin": "protected", "other": "protected"}
    assert "anonymous" in got["guest"]["reason"]


@pytest.mark.parametrize("setup", [
    'http.anonymous(a -> a.authorities(names));',
    'http.anonymous(a -> a.authenticationFilter(filter));',
    'http.anonymous(custom);',
    'http.anonymous(this::custom);',
    'http.anonymous(a -> helper(a));',
    'http.addFilter(new AnonymousAuthenticationFilter("k", "p", names));',
])
def test_unreadable_anonymous_authorities(tmp_path, setup):
    got = _run(tmp_path, {J + "C.java": URL_CTL, J + "Sec.java": _cfg(setup + URLS)})
    assert set(_states(got).values()) == {"unknown"}


@pytest.mark.parametrize("setup", [
    "",
    "http.anonymous(a -> a.disable());",
    "http.anonymous(AbstractHttpConfigurer::disable);",
    "http.anonymous(Customizer.withDefaults());",
    "http.anonymous().disable();",
    'http.anonymous(a -> a.principal("guest").key("k"));',
    'http.anonymous(a -> a.authorities("ROLE_ANONYMOUS"));',
    'http.addFilter(new AnonymousAuthenticationFilter("k"));',
])
def test_default_anonymous_setups_change_nothing(tmp_path, setup):
    got = _run(tmp_path, {J + "C.java": URL_CTL, J + "Sec.java": _cfg(setup + URLS)})
    assert set(_states(got).values()) == {"protected"}


def test_authorities_method_of_something_else_is_not_read(tmp_path):
    got = _run(tmp_path, {J + "C.java": URL_CTL, J + "Sec.java": _cfg(URLS),
                          J + "U.java": "package com.example; class U { void f(Token t) { t.authorities(x); } }"})
    assert set(_states(got).values()) == {"protected"}


METHOD_CTL = _ctl(
    "@PreAuthorize(\"hasRole('GUEST')\") @PostMapping(\"/a\") public void pre() {} "
    '@Secured("ROLE_GUEST") @PostMapping("/b") public void secured() {} '
    '@RolesAllowed("GUEST") @PostMapping("/c") public void jsr() {} '
    "@PreAuthorize(\"hasAnyAuthority('ROLE_ADMIN', 'ROLE_GUEST')\") @PostMapping(\"/d\") public void both() {} "
    '@PreAuthorize("isAuthenticated()") @PostMapping("/e") public void authed() {} '
    '@Secured("ROLE_ADMIN") @PostMapping("/f") public void admin() {} '
    '@DenyAll @PostMapping("/g") public void deny() {}')
GUEST = {"pre": "unknown", "secured": "unknown", "jsr": "unknown", "both": "unknown",
         "authed": "protected", "admin": "protected", "deny": "protected"}


@pytest.mark.parametrize("files", [
    {J + "Sec.java": _cfg('http.anonymous(a -> a.authorities("ROLE_GUEST"));')},
    {J + "Sec.java": 'package com.example; @Configuration class Sec { @Bean AnonymousAuthenticationFilter f() '
                     '{ return new AnonymousAuthenticationFilter("k", "p", '
                     'AuthorityUtils.commaSeparatedStringToAuthorityList("ROLE_X,ROLE_GUEST")); } }'},
    {"src/main/resources/sec.xml": '<beans xmlns:s="http://www.springframework.org/schema/security">'
                                   '<s:http><s:anonymous granted-authority="ROLE_GUEST"/></s:http></beans>'},
])
def test_custom_anonymous_authority_at_method_layer(tmp_path, files):
    got = _run(tmp_path, {J + "App.java": APP, J + "C.java": METHOD_CTL, **files})
    assert _states(got) == GUEST


@pytest.mark.parametrize("files", [
    {J + "Sec.java": 'package com.example; @Configuration class Sec { @Bean AnonymousAuthenticationProvider p() '
                     '{ return new AnonymousAuthenticationProvider("k"); } }'},
    {J + "F.java": "package com.example; class F extends AnonymousAuthenticationFilter { }"},
    {"src/main/resources/sec.xml": '<beans><bean class="org.springframework.security.web.authentication.'
                                   'AnonymousAuthenticationFilter"/></beans>'},
    {"src/main/kotlin/com/example/Sec.kt": "fun c(http: HttpSecurity) { http { anonymous { authorities = x } } }"},
])
def test_unreadable_anonymous_at_method_layer(tmp_path, files):
    got = _run(tmp_path, {J + "App.java": APP, J + "C.java": METHOD_CTL, **files})
    assert got.pop("deny")["state"] == "protected"
    assert set(_states(got).values()) == {"unknown"}


def test_role_hierarchy_may_hand_the_anonymous_authority_more(tmp_path):
    cfg = _cfg('http.anonymous(a -> a.authorities("ROLE_GUEST"));').replace(
        "@Bean SecurityFilterChain", '@Bean RoleHierarchy h() { return RoleHierarchyImpl.fromHierarchy('
        '"ROLE_GUEST > ROLE_ADMIN"); } @Bean SecurityFilterChain')
    got = _run(tmp_path, {J + "App.java": APP, J + "C.java": METHOD_CTL, J + "Sec.java": cfg})
    assert got["admin"]["state"] == "unknown" and got["authed"]["state"] == "protected"


def test_anonymous_config_in_tests_is_ignored(tmp_path):
    got = _run(tmp_path, {J + "App.java": APP, J + "C.java": METHOD_CTL,
                          "src/test/java/com/example/T.java": _cfg('http.anonymous(a -> a.authorities(x));')})
    assert got["pre"]["state"] == "protected"


# -- launch detection ----------------------------------------------------------

LCTL = _ctl('@Secured("ROLE_A") @PostMapping("/p") public void a() {}')
LAUNCHER = ("package com.example.other; public class L { public static void main(String[] a) "
            "{ SpringApplication.run(Other.class, a); } }")
OTHER = {"src/main/java/com/example/other/Other.java": "package com.example.other; public class Other {}"}


def _boot(main, extends=""):
    return (f"package com.example; @SpringBootApplication @EnableMethodSecurity(securedEnabled = true) "
            f"public class App {extends} {{ {main} }}")


def _main(body):
    return "public static void main(String[] a) { " + body + " }"


def _launch(tmp_path, app, extra=None):
    return _run(tmp_path, {J + "C.java": LCTL, J + "App.java": app, **OTHER, **(extra or {})})["a"]["state"]


@pytest.mark.parametrize("body", [
    "new SpringApplicationBuilder(App.class).sources(com.example.other.Other.class).run(a);",
    "new SpringApplicationBuilder(com.example.other.Other.class).sources(App.class).run(a);",
    "new SpringApplicationBuilder(com.example.other.Other.class).bannerMode(x).child(App.class).run(a);",
    "new SpringApplicationBuilder().parent(App.class).run(a);",
    "SpringApplicationBuilder b = new SpringApplicationBuilder(); b.sources(App.class); b.run(a);",
    "var b = new SpringApplicationBuilder().web(x); b.sources(App.class); b.run(a);",
])
def test_builder_chain_names_its_sources(tmp_path, body):
    assert _launch(tmp_path, _boot(_main(body))) == "protected"


@pytest.mark.parametrize("body", [
    "Registry r = new Registry(); r.sources(App.class);",
    "registry.child(App.class);",
    "tree().parent(App.class);",
    "SpringApplicationBuilder b = make(); b.sources(App.class); b.run(a);",
    "SpringApplicationBuilder b = new SpringApplicationBuilder(); b = make(); b.sources(App.class); b.run(a);",
])
def test_other_sources_calls_name_no_class(tmp_path, body):
    launcher = {"src/main/java/com/example/other/L.java": LAUNCHER}
    assert _launch(tmp_path / "with", _boot(_main(body)), launcher) == "unknown"
    assert _launch(tmp_path / "alone", _boot(_main(body))) == "unknown"


def test_war_initializer_parameter_is_a_builder(tmp_path):
    app = _boot("@Override protected SpringApplicationBuilder configure(SpringApplicationBuilder b) "
                "{ return b.sources(App.class); }", "extends SpringBootServletInitializer")
    assert _launch(tmp_path, app) == "protected"


def test_dead_boot_class_of_a_library_does_not_enable_for_the_app(tmp_path):
    def pom(artifact, deps=""):
        return (f"<project><groupId>com.example</groupId><artifactId>{artifact}</artifactId><version>1</version>"
                f"<dependencies>{deps}</dependencies></project>")
    lib = "lib/src/main/java/com/example/lib/"
    got = _run(tmp_path, {
        "pom.xml": "<project><groupId>com.example</groupId><artifactId>root</artifactId><version>1</version>"
                   "<packaging>pom</packaging><modules><module>lib</module><module>app</module></modules></project>",
        "lib/pom.xml": pom("lib"),
        "app/pom.xml": pom("app", "<dependency><groupId>com.example</groupId><artifactId>lib</artifactId>"
                                  "<version>1</version></dependency>"),
        lib + "Dead.java": "package com.example.lib; @SpringBootApplication "
                           "@EnableMethodSecurity(securedEnabled = true) public class Dead {}",
        lib + "C.java": "package com.example.lib; @RestController class C "
                        '{ @Secured("ROLE_A") @PostMapping("/p") public void a() {} }',
        "app/src/main/java/com/example/App.java": "package com.example; @SpringBootApplication public class App "
                                                  "{ " + _main("SpringApplication.run(App.class, a);") + " }"})
    assert got["a"]["state"] == "unknown"


# -- top-level Customizer beans ------------------------------------------------

def _bean_cfg(bean, http=""):
    return _cfg(http + URLS).replace("@Bean SecurityFilterChain", bean + " @Bean SecurityFilterChain")


def _bean_states(tmp_path, bean, http="", extra=None):
    return _states(_run(tmp_path, {J + "C.java": URL_CTL, J + "Sec.java": _bean_cfg(bean, http),
                                   **(extra or {})}))


ANON_HELD = {"guest": "unknown", "authority": "unknown", "any": "unknown", "spel": "unknown",
             "admin": "protected", "other": "protected"}
ANON_TYPE = "Customizer<AnonymousConfigurer<HttpSecurity>>"


@pytest.mark.parametrize("ret", [
    ANON_TYPE,
    "org.springframework.security.config.Customizer<AnonymousConfigurer<HttpSecurity>>",
])
def test_anonymous_customizer_bean_is_read(tmp_path, ret):
    assert _bean_states(tmp_path, f'@Bean {ret} anon() {{ return a -> a.authorities("ROLE_GUEST"); }}') == ANON_HELD


@pytest.mark.parametrize("bean", [
    f"@Bean {ANON_TYPE} anon() {{ return Sec::x; }} "
    'static void x(AnonymousConfigurer<HttpSecurity> c) { c.authorities("ROLE_GUEST"); }',
    f"@Bean {ANON_TYPE} anon() {{ return custom; }}",
    f'@Bean {ANON_TYPE} anon() {{ if (flag) {{ return custom; }} return a -> a.principal("x"); }}',
    "@Bean Customizer<ServerHttpSecurity.AnonymousSpec> anon() { return custom; }",
])
def test_anonymous_customizer_bean_that_cannot_be_read(tmp_path, bean):
    got = _bean_states(tmp_path, bean)
    assert got["guest"] == "unknown" and got["authority"] == "unknown"


@pytest.mark.parametrize("bean", [
    "@Bean Customizer<CsrfConfigurer<HttpSecurity>> csrf() { return c -> c.disable(); }",
    "@Bean Customizer<HeadersConfigurer<HttpSecurity>.FrameOptionsConfig> f() { return custom; }",
    "@Bean Customizer<HttpSecurity> h() { return custom; }",
])
def test_other_customizer_beans_change_nothing(tmp_path, bean):
    got = _bean_states(tmp_path, bean, "http.anonymous(a -> a.disable());")
    assert set(got.values()) == {"protected"}


UNTYPED_CUSTOMIZERS = [
    "@Bean Customizer any() { return custom; }",
    "@Bean Customizer<?> any() { return custom; }",
    "@Bean Customizer<? extends Object> any() { return custom; }",
    "@Bean <T> Customizer<T> any() { return custom; }",
    "@Bean Mine any() { return custom; } interface Mine extends Customizer<AnonymousConfigurer<HttpSecurity>> {}",
]


@pytest.mark.parametrize("bean", UNTYPED_CUSTOMIZERS)
def test_customizer_bean_of_unreadable_type(tmp_path, bean):
    got = _bean_states(tmp_path, bean, "http.anonymous(a -> a.disable());")
    assert set(got.values()) == {"unknown"}


@pytest.mark.parametrize("bean", UNTYPED_CUSTOMIZERS[:4])
def test_unreadable_customizer_without_anything_anonymous(tmp_path, bean):
    assert set(_bean_states(tmp_path, bean).values()) == {"protected"}


def test_anonymous_customizer_bean_in_kotlin(tmp_path):
    kt = ("@Bean fun anon(): Customizer<AnonymousConfigurer<HttpSecurity>> = "
          'Customizer { it.authorities("ROLE_GUEST") }')
    got = _bean_states(tmp_path, "", extra={"src/main/kotlin/com/example/K.kt": kt})
    assert got["guest"] == "unknown"


# -- folders named test --------------------------------------------------------

XML_ANON = ('<beans xmlns:s="http://www.springframework.org/schema/security">'
            '<s:http><s:anonymous granted-authority="ROLE_GUEST"/></s:http></beans>')


@pytest.mark.parametrize("rel", ["src/main/resources/test/sec.xml", "src/main/kotlin/com/example/test/Sec.kt"])
def test_production_folder_named_test_is_read(tmp_path, rel):
    text = XML_ANON if rel.endswith(".xml") else (
        'fun c(http: HttpSecurity) { http { anonymous { authorities = x } } }')
    got = _run(tmp_path, {J + "App.java": APP, J + "C.java": METHOD_CTL, rel: text})
    assert got["pre"]["state"] == "unknown"


@pytest.mark.parametrize("files", [
    {"src/test/resources/sec.xml": XML_ANON},
    {"pom.xml": "<project><groupId>com.example</groupId><artifactId>r</artifactId><version>1</version>"
                "<packaging>pom</packaging><modules><module>app</module></modules></project>",
     "app/pom.xml": "<project><groupId>com.example</groupId><artifactId>app</artifactId>"
                    "<version>1</version></project>",
     "app/src/test/resources/sec.xml": XML_ANON},
])
def test_test_sources_of_other_languages_are_ignored(tmp_path, files):
    prefix = "app/" if "app/pom.xml" in files else ""
    got = _run(tmp_path, {prefix + J + "App.java": APP, prefix + J + "C.java": METHOD_CTL, **files})
    assert got["pre"]["state"] == "protected"


# -- SpringApplication.from ----------------------------------------------------

@pytest.mark.parametrize("main", [
    _main("SpringApplication.from(com.example.other.Other::main).run(a);"),
    _main("SpringApplication.from(App::main).with(Extra.class).run(a);"),
    _main("org.springframework.boot.SpringApplication.from(com.example.other.Other::main).run(a);"),
])
def test_application_from_is_a_launch_naming_no_class(tmp_path, main):
    assert _launch(tmp_path, _boot(main)) == "unknown"


def test_component_that_is_the_anonymous_customizer(tmp_path):
    # no `@Bean` method: the class is the bean, and what it hands the configurer to is not read
    src = (f"package com.example; @Component class K implements {ANON_TYPE} {{ "
           "public void customize(AnonymousConfigurer<HttpSecurity> c) { helper.set(c); } }")
    got = _bean_states(tmp_path, "", extra={J + "K.java": src})
    assert got["guest"] == "unknown"


ANON_BASE = ("package com.example; class Base<C> implements Customizer<C> { private final Customizer<C> d; "
             "Base(Customizer<C> d) { this.d = d; } public void customize(C c) { d.customize(c); } }")


@pytest.mark.parametrize("files", [
    # the lambda is handed to a generic base, so no `customize` of the component says what it does
    {J + "Base.java": ANON_BASE,
     J + "K.java": "package com.example; @Component class K extends Base<AnonymousConfigurer<HttpSecurity>> "
                   '{ K() { super(a -> a.authorities("ROLE_GUEST")); } }'},
    {J + "I.java": f"package com.example; interface AnonC extends {ANON_TYPE} {{}}",
     J + "K.java": "package com.example; @Component class K implements AnonC "
                   "{ public void customize(AnonymousConfigurer<HttpSecurity> c) { Helper.set(c); } }"},
    {J + "I.java": f"package com.example; abstract class Mid implements {ANON_TYPE} {{}}",
     J + "K.java": "package com.example; @Component class K extends Mid {}"},
])
def test_component_reaching_customizer_through_a_supertype(tmp_path, files):
    got = _bean_states(tmp_path, "", extra=files)
    assert got["guest"] == "unknown" and got["authority"] == "unknown"


def test_typed_customize_through_an_interface_is_read(tmp_path):
    got = _bean_states(tmp_path, "", extra={
        J + "I.java": f"package com.example; interface AnonC extends {ANON_TYPE} {{}}",
        J + "K.java": "package com.example; @Component class K implements AnonC "
                      '{ public void customize(AnonymousConfigurer<HttpSecurity> c) { c.authorities("ROLE_GUEST"); } }'})
    assert got == ANON_HELD


def test_generic_customizer_base_without_anything_anonymous(tmp_path):
    got = _bean_states(tmp_path, "", extra={J + "Base.java": ANON_BASE})
    assert set(got.values()) == {"protected"}
