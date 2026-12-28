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
