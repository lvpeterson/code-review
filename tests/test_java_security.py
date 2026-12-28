from javaengine_util import write_tree, fresh_model
from checks.javaengine import security_spring as S

CFG = '''package com.x;
import com.x.SecurityPaths;
@Configuration @SpringBootApplication @EnableMethodSecurity(securedEnabled = true)
class SecurityConfig {
  @Bean @Order(2) SecurityFilterChain web(HttpSecurity http) throws Exception {
    http.authorizeHttpRequests(a -> a
        .requestMatchers(SecurityPaths.PUBLIC).permitAll()
        .requestMatchers(HttpMethod.DELETE, "/api/**").hasRole("ADMIN")
        .anyRequest().authenticated());
    return http.build();
  }
  @Bean @Order(1) SecurityFilterChain api(HttpSecurity http) throws Exception {
    http.securityMatcher("/internal/**").authorizeHttpRequests(a -> a.anyRequest().permitAll());
    return http.build();
  }
  @Bean WebSecurityCustomizer ignore() { return web -> web.ignoring().requestMatchers("/static/**"); }
}
'''
PATHS = 'package com.x; public class SecurityPaths { public static final String PUBLIC = "/api/public/**"; }'


def _sec(tmp_path, files):
    write_tree(tmp_path, files)
    return S.build(fresh_model(tmp_path))


def _one(tmp_path, body, extra=""):
    src = ("package com.x; class C { " + extra + " @Bean SecurityFilterChain c(HttpSecurity http) throws Exception { "
           + body + " } }")
    sec = _sec(tmp_path, {"src/main/java/com/x/C.java": src})
    return sec, sec.chains[0]


def test_rules_constants_and_method_security(tmp_path):
    sec = _sec(tmp_path, {"src/main/java/com/x/SecurityConfig.java": CFG, "src/main/java/com/x/SecurityPaths.java": PATHS})
    web = next(c for c in sec.chains if c.name == "web")
    assert [(r.patterns, r.methods, r.verdict) for r in web.rules] == [
        (["/api/public/**"], None, "permitAll"), (["/api/**"], ["DELETE"], "role"), (None, None, "authenticated")]
    assert sec.method_security.pre_post and sec.method_security.secured and not sec.method_security.jsr250
    assert [r.patterns for r in sec.ignoring] == [["/static/**"]]


def test_order_and_security_matcher_pick_the_chain(tmp_path):
    sec = _sec(tmp_path, {"src/main/java/com/x/SecurityConfig.java": CFG, "src/main/java/com/x/SecurityPaths.java": PATHS})
    chain, rule, amb = S.select(sec, "/internal/x", "GET")
    assert chain.name == "api" and rule.verdict == "permitAll" and not amb
    chain, rule, _ = S.select(sec, "/api/orders/1", "DELETE")
    assert chain.name == "web" and rule.verdict == "role"
    chain, rule, _ = S.select(sec, "/api/public/status", "GET")
    assert rule.verdict == "permitAll"


def test_unresolvable_matcher_makes_chain_ambiguous(tmp_path):
    src = CFG.replace("SecurityPaths.PUBLIC", "paths.publicOnes()")
    sec = _sec(tmp_path, {"src/main/java/com/x/SecurityConfig.java": src})
    web = next(c for c in sec.chains if c.name == "web")
    assert web.resolvable is False and "publicOnes" in web.reason
    _, _, amb = S.select(sec, "/api/orders", "GET")
    assert amb is True


def test_legacy_adapter_chained_dsl_and_reactive(tmp_path):
    sec = _sec(tmp_path, {
        "src/main/java/com/x/Legacy.java": ('package com.x; class Legacy extends WebSecurityConfigurerAdapter { '
                                            'protected void configure(HttpSecurity http) throws Exception { '
                                            'http.authorizeRequests().antMatchers("/login").permitAll().anyRequest().authenticated().and().formLogin(); } }'),
        "src/main/java/com/x/Reactive.java": ('package com.x; @EnableReactiveMethodSecurity class Reactive { @Bean SecurityWebFilterChain c(ServerHttpSecurity http) { '
                                              'return http.authorizeExchange(e -> e.pathMatchers("/actuator/**").permitAll().anyExchange().authenticated()).build(); } }'),
    })
    legacy = next(c for c in sec.chains if not c.reactive)
    assert [r.verdict for r in legacy.rules] == ["permitAll", "authenticated"]
    reactive = next(c for c in sec.chains if c.reactive)
    assert reactive.rules[0].patterns == ["/actuator/**"]
    # reactive method security is not a proven form
    assert "pre_post" in sec.method_security.unresolved_flags


def test_starter_and_external_config_signals(tmp_path):
    sec = _sec(tmp_path, {
        "pom.xml": ("<project><dependencies><dependency><groupId>org.springframework.boot</groupId>"
                    "<artifactId>spring-boot-starter-security</artifactId></dependency>"
                    "<dependency><groupId>com.acme</groupId><artifactId>platform-security-starter</artifactId></dependency>"
                    "</dependencies></project>"),
        "src/main/java/com/x/A.java": "package com.x; class A {}",
    })
    assert sec.starter is True and sec.chains == []
    assert "platform-security-starter" in sec.external_config


def test_builder_across_statements_locals_and_arrays(tmp_path):
    _, c = _one(tmp_path, 'String[] open = {"/a", "/b"}; String admin = "/adm" + "/**"; '
                'http.csrf(x -> x.disable()); HttpSecurity h = http; '
                'h.authorizeHttpRequests(a -> { a.requestMatchers(open).permitAll(); '
                'a.requestMatchers(new AntPathRequestMatcher(admin, "POST")).hasAuthority("W"); '
                'a.anyRequest().denyAll(); }); return http.build();')
    assert c.resolvable, c.reason
    assert [(r.patterns, r.methods, r.verdict) for r in c.rules] == [
        (["/a", "/b"], None, "permitAll"), (["/adm/**"], ["POST"], "role"), (None, None, "denyAll")]
    assert [x["name"] for x in c.calls][:2] == ["csrf", "authorizeHttpRequests"]


def test_access_verdicts(tmp_path):
    _, c = _one(tmp_path, 'http.authorizeHttpRequests(a -> a.requestMatchers("/1").access("permitAll")'
                '.requestMatchers("/2").access("hasRole(\'A\')").requestMatchers("/3").access(mgr)'
                '.requestMatchers("/4").access("hasRole(\'A\') or permitAll")'
                '.anyRequest().access("true")); return http.build();', "AuthorizationManager mgr;")
    assert [r.verdict for r in c.rules] == ["access_permit", "role", "unknown", "unknown", "access_permit"]


def test_conditional_and_helper_use_is_unresolvable(tmp_path):
    _, c = _one(tmp_path, 'if (flag) { http.authorizeHttpRequests(a -> a.anyRequest().permitAll()); } return http.build();')
    assert not c.resolvable and "if" in c.reason
    _, c = _one(tmp_path, 'common(http); return http.build();')
    assert not c.resolvable and "common" in c.reason


def test_ant_semantics_and_ambiguity(tmp_path):
    sec, c = _one(tmp_path, 'http.authorizeHttpRequests(a -> a.requestMatchers("/u/{id}/x", "/f/*.css", "/v?/z")'
                  '.permitAll().requestMatchers("/orders/admin").hasRole("A").anyRequest().authenticated()); return http.build();')
    assert S.select(sec, "/u/7/x", "GET")[1].verdict == "permitAll"
    assert S.select(sec, "/u/7/x/", "GET")[2] is True  # a trailing slash is not the same path
    assert S.select(sec, "/f/a.css", "GET")[1].verdict == "permitAll"
    assert S.select(sec, "/f/d/a.css", "GET")[1].verdict == "authenticated"
    assert S.select(sec, "/v1/z", "GET")[1].verdict == "permitAll"
    _, rule, amb = S.select(sec, "/orders/{id}", "GET")  # the template might be /orders/admin
    assert rule.verdict == "authenticated" and amb is True
    assert S.select(sec, "/orders/1", "GET")[2] is False
    assert S.select(sec, "<unresolved>", "GET")[2] is True


def test_regex_matchers_and_dispatcher_types(tmp_path):
    sec, c = _one(tmp_path, 'http.authorizeHttpRequests(a -> a.dispatcherTypeMatchers(DispatcherType.FORWARD).permitAll()'
                  '.regexMatchers("/r/[0-9]+/?").denyAll().anyRequest().authenticated()); return http.build();')
    assert [r.verdict for r in c.rules] == ["denyAll", "authenticated"] and c.rules[0].regex
    assert S.select(sec, "/r/12", "GET")[1].verdict == "denyAll"
    assert S.select(sec, "/r/ab", "GET")[1].verdict == "authenticated"


def test_chain_matchers_forms_and_equal_order(tmp_path):
    src = ('package com.x; class C { '
           '@Bean SecurityFilterChain a(HttpSecurity http) { http.requestMatchers().antMatchers("/a/**").and().authorizeRequests().anyRequest().permitAll(); return http.build(); } '
           '@Bean SecurityFilterChain b(HttpSecurity http) { http.securityMatchers(m -> m.requestMatchers("/a/**", "/b/**")).authorizeHttpRequests(x -> x.anyRequest().denyAll()); return http.build(); } '
           '@Bean @Order(Ordered.HIGHEST_PRECEDENCE + 1) SecurityFilterChain d(HttpSecurity http) { http.securityMatcher("/d/**").authorizeHttpRequests(x -> x.anyRequest().denyAll()); return http.build(); } }')
    sec = _sec(tmp_path, {"src/main/java/com/x/C.java": src})
    assert [c.matchers for c in sec.chains] == [["/a/**"], ["/a/**", "/b/**"], ["/d/**"]]
    assert sec.chains[2].order == -2147483647
    chain, _, amb = S.select(sec, "/d/x", "GET")
    assert chain.name == "d" and amb is False
    _, _, amb = S.select(sec, "/a/x", "GET")
    assert amb is True  # two chains of equal order both match
    _, _, amb = S.select(sec, "/b/x", "GET")
    assert amb is False


def test_ignoring_forms_and_unresolved(tmp_path):
    src = ('package com.x; class C extends WebSecurityConfigurerAdapter { '
           'public void configure(WebSecurity web) { web.ignoring().antMatchers("/i/**").antMatchers(HttpMethod.GET, "/g"); } '
           '@Bean WebSecurityCustomizer z() { return new WebSecurityCustomizer() { public void customize(WebSecurity w) { '
           'w.ignoring().requestMatchers(PathRequest.toStaticResources().atCommonLocations()); } }; } }')
    sec = _sec(tmp_path, {"src/main/java/com/x/C.java": src})
    assert [(r.patterns, r.methods, r.resolved) for r in sec.ignoring] == [
        (["/i/**"], None, True), (["/g"], ["GET"], True), ([], None, False)]
    assert S.ignored(sec, "/i/q", "GET")[0].patterns == ["/i/**"]
    assert S.select(sec, "/x", "GET")[2] is True


def test_method_security_variants_and_external_import(tmp_path):
    sec = _sec(tmp_path, {
        "src/main/java/com/x/A.java": ('package com.x; import org.acme.AcmeSecurityConfig; '
                                       '@SpringBootApplication @EnableGlobalMethodSecurity(jsr250Enabled = true) @Import(AcmeSecurityConfig.class) class A {}'),
        "src/main/java/com/x/Unused.java": "package com.x; @SpringBootApplication @EnableMethodSecurity @interface Unused {}",
    })
    ms = sec.method_security
    assert (ms.pre_post, ms.secured, ms.jsr250) == (False, False, True) and ms.source[0].endswith("A.java")
    assert "AcmeSecurityConfig" in sec.external_config


_MIXED = ('package com.x; class C { '
          '@Bean SecurityFilterChain s(HttpSecurity http) { http.authorizeHttpRequests(a -> a.anyRequest().permitAll()); return http.build(); } '
          '@Bean SecurityWebFilterChain r(ServerHttpSecurity http) { return http.authorizeExchange(e -> e.anyExchange().authenticated()).build(); } }')


def test_select_filters_by_reactive_flavour(tmp_path):
    sec = _sec(tmp_path, {"src/main/java/com/x/C.java": _MIXED})
    chain, rule, amb = S.select(sec, "/x", "GET", reactive=True)
    assert chain.name == "r" and rule.verdict == "authenticated" and not amb
    chain, rule, amb = S.select(sec, "/x", "GET", reactive=False)
    assert chain.name == "s" and rule.verdict == "permitAll" and not amb


def test_servlet_ignoring_does_not_apply_to_reactive(tmp_path):
    src = _MIXED[:-2] + ' @Bean WebSecurityCustomizer z() { return w -> w.ignoring().antMatchers("/i/**").antMatchers(dyn()); } }'
    sec = _sec(tmp_path, {"src/main/java/com/x/C.java": src})
    assert S.ignored(sec, "/i/a", "GET", reactive=True) == (None, False)
    assert S.ignored(sec, "/i/a", "GET")[0] is not None or S.ignored(sec, "/i/a", "GET")[1]
    assert S.select(sec, "/i/a", "GET", reactive=True)[2] is False
    assert S.select(sec, "/i/a", "GET", reactive=False)[2] is True


def test_conditional_ignoring_sources_are_unresolved(tmp_path):
    src = ('package com.x; @Profile("dev") class Outer { static class In { '
           '@Bean WebSecurityCustomizer z() { return w -> w.ignoring().antMatchers("/i/**"); } '
           '@Bean SecurityFilterChain c(HttpSecurity http) { return http.build(); } } '
           '@Bean @ConditionalOnProperty("x") WebSecurityCustomizer y() { return w -> w.ignoring().antMatchers("/j/**"); } }')
    sec = _sec(tmp_path, {"src/main/java/com/x/C.java": src})
    assert len(sec.ignoring) == 2 and all(not r.resolved and "conditional" in r.reason for r in sec.ignoring)
    assert S.ignored(sec, "/i/a", "GET") == (None, True)
    assert not sec.chains[0].resolvable and "conditional" in sec.chains[0].reason


def test_ignoring_any_request_and_unrecognised_calls(tmp_path):
    src = ('package com.x; class C { '
           '@Bean WebSecurityCustomizer a() { return w -> w.ignoring().anyRequest(); } '
           '@Bean WebSecurityCustomizer b() { return w -> w.ignoring().custom(x); } }')
    sec = _sec(tmp_path, {"src/main/java/com/x/C.java": src})
    assert sec.ignoring[0].patterns is None and sec.ignoring[0].resolved
    assert sec.ignoring[1].resolved is False and "custom" in sec.ignoring[1].reason
    assert S.ignored(sec, "/anything", "POST")[0] is sec.ignoring[0]


def test_ip_allow_list_and_access_expressions_are_unknown(tmp_path):
    _, c = _one(tmp_path, 'http.authorizeHttpRequests(a -> a.requestMatchers("/1").hasIpAddress("10.0.0.0/8")'
                '.requestMatchers("/2").access("hasIpAddress(\'10.0.0.1\')")'
                '.requestMatchers("/3").access("!isAuthenticated()")'
                '.requestMatchers("/4").access("hasRole(\'A\') and isAuthenticated()")'
                '.requestMatchers("/5").access("isFullyAuthenticated()")'
                '.requestMatchers("/6").access("hasPermission(#id, \'x\')")'
                '.anyRequest().authenticated()); return http.build();')
    assert [r.verdict for r in c.rules] == ["unknown", "unknown", "unknown", "role", "authenticated",
                                            "unknown", "authenticated"]


def test_qualified_annotations_and_unreadable_method_security_flag(tmp_path):
    src = ('package com.x; @SpringBootApplication @org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity(securedEnabled = Flags.on()) '
           'class C { @org.springframework.context.annotation.Bean @org.springframework.core.annotation.Order(3) '
           'SecurityFilterChain c(HttpSecurity http) { return http.build(); } }')
    sec = _sec(tmp_path, {"src/main/java/com/x/C.java": src})
    assert sec.chains[0].order == 3
    ms = sec.method_security
    assert ms.pre_post and not ms.secured and ms.resolved is False
    sec2 = _sec(tmp_path / "b", {"src/main/java/com/x/C.java": "package com.x; @SpringBootApplication @EnableMethodSecurity class C {}"})
    assert sec2.method_security.resolved is True


def test_unresolved_flags_name_only_the_unreadable_flag(tmp_path):
    src = "package com.x; @SpringBootApplication @EnableMethodSecurity(securedEnabled = Flags.on()) class C {}"
    ms = _sec(tmp_path, {"src/main/java/com/x/C.java": src}).method_security
    assert ms.unresolved_flags == {"secured"} and ms.resolved is False
    both = {"src/main/java/com/x/C.java": src, "src/main/java/com/x/D.java": "package com.x; @Configuration @EnableMethodSecurity(securedEnabled = true) class D {}"}
    ms = _sec(tmp_path / "b", both).method_security
    assert ms.unresolved_flags == set() and ms.secured and ms.resolved is True


def test_trailing_slash_difference_is_ambiguous(tmp_path):
    sec, _ = _one(tmp_path, 'http.authorizeHttpRequests(a -> a.requestMatchers("/admin/").denyAll()'
                  '.requestMatchers("/open").permitAll().requestMatchers("/api/**").authenticated()'
                  '.anyRequest().permitAll()); return http.build();')
    assert S.select(sec, "/admin/", "GET")[1].verdict == "denyAll"
    _, rule, amb = S.select(sec, "/admin", "GET")
    assert amb is True and rule.verdict == "permitAll"  # not read as the denyAll rule
    assert S.select(sec, "/open/", "GET")[2] is True
    assert S.select(sec, "/api/x/", "GET") == (sec.chains[0], sec.chains[0].rules[2], False)
