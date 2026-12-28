from javaengine_util import write_tree, fresh_model
from checks.javaengine import routes_spring, rules_auth

CTL = '''package com.x;
@RestController class C {
  @GetMapping("/api/public/s") public String s() { return ""; }
  @DeleteMapping("/api/o/{id}") public void d(@PathVariable Long id) {}
  @PostMapping("/static/upload") public void up() {}
  @PreAuthorize("hasRole('A')") @PostMapping("/static/admin") public void adm() {}
  @PermitAll @GetMapping("/open") public String open() { return ""; }
}
'''
CFG = '''package com.x;
@SpringBootApplication @EnableMethodSecurity class Sec {
  @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {
    http.authorizeHttpRequests(a -> a.requestMatchers("/api/public/**").permitAll().requestMatchers("/api/**").authenticated());
    return http.build();
  }
  @Bean WebSecurityCustomizer w() { return web -> web.ignoring().requestMatchers("/static/**"); }
}
'''
ENABLE = "package com.x; @SpringBootApplication @EnableMethodSecurity class S {}"


def _run(tmp_path, files):
    write_tree(tmp_path, files)
    m = fresh_model(tmp_path)
    routes = routes_spring.discover(m)
    return {r.handler_name: r for r in routes}, rules_auth.check(m, routes)


def test_verdicts_and_findings(tmp_path):
    rs, fs = _run(tmp_path, {"src/main/java/com/x/C.java": CTL, "src/main/java/com/x/Sec.java": CFG})
    assert rs["s"].meta["auth"]["state"] == "public"
    assert rs["d"].meta["auth"]["state"] == "protected"
    assert rs["up"].meta["auth"] == {"state": "unprotected", "source": rs["up"].meta["auth"]["source"], "reason": "", "ignored": True}
    assert rs["adm"].meta["auth"]["state"] == "protected"
    # No matcher in chain c covers /open (U unknown), but @PermitAll documents it: M public wins.
    assert rs["open"].meta["auth"]["state"] == "public"
    by = {(f.check_id, f.route.handler_name if f.route else None): f for f in fs}
    assert by[("JAVA-AUTHZ-001", "s")].severity == "info"
    assert ("JAVA-AUTHZ-008", "up") in by and ("JAVA-AUTHZ-001", "up") not in by
    assert ("JAVA-AUTHZ-001", "d") not in by and ("JAVA-AUTHZ-008", "adm") not in by
    assert ("JAVA-AUTHZ-001", "open") not in by


def test_unknown_is_review_never_clean(tmp_path):
    cfg = CFG.replace('"/api/**"', "dyn()")
    rs, fs = _run(tmp_path, {"src/main/java/com/x/C.java": CTL, "src/main/java/com/x/Sec.java": cfg})
    assert rs["d"].meta["auth"]["state"] == "unknown"
    f = next(f for f in fs if f.check_id == "JAVA-AUTHZ-001" and f.route.handler_name == "d")
    assert f.confidence == "REVIEW" and f.severity == "medium"


def test_boot_default_external_config_and_no_security(tmp_path):
    ctl = 'package com.x; @RestController class C { @PostMapping("/x") public void x() {} }'
    starter = ("<project><dependencies><dependency><groupId>org.springframework.boot</groupId>"
               "<artifactId>spring-boot-starter-security</artifactId></dependency></dependencies></project>")
    rs, fs = _run(tmp_path / "a", {"pom.xml": starter, "src/main/java/com/x/C.java": ctl})
    assert rs["x"].meta["auth"]["source"] == "Spring Boot default security" and not fs
    rs, fs = _run(tmp_path / "b", {"src/main/java/com/x/C.java": ctl})
    assert rs["x"].meta["auth"]["state"] == "unprotected" and fs[0].severity == "medium" and fs[0].confidence is None
    rs, fs = _run(tmp_path / "c", {"src/main/java/com/x/C.java": ctl,
                                   "src/main/java/com/x/F.java": "package com.x; class F extends OncePerRequestFilter {}"})
    # plan 2 task 6: a filter with no registration (and no code) does not apply
    assert rs["x"].meta["auth"]["state"] == "unprotected" and fs[0].confidence is None
    body = ("protected void doFilterInternal(HttpServletRequest a, HttpServletResponse b, FilterChain c) "
            "{ if (a.getUserPrincipal() == null) return; c.doFilter(a, b); }")
    rs, fs = _run(tmp_path / "d", {"src/main/java/com/x/C.java": ctl, "src/main/java/com/x/F.java":
                  "package com.x; @Component class AuthFilter extends OncePerRequestFilter { %s }" % body})
    assert rs["x"].meta["auth"]["state"] == "unknown" and fs[0].confidence == "REVIEW"


def test_method_security_not_enabled(tmp_path):
    ctl = 'package com.x; @RestController class C { @Secured("ROLE_A") @GetMapping("/x") public String x() { return ""; } }'
    rs, fs = _run(tmp_path, {"src/main/java/com/x/C.java": ctl,
                             "src/main/java/com/x/S.java": "package com.x; @SpringBootApplication @EnableMethodSecurity class S {}"})
    f = next(f for f in fs if f.check_id == "JAVA-AUTHZ-003")
    assert f.severity == "high" and "@Secured" in f.description and "securedEnabled" in f.description
    assert rs["x"].meta["auth"]["state"] == "unprotected"


def test_route_in_error_region_is_unknown(tmp_path):
    ctl = ('package com.x; @RestController class C {\n'
           '  @GetMapping("/ok") public String ok() { return ""; }\n'
           '  @GetMapping("/bad") public String bad() { return ((( ; }\n}\n')
    rs, fs = _run(tmp_path, {"src/main/java/com/x/C.java": ctl})
    assert rs["ok"].meta["auth"]["state"] == "unprotected"
    assert rs["bad"].meta["auth"]["state"] == "unknown"


def test_unreadable_method_security_flag_is_unknown_not_unprotected(tmp_path):
    ctl = 'package com.x; @RestController class C { @Secured("ROLE_A") @GetMapping("/x") public String x() { return ""; } }'
    cfg = "package com.x; @SpringBootApplication @EnableMethodSecurity(securedEnabled = flag()) class S {}"
    rs, fs = _run(tmp_path, {"src/main/java/com/x/C.java": ctl, "src/main/java/com/x/S.java": cfg})
    assert rs["x"].meta["auth"]["state"] == "unknown"
    f3 = next(f for f in fs if f.check_id == "JAVA-AUTHZ-003")
    assert f3.confidence == "REVIEW" and "@Secured" in f3.description
    f = next(f for f in fs if f.check_id == "JAVA-AUTHZ-001")
    assert f.confidence == "REVIEW"


def test_denyall_without_jsr250_is_not_protected(tmp_path):
    ctl = 'package com.x; @RestController class C { @DenyAll @GetMapping("/x") public String x() { return ""; } }'
    rs, _ = _run(tmp_path, {"src/main/java/com/x/C.java": ctl})
    assert rs["x"].meta["auth"]["state"] == "unprotected"


def test_unresolved_expression_and_permit_or_are_unknown(tmp_path):
    ctl = ('package com.x; @RestController class C {\n'
           '  @PreAuthorize(expr()) @GetMapping("/a") public String a() { return ""; }\n'
           '  @PreAuthorize("permitAll() or hasRole(\'A\')") @GetMapping("/b") public String b() { return ""; }\n'
           '  @PreAuthorize("permitAll()") @GetMapping("/c") public String c() { return ""; }\n}\n')
    rs, fs = _run(tmp_path, {"src/main/java/com/x/C.java": ctl, "src/main/java/com/x/S.java": ENABLE})
    assert rs["a"].meta["auth"]["state"] == "unknown"  # an unresolvable value could be permitAll()
    assert rs["b"].meta["auth"]["state"] == "unknown"
    assert rs["c"].meta["auth"]["state"] == "public"


def test_class_level_annotation_and_method_override(tmp_path):
    ctl = ('package com.x; @RestController @PreAuthorize("isAuthenticated()") class C {\n'
           '  @GetMapping("/a") public String a() { return ""; }\n'
           '  @PermitAll @GetMapping("/b") public String b() { return ""; }\n}\n')
    rs, _ = _run(tmp_path, {"src/main/java/com/x/C.java": ctl, "src/main/java/com/x/S.java": ENABLE})
    assert rs["a"].meta["auth"]["state"] == "protected"
    # Task 6: jsr250 is off here, so Spring never reads @PermitAll; the class rule still applies
    assert rs["b"].meta["auth"]["state"] == "protected"


def test_unresolved_path_is_unknown(tmp_path):
    ctl = 'package com.x; @RestController class C { @GetMapping(dyn()) public String x() { return ""; } }'
    rs, fs = _run(tmp_path, {"src/main/java/com/x/C.java": ctl})
    assert rs["x"].meta["auth"]["state"] == "unknown"
    assert fs and fs[0].confidence == "REVIEW"


def test_reactive_route_ignores_servlet_chains(tmp_path):
    pom = ("<project><dependencies><dependency><groupId>org.springframework.boot</groupId>"
           "<artifactId>spring-boot-starter-webflux</artifactId></dependency>"
           "<dependency><groupId>org.springframework.boot</groupId>"
           "<artifactId>spring-boot-starter-security</artifactId></dependency></dependencies></project>")
    ctl = 'package com.x; @RestController class C { @GetMapping("/x") public String x() { return ""; } }'
    rs, fs = _run(tmp_path, {"pom.xml": pom, "src/main/java/com/x/C.java": ctl,
                             "src/main/java/com/x/Sec.java": CFG})
    assert rs["x"].meta["kind"] == "webflux"
    assert rs["x"].meta["auth"]["source"] == "Spring Boot default security"
    assert not fs


def test_unreadable_flag_does_not_hide_definitely_disabled_flag(tmp_path):
    ctl = ('package com.x; @RestController class C {\n'
           '  @Secured("ROLE_A") @GetMapping("/x") public String x() { return ""; }\n'
           '  @RolesAllowed("A") @GetMapping("/y") public String y() { return ""; } }')
    cfg = "package com.x; @SpringBootApplication @EnableMethodSecurity(securedEnabled = flag()) class S {}"
    rs, fs = _run(tmp_path, {"src/main/java/com/x/C.java": ctl, "src/main/java/com/x/S.java": cfg})
    f3 = [f for f in fs if f.check_id == "JAVA-AUTHZ-003"]
    by = {("RolesAllowed" in f.description): f for f in f3}
    assert by[True].confidence is None and "jsr250Enabled" in by[True].description
    assert by[False].confidence == "REVIEW"
    assert rs["y"].meta["auth"]["state"] == "unprotected"
    assert rs["x"].meta["auth"]["state"] == "unknown"


def test_overloads_do_not_share_annotations(tmp_path):
    ctl = ('package com.x; @RestController class C {\n'
           '  @PreAuthorize("hasRole(\'A\')") @GetMapping("/a") public String get(Long id) { return ""; }\n'
           '  @GetMapping("/b") public String get(String name) { return ""; } }')
    write_tree(tmp_path, {"src/main/java/com/x/C.java": ctl, "src/main/java/com/x/S.java": ENABLE})
    m = fresh_model(tmp_path)
    routes = routes_spring.discover(m)
    rules_auth.check(m, routes)
    assert {r.path: r.meta["auth"]["state"] for r in routes} == {"/a": "protected", "/b": "unprotected"}


def test_generic_supertype_overload_disagreeing_is_ambiguous(tmp_path):
    files = {
        "src/main/java/com/x/Api.java": ('package com.x; interface Api<T> {\n'
                                         '  @PreAuthorize("hasRole(\'A\')") void put(T body);\n}\n'),
        "src/main/java/com/x/C.java": ('package com.x; @RestController class C implements Api<String> {\n'
                                       '  @PutMapping("/p") public void put(String body) {}\n}\n'),
        "src/main/java/com/x/S.java": ENABLE}
    rs, _ = _run(tmp_path, files)
    assert rs["put"].meta["auth"]["state"] == "unknown"
    assert "ambiguous overload" in rs["put"].meta["auth"]["reason"]


def test_undecidable_expressions_and_unresolved_bean_calls_are_unknown(tmp_path):
    exprs = {"a": "hasRole('A') or 1==1", "b": "not hasRole('A')", "c": "hasRole('A') or !hasRole('B')",
             "d": "@authz.check(#id)", "e": "hasRole('A')"}
    body = "".join(f'  @PreAuthorize("{e}") @GetMapping("/{n}") public String {n}() {{ return ""; }}\n'
                   for n, e in exprs.items())
    ctl = "package com.x; @RestController class C {\n" + body + "}"
    rs, _ = _run(tmp_path, {"src/main/java/com/x/C.java": ctl, "src/main/java/com/x/S.java": ENABLE})
    got = {n: rs[n].meta["auth"]["state"] for n in exprs}
    # plan 2 task 6: a lone bean call is analysed; no bean `authz` is in the scan
    assert got == {"a": "unknown", "b": "unknown", "c": "unknown", "d": "unknown", "e": "protected"}


def test_anonymous_roles_are_public(tmp_path):
    ctl = ('package com.x; @RestController class C {\n'
           '  @Secured("ROLE_ANONYMOUS") @GetMapping("/a") public String a() { return ""; }\n'
           '  @Secured("IS_AUTHENTICATED_ANONYMOUSLY") @GetMapping("/b") public String b() { return ""; }\n'
           '  @Secured("ROLE_USER") @GetMapping("/c") public String c() { return ""; } }')
    cfg = "package com.x; @SpringBootApplication @EnableMethodSecurity(securedEnabled = true) class S {}"
    rs, _ = _run(tmp_path, {"src/main/java/com/x/C.java": ctl, "src/main/java/com/x/S.java": cfg})
    assert [rs[n].meta["auth"]["state"] for n in "abc"] == ["public", "public", "protected"]


def test_recorded_fallback_never_blanket_protected(tmp_path):
    from checks.javaengine import auth, security_spring
    from core.models import Route
    ctl = 'package com.x; @RestController class C { @GetMapping("/a") public String a() { return ""; } }'
    write_tree(tmp_path, {"src/main/java/com/x/C.java": ctl, "src/main/java/com/x/S.java": ENABLE})
    m = fresh_model(tmp_path)
    sec = security_spring.build(m)
    r = Route(path="/a", methods=["GET"], handler_name="a", file="gone.java", line=1,
              auth_decorators=["PreAuthorize"], meta={"kind": "spring", "handler": ("com.x.Gone", "a", 0)})
    assert auth.resolve(m, sec, r).state == "unknown"


def test_permit_all_wins_over_undecidable_url_but_carries_reason(tmp_path):
    cfg = CFG.replace('"/api/**"', "dyn()")
    ctl = ('package com.x; @RestController class C {\n'
           '  @PermitAll @GetMapping("/api/z") public String z() { return ""; } }')
    rs, fs = _run(tmp_path, {"src/main/java/com/x/C.java": ctl, "src/main/java/com/x/Sec.java": cfg})
    a = rs["z"].meta["auth"]
    assert a["state"] == "public" and "undecidable" in a["reason"] and "unresolved" in a["reason"]
    assert not fs


def test_ambiguous_ignoring_is_unknown_and_method_protection_wins(tmp_path):
    cfg = CFG.replace('"/static/**"', "dyn()")
    rs, fs = _run(tmp_path, {"src/main/java/com/x/C.java": CTL, "src/main/java/com/x/Sec.java": cfg})
    assert rs["up"].meta["auth"]["state"] == "unknown"
    assert rs["adm"].meta["auth"]["state"] == "protected"
    assert "ignoring" in rs["up"].meta["auth"]["reason"]


def test_unresolvable_chain_is_unknown(tmp_path):
    cfg = ('package com.x; class Sec { @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {'
           ' http.authorizeHttpRequests(a -> a.anyRequest().authenticated()); return build(http); } }')
    ctl = 'package com.x; @RestController class C { @GetMapping("/x") public String x() { return ""; } }'
    rs, fs = _run(tmp_path, {"src/main/java/com/x/C.java": ctl, "src/main/java/com/x/Sec.java": cfg})
    assert rs["x"].meta["auth"]["state"] == "unknown"
    assert fs and fs[0].confidence == "REVIEW"


def test_multi_verb_route_uses_least_protected_verb(tmp_path):
    cfg = ('package com.x; class Sec { @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {'
           ' http.authorizeHttpRequests(a -> a.requestMatchers(HttpMethod.GET, "/m").permitAll()'
           '.anyRequest().authenticated()); return http.build(); } }')
    ctl = ('package com.x; @RestController class C {\n'
           '  @RequestMapping(value = "/m", method = {RequestMethod.GET, RequestMethod.POST})'
           ' public String m() { return ""; }\n'
           '  @GetMapping("/g") public String g() { return ""; } }')
    rs, _ = _run(tmp_path, {"src/main/java/com/x/C.java": ctl, "src/main/java/com/x/Sec.java": cfg})
    assert rs["m"].meta["auth"]["state"] == "public"  # GET public, POST protected: public is the weaker
    assert rs["g"].meta["auth"]["state"] == "protected"


def test_meta_annotation_carries_pre_authorize(tmp_path):
    files = {
        "src/main/java/com/x/Admin.java": ('package com.x; @PreAuthorize("hasRole(\'ADMIN\')") '
                                           '@interface Admin {}'),
        "src/main/java/com/x/C.java": ('package com.x; @RestController class C {\n'
                                       '  @Admin @GetMapping("/x") public String x() { return ""; } }'),
        "src/main/java/com/x/S.java": ENABLE}
    rs, _ = _run(tmp_path, files)
    assert rs["x"].meta["auth"]["state"] == "protected"


def test_denyall_with_jsr250_protected_without_not(tmp_path):
    ctl = 'package com.x; @RestController class C { @DenyAll @GetMapping("/x") public String x() { return ""; } }'
    on = "package com.x; @SpringBootApplication @EnableMethodSecurity(jsr250Enabled = true) class S {}"
    rs, _ = _run(tmp_path / "on", {"src/main/java/com/x/C.java": ctl, "src/main/java/com/x/S.java": on})
    assert rs["x"].meta["auth"]["state"] == "protected"
    rs, _ = _run(tmp_path / "off", {"src/main/java/com/x/C.java": ctl, "src/main/java/com/x/S.java": ENABLE})
    assert rs["x"].meta["auth"]["state"] == "unprotected"


def test_methods_unresolved_is_medium(tmp_path):
    ctl = ('package com.x; @RestController class C {\n'
           '  @RequestMapping(value = "/x", method = verbs()) public String x() { return ""; } }')
    write_tree(tmp_path, {"src/main/java/com/x/C.java": ctl})
    m = fresh_model(tmp_path)
    routes = routes_spring.discover(m)
    assert routes[0].meta.get("methods_unresolved")
    routes[0].methods = ["GET"]  # force a read-only verb list: only methods_unresolved can raise severity
    f = next(f for f in rules_auth.check(m, routes) if f.check_id == "JAVA-AUTHZ-001")
    assert f.severity == "medium"


def test_reactive_chain_applies_to_webflux_route_only_servlet_chain_does_not(tmp_path):
    pom = ("<project><dependencies><dependency><groupId>org.springframework.boot</groupId>"
           "<artifactId>spring-boot-starter-webflux</artifactId></dependency></dependencies></project>")
    ctl = 'package com.x; @RestController class C { @GetMapping("/x") public String x() { return ""; } }'
    reactive = ('package com.x; class R { @Bean SecurityWebFilterChain r(ServerHttpSecurity http) {'
                ' return http.authorizeExchange(e -> e.anyExchange().authenticated()).build(); } }')
    rs, fs = _run(tmp_path / "a", {"pom.xml": pom, "src/main/java/com/x/C.java": ctl,
                                   "src/main/java/com/x/R.java": reactive,
                                   "src/main/java/com/x/Sec.java": CFG})
    a = rs["x"].meta["auth"]
    assert rs["x"].meta["kind"] == "webflux" and a["state"] == "protected"
    assert a["source"].startswith("SecurityFilterChain r ")
    assert rs["x"].auth_matcher_verdict == a["source"]
    rs, fs = _run(tmp_path / "b", {"pom.xml": pom, "src/main/java/com/x/C.java": ctl,
                                   "src/main/java/com/x/Sec.java": CFG})
    assert rs["x"].meta["auth"]["state"] == "unprotected" and rs["x"].auth_matcher_verdict is None


def test_partial_route_still_records_ignored_and_emits_008(tmp_path):
    ctl = ('package com.x; @RestController class C {\n'
           '  @GetMapping("/static/bad") public String bad() { return ((( ; }\n}\n')
    rs, fs = _run(tmp_path, {"src/main/java/com/x/C.java": ctl, "src/main/java/com/x/Sec.java": CFG})
    a = rs["bad"].meta["auth"]
    assert a["state"] == "unknown" and a["ignored"] is True
    assert any(f.check_id == "JAVA-AUTHZ-008" for f in fs)


def test_same_line_overloads_are_not_pinned(tmp_path):
    ctl = ('package com.x; @RestController class C {\n'
           '  @PreAuthorize("hasRole(\'A\')") @GetMapping("/a") public String get(Long id) { return ""; } @GetMapping("/b") public String get(String n) { return ""; } }')
    write_tree(tmp_path, {"src/main/java/com/x/C.java": ctl, "src/main/java/com/x/S.java": ENABLE})
    m = fresh_model(tmp_path)
    routes = routes_spring.discover(m)
    rules_auth.check(m, routes)
    assert {r.meta["auth"]["state"] for r in routes} == {"unknown"}


def test_line_fallback_requires_handler_name(tmp_path):
    from checks.javaengine import auth
    ctl = ('package com.x; @RestController class C {\n'
           '  @PreAuthorize("hasRole(\'A\')") @GetMapping("/a") public String other() { return ""; } }')
    write_tree(tmp_path, {"src/main/java/com/x/C.java": ctl})
    m = fresh_model(tmp_path)
    route = routes_spring.discover(m)[0]
    route.meta.pop("handler", None)
    route.handler_name = "unrelated"
    assert auth._locate(m, route) is None


def test_line_fallback_same_line_overloads_are_unpinned(tmp_path):
    from checks.javaengine import auth
    ctl = ('package com.x; @RestController class C {\n'
           '  @PreAuthorize("hasRole(\'A\')") @GetMapping("/a") public String get(Long id) { return ""; } public String get(String n) { return ""; } }')
    write_tree(tmp_path, {"src/main/java/com/x/C.java": ctl})
    m = fresh_model(tmp_path)
    route = routes_spring.discover(m)[0]
    route.meta.pop("handler", None)
    found = auth._locate(m, route)
    assert found is not None and found[2] is None


_CTRL_CTX = ('package com.x; @RestController class C {\n'
             '  @GetMapping("/api/admin/x") public String admin() { return ""; }\n'
             '  @GetMapping("/api/open/x") public String open() { return ""; }\n}\n')
_CFG_CTX = '''package com.x;
@Configuration class Sec {
  @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {
    http.authorizeHttpRequests(a -> a.requestMatchers("/api/admin/**").hasRole("ADMIN")
        .requestMatchers("/api/open/**").permitAll().anyRequest().permitAll());
    return http.build();
  }
}
'''


def test_context_path_is_excluded_from_matcher_paths(tmp_path):
    rs, _ = _run(tmp_path, {
        "src/main/resources/application.properties": "server.servlet.context-path=/shop\n",
        "src/main/java/com/x/C.java": _CTRL_CTX, "src/main/java/com/x/Sec.java": _CFG_CTX})
    assert rs["admin"].path == "/shop/api/admin/x"
    assert rs["admin"].meta["security_path"] == "/api/admin/x"
    assert rs["admin"].meta["auth"]["state"] == "protected"
    assert rs["open"].meta["auth"]["state"] == "public"


def test_servlet_path_stays_in_matcher_paths_but_auth_is_unknown(tmp_path):
    rs, _ = _run(tmp_path, {
        "src/main/resources/application.properties":
            "server.servlet.context-path=/shop\nspring.mvc.servlet.path=/v1\n",
        "src/main/java/com/x/C.java": _CTRL_CTX.replace("/api/", "/"),
        "src/main/java/com/x/Sec.java": _CFG_CTX.replace("/api/", "/v1/")})
    assert rs["admin"].path == "/shop/v1/admin/x"
    assert rs["admin"].meta["security_path"] == "/v1/admin/x"
    a = rs["admin"].meta["auth"]
    assert a["state"] == "unknown"
    assert a["reason"] == "servlet path set; matcher semantics depend on matcher type"


def test_webflux_base_path_is_excluded_from_matcher_paths(tmp_path):
    files = {
        "pom.xml": "<project><dependencies><dependency><artifactId>spring-boot-starter-webflux</artifactId></dependency></dependencies></project>",
        "src/main/resources/application.properties": "spring.webflux.base-path=/svc\n",
        "src/main/java/com/x/C.java": _CTRL_CTX.replace("String ", "Mono<String> "),
        "src/main/java/com/x/Sec.java": _CFG_CTX.replace("SecurityFilterChain c(HttpSecurity http)", "SecurityWebFilterChain c(ServerHttpSecurity http)")
        .replace("authorizeHttpRequests", "authorizeExchange").replace("requestMatchers", "pathMatchers")}
    rs, _ = _run(tmp_path, files)
    assert rs["admin"].path == "/svc/api/admin/x"
    assert rs["admin"].meta["security_path"] == "/api/admin/x"
    assert rs["admin"].meta["auth"]["state"] == "protected"
    assert rs["open"].meta["auth"]["state"] == "public"


def test_constant_outside_the_repository_is_unknown_not_protected(tmp_path):
    ctl = ('package com.x; import ext.Consts; @RestController class C {\n'
           '  @PreAuthorize(ext.Consts.EXPR) @GetMapping("/a") public String a() { return ""; }\n'
           '  @PreAuthorize(Consts.EXPR) @GetMapping("/b") public String b() { return ""; }\n}\n')
    rs, fs = _run(tmp_path, {"src/main/java/com/x/C.java": ctl, "src/main/java/com/x/S.java": ENABLE})
    assert rs["a"].meta["auth"]["state"] == "unknown"
    assert rs["b"].meta["auth"]["state"] == "unknown"
    assert all(f.confidence == "REVIEW" for f in fs if f.check_id == "JAVA-AUTHZ-001")


_STARTER_POM = ("<project><dependencies><dependency><groupId>org.springframework.boot</groupId>"
                "<artifactId>spring-boot-starter-security</artifactId></dependency></dependencies>"
                "</project>")
_HIDDEN = "may hide security configuration"
_CTRL_ONE = ('package com.x; @RestController class C {\n'
             '  @GetMapping("/admin") public String admin() { return ""; }\n}\n')


def test_unparseable_security_file_makes_routes_unknown(tmp_path):
    sec_src = ("}}}} not java {{{{ @Bean SecurityFilterChain c(HttpSecurity http) { "
               "http.authorizeHttpRequests(a -> a.anyRequest().permitAll()); }")
    rs, fs = _run(tmp_path, {"pom.xml": _STARTER_POM, "src/main/java/com/x/C.java": _CTRL_ONE,
                             "src/main/java/com/x/Sec.java": sec_src})
    a = rs["admin"].meta["auth"]
    assert a["state"] == "unknown" and _HIDDEN in a["reason"] and "Sec.java" in a["reason"]
    assert any(f.check_id == "JAVA-AUTHZ-001" and f.confidence == "REVIEW" for f in fs)


def test_chain_swallowed_by_an_error_region_makes_routes_unknown(tmp_path):
    sec_src = ('package com.x; @Configuration class Sec {\n'
               '  void broken() { int q = ((( ; }\n'
               '  @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {\n'
               '    http.authorizeHttpRequests(a -> a.anyRequest().permitAll());\n'
               '    return http.build();\n  }\n}\n')
    rs, _ = _run(tmp_path, {"pom.xml": _STARTER_POM, "src/main/java/com/x/C.java": _CTRL_ONE,
                            "src/main/java/com/x/Sec.java": sec_src})
    a = rs["admin"].meta["auth"]
    assert a["state"] == "unknown" and _HIDDEN in a["reason"]


def test_syntax_error_in_unrelated_file_does_not_hide_anything(tmp_path):
    other = 'package com.x; class Util { void broken() { int q = ((( ; } }\n'
    rs, _ = _run(tmp_path, {"pom.xml": _STARTER_POM, "src/main/java/com/x/C.java": _CTRL_ONE,
                            "src/main/java/com/x/Util.java": other})
    assert rs["admin"].meta["auth"]["state"] == "protected"


_APP_POM = ("<project><artifactId>{name}</artifactId><dependencies>{deps}</dependencies></project>")
_DEP = "<dependency><groupId>org.springframework.boot</groupId><artifactId>{}</artifactId></dependency>"
_CHAIN = ('package com.x; @Configuration @SpringBootApplication @EnableMethodSecurity class Sec {\n'
          '  @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {\n'
          '    http.authorizeHttpRequests(a -> a.requestMatchers("/admin").authenticated()'
          '.anyRequest().permitAll());\n    return http.build();\n  }\n}\n')


def _run_all(tmp_path, files):
    write_tree(tmp_path, files)
    m = fresh_model(tmp_path)
    routes = routes_spring.discover(m)
    rules_auth.check(m, routes)
    return {(r.file.split("/")[0], r.handler_name): r for r in routes}


def test_security_of_one_app_does_not_cover_an_independent_app(tmp_path):
    ctl = ('package com.y; @RestController class C2 {\n'
           '  @GetMapping("/admin") public String admin() { return ""; }\n'
           '  @PreAuthorize("hasRole(\'A\')") @GetMapping("/p") public String p() { return ""; }\n}\n')
    files = {
        "app1/pom.xml": _APP_POM.format(name="app1", deps=_DEP.format("spring-boot-starter-security")),
        "app1/src/main/java/com/x/Sec.java": _CHAIN,
        "app1/src/main/java/com/x/C.java": _CTRL_ONE,
        "app2/pom.xml": _APP_POM.format(name="app2", deps=_DEP.format("spring-boot-starter-web")),
        "app2/src/main/java/com/y/C2.java": ctl,
    }
    write_tree(tmp_path, files)
    m = fresh_model(tmp_path)
    routes = routes_spring.discover(m)
    fs = rules_auth.check(m, routes)
    by = {(r.file.split("/")[0], r.handler_name): r for r in routes}
    assert by[("app1", "admin")].meta["auth"]["state"] == "protected"
    assert by[("app2", "admin")].meta["auth"]["state"] == "unprotected"
    authz3 = [f for f in fs if f.check_id == "JAVA-AUTHZ-003"]
    assert [f.file for f in authz3] == ["app2/src/main/java/com/y/C2.java"]


def test_chain_in_a_dependency_module_applies_to_the_app(tmp_path):
    files = {
        "pom.xml": "<project><modules><module>lib</module><module>app</module></modules></project>",
        "lib/pom.xml": _APP_POM.format(name="sec-lib", deps=_DEP.format("spring-boot-starter-security")).replace(
            "<project>", "<project><groupId>com.example</groupId>"),
        "lib/src/main/java/com/x/Sec.java": _CHAIN,
        "app/pom.xml": _APP_POM.format(name="app", deps=_DEP.format("sec-lib").replace(
            "org.springframework.boot", "com.example")),
        "app/src/main/java/com/x/C.java": _CTRL_ONE,
        "other/pom.xml": _APP_POM.format(name="other", deps=_DEP.format("spring-boot-starter-web")),
        "other/src/main/java/com/x/C3.java": _CTRL_ONE.replace("class C ", "class C3 "),
    }
    by = _run_all(tmp_path, files)
    assert by[("app", "admin")].meta["auth"]["state"] == "protected"
    assert by[("other", "admin")].meta["auth"]["state"] == "unprotected"


def test_gradle_project_dependency_brings_in_the_chain(tmp_path):
    files = {
        "settings.gradle": "include 'lib', 'app'\n",
        "lib/build.gradle": "dependencies { implementation 'org.springframework.boot:spring-boot-starter-security:3.2.0' }\n",
        "lib/src/main/java/com/x/Sec.java": _CHAIN,
        "app/build.gradle": "dependencies { implementation project(':lib') }\n",
        "app/src/main/java/com/x/C.java": _CTRL_ONE,
    }
    rs, _ = _run(tmp_path, files)
    assert rs["admin"].meta["auth"]["state"] == "protected"
