from javaengine_util import write_tree, fresh_model
from checks.javaengine import auth, routes_spring, rules_auth

CTL = 'package x; @RestController class C { @PostMapping("/admin/x") public void a() {} @GetMapping("/open") public void o() {} }'
REQ = "HttpServletRequest q, HttpServletResponse s"


def run(root, files):
    write_tree(root, {"src/main/java/x/C.java": CTL, **{f"src/main/java/x/{k}.java": "package x; " + v for k, v in files.items()}})
    m = fresh_model(root)
    rs = routes_spring.discover(m)
    fs = rules_auth.check(m, rs)
    return {r.path: r.meta["auth"] for r in rs}, [f for f in fs if f.check_id == "JAVA-AUTHZ-002"]


INTERCEPTOR = "class AuthInterceptor implements HandlerInterceptor { public boolean preHandle(%s, Object h) { %s } }"
REG = "class W implements WebMvcConfigurer { public void addInterceptors(InterceptorRegistry r) { r.addInterceptor(new AuthInterceptor()).addPathPatterns(\"/admin/**\"); } }"


def test_denying_interceptor_makes_only_its_paths_unknown(tmp_path):
    got, f2 = run(tmp_path, {"I": INTERCEPTOR % (REQ, "return q.getUserPrincipal() != null;"), "W": REG})
    assert got["/admin/x"]["state"] == "unknown" and "AuthInterceptor" in got["/admin/x"]["reason"]
    assert got["/open"]["state"] == "unprotected" and f2 == []


def test_never_denying_interceptor_is_reported_and_protects_nothing(tmp_path):
    got, f2 = run(tmp_path, {"I": INTERCEPTOR % (REQ, "return true;"), "W": REG})
    assert got["/admin/x"]["state"] == "unprotected"
    assert [(f.severity, f.confidence) for f in f2] == [("high", None)] and "AuthInterceptor" in f2[0].description


BODY = "protected void doFilterInternal(HttpServletRequest a, HttpServletResponse b, FilterChain c) { if (x) return; c.doFilter(a, b); }"


def test_unregistered_disabled_and_unrelated_filters_do_not_count(tmp_path):
    cases = {"a": {"F": "class AuthFilter extends OncePerRequestFilter { %s }" % BODY},
             "b": {"F": "@Component class AuthFilter extends OncePerRequestFilter { %s }" % BODY,
                   "R": "class R { @Bean FilterRegistrationBean<AuthFilter> r(AuthFilter f) { var b = new FilterRegistrationBean<>(f); b.setEnabled(false); return b; } }"},
             "c": {"F": "@Component class GzipFilter extends OncePerRequestFilter { %s }" % BODY}}
    for name, files in cases.items():
        assert run(tmp_path / name, files)[0]["/open"]["state"] == "unprotected", name


def test_registered_filters_make_their_paths_unknown(tmp_path):
    filt = "class AuthFilter extends OncePerRequestFilter { %s }" % BODY
    reg = ("class R { @Bean FilterRegistrationBean<AuthFilter> r() { var b = new FilterRegistrationBean<>(new AuthFilter()); "
           "%s return b; } }")
    cases = {"component": ({"F": "@Component " + filt}, ("unknown", "unknown")),
             "bean-method": ({"F": filt, "R": "class R { @Bean AuthFilter r() { return new AuthFilter(); } }"}, ("unknown", "unknown")),
             "patterns": ({"F": filt, "R": reg % 'b.addUrlPatterns("/admin/*");'}, ("unknown", "unprotected")),
             "set-patterns": ({"F": filt, "R": reg % 'b.setUrlPatterns(List.of("/admin/*"));'}, ("unknown", "unprotected")),
             "computed": ({"F": filt, "R": reg % 'b.addUrlPatterns(paths());'}, ("unknown", "unknown")),
             "web-filter": ({"F": '@WebFilter("/admin/*") ' + filt}, ("unknown", "unprotected"))}
    for name, (files, want) in cases.items():
        got = run(tmp_path / name, files)[0]
        assert (got["/admin/x"]["state"], got["/open"]["state"]) == want, (name, got)


def test_interceptor_excludes_and_held_registrations(tmp_path):
    interceptor = INTERCEPTOR % (REQ, "return q.getUserPrincipal() != null;")
    reg = "class W implements WebMvcConfigurer { public void addInterceptors(InterceptorRegistry r) { %s } }"
    cases = {"excluded": ('r.addInterceptor(new AuthInterceptor()).excludePathPatterns("/open");', ("unknown", "unprotected")),
             "held": ('var x = r.addInterceptor(new AuthInterceptor()); x.addPathPatterns("/admin/**");', ("unknown", "unknown")),
             "none": ("", ("unprotected", "unprotected"))}
    for name, (body, want) in cases.items():
        got = run(tmp_path / name, {"I": interceptor, "W": reg % body})[0]
        assert (got["/admin/x"]["state"], got["/open"]["state"]) == want, (name, got)


def test_context_populating_filter_is_not_a_finding(tmp_path):
    _, f2 = run(tmp_path, {"F": "@Component class JwtFilter extends OncePerRequestFilter { protected void doFilterInternal(HttpServletRequest a, "
                                "HttpServletResponse b, FilterChain c) { SecurityContextHolder.getContext().setAuthentication(x); c.doFilter(a, b); } }"})
    assert f2 == []


# a Spring Boot main class that imports the controller: an enabler on it is in a proven form
BOOT = {"src/main/java/x/App.java": "package x; @SpringBootApplication @Import(C.class) class App {}"}



def secured(root, expr, bean):
    write_tree(root, {
        **BOOT, "src/main/java/x/C.java": f'package x; @EnableMethodSecurity @RestController class C {{ @PreAuthorize("{expr}") @PostMapping("/p") public void a() {{}} }}',
        "src/main/java/x/B.java": "package x; " + bean})
    m = fresh_model(root)
    rs = routes_spring.discover(m)
    fs = rules_auth.check(m, rs)
    return rs[0].meta["auth"]["state"], [f.check_id for f in fs]


BEAN = '@Component("authz") class B { boolean ok(Long id) { %s } }'
# an identity test guards.py accepts as evidence (`id != null` is not one since task 5)
OWNS = "return SecurityContextHolder.getContext().getAuthentication().getName().equals(id);"


def test_spel_bean_checks_are_analysed(tmp_path, monkeypatch):
    assert secured(tmp_path / "off", "@authz.ok(#id)", BEAN % OWNS)[0] == "unknown"
    monkeypatch.setattr(auth, "TRUST_AUTHZ_MAY_DENY", True)
    assert secured(tmp_path / "a", "@authz.ok(#id)", BEAN % OWNS)[0] == "protected"
    state, ids = secured(tmp_path / "b", "@authz.ok(#id)", BEAN % "return true;")
    assert state == "public" and "JAVA-AUTHZ-002" in ids
    assert secured(tmp_path / "c", "@elsewhere.ok(#id)", BEAN % "return false;")[0] == "unknown"


def test_access_manager_lambda(tmp_path, monkeypatch):
    chain = ("class S { @Bean SecurityFilterChain c(HttpSecurity http) { http.authorizeHttpRequests(a -> "
             "a.anyRequest().access((auth, ctx) -> new AuthorizationDecision(%s))); return http.build(); } }")
    role = 'ctx.getRequest().isUserInRole("A")'
    got, f2 = run(tmp_path / "a", {"S": chain % "true"})
    assert got["/open"]["state"] == "public" and len(f2) == 1
    got, _ = run(tmp_path / "off", {"S": chain % role})
    assert got["/open"]["state"] == "unknown" and auth.NOT_TRUSTED in got["/open"]["reason"]
    monkeypatch.setattr(auth, "TRUST_AUTHZ_MAY_DENY", True)
    got, f2 = run(tmp_path / "b", {"S": chain % role})
    assert got["/open"]["state"] == "protected" and f2 == []
    # Anonymous tokens are "authenticated": this manager proves nothing.
    got, _ = run(tmp_path / "c", {"S": chain % "auth.get().isAuthenticated()"})
    assert got["/open"]["state"] == "unknown"


def test_access_manager_class_and_bean(tmp_path, monkeypatch):
    monkeypatch.setattr(auth, "TRUST_AUTHZ_MAY_DENY", True)
    manager = ("class M implements AuthorizationManager<RequestAuthorizationContext> { public AuthorizationDecision "
               "check(Supplier<Authentication> a, RequestAuthorizationContext c) { return new AuthorizationDecision(%s); } }")
    chain = ("class S { %s @Bean SecurityFilterChain c(HttpSecurity http%s) { http.authorizeHttpRequests(a -> "
             "a.anyRequest().access(%s)); return http.build(); } }")
    role = 'c.getRequest().isUserInRole("A")'
    cases = {"new": (chain % ("", "", "new M()"), ""), "param": (chain % ("", ", M m", "m"), ""),
             "field": (chain % ("private final M m = new M();", "", "m"), ""),
             "bean": (chain % ("", ", AuthorizationManager<RequestAuthorizationContext> m", "m"), "@Component ")}
    for name, (config, mark) in cases.items():
        for body, want in ((role, "protected"), ("true", "public")):
            got, f2 = run(tmp_path / f"{name}-{want}", {"S": config, "M": mark + manager % body})
            assert got["/open"]["state"] == want, (name, body, got)
            assert len(f2) == (want == "public"), (name, body, f2)


def test_custom_decision_managers_are_not_trusted(tmp_path, monkeypatch):
    monkeypatch.setattr(auth, "TRUST_AUTHZ_MAY_DENY", True)
    chain = ("class S { @Bean SecurityFilterChain c(HttpSecurity http) { http.authorizeRequests()"
             ".accessDecisionManager(adm()).anyRequest().authenticated(); return http.build(); } }")
    assert run(tmp_path / "url", {"S": chain})[0]["/open"]["state"] == "unknown"
    cfg = ('class G extends GlobalMethodSecurityConfiguration { protected AccessDecisionManager accessDecisionManager() '
           '{ return adm(); } }')
    write_tree(tmp_path / "m", {
        "src/main/java/x/C.java": 'package x; @EnableGlobalMethodSecurity(securedEnabled = true) @RestController class C '
                                  '{ @Secured("ROLE_A") @PostMapping("/p") public void a() {} }',
        "src/main/java/x/G.java": "package x; " + cfg})
    m = fresh_model(tmp_path / "m")
    rs = routes_spring.discover(m)
    rules_auth.check(m, rs)
    assert rs[0].meta["auth"]["state"] == "unknown"


def test_scan_note_for_untrusted_checks(tmp_path):
    write_tree(tmp_path, {"src/main/java/x/C.java": CTL, "src/main/java/x/V.java":
                          "package x; @Component class V implements AccessDecisionVoter<Object> { public int vote("
                          "Authentication a, Object o, Collection<ConfigAttribute> c) { return ACCESS_GRANTED; } }"})
    m = fresh_model(tmp_path)
    fs = rules_auth.check(m, routes_spring.discover(m))
    assert sum("not trusted yet" in n for n in m.notes) == 1
    assert [f.check_id for f in fs if f.check_id == "JAVA-AUTHZ-002"] == ["JAVA-AUTHZ-002"]


def test_guard_failure_makes_routes_unknown(tmp_path, monkeypatch):
    from checks.javaengine import guards

    def boom(model):
        raise ValueError("x")

    monkeypatch.setattr(guards, "registrations", boom)
    write_tree(tmp_path, {"src/main/java/x/C.java": CTL})
    m = fresh_model(tmp_path)
    rs = routes_spring.discover(m)
    rules_auth.check(m, rs)
    assert [r.meta["auth"]["state"] for r in rs] == ["unknown", "unknown"]
    assert any("guard analysis failed (ValueError" in n for n in m.notes)


def one(root, files, ctl, app=BOOT):
    write_tree(root, {**app, "src/main/java/x/C.java": ctl, **{f"src/main/java/x/{k}.java": "package x; " + v for k, v in files.items()}})
    m = fresh_model(root)
    rs = routes_spring.discover(m)
    fs = rules_auth.check(m, rs)
    return rs[0].meta["auth"], [f.check_id for f in fs]


def meth(ann, cls="", extra="@EnableMethodSecurity(securedEnabled = true)", tail=""):
    return f'package x; {extra} @RestController {cls} class C {tail} {{ {ann} @PostMapping("/p") public void a() {{}} }}'


NEVER_BEAN = {"B": '@Component("authz") class B { boolean ok() { return true; } }'}


def test_never_denying_check_does_not_override_other_annotations(tmp_path):
    cases = {"post-over-class-pre": ('@PostAuthorize("@authz.ok()")', "@PreAuthorize(\"hasRole('A')\")", "protected"),
             "pre-and-class-secured": ('@PreAuthorize("@authz.ok()")', '@Secured("ROLE_A")', "protected"),
             "pre-and-class-unread": ('@PreAuthorize("@authz.ok()")', '@Secured(Ext.ROLE)', "unknown"),
             "post-and-class-unread": ('@PostAuthorize("@authz.ok()")', "@PreAuthorize(Ext.RULE)", "unknown"),
             "same-kind-replaced": ('@PreAuthorize("@authz.ok()")', "@PreAuthorize(\"hasRole('A')\")", "public")}
    for name, (ann, cls, want) in cases.items():
        got, ids = one(tmp_path / name, NEVER_BEAN, meth(ann, cls))
        assert got["state"] == want and "JAVA-AUTHZ-002" in ids, (name, got, ids)


def test_never_denying_check_and_annotations_up_the_hierarchy(tmp_path):
    role = "@PreAuthorize(\"hasRole('A')\")"
    cases = {"base-class": ({"P": role + " class P {}"}, meth('@PostAuthorize("@authz.ok()")', tail="extends P"), "protected"),
             "interface": ({"I": '@Secured("ROLE_A") interface I {}'},
                           meth('@PreAuthorize("@authz.ok()")', tail="implements I"), "protected"),
             "overridden-method": ({"I": "interface I { " + role + " void a(); }"},
                                   meth('@PostAuthorize("@authz.ok()")', tail="implements I"), "protected"),
             "disagreeing": ({"P": role + " class P {}"},
                             meth('@PostAuthorize("@authz.ok()")', '@PreAuthorize("permitAll()")', tail="extends P"),
                             "unknown")}
    for name, (files, ctl, want) in cases.items():
        got, ids = one(tmp_path / name, {**NEVER_BEAN, **files}, ctl)
        assert got["state"] == want and "JAVA-AUTHZ-002" in ids, (name, got, ids)


DENY = ("protected void doFilterInternal(HttpServletRequest a, HttpServletResponse b, FilterChain c) "
        "{ if (a.getUserPrincipal() == null) { b.sendError(401); return; } c.doFilter(a, b); }")
PASS = ("protected void doFilterInternal(HttpServletRequest a, HttpServletResponse b, FilterChain c) "
        "{ c.doFilter(a, b); }")
ADDED = ("class S { @Bean SecurityFilterChain c(HttpSecurity h) { h.addFilterBefore(new AuthFilter(), "
         "UsernamePasswordAuthenticationFilter.class); h.authorizeHttpRequests(a -> a.anyRequest().%s); "
         "return h.build(); } }")
AUTHF = "class AuthFilter extends OncePerRequestFilter { %s }"
ALWAYS = "access((x, y) -> new AuthorizationDecision(true))"


def test_public_url_verdict_behind_a_denying_filter_is_unknown(tmp_path, monkeypatch):
    for on in (False, True):
        monkeypatch.setattr(auth, "TRUST_AUTHZ_MAY_DENY", on)
        for name, rule in (("manager", ALWAYS), ("permit", "permitAll()")):
            got, f2 = run(tmp_path / f"{name}{on}", {"F": AUTHF % DENY, "S": ADDED % rule})
            assert got["/open"]["state"] == "unknown" and "AuthFilter" in got["/open"]["reason"], (name, on, got)
        got, f2 = run(tmp_path / f"never{on}", {"F": AUTHF % PASS, "S": ADDED % "permitAll()"})
        assert got["/open"]["state"] == "public" and len(f2) == 1, got


def test_public_annotation_with_no_matching_chain_behind_a_denying_filter(tmp_path):
    chain = ('class S { @Bean SecurityFilterChain c(HttpSecurity h) { h.securityMatcher("/other/**")'
             ".authorizeHttpRequests(a -> a.anyRequest().authenticated()); return h.build(); } }")
    got, _ = one(tmp_path, {"S": chain, "F": "@Component " + AUTHF % DENY},
                 meth('@PermitAll'))
    assert got["state"] == "unknown" and "AuthFilter" in got["reason"], got


def test_never_deny_finding_resolves_the_bean_in_its_own_units(tmp_path):
    pom = "<project><groupId>com.example</groupId><artifactId>%s</artifactId>%s</project>"
    bean = 'package %s; @Component("authz") class %s { boolean ok() { return %s; } }'
    write_tree(tmp_path, {
        "pom.xml": pom % ("top", "<modules><module>a</module><module>b</module></modules>"),
        "a/pom.xml": pom % ("a", ""), "b/pom.xml": pom % ("b", ""),
        "a/src/main/java/x/C.java": meth('@PreAuthorize("@authz.ok()")'),
        "a/src/main/java/a/A.java": bean % ("a", "A", "true"),
        "b/src/main/java/b/B.java": bean % ("b", "B", 'SecurityContextHolder.getContext().getAuthentication().getName().equals("q")')})
    m = fresh_model(tmp_path)
    fs = rules_auth.check(m, routes_spring.discover(m))
    assert [f.file for f in fs if f.check_id == "JAVA-AUTHZ-002"] == ["a/src/main/java/a/A.java"]


LAMBDA = "class S { @Bean %s f() { return %s; } }"


def test_lambda_filter_beans_are_guards(tmp_path):
    deny = "(q, s, c) -> { if (((HttpServletRequest) q).getUserPrincipal() == null) return; c.doFilter(q, s); }"
    web = "(e, c) -> e.getPrincipal() == null ? Mono.empty() : c.filter(e)"
    reg = ("class S { @Bean FilterRegistrationBean<Filter> r() { var b = new FilterRegistrationBean<Filter>(); "
           'b.setFilter(%s); b.addUrlPatterns("/admin/*"); return b; } }')
    mref = ("class S { @Bean Filter f() { return S::check; } static void check(ServletRequest q, ServletResponse s, "
            "FilterChain c) { if (((HttpServletRequest) q).getUserPrincipal() == null) return; c.doFilter(q, s); } }")
    cases = {"deny": (LAMBDA % ("Filter", deny), ("unknown", "unknown"), 0),
             "never": (LAMBDA % ("Filter", "(q, s, c) -> c.doFilter(q, s)"), ("unprotected", "unprotected"), 1),
             "web": (LAMBDA % ("WebFilter", web), ("unknown", "unknown"), 0),
             "web-never": (LAMBDA % ("WebFilter", "(e, c) -> c.filter(e)"), ("unprotected", "unprotected"), 1),
             "mref": (mref, ("unknown", "unknown"), 0),
             "patterns": (reg % deny, ("unknown", "unprotected"), 0),
             "added": ("class S { @Bean SecurityFilterChain c(HttpSecurity h) { h.addFilterBefore(%s, X.class); "
                       "h.authorizeHttpRequests(a -> a.anyRequest().permitAll()); return h.build(); } }" % deny,
                       ("unknown", "unknown"), 0),
             "headers": (LAMBDA % ("Filter", '(q, s, c) -> { ((HttpServletResponse) s).setHeader("X-A", "b"); c.doFilter(q, s); }'),
                         ("unprotected", "unprotected"), 0)}
    for name, (config, want, findings) in cases.items():
        got, f2 = run(tmp_path / name, {"S": config})
        assert (got["/admin/x"]["state"], got["/open"]["state"]) == want, (name, got)
        assert len(f2) == findings, (name, f2)


def test_a_parameter_of_another_filter_type_is_not_the_lambda_bean(tmp_path):
    deny = "(q, s, c) -> { if (((HttpServletRequest) q).getUserPrincipal() == null) return; c.doFilter(q, s); }"
    got, _ = run(tmp_path, {
        "S": LAMBDA % ("Filter", deny), "G": "@Component class GzipFilter extends OncePerRequestFilter { %s }" % PASS,
        "R": "class R { @Bean FilterRegistrationBean<GzipFilter> r(GzipFilter f) { var b = new FilterRegistrationBean<>(f); "
             'b.addUrlPatterns("/zzz/*"); return b; } }'})
    assert got["/open"]["state"] == "unknown", got


def test_anonymous_interceptor_is_named_by_its_class(tmp_path):
    cfg = ("class W implements WebMvcConfigurer { public void addInterceptors(InterceptorRegistry r) { r.addInterceptor("
           "new HandlerInterceptor() { public boolean preHandle(HttpServletRequest q, HttpServletResponse s, Object h) "
           "{ return q.getUserPrincipal() != null; } }); } }")
    got, _ = run(tmp_path, {"W": cfg})
    reason = got["/open"]["reason"]
    assert "anonymous" in reason and "W" in reason and "$1" not in reason, reason


AUTHN = '@PreAuthorize("isAuthenticated()")'
H = "class H extends DefaultMethodSecurityExpressionHandler { %s }"
ROOT = ("protected MethodSecurityExpressionOperations createSecurityExpressionRoot(Authentication a, "
        "MethodInvocation i) { return new R(a); }")


def test_custom_expression_handler_makes_annotations_unknown(tmp_path):
    bean = "class S { @Bean static MethodSecurityExpressionHandler h() { return new H(); } }"
    old = ("class G extends GlobalMethodSecurityConfiguration { protected MethodSecurityExpressionHandler "
           "createExpressionHandler() { return new H(); } }")
    enable = "@EnableGlobalMethodSecurity(prePostEnabled = true)"
    trust = ("class S { @Bean static MethodSecurityExpressionHandler h() { var h = new DefaultMethodSecurityExpressionHandler(); "
             "h.setTrustResolver(new T()); return h; } }")
    anon = ("class S { @Bean static MethodSecurityExpressionHandler h() { return new DefaultMethodSecurityExpressionHandler() "
            "{ public EvaluationContext createEvaluationContext(Supplier<Authentication> a, MethodInvocation i) { return null; } }; } }")
    cases = {"root": ({"S": bean, "H": H % ROOT}, "@EnableMethodSecurity", "unknown"),
             "config": ({"G": old, "H": H % ROOT}, enable, "unknown"),
             "trust": ({"S": trust}, "@EnableMethodSecurity", "unknown"),
             "anon": ({"S": anon}, "@EnableMethodSecurity", "unknown"),
             "empty": ({"S": bean, "H": H % ""}, "@EnableMethodSecurity", "protected"),
             "hierarchy": ({"S": bean, "H": H % "public H() { setRoleHierarchy(x()); setPermissionEvaluator(y()); }"},
                           "@EnableMethodSecurity", "protected"),
             "config-empty": ({"G": old, "H": H % ""}, enable, "protected")}
    for name, (files, extra, want) in cases.items():
        got, _ = one(tmp_path / name, files, meth(AUTHN, extra=extra))
        assert got["state"] == want, (name, got)


LEGACY = "@EnableGlobalMethodSecurity(prePostEnabled = true, securedEnabled = true, jsr250Enabled = true)"
NEW = "@EnableMethodSecurity(securedEnabled = true, jsr250Enabled = true)"
NEVER_PRE = '@PreAuthorize("@authz.ok()")'
SECURED = '@Secured("ROLE_A")'
# name -> (method annotation, class annotation, extra type text, under legacy, under the new enabler)
PRECEDENCE = {
    "L1": (NEVER_PRE, SECURED, "", "public", "protected"),
    "L2": (NEVER_PRE, '@RolesAllowed("A")', "", "public", "protected"),
    "L3": ('@PostAuthorize("@authz.ok()")', "", "implements I", "public", "protected"),
    "c2": ("@PermitAll", SECURED, "", "protected", "protected"),
    "c2b": ('@PreAuthorize("permitAll()")', SECURED, "", "public", "protected"),
    "post": ('@PostAuthorize("permitAll()")', "@PreAuthorize(\"hasRole('A')\")", "", "protected", "protected"),
    "secured-over-jsr": ('@Secured("IS_AUTHENTICATED_ANONYMOUSLY")', '@RolesAllowed("A")', "", "public", "protected"),
}


def precedence(root, name, extra, files=None):
    ann, cls, tail = PRECEDENCE[name][:3]
    files = {**NEVER_BEAN, "I": '@Secured("ROLE_A") interface I {}', **(files or {})}
    return one(root, files, meth(ann, cls, extra=extra, tail=tail))


def test_method_security_precedence_follows_the_enabler(tmp_path):
    for name, row in PRECEDENCE.items():
        for enabler, want in ((LEGACY, row[3]), (NEW, row[4])):
            got, ids = precedence(tmp_path / f"{name}-{enabler[7:12]}", name, enabler)
            assert got["state"] == want, (name, enabler, got)
            assert ("JAVA-AUTHZ-002" in ids) == name.startswith("L"), (name, ids)


IMPORTS = '@Configuration @ImportResource("classpath:security.xml") class X {}'


def test_method_security_precedence_unknown_when_the_enabler_cannot_be_told(tmp_path):
    xml = '<beans xmlns="http://www.springframework.org/schema/beans" xmlns:s="http://www.springframework.org/schema/security"><s:global-method-security secured-annotations="enabled"/></beans>'
    cases = {"both": (NEW, {"G": LEGACY + " class G {}"}),
             "conditional": ("", {"G": '@Profile("x") ' + LEGACY + " class G {}"}),
             "xml": (NEW, {"X": IMPORTS})}
    for case, (extra, files) in cases.items():
        for name, row in PRECEDENCE.items():
            root = tmp_path / f"{case}-{name}"
            if case == "xml":
                write_tree(root, {"src/main/resources/security.xml": xml})
            got, _ = precedence(root, name, extra, files)
            want = row[3] if row[3] == row[4] and case != "conditional" else "unknown"
            assert got["state"] == want, (case, name, got)


def test_legacy_filter_annotations_shadow_lower_kinds(tmp_path):
    for extra, want in ((LEGACY, "unprotected"), (NEW, "protected")):
        got, _ = one(tmp_path / want, {}, meth('@PostFilter("true")', SECURED, extra=extra))
        assert got["state"] == want, got


ROLE = '@Secured("ROLE_ADMIN")'
PERMIT = '@PreAuthorize("permitAll()")'


def test_legacy_pre_post_annotations_alone_shadow_secured(tmp_path):
    cases = {"prefilter": ('@PreFilter("true") ' + ROLE, "", "unprotected"),
             "postfilter": ('@PostFilter("true") ' + ROLE, "", "unprotected"),
             "postauthorize": ('@PostAuthorize("permitAll()") ' + ROLE, "", "public"),
             "class-filter": (ROLE, '@PostFilter("true")', "unprotected"),
             # kind comes before specificity
             "class-permit": (ROLE, PERMIT, "public")}
    for name, (ann, cls, want) in cases.items():
        got, _ = one(tmp_path / name, {}, meth(ann, cls, extra=LEGACY))
        assert got["state"] == want, (name, got)
        got, _ = one(tmp_path / f"new-{name}", {}, meth(ann, cls, extra=NEW))
        assert got["state"] == "protected", (name, got)


def test_custom_metadata_source_makes_methods_unknown(tmp_path):
    config = ("class G extends GlobalMethodSecurityConfiguration { protected MethodSecurityMetadataSource "
              "customMethodSecurityMetadataSource() { return new M(); } }")
    for name, ann in (("secured", ROLE), ("permit", PERMIT), ("none", "")):
        got, _ = one(tmp_path / name, {"G": LEGACY + " " + config}, meth(ann, extra=""))
        assert got["state"] == "unknown" and "metadata source" in got["reason"], (name, got)


XML = ('<beans xmlns="http://www.springframework.org/schema/beans" '
       'xmlns:s="http://www.springframework.org/schema/security">%s</beans>')
GMS = '<s:global-method-security pre-post-annotations="enabled" secured-annotations="enabled" %s>%s</s:global-method-security>'


def test_xml_global_method_security_is_the_legacy_enabler(tmp_path):
    cases = {"secured": (GMS % ("", ""), ROLE, "", "unknown"),
             "kind-first": (GMS % ("", ""), ROLE, PERMIT, "unknown"),
             "source": (GMS % ('metadata-source-ref="m"', ""), ROLE, "", "unknown"),
             "pointcut": (GMS % ("", '<s:protect-pointcut expression="e" access="ROLE_A"/>'), "", "", "unknown"),
             "voters": (GMS % ('access-decision-manager-ref="m"', ""), ROLE, "", "unknown"),
             "with-http": ('<s:http/>' + GMS % ("", ""), "", "", "unknown")}
    opaque = {"source": "uses metadata-source-ref", "pointcut": "uses protect-pointcut",
              "voters": "uses access-decision-manager-ref", "with-http": "XML configuration"}
    for name, (body, ann, cls, want) in cases.items():
        root = tmp_path / name
        write_tree(root, {"src/main/resources/security.xml": XML % body})
        got, ids = one(root, {"X": IMPORTS}, meth(ann, cls, extra=""))
        assert got["state"] == want, (name, got)
        assert opaque.get(name, "not shown to be enabled") in got["reason"], (name, got)
        assert name in opaque or "uses " not in got["reason"], (name, got)
        assert not ann or "JAVA-AUTHZ-003" in ids, (name, ids)


def test_a_registration_changed_inside_a_lambda_is_unknown(tmp_path):
    reg = ("class S { @Bean FilterRegistrationBean<AuthFilter> r(AuthFilter f, Optional<Boolean> o) "
           "{ var b = new FilterRegistrationBean<>(f); o.ifPresent(v -> %s); return b; } }")
    bodies = ("b.setEnabled(false)", "{ if (!v) b.setEnabled(false); }", 'b.addUrlPatterns("/zzz/*")',
              '{ if (!v) b.addUrlPatterns("/zzz/*"); }',
              "o.ifPresent(new Consumer<Boolean>() { public void accept(Boolean w) { b.setEnabled(false); } })",
              # a path added in a callback widens what the method itself names
              '{ b.addUrlPatterns("/zzz/*"); o.ifPresent(new Consumer<Boolean>() '
              '{ public void accept(Boolean w) { b.addUrlPatterns("/open"); } }); }')
    for i, body in enumerate(bodies):
        got, _ = run(tmp_path / str(i), {"F": "@Component " + AUTHF % DENY, "S": reg % body})
        assert got["/open"]["state"] == "unknown", (body, got)


def test_handler_implementing_the_interface_makes_annotations_unknown(tmp_path):
    bean = "class S { @Bean static MethodSecurityExpressionHandler h() { return new H(); } }"
    ev = ("public EvaluationContext createEvaluationContext(Supplier<Authentication> a, MethodInvocation i) "
          "{ return null; }")
    cases = {"direct": {"H": "class H implements MethodSecurityExpressionHandler { %s }" % ev},
             "generic": {"H": "class H extends AbstractSecurityExpressionHandler<MethodInvocation> "
                              "implements MethodSecurityExpressionHandler { %s }" % ev},
             "through": {"H": "class H implements M { %s }" % ev,
                         "M": "interface M extends MethodSecurityExpressionHandler {}"},
             "base": {"H": "class H extends B { %s }" % ev,
                      "B": "abstract class B implements MethodSecurityExpressionHandler {}"}}
    for name, files in cases.items():
        got, _ = one(tmp_path / name, {"S": bean, **files}, meth(AUTHN, extra="@EnableMethodSecurity"))
        assert got["state"] == "unknown", (name, got)


ON = '<s:global-method-security secured-annotations="enabled"/>'
RES = "src/main/resources/"
WEB = "src/main/webapp/WEB-INF/"
LEGACY_SECURED = "@EnableGlobalMethodSecurity(securedEnabled = true)"


def enabled_by(root, files=None, java=None, extra=""):
    write_tree(root, files or {})
    return one(root, java or {}, meth(ROLE, extra=extra))


def web(param, listener=True):
    head = "<listener><listener-class>org.springframework.web.context.ContextLoaderListener</listener-class></listener>"
    return f"<web-app>{head if listener else ''}{param}</web-app>"


CONTEXT = ("<context-param><param-name>contextConfigLocation</param-name>"
           "<param-value>%s</param-value></context-param>")
SERVLET = ("<servlet><servlet-name>d</servlet-name><servlet-class>org.springframework.web.servlet.DispatcherServlet"
           "</servlet-class><init-param><param-name>contextConfigLocation</param-name>"
           "<param-value>%s</param-value></init-param></servlet>")


def importer(value, ann=""):
    return {"X": f"{ann} @Configuration @ImportResource({value}) class X {{}}"}


def test_xml_that_is_not_shown_to_be_loaded_is_unknown(tmp_path):
    cases = {"unimported": {RES + "old-security.xml": XML % ON},
             "docs": {"docs/sample-security.xml": XML % ON},
             "profile": {RES + "sec.xml": XML % f'<beans profile="legacy">{ON}</beans>'}}
    for name, files in cases.items():
        java = importer('"classpath:sec.xml"') if name == "profile" else None
        got, _ = enabled_by(tmp_path / name, files, java)
        assert got["state"] == "unknown", (name, got)
        assert "method security not shown to be enabled" in got["reason"], (name, got)


def test_loaded_xml_is_not_a_proven_form(tmp_path):
    xml = {RES + "sec.xml": XML % ON}
    main = {RES + "main.xml": XML % '<import resource="sec.xml"/>'}
    cases = {"classpath": (xml, importer('"classpath:sec.xml"')),
             "bare": (xml, importer('"sec.xml"')),
             "star": (xml, importer('{"classpath*:sec.xml"}')),
             "chain": ({**xml, **main}, importer('locations = "classpath:main.xml"')),
             "context-param": ({**xml, WEB + "web.xml": web(CONTEXT % "classpath:sec.xml")}, {}),
             "servlet": ({WEB + "s.xml": XML % ON, WEB + "web.xml": web(SERVLET % "/WEB-INF/s.xml", False)}, {})}
    for name, (files, java) in cases.items():
        got, ids = enabled_by(tmp_path / name, files, java)
        assert got["state"] == "unknown", (name, got)
        assert "JAVA-AUTHZ-003" in ids, (name, ids)


def test_a_reference_that_only_might_load_the_xml_is_unknown(tmp_path):
    xml = {RES + "conf/sec.xml": XML % ON}
    main = {RES + "main.xml": XML % '<beans profile="p"><import resource="conf/sec.xml"/></beans>'}
    cases = {"wildcard": (xml, importer('"classpath*:conf/*.xml"')),
             "non-literal": (xml, importer("Other.PATH")),
             "placeholder": (xml, importer('"${security.xml}"')),
             "other-dir": (xml, importer('"classpath:sec.xml"')),
             "conditional-importer": (xml, importer('"classpath:conf/sec.xml"', '@Profile("p")')),
             "profiled-import": ({**xml, **main}, importer('"classpath:main.xml"'))}
    for name, (files, java) in cases.items():
        got, _ = enabled_by(tmp_path / name, files, java)
        assert got["state"] == "unknown", (name, got)


def test_a_conditional_java_enabler_is_unknown(tmp_path):
    g = "@Configuration " + LEGACY_SECURED + " class G {}"
    cases = {"profile": {"G": '@Profile("sec") ' + g},
             "property": {"G": '@ConditionalOnProperty("x.sec") ' + g},
             "nested": {"O": '@Profile("sec") class O { static ' + g + " }"},
             "meta": {"M": '@Profile("sec") @interface M {}', "G": "@M " + g},
             "import": {"G": LEGACY_SECURED + " class G {}",
                        "I": '@Profile("p") @Configuration @Import(G.class) class I {}'},
             "import-chain": {"G": LEGACY_SECURED + " class G {}", "H": "@Import(G.class) class H {}",
                              "I": '@ConditionalOnProperty("x") @Import(H.class) class I {}'},
             "new": {"G": '@Profile("sec") @Configuration @EnableMethodSecurity(securedEnabled = true) class G {}'}}
    for name, java in cases.items():
        got, ids = enabled_by(tmp_path / name, java=java)
        why = {"profile": "@Profile on G", "property": "@ConditionalOnProperty on G", "nested": "@Profile on O",
               "meta": "@Profile on G", "new": "@Profile on G"}.get(name, "it is not on the main class")
        assert got["state"] == "unknown", (name, got)
        assert why in got["reason"], (name, got)
        assert "JAVA-AUTHZ-003" in ids, (name, ids)


def test_an_unconditional_enabler_beside_a_conditional_one(tmp_path):
    cond = {"H": '@Profile("p") @Configuration ' + LEGACY_SECURED + " class H {}"}
    got, _ = enabled_by(tmp_path / "same", java={"G": "@Configuration " + LEGACY_SECURED + " class G {}", **cond})
    assert got["state"] == "protected", got
    got, _ = enabled_by(tmp_path / "import", java={"G": "@Configuration " + LEGACY_SECURED + " class G {}",
                                                   "I": '@Profile("p") @Import(G.class) class I {}',
                                                   "J": "@Configuration @Import(G.class) class J {}"})
    assert got["state"] == "protected", got


def test_xml_beside_a_proven_enabler_leaves_its_own_flags_unknown(tmp_path):
    for name, files, want in (("control", {}, "unprotected"), ("xml", {RES + "s.xml": XML % ON}, "unknown")):
        got, ids = enabled_by(tmp_path / name, files, extra="@EnableMethodSecurity")
        assert got["state"] == want, (name, got)
        assert "JAVA-AUTHZ-003" in ids, (name, ids)


def test_a_reference_in_a_module_that_is_not_deployed_loads_nothing(tmp_path):
    pom = "<project><groupId>com.example</groupId><artifactId>%s</artifactId>%s</project>"
    dep = "<dependencies><dependency><groupId>com.example</groupId><artifactId>lib</artifactId></dependency></dependencies>"
    ref = '@Configuration @ImportResource("classpath:sec.xml") public class X {}'
    for name, d, want in (("apart", "", "unknown"),):
        files = {"pom.xml": pom % ("top", "<modules><module>lib</module><module>a</module><module>b</module></modules>"),
                 "lib/pom.xml": pom % ("lib", ""), "a/pom.xml": pom % ("a", dep), "b/pom.xml": pom % ("b", dep),
                 "lib/src/main/resources/sec.xml": XML % ON,
                 "a/src/main/java/a/C.java": meth(ROLE, extra="").replace("package x", "package a"),
                 "b/src/main/java/b/X.java": "package b; " + ref}
        write_tree(tmp_path / name, files)
        m = fresh_model(tmp_path / name)
        rs = routes_spring.discover(m)
        rules_auth.check(m, rs)
        assert rs[0].meta["auth"]["state"] == want, rs[0].meta["auth"]


# -- the proven forms (round 4) ------------------------------------------------

APP = "@SpringBootApplication class App {}"
ENABLE = "@EnableMethodSecurity(securedEnabled = true)"
CFG = "@Configuration " + ENABLE + " class Cfg {}"


def proven(root, files, app=APP, extra=""):
    main = {"src/main/java/x/App.java": "package x; " + app} if app else {}
    write_tree(root, {**main, **files})
    return one(root, {}, meth(ROLE, extra=extra), app={})


def test_each_proven_form_enables_method_security(tmp_path):
    cases = {"main": ({}, "@SpringBootApplication " + ENABLE + " class App {}"),
             "pair": ({}, "@SpringBootConfiguration @EnableAutoConfiguration " + ENABLE + " class App {}"),
             "same-package": ({"src/main/java/x/Cfg.java": "package x; " + CFG}, APP),
             "subpackage": ({"src/main/java/x/sec/Cfg.java": "package x.sec; " + CFG}, APP),
             "legacy": ({"src/main/java/x/Cfg.java": "package x; @Configuration " + LEGACY_SECURED + " class Cfg {}"}, APP),
             "import": ({"src/main/java/y/Cfg.java": "package y; public " + ENABLE + " class Cfg {}"},
                        "@SpringBootApplication @Import(y.Cfg.class) class App {}"),
             "unrelated-exclude": ({"src/main/java/x/Cfg.java": "package x; " + CFG},
                                   "@SpringBootApplication(exclude = DataSourceAutoConfiguration.class) class App {}"),
             "imported-annotations": ({"src/main/java/x/Cfg.java":
                 "package x; import org.springframework.context.annotation.Configuration; "
                 "import org.springframework.core.annotation.Order; @Order(1) " + CFG}, APP)}
    for name, (files, app) in cases.items():
        got, ids = proven(tmp_path / name, files, app)
        assert got["state"] == "protected", (name, got)
        assert "JAVA-AUTHZ-003" not in ids, (name, ids)


def test_anything_else_is_not_shown_to_be_enabled(tmp_path):
    cfg = {"src/main/java/x/Cfg.java": "package x; " + CFG}
    def on_cfg(ann, head=""):
        return {"src/main/java/x/Cfg.java": f"package x; {head} {ann} {CFG}"}
    cases = {"profile": (on_cfg('@Profile("p")'), APP),
             "conditional": (on_cfg('@ConditionalOnProperty("p")'), APP),
             "unknown-annotation": (on_cfg("@OnlyInProd", "import com.lib.OnlyInProd;"), APP),
             "same-package-unknown": (on_cfg("@OnlyInProd"), APP),
             "shadowed-name": (on_cfg("", "import com.lib.Configuration;"), APP),
             "main-profile": (cfg, '@Profile("p") ' + APP),
             "main-unknown": (cfg, "@OnlyInProd " + APP),
             "scan-base": (cfg, '@SpringBootApplication(scanBasePackages = "x.web") class App {}'),
             "scan-classes": (cfg, "@SpringBootApplication(scanBasePackageClasses = App.class) class App {}"),
             "component-scan": (cfg, '@SpringBootApplication @ComponentScan("x.web") class App {}'),
             "composed-scan": ({**cfg, "src/main/java/x/N.java": 'package x; @ComponentScan("z") @interface Narrow {}'},
                               "@Narrow " + APP),
             "inherited-scan": ({**cfg, "src/main/java/x/Base.java": 'package x; @ComponentScan("z") class Base {}'},
                                APP.replace("{}", "extends Base {}")),
             "composed-exclude": ({**cfg, "src/main/java/x/N.java": "package x; @EnableAutoConfiguration(exclude = Cfg.class) @interface Drop {}"},
                                  "@Drop " + APP),
             "exclude-it": (cfg, "@SpringBootApplication(exclude = Cfg.class) class App {}"),
             "exclude-unread": (cfg, "@SpringBootApplication(excludeName = Other.NAME) class App {}"),
             "filter": ({**cfg, "src/main/java/x/S.java": "package x; @Configuration @ComponentScan(excludeFilters = "
                         "@ComponentScan.Filter(classes = Cfg.class)) class S {}"}, APP),
             "other-package": ({"src/main/java/y/Cfg.java": "package y; " + CFG}, APP),
             "not-configuration": ({"src/main/java/x/Cfg.java": "package x; " + ENABLE + " class Cfg {}"}, APP),
             "import-elsewhere": ({"src/main/java/y/Cfg.java": "package y; " + CFG,
                                   "src/main/java/x/I.java": "package x; @Configuration @Import(y.Cfg.class) class I {}"}, APP),
             "composed": ({**{"src/main/java/x/On.java": "package x; " + ENABLE + " @interface On {}"},
                           "src/main/java/x/Cfg.java": "package x; @Configuration @On class Cfg {}"}, APP),
             "test-main": ({**cfg, "src/test/java/x/T.java": "package x; " + APP.replace("App", "T")}, None),
             "one-of-two-mains": (cfg, APP + " @SpringBootApplication(scanBasePackages = \"z\") class Other {}"),
             "non-boot": (cfg, None),
             "xml-only": ({RES + "sec.xml": XML % ON}, "@SpringBootApplication @ImportResource(\"classpath:sec.xml\") class App {}")}
    for name, (files, app) in cases.items():
        got, ids = proven(tmp_path / name, files, app)
        assert got["state"] == "unknown" and "method security not shown to be enabled" in got["reason"], (name, got)
        assert "JAVA-AUTHZ-003" in ids, (name, ids)


PAIR = "@SpringBootConfiguration @EnableAutoConfiguration "


def launch(body, ann="@SpringBootApplication", cls="App", extends=""):
    return f"{ann} class {cls} {extends} {{ public static void main(String[] a) {{ {body} }} }}"


def test_the_pair_form_has_no_default_component_scan(tmp_path):
    cases = {"same-package": {"src/main/java/x/Cfg.java": "package x; " + CFG},
             "subpackage": {"src/main/java/x/sec/Cfg.java": "package x.sec; " + CFG},
             "controller-imported": {"src/main/java/x/Cfg.java": "package x; " + CFG}}
    for name, files in cases.items():
        app = PAIR + ("@Import(C.class) " if name == "controller-imported" else "") + "class App {}"
        got, ids = proven(tmp_path / name, files, app)
        assert got["state"] == "unknown" and "no default component scan" in got["reason"], (name, got)
        assert "JAVA-AUTHZ-003" in ids, (name, ids)
    got, _ = proven(tmp_path / "imported", {"src/main/java/y/Cfg.java": "package y; public " + ENABLE + " class Cfg {}"},
                    PAIR + "@Import(y.Cfg.class) class App {}")
    assert got["state"] == "protected", got


OTHER = {"src/main/java/y/Other.java": "package y; public class Other {}"}
RUN = "SpringApplication.run(%s, a);"


def test_the_main_class_counts_only_when_it_is_the_one_run(tmp_path):
    cfg = {"src/main/java/x/Cfg.java": "package x; " + CFG, **OTHER}
    def elsewhere(body):
        return {"src/main/java/y/Main.java": "package y; public class Main { public static void main(String[] a) { "
                                             + body + " } }"}
    bad = {"other-main": (elsewhere(RUN % "Main.class"), APP),
           "runs-other": ({}, launch(RUN % "y.Other.class")),
           "non-literal": ({}, launch(RUN % "getType()")),
           "new-other": ({}, launch("new SpringApplication(y.Other.class).run(a);")),
           "builder-other": ({}, launch("new SpringApplicationBuilder(y.Other.class).run(a);")),
           "array-without": ({}, launch(RUN % "new Class[]{y.Other.class}")),
           "static-import": (elsewhere("run(Main.class, a);"), APP),
           "kotlin-launch": ({"src/main/kotlin/y/Main.kt": "package y\nfun main() { runApplication<Other>() }"}, APP),
           "war-configure-other": ({}, "@SpringBootApplication class App { SpringApplicationBuilder configure("
                                       "SpringApplicationBuilder b) { return b.sources(y.Other.class); } }"),
           "main-beats-configure": ({}, "@SpringBootApplication class App { SpringApplicationBuilder configure("
                                        "SpringApplicationBuilder b) { return b.sources(App.class); } "
                                        "public static void main(String[] a) { "
                                        "SpringApplication.run(y.Other.class, a); } }")}
    for name, (files, app) in bad.items():
        if name == "static-import":
            files = {k: v.replace("package y;", "package y; import static "
                                  "org.springframework.boot.SpringApplication.run;") for k, v in files.items()}
        got, ids = proven(tmp_path / name, {**cfg, **files}, app)
        assert got["state"] == "unknown" and "not the class that is run" in got["reason"], (name, got)
        assert "JAVA-AUTHZ-003" in ids, (name, ids)
    good = {"run": ({}, launch(RUN % "App.class")),
            "array": ({}, launch(RUN % "new Class[]{App.class, y.Other.class}")),
            "new": ({}, launch("new SpringApplication(App.class).run(a);")),
            "builder": ({}, launch("new SpringApplicationBuilder(App.class).run(a);")),
            "sources": ({}, launch("new SpringApplicationBuilder().sources(App.class).run(a);")),
            "lambda": ({}, launch("go(() -> SpringApplication.run(App.class, a));")),
            "second-launch": (elsewhere(RUN % "Main.class"), launch(RUN % "App.class")),
            "test-launch": ({"src/test/java/x/T.java": "package x; class T { public static void main(String[] a) { "
                             + RUN % "T.class" + " } }"}, APP),
            "war": ({}, "@SpringBootApplication class App { SpringApplicationBuilder configure("
                        "SpringApplicationBuilder b) { return b.sources(App.class); } }"),
            "no-launch": ({}, APP)}
    for name, (files, app) in good.items():
        got, ids = proven(tmp_path / name, {**cfg, **files}, app)
        assert got["state"] == "protected", (name, got)


def test_a_subclass_of_an_annotated_base_is_the_main_class(tmp_path):
    real = ("package %s; public class Real extends x.Base { public static void main(String[] a) { "
            "SpringApplication.run(Real.class, a); } }")
    base = {"src/main/java/x/Base.java": "package x; @SpringBootApplication public abstract class Base {}"}
    cfg_x = {"src/main/java/x/Cfg.java": "package x; " + CFG}
    cfg_y = {"src/main/java/y/Cfg.java": "package y; " + CFG}
    got, ids = proven(tmp_path / "base-package", {**base, **cfg_x, "src/main/java/y/Real.java": real % "y"}, None)
    assert got["state"] == "unknown" and "JAVA-AUTHZ-003" in ids, got
    got, _ = proven(tmp_path / "sub-package", {**base, **cfg_y, "src/main/java/y/Real.java": real % "y"}, None)
    assert got["state"] == "protected", got
    got, _ = proven(tmp_path / "abstract-alone", {**base, **cfg_x}, None)
    assert got["state"] == "unknown" and "no Spring Boot main class" in got["reason"], got
    concrete = {"src/main/java/x/Base.java": "package x; @SpringBootApplication public class Base {}"}
    got, _ = proven(tmp_path / "concrete-base", {**concrete, **cfg_x, "src/main/java/y/Real.java": real % "y"}, None)
    assert got["state"] == "unknown", got
