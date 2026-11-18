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
@EnableMethodSecurity class Sec {
  @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {
    http.authorizeHttpRequests(a -> a.requestMatchers("/api/public/**").permitAll().requestMatchers("/api/**").authenticated());
    return http.build();
  }
  @Bean WebSecurityCustomizer w() { return web -> web.ignoring().requestMatchers("/static/**"); }
}
'''
ENABLE = "package com.x; @EnableMethodSecurity class S {}"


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
    assert rs["x"].meta["auth"]["state"] == "unknown" and fs[0].confidence == "REVIEW"


def test_method_security_not_enabled(tmp_path):
    ctl = 'package com.x; @RestController class C { @Secured("ROLE_A") @GetMapping("/x") public String x() { return ""; } }'
    rs, fs = _run(tmp_path, {"src/main/java/com/x/C.java": ctl,
                             "src/main/java/com/x/S.java": "package com.x; @EnableMethodSecurity class S {}"})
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
    cfg = "package com.x; @EnableMethodSecurity(securedEnabled = flag()) class S {}"
    rs, fs = _run(tmp_path, {"src/main/java/com/x/C.java": ctl, "src/main/java/com/x/S.java": cfg})
    assert rs["x"].meta["auth"]["state"] == "unknown"
    assert not [f for f in fs if f.check_id == "JAVA-AUTHZ-003"]
    f = next(f for f in fs if f.check_id == "JAVA-AUTHZ-001")
    assert f.confidence == "REVIEW"


def test_denyall_without_jsr250_is_not_protected(tmp_path):
    ctl = 'package com.x; @RestController class C { @DenyAll @GetMapping("/x") public String x() { return ""; } }'
    rs, _ = _run(tmp_path, {"src/main/java/com/x/C.java": ctl})
    assert rs["x"].meta["auth"]["state"] == "unprotected"


def test_unresolved_expression_protected_but_permit_or_is_unknown(tmp_path):
    ctl = ('package com.x; @RestController class C {\n'
           '  @PreAuthorize(expr()) @GetMapping("/a") public String a() { return ""; }\n'
           '  @PreAuthorize("permitAll() or hasRole(\'A\')") @GetMapping("/b") public String b() { return ""; }\n'
           '  @PreAuthorize("permitAll()") @GetMapping("/c") public String c() { return ""; }\n}\n')
    rs, fs = _run(tmp_path, {"src/main/java/com/x/C.java": ctl, "src/main/java/com/x/S.java": ENABLE})
    assert rs["a"].meta["auth"]["state"] == "protected"
    assert rs["b"].meta["auth"]["state"] == "unknown"
    assert rs["c"].meta["auth"]["state"] == "public"


def test_class_level_annotation_and_method_override(tmp_path):
    ctl = ('package com.x; @RestController @PreAuthorize("isAuthenticated()") class C {\n'
           '  @GetMapping("/a") public String a() { return ""; }\n'
           '  @PermitAll @GetMapping("/b") public String b() { return ""; }\n}\n')
    rs, _ = _run(tmp_path, {"src/main/java/com/x/C.java": ctl, "src/main/java/com/x/S.java": ENABLE})
    assert rs["a"].meta["auth"]["state"] == "protected"
    assert rs["b"].meta["auth"]["state"] == "public"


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
