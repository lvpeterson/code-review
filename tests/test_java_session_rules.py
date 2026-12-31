"""JAVA-SESS-001..004 and JAVA-CRY-001: cookies, sessions, JWT, login code and password storage."""
from __future__ import annotations

import pytest

from checks.javaengine import rules_session
from javaengine_util import fresh_model, write_tree

SERVLET = ("import jakarta.servlet.http.Cookie;\nimport jakarta.servlet.http.HttpServletResponse;\n"
           "import jakarta.servlet.http.HttpSession;\n")
AUTH0 = ("import com.auth0.jwt.JWT;\nimport com.auth0.jwt.algorithms.Algorithm;\n"
         "import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;\n"
         "import org.springframework.security.core.context.SecurityContextHolder;\n")
JJWT = ("import io.jsonwebtoken.*;\nimport io.jsonwebtoken.Jwts;\n"
        "import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;\n")
NIMBUS = ("import com.nimbusds.jwt.SignedJWT;\n"
          "import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;\n")
SPRING = ("import org.springframework.security.authentication.*;\n"
          "import org.springframework.security.core.Authentication;\n")
CRYPTO = ("import org.springframework.security.crypto.password.*;\n"
          "import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;\n"
          "import org.springframework.security.core.userdetails.User;\n")


def scan(root, files):
    write_tree(root, files)
    return rules_session.check(fresh_model(root), [])


def java(imports, body, head="class A", name="A"):
    return {f"src/main/java/app/{name}.java": f"package app;\n{imports}\n{head} {{\n{body}\n}}\n"}


def got(findings, rule):
    return [(f.line, f.confidence or "CERTAIN") for f in findings if f.check_id == rule]


def levels(findings, rule):
    return [f.confidence or "CERTAIN" for f in findings if f.check_id == rule]


def run(tmp_path, imports, body, head="class A"):
    return scan(tmp_path, java(imports, body, head))


# -- SESS-001 ---------------------------------------------------------------

def test_cookie_without_flags(tmp_path):
    out = run(tmp_path, SERVLET, """
        void a(HttpServletResponse r, String v) {
            Cookie c = new Cookie("sid", v);
            c.setSecure(true);
            r.addCookie(c);
        }
        void b(HttpServletResponse r, String v) { r.addCookie(new Cookie("sid", v)); }""")
    assert levels(out, "JAVA-SESS-001") == ["CERTAIN", "CERTAIN"]
    assert "HttpOnly" in out[0].title and "Secure" not in out[0].title


def test_cookie_safe_lookalikes(tmp_path):
    out = run(tmp_path, SERVLET, """
        void ok(HttpServletResponse r, String v) {
            Cookie c = new Cookie("sid", v); c.setSecure(true); c.setHttpOnly(true); r.addCookie(c);
        }
        void helped(HttpServletResponse r, String v) {
            Cookie c = new Cookie("sid", v); harden(c); r.addCookie(c);
        }
        private void harden(Cookie c) { c.setSecure(true); c.setHttpOnly(true); }
        void delete(HttpServletResponse r) {
            Cookie c = new Cookie("sid", null); c.setMaxAge(0); r.addCookie(c);
        }
        void csrf(HttpServletResponse r, String v) {
            Cookie c = new Cookie("XSRF-TOKEN", v); c.setSecure(true); r.addCookie(c);
        }
        void forwarded(HttpServletResponse r, String v, jakarta.servlet.http.HttpServletRequest q) {
            Cookie c = new Cookie("sid", v); c.setSecure(q.isSecure()); c.setHttpOnly(true); r.addCookie(c);
        }""")
    assert got(out, "JAVA-SESS-001") == []


def test_cookie_uncertain(tmp_path):
    out = run(tmp_path, SERVLET, """
        boolean flag;
        void setting(HttpServletResponse r, String v) {
            Cookie c = new Cookie("sid", v); c.setSecure(flag); c.setHttpOnly(true); r.addCookie(c);
        }
        Cookie made(String v) { Cookie c = new Cookie("sid", v); return c; }
        void theme(HttpServletResponse r, String v) { r.addCookie(new Cookie("ui_theme", v)); }
        void away(String v) { Cookie c = new Cookie("sid", v); Other.send(c); }""")
    assert levels(out, "JAVA-SESS-001") == ["REVIEW"] * 4


def test_response_cookie_and_new_cookie(tmp_path):
    imports = ("import org.springframework.http.ResponseCookie;\nimport jakarta.ws.rs.core.NewCookie;\n")
    out = run(tmp_path, imports, """
        Object bad(String v) { return ResponseCookie.from("sid", v).path("/").build(); }
        Object good(String v) { return ResponseCookie.from("sid", v).secure(true).httpOnly(true).build(); }
        Object later(String v) {
            var b = ResponseCookie.from("sid", v).secure(true); b.httpOnly(true); return b.build(); }
        Object gone() { return ResponseCookie.from("sid", "").maxAge(0).build(); }
        Object open(String v) { return ResponseCookie.from("sid", v); }
        Object rs(String v) { return new NewCookie("sid", v); }
        Object rsGood(String v) { return new NewCookie("sid", v, "/", null, "", 60, true, true); }
        Object rsOff(String v) { return new NewCookie("sid", v, "/", null, "", 60, false); }
        Object rsGone() { return new NewCookie("sid", "", "/", null, "", 0, false); }""")
    assert got(out, "JAVA-SESS-001") == [(7, "CERTAIN"), (12, "REVIEW"), (13, "CERTAIN"), (15, "CERTAIN")]


def test_cookie_settings_in_config_and_web_xml(tmp_path):
    out = scan(tmp_path, {
        "src/main/resources/application.properties":
            "server.servlet.session.cookie.secure=false\nserver.servlet.session.cookie.same-site=none\n",
        "src/main/resources/application-dev.properties": "server.servlet.session.cookie.http-only=false\n",
        "src/main/webapp/WEB-INF/web.xml":
            "<web-app>\n<session-config>\n<session-timeout>-1</session-timeout>\n<cookie-config>\n"
            "<http-only>false</http-only>\n</cookie-config>\n</session-config>\n</web-app>\n"})
    assert got(out, "JAVA-SESS-001") == [(1, "CERTAIN"), (5, "CERTAIN")]
    assert got(out, "JAVA-SESS-002") == [(3, "CERTAIN")]


def test_cookie_settings_absent_or_from_a_variable(tmp_path):
    out = scan(tmp_path, {"src/main/resources/application.yml":
                          "server:\n  servlet:\n    session:\n      timeout: 30m\n      cookie:\n"
                          "        secure: ${SECURE:false}\n"})
    assert got(out, "JAVA-SESS-001") == [(6, "REVIEW")] and got(out, "JAVA-SESS-002") == []


# -- SESS-002 ---------------------------------------------------------------

def test_fixation_remember_me_and_timeout(tmp_path):
    imports = SERVLET + ("import org.springframework.security.config.annotation.web.builders.HttpSecurity;\n"
                         "import org.springframework.security.web.authentication.rememberme.*;\n")
    out = run(tmp_path, imports, """
        static final String KEY = "fixed-key-value";
        void a(HttpSecurity http) throws Exception {
            http.sessionManagement(s -> s.sessionFixation().none());
            http.sessionManagement(s -> s.sessionFixation(f -> f.none()));
            http.rememberMe(r -> r.key(KEY));
        }
        void t(HttpSession s) { s.setMaxInactiveInterval(60 * 60 * 24 * 30); }""")
    assert levels(out, "JAVA-SESS-002") == ["CERTAIN"] * 4
    assert not any("fixed-key-value" in f.description for f in out)


def test_session_safe_lookalikes(tmp_path):
    imports = SERVLET + "import org.springframework.security.config.annotation.web.builders.HttpSecurity;\n"
    out = run(tmp_path, imports, """
        String key;
        void a(HttpSecurity http) throws Exception {
            http.sessionManagement(s -> s.sessionFixation().migrateSession());
            http.rememberMe(r -> r.key(key));
            cache.key("name");
        }
        void t(HttpSession s) { s.setMaxInactiveInterval(3600); }""")
    assert got(out, "JAVA-SESS-002") == []


def test_timeout_unknown_receiver_is_review(tmp_path):
    out = run(tmp_path, "", "void t(Object x) { thing().setMaxInactiveInterval(999999); }")
    assert levels(out, "JAVA-SESS-002") == ["REVIEW"]


# -- SESS-003 ---------------------------------------------------------------

def test_decoded_token_used_as_identity(tmp_path):
    out = scan(tmp_path, {**java(AUTH0, """
        void a(String token) {
            String user = JWT.decode(token).getSubject();
            SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken(user, null, null));
        }"""), **java(AUTH0, "Object b(String t) { return JWT.require(Algorithm.none()).build().verify(t); }",
                      "class B", "B")})
    assert levels(out, "JAVA-SESS-003") == ["REVIEW", "CERTAIN"]
    assert [f.severity for f in out if f.check_id == "JAVA-SESS-003"] == ["high", "high"]


def test_decode_around_verification_is_fine(tmp_path):
    out = run(tmp_path, AUTH0, """
        Algorithm alg;
        Object same(String token) {
            var jwt = JWT.decode(token);
            JWT.require(alg).build().verify(token);
            return jwt.getSubject();
        }
        String keyId(String token) { return JWT.decode(token).getKeyId(); }
        boolean expired(String token) {
            var d = JWT.decode(token); return d.getExpiresAt().getTime() < 0; }
        String helped(String token) {
            if (!ok(token)) return null;
            return JWT.decode(token).getSubject();
        }
        boolean ok(String t) { JWT.require(alg).build().verify(t); return true; }""")
    assert got(out, "JAVA-SESS-003") == []


def test_decode_returned_to_a_caller_is_review(tmp_path):
    out = run(tmp_path, AUTH0, "String name(String token) { return JWT.decode(token).getSubject(); }")
    assert levels(out, "JAVA-SESS-003") == ["REVIEW"]


def test_jjwt_parsers(tmp_path):
    out = run(tmp_path, JJWT, """
        String k;
        boolean bad(String t) { Jwts.parser().setSigningKey(k).parseClaimsJwt(t); return true; }
        Object auth(String t) {
            var c = (Claims) Jwts.parser().parse(t).getBody();
            return new UsernamePasswordAuthenticationToken(c.getSubject(), null, null);
        }
        Object maybe(String t) { return Jwts.parser().setSigningKey(k).parse(t).getBody(); }""")
    assert got(out, "JAVA-SESS-003") == [(9, "REVIEW"), (11, "REVIEW"), (14, "REVIEW")]
    assert [f.severity for f in out if f.check_id == "JAVA-SESS-003"] == ["medium", "high", "medium"]


def test_jjwt_verifying_parsers_are_fine(tmp_path):
    out = run(tmp_path, JJWT, """
        String k;
        Object good(String t) { return Jwts.parser().setSigningKey(k).parseClaimsJws(t).getBody(); }
        Object good2(String t) { return Jwts.parser().verifyWith(null).build().parseSignedClaims(t); }
        Object good3(String t) {
            return new UsernamePasswordAuthenticationToken(Jwts.parser().verifyWith(null).build().parse(t)
                .accept(Jws.CLAIMS).getPayload().getSubject(), null, null); }""")
    assert got(out, "JAVA-SESS-003") == []


def test_nimbus(tmp_path):
    out = scan(tmp_path, {
        **java(NIMBUS, """
        Object bad(String t) throws Exception {
            SignedJWT j = SignedJWT.parse(t);
            return new UsernamePasswordAuthenticationToken(j.getJWTClaimsSet().getSubject(), null, null);
        }
        Object unsure(String t) throws Exception { return SignedJWT.parse(t).getJWTClaimsSet(); }"""),
        **java(NIMBUS, """
        Object good(String t, Object v) throws Exception {
            SignedJWT j = SignedJWT.parse(t);
            if (!j.verify(v)) return null;
            return new UsernamePasswordAuthenticationToken(j.getJWTClaimsSet().getSubject(), null, null);
        }""", "class B", "B")})
    assert levels(out, "JAVA-SESS-003") == ["REVIEW", "REVIEW"]
    assert [f.severity for f in out if f.check_id == "JAVA-SESS-003"] == ["high", "medium"]


def test_custom_jwt_decoder(tmp_path):
    imports = ("import org.springframework.security.oauth2.jwt.Jwt;\n"
               "import org.springframework.security.oauth2.jwt.JwtDecoder;\n"
               "import com.nimbusds.jwt.JWTParser;\n")
    out = scan(tmp_path, {
        **java(imports, """
        public Jwt decode(String token) {
            var parsed = JWTParser.parse(token);
            return Jwt.withTokenValue(token).build();
        }""", "class A implements JwtDecoder"),
        **java(imports, """
        JwtDecoder delegate;
        public Jwt decode(String token) { return delegate.decode(token); }""", "class B implements JwtDecoder", "B"),
        **java(imports, """
        public Jwt decode(String token) { checker.check(token); return Jwt.withTokenValue(token).build(); }""",
               "class C implements JwtDecoder", "C")})
    assert [(f.file.rsplit("/", 1)[-1], f.confidence) for f in out if f.check_id == "JAVA-SESS-003"] == [
        ("A.java", None), ("C.java", "REVIEW")]


# -- SESS-004 ---------------------------------------------------------------

def provider(tmp_path, body):
    return run(tmp_path, SPRING, "public Authentication authenticate(Authentication authentication) {\n"
               + body + "\n}", "class A implements AuthenticationProvider")


def test_provider_that_always_succeeds(tmp_path):
    out = provider(tmp_path, "return new UsernamePasswordAuthenticationToken(authentication.getName(), null, roles());")
    assert levels(out, "JAVA-SESS-004") == ["CERTAIN"]


def test_provider_that_checks(tmp_path):
    out = provider(tmp_path, """
        String p = authentication.getCredentials().toString();
        if (!encoder.matches(p, stored)) throw new BadCredentialsException("no");
        return new UsernamePasswordAuthenticationToken(authentication.getName(), p, roles());""")
    assert got(out, "JAVA-SESS-004") == []


def test_provider_that_hands_the_request_on_is_review(tmp_path):
    out = provider(tmp_path, """
        service.verify(authentication);
        return new UsernamePasswordAuthenticationToken(authentication.getName(), null, roles());""")
    assert levels(out, "JAVA-SESS-004") == ["REVIEW"]


def test_password_equals(tmp_path):
    out = run(tmp_path, SPRING, """
        boolean login(User u, String given) { return u.getPassword().equals(given); }
        boolean same(Form f) { return f.getPassword().equals(f.getConfirmPassword()); }
        boolean confirm(Form f, String again) { return f.getNewPassword().equals(again); }
        boolean empty(User u) { return "".equals(u.getPassword()); }
        public boolean equals(Object o) { return getPassword().equals(((A) o).getPassword()); }""")
    assert got(out, "JAVA-SESS-004") == [(7, "REVIEW")]
    assert out[0].severity == "low"


def test_anonymous_ldap_bind(tmp_path):
    out = run(tmp_path, "import javax.naming.Context;\nimport java.util.Hashtable;\n", """
        void a(Hashtable<String, String> env) { env.put(Context.SECURITY_AUTHENTICATION, "none"); }
        void b(Hashtable<String, String> env) { env.put(Context.SECURITY_AUTHENTICATION, "simple"); }
        void c(java.util.Map<String, String> m) { m.put("authentication", "none"); }""")
    assert got(out, "JAVA-SESS-004") == [(7, "REVIEW")]


# -- CRY-001 ----------------------------------------------------------------

def test_weak_password_storage(tmp_path):
    out = run(tmp_path, CRYPTO, """
        Object a() { return NoOpPasswordEncoder.getInstance(); }
        Object b() { return new BCryptPasswordEncoder(4); }
        Object c() { return User.withDefaultPasswordEncoder(); }
        String d = "{noop}sample-value";
        Object e() { return new StandardPasswordEncoder(); }
        Object f(java.util.Map<String, PasswordEncoder> m) { return new DelegatingPasswordEncoder("noop", m); }""")
    assert levels(out, "JAVA-CRY-001") == ["CERTAIN"] * 6
    assert not any("sample-value" in f.description for f in out)


def test_password_storage_safe_lookalikes(tmp_path):
    out = run(tmp_path, CRYPTO, """
        Object a() { return new BCryptPasswordEncoder(12); }
        Object b() { return new BCryptPasswordEncoder(); }
        Object c(int n) { return new BCryptPasswordEncoder(n); }
        boolean d(String s) { return s.startsWith("{noop}"); }
        Object e() {
            java.util.Map<String, PasswordEncoder> m = new java.util.HashMap<>();
            m.put("bcrypt", new BCryptPasswordEncoder());
            m.put("noop", NoOpPasswordEncoder.getInstance());
            m.put("sha256", new StandardPasswordEncoder());
            return new DelegatingPasswordEncoder("bcrypt", m);
        }""")
    assert got(out, "JAVA-CRY-001") == []


def test_password_storage_uncertain(tmp_path):
    out = scan(tmp_path, {
        **java(CRYPTO + "import org.apache.shiro.crypto.hash.Md5Hash;\n",
               "Object h(String password, String salt) { return new Md5Hash(password + salt).toHex(); }"),
        **java(CRYPTO + "import org.springframework.context.annotation.Profile;\n",
               "Object a() { return NoOpPasswordEncoder.getInstance(); }", '@Profile("dev")\nclass B', "B")})
    assert levels(out, "JAVA-CRY-001") == ["REVIEW", "REVIEW"]


def test_noop_in_config(tmp_path):
    out = scan(tmp_path, {"src/main/resources/application.properties": "spring.security.user.password={noop}x1\n"})
    assert got(out, "JAVA-CRY-001") == [(1, "CERTAIN")]


def test_two_cookies_that_reuse_a_name_are_judged_apart(tmp_path):
    out = run(tmp_path, SERVLET, """
        void a(HttpServletResponse r, String v) {
            {
                Cookie c = new Cookie("a", v);
                r.addCookie(c);
            }
            {
                Cookie c = new Cookie("b", v); c.setSecure(true); c.setHttpOnly(true); r.addCookie(c);
            }
        }""")
    assert got(out, "JAVA-SESS-001") == [(10, "CERTAIN")]


def test_older_cookie_finding_is_dropped_on_the_same_line_only():
    from core.models import Finding
    from languages.java import spring_combined

    def f(check_id, line):
        return Finding(check_id=check_id, severity="medium", title="t", description="d", file="A.java", line=line)
    kept = spring_combined._carry([f("AUTH-006", 3), f("AUTH-006", 4)], None, [f("JAVA-SESS-001", 3)])
    assert [x.line for x in kept] == [4]


def test_the_ids_are_mapped():
    from core.owasp_web import RULES

    assert {"JAVA-CRY-001", *(f"JAVA-SESS-00{n}" for n in range(1, 5))} <= set(RULES)


# -- review round 1 ------------------------------------------------------------

SECURITY = ("import org.springframework.security.authentication.*;\n"
            "import org.springframework.security.core.*;\n"
            "import org.springframework.security.core.context.SecurityContextHolder;\n"
            "import org.springframework.security.core.userdetails.*;\n")
TOKENS = ("import com.auth0.jwt.JWT;\nimport com.auth0.jwt.algorithms.Algorithm;\n"
          "import com.auth0.jwt.interfaces.*;\n" + SECURITY)
LOGIN = ("SecurityContextHolder.getContext().setAuthentication("
         "new UsernamePasswordAuthenticationToken(user, null, java.util.List.of()));")
VALIDATOR = ("Algorithm alg; public boolean validate(String t) {"
             " JWT.require(alg).build().verify(t); return true; }")


def named(imports, name, body, head=None):
    return java(imports, body, head or f"public class {name}", name)


@pytest.mark.parametrize("body", [
    """JwtDecoder d; void auth(String token) { d.decode(token);
       String user = JWT.decode(token).getSubject(); LOGIN }""",
    """void auth(String token) { FirebaseAuth.getInstance().verifyIdToken(token);
       String user = JWT.decode(token).getSubject(); LOGIN }""",
    """Lib v; void auth(String token) { if (!v.validateToken(token)) return;
       String user = JWT.decode(token).getSubject(); LOGIN }""",
    """Lib v; void auth(String header) { String token = header.substring(7); v.check(header);
       String user = JWT.decode(token).getSubject(); LOGIN }""",
])
def test_a_token_handed_to_an_unread_check_is_review(tmp_path, body):
    out = run(tmp_path, TOKENS, body.replace("LOGIN", LOGIN))
    assert levels(out, "JAVA-SESS-003") == ["REVIEW"]


def test_logging_a_token_does_not_hide_an_unverified_read(tmp_path):
    out = run(tmp_path, TOKENS, """void auth(String h) { log.debug(h); String token = h.substring(7);
        if (token.isEmpty()) return; String user = JWT.decode(token).getSubject(); LOGIN }""".replace("LOGIN", LOGIN))
    assert levels(out, "JAVA-SESS-003") == ["REVIEW"]
    assert [f.severity for f in out if f.check_id == "JAVA-SESS-003"] == ["high"]


def test_helper_verifies_an_expression_of_the_token(tmp_path):
    out = scan(tmp_path, {**named(TOKENS, "T", """V v; void auth(String h) { if (!v.validate(h.substring(7))) return;
        String user = JWT.decode(h.substring(7)).getSubject(); LOGIN }""".replace("LOGIN", LOGIN)),
                          **named(TOKENS, "V", VALIDATOR)})
    assert got(out, "JAVA-SESS-003") == []


def test_tenant_read_before_verification_is_fine(tmp_path):
    out = run(tmp_path, "import io.jsonwebtoken.*;\n" + SECURITY, """Keys keys;
        void auth(String token) {
            String unsigned = token.substring(0, token.lastIndexOf('.') + 1);
            String tenant = Jwts.parser().parseClaimsJwt(unsigned).getBody().get("tenant", String.class);
            Claims claims = Jwts.parser().setSigningKey(keys.of(tenant)).parseClaimsJws(token).getBody();
            String user = claims.getSubject(); LOGIN }""".replace("LOGIN", LOGIN))
    assert got(out, "JAVA-SESS-003") == []


def test_verified_by_the_caller_through_another_class_is_review(tmp_path):
    out = scan(tmp_path, {
        **named(TOKENS, "V", VALIDATOR),
        **named(TOKENS, "Conv", """public Authentication toAuth(String token) {
            return new UsernamePasswordAuthenticationToken(JWT.decode(token).getSubject(), null, null); }"""),
        **named(TOKENS, "Fil", """V v; Conv conv; void doFilter(String token) { if (v.validate(token)) {
            SecurityContextHolder.getContext().setAuthentication(conv.toAuth(token)); } }""")})
    assert levels(out, "JAVA-SESS-003") == ["REVIEW"]


def test_class_with_validate_and_unsigned_read_is_review(tmp_path):
    out = run(tmp_path, "import io.jsonwebtoken.*;\n" + SECURITY, """String k;
        boolean validate(String t) { Jwts.parser().setSigningKey(k).parseClaimsJws(t); return true; }
        Authentication get(String token) {
            var c = Jwts.parser().parseClaimsJwt(token.substring(0, token.lastIndexOf('.') + 1)).getBody();
            return new UsernamePasswordAuthenticationToken(c.getSubject(), null, null); }""")
    assert levels(out, "JAVA-SESS-003") == ["REVIEW"]


def test_format_check_is_review(tmp_path):
    out = run(tmp_path, TOKENS, """boolean isJwt(String t) {
        try { JWT.decode(t); return true; } catch (Exception e) { return false; } }""")
    assert levels(out, "JAVA-SESS-003") == ["REVIEW"]


@pytest.mark.parametrize("imports,body,level", [
    ("import com.nimbusds.jose.JWSObject;\n",
     "String user = JWSObject.parse(token).getPayload().toString(); LOGIN", "REVIEW"),
    ("import org.springframework.security.jwt.JwtHelper;\n",
     "String user = JwtHelper.decode(token).getClaims(); LOGIN", "REVIEW"),
    ("import org.jose4j.jwt.consumer.JwtConsumerBuilder;\n",
     "var c = new JwtConsumerBuilder().setSkipSignatureVerification().build();", "REVIEW"),
])
def test_other_unverified_readers(tmp_path, imports, body, level):
    out = run(tmp_path, SECURITY + imports, f"void auth(String token) throws Exception {{ {body} }}".replace("LOGIN", LOGIN))
    assert levels(out, "JAVA-SESS-003") == [level]
    assert [f.severity for f in out if f.check_id == "JAVA-SESS-003"] == ["medium" if "jose4j" in imports else "high"]


def authn(tmp_path, body, head="class A implements AuthenticationProvider", more=""):
    return run(tmp_path, SECURITY, "UserDetailsService uds;\npublic Authentication authenticate("
               "Authentication authentication) {\n" + body + "\n}\n" + more, head)


@pytest.mark.parametrize("body", [
    """AppToken t = (AppToken) authentication; var c = svc.parse(t.getToken());
       return new UsernamePasswordAuthenticationToken(c, null, roles());""",
    """return new PreAuthenticatedAuthenticationToken(authentication.getName(), null, roles());""",
])
def test_manager_that_may_be_checked_elsewhere_is_review(tmp_path, body):
    out = authn(tmp_path, body, "class A implements AuthenticationManager")
    assert levels(out, "JAVA-SESS-004") == ["REVIEW"]


@pytest.mark.parametrize("body", [
    """UserDetails u = uds.loadUserByUsername(authentication.getName());
       return new UsernamePasswordAuthenticationToken(u, authentication.getCredentials(), u.getAuthorities());""",
    """String name = authentication.getName(); String password = authentication.getCredentials().toString();
       UserDetails u = uds.loadUserByUsername(name); if (password == null) throw new BadCredentialsException("x");
       return new UsernamePasswordAuthenticationToken(u, password, u.getAuthorities());""",
])
def test_credentials_read_but_never_checked(tmp_path, body):
    assert levels(authn(tmp_path, body), "JAVA-SESS-004") == ["REVIEW"]


def test_credentials_only_passed_on_is_certain(tmp_path):
    out = authn(tmp_path, """return new UsernamePasswordAuthenticationToken(authentication.getName(),
        authentication.getCredentials().toString(), roles());""")
    assert levels(out, "JAVA-SESS-004") == ["CERTAIN"]


@pytest.mark.parametrize("body", [
    """String p = (String) authentication.getCredentials(); if (!stored.equals(p)) return null;
       return new UsernamePasswordAuthenticationToken(authentication.getName(), p, roles());""",
    """check(authentication.getName(), authentication.getCredentials().toString());
       return new UsernamePasswordAuthenticationToken(authentication.getName(), null, roles());""",
    """var t = new UsernamePasswordAuthenticationToken("n", authentication.getCredentials()); delegate.authenticate(t);
       return new UsernamePasswordAuthenticationToken(authentication.getName(), null, roles());""",
])
def test_credentials_that_reach_a_check(tmp_path, body):
    assert got(authn(tmp_path, body), "JAVA-SESS-004") == []


@pytest.mark.parametrize("retrieve,level", [("return uds.loadUserByUsername(n);", "CERTAIN"),
                                            ("return ldap.login(n, a.getCredentials());", "REVIEW")])
def test_empty_additional_checks(tmp_path, retrieve, level):
    out = run(tmp_path, SECURITY + "import org.springframework.security.authentication.dao.*;\n", f"""
        UserDetailsService uds;
        protected void additionalAuthenticationChecks(UserDetails u, UsernamePasswordAuthenticationToken a) {{}}
        protected UserDetails retrieveUser(String n, UsernamePasswordAuthenticationToken a) {{ {retrieve} }}""",
              "class A extends AbstractUserDetailsAuthenticationProvider")
    assert levels(out, "JAVA-SESS-004") == [level]


ENCODERS = CRYPTO + ("import java.util.*;\nimport org.springframework.security.crypto.factory.*;\n"
                     "import org.springframework.util.DigestUtils;\n")


@pytest.mark.parametrize("body", [
    """Object e() { var d = (DelegatingPasswordEncoder) PasswordEncoderFactories.createDelegatingPasswordEncoder();
       d.setDefaultPasswordEncoderForMatches(new MessageDigestPasswordEncoder("SHA-256")); return d; }""",
    """Object e() { var d = (DelegatingPasswordEncoder) PasswordEncoderFactories.createDelegatingPasswordEncoder();
       PasswordEncoder legacy = NoOpPasswordEncoder.getInstance();
       d.setDefaultPasswordEncoderForMatches(legacy); return d; }""",
    """private final PasswordEncoder legacy = new StandardPasswordEncoder("p");
       private final PasswordEncoder cur = new BCryptPasswordEncoder();
       String enc(String r) { return cur.encode(r); }
       boolean ok(String r, String e) { return legacy.matches(r, e); }""",
])
def test_encoder_for_old_hashes_is_review_at_most(tmp_path, body):
    out = run(tmp_path, ENCODERS, body)
    assert "CERTAIN" not in levels(out, "JAVA-CRY-001")


def test_old_encoder_kept_in_a_local_for_the_map(tmp_path):
    out = run(tmp_path, ENCODERS, """Object e() { PasswordEncoder old = new StandardPasswordEncoder();
        Map<String, PasswordEncoder> m = new HashMap<>(); m.put("bcrypt", new BCryptPasswordEncoder());
        m.put("sha256", old); return new DelegatingPasswordEncoder("bcrypt", m); }""")
    assert got(out, "JAVA-CRY-001") == []


def test_encoder_field_that_encodes_is_certain(tmp_path):
    out = run(tmp_path, ENCODERS, """PasswordEncoder enc = new StandardPasswordEncoder();
        String e(String r) { return enc.encode(r); }""")
    assert levels(out, "JAVA-CRY-001") == ["CERTAIN"]


@pytest.mark.parametrize("encode", ["return raw.toString();",
                                    "return DigestUtils.md5DigestAsHex(raw.toString().getBytes());"])
def test_custom_password_encoder(tmp_path, encode):
    methods = (f"public String encode(CharSequence raw) {{ {encode} }}\n"
               "public boolean matches(CharSequence raw, String e) { return encode(raw).equals(e); }")
    out = scan(tmp_path, {**java(ENCODERS, methods, "class A implements PasswordEncoder"),
                          **java(ENCODERS, f"Object e() {{ return new PasswordEncoder() {{ {methods} }}; }}",
                                 "class B", "B")})
    assert levels(out, "JAVA-CRY-001") == ["CERTAIN", "CERTAIN"]


def test_custom_encoder_that_delegates_is_fine(tmp_path):
    out = run(tmp_path, ENCODERS, """BCryptPasswordEncoder b = new BCryptPasswordEncoder();
        public String encode(CharSequence raw) { return b.encode(raw); }
        public boolean matches(CharSequence raw, String e) { return b.matches(raw, e); }""",
              "class A implements PasswordEncoder")
    assert got(out, "JAVA-CRY-001") == []


def test_low_gensalt(tmp_path):
    out = run(tmp_path, "import org.springframework.security.crypto.bcrypt.BCrypt;\n",
              "String h(String p) { return BCrypt.hashpw(p, BCrypt.gensalt(4)); }")
    assert levels(out, "JAVA-CRY-001") == ["CERTAIN"]


def test_secure_flag_from_something_that_is_not_the_request(tmp_path):
    out = run(tmp_path, SERVLET, """Props props;
        void a(HttpServletResponse r, String v) {
            Cookie c = new Cookie("sid", v); c.setHttpOnly(true); c.setSecure(props.isSecure()); r.addCookie(c); }""")
    assert levels(out, "JAVA-SESS-001") == ["REVIEW"]


def test_reused_cookie_variable(tmp_path):
    out = run(tmp_path, SERVLET, """
        void a(HttpServletResponse r, String v) {
            Cookie c = new Cookie("sid", v);
            r.addCookie(c);
            c = new Cookie("other", v);
            c.setHttpOnly(true); c.setSecure(true);
            r.addCookie(c);
        }
        void b(HttpServletResponse r, String v, boolean x) {
            Cookie c;
            if (x) { c = new Cookie("a", v); }
            else { c = new Cookie("b", v); }
            c.setHttpOnly(true); c.setSecure(true); r.addCookie(c);
        }""")
    assert got(out, "JAVA-SESS-001") == [(9, "CERTAIN")]


def test_long_alias_chain_does_not_crash(tmp_path):
    chain = "".join(f"Cookie c{i} = c{i - 1};\n" for i in range(1, 1500))
    out = run(tmp_path, SERVLET, "void a(HttpServletResponse r, String v) {\n"
              f'Cookie c0 = new Cookie("sid", v);\n{chain}r.addCookie(c1499); }}')
    assert levels(out, "JAVA-SESS-001") == ["REVIEW"]


def test_http_session_annotation_timeout(tmp_path):
    out = run(tmp_path, "import org.springframework.session.data.redis.config.annotation.web.http.*;\n", "",
              "@EnableRedisHttpSession(maxInactiveIntervalInSeconds = 60 * 60 * 24 * 30)\nclass A")
    assert levels(out, "JAVA-SESS-002") == ["CERTAIN"]


@pytest.mark.parametrize("new,dropped", [
    (("medium", "Cookie without Secure and HttpOnly", None), True),
    (("medium", "Cookie without Secure", None), False),
    (("low", "Cookie may be missing Secure and HttpOnly", "REVIEW"), False),
])
def test_older_cookie_finding_stays_unless_the_new_one_says_as_much(new, dropped):
    from core.models import Finding
    from languages.java import spring_combined

    old = Finding(check_id="AUTH-006", severity="medium", title="x missing Secure and HttpOnly (Secure, HttpOnly)",
                  description="d", file="A.java", line=3)
    ours = Finding(check_id="JAVA-SESS-001", severity=new[0], title=new[1], description="d", file="A.java", line=3,
                   confidence=new[2])
    assert spring_combined._carry([old], None, [ours]) == ([] if dropped else [old])


# -- last review round ------------------------------------------------------

DIGEST = ("import org.apache.commons.codec.digest.DigestUtils;\n"
          "import org.springframework.security.crypto.bcrypt.BCrypt;\n")


def encoder(tmp_path, body):
    return run(tmp_path, ENCODERS + DIGEST, "BCryptPasswordEncoder b; PasswordEncoder d;\n" + body,
               "class A implements PasswordEncoder")


@pytest.mark.parametrize("encode", [
    "return b.encode(DigestUtils.sha256Hex(raw.toString()));",
    "return BCrypt.hashpw(DigestUtils.sha512Hex(raw.toString()), BCrypt.gensalt(12));",
    'return "{x}" + d.encode(DigestUtils.md5Hex(raw.toString()));',
    "return b.encode(java.util.Base64.getEncoder().encodeToString(DigestUtils.sha256(raw.toString())));"])
def test_digest_text_hashed_again_is_fine(tmp_path, encode):
    out = encoder(tmp_path, f"public String encode(CharSequence raw) {{ {encode} }}")
    assert got(out, "JAVA-CRY-001") == []


@pytest.mark.parametrize("encode", [
    "return b.encode(new String(DigestUtils.sha256(raw.toString())));",
    "byte[] h = DigestUtils.sha256(raw.toString()); return d.encode(new String(h));",
    "return BCrypt.hashpw(DigestUtils.sha256(raw.toString()), BCrypt.gensalt(12));",
    "return at.favre.lib.crypto.bcrypt.BCrypt.withDefaults().hashToString(12, DigestUtils.sha512(raw.toString()));"])
def test_bare_digest_bytes_handed_on_is_review(tmp_path, encode):
    out = encoder(tmp_path, f"public String encode(CharSequence raw) {{ {encode} }}")
    assert levels(out, "JAVA-CRY-001") == ["REVIEW"]
    assert "zero byte" in next(f for f in out if f.check_id == "JAVA-CRY-001").description


def test_digest_with_prefix_and_case_is_still_certain(tmp_path):
    out = encoder(tmp_path, 'public String encode(CharSequence raw) { return "{x}" + '
                  "DigestUtils.sha256Hex(raw.toString()).toUpperCase(); }")
    assert levels(out, "JAVA-CRY-001") == ["CERTAIN"]


FIND = (" UserDetails u = uds.loadUserByUsername(authentication.getName());"
        " return new UsernamePasswordAuthenticationToken(u, null, u.getAuthorities());")
USERS = (SPRING + "import org.springframework.security.core.userdetails.*;\n"
         "import org.springframework.security.authentication.dao.*;\n")


@pytest.mark.parametrize("check", [
    'org.springframework.util.Assert.notNull(authentication.getCredentials(), "x");',
    'String pw = authentication.getCredentials().toString(); if (pw.equals("")) throw new BadCredentialsException("x");',
    'String pw = (String) authentication.getCredentials(); if (pw == null || "".equals(pw)) '
    'throw new BadCredentialsException("x");',
    'String pw = (String) authentication.getCredentials(); if (pw != "") log.info("x");'])
def test_presence_is_not_a_password_check(tmp_path, check):
    out = run(tmp_path, USERS, "UserDetailsService uds;\npublic Authentication authenticate(Authentication "
              f"authentication) {{ {check}{FIND} }}", "class A implements AuthenticationProvider")
    assert levels(out, "JAVA-SESS-004") == ["REVIEW"]


def test_anonymous_provider(tmp_path):
    out = run(tmp_path, USERS, "AuthenticationProvider ap() { return new AuthenticationProvider() {"
              " public Authentication authenticate(Authentication authentication) {"
              " return new UsernamePasswordAuthenticationToken(authentication.getName(), null, l); }"
              " public boolean supports(Class<?> c) { return true; } }; }")
    assert levels(out, "JAVA-SESS-004") == ["CERTAIN"]


EMPTY = "protected void additionalAuthenticationChecks(UserDetails u, UsernamePasswordAuthenticationToken a) {}\n"


@pytest.mark.parametrize("more", [
    "public boolean supports(Class<?> c) { return SsoToken.class.isAssignableFrom(c); }",
    "Remote remote; public Authentication authenticate(Authentication a) { if (!remote.login(a.getName(), "
    'a.getCredentials().toString())) throw new BadCredentialsException("x"); return super.authenticate(a); }'])
def test_empty_checks_beside_other_overrides_is_review(tmp_path, more):
    out = run(tmp_path, USERS, EMPTY + more, "class A extends DaoAuthenticationProvider")
    assert levels(out, "JAVA-SESS-004") == ["REVIEW"]


BEARER = 'String header = request.getHeader("Authorization"); String token = header.substring(7);\n'
AUTHED = "SecurityContextHolder.getContext().setAuthentication(new UsernamePasswordAuthenticationToken(user, null, l));"


@pytest.mark.parametrize("code", [
    BEARER + 'String user = JWT.decode(token).getSubject(); if (!otp.verify(user, request.getHeader("X"))) return;',
    BEARER + "String user = JWT.decode(token).getSubject(); events.process(user);",
    'captcha.verify(request); String user = JWT.decode(request.getHeader("Authorization").substring(7)).getSubject();',
    'String token = StringUtils.substringAfter(request.getHeader("Authorization"), " ");\n'
    'String code = StringUtils.trim(request.getHeader("X-OTP")); otp.verify(code);\n'
    "String user = JWT.decode(token).getSubject();"])
def test_verifying_something_else_does_not_hide_a_decode(tmp_path, code):
    out = run(tmp_path, AUTH0, f"void f(HttpServletRequest request) {{ {code} {AUTHED} }}")
    assert len(levels(out, "JAVA-SESS-003")) == 1


@pytest.mark.parametrize("body", [
    "void f(java.util.Optional<String> t) { t.map(JWT::decode).ifPresent(j -> use(j)); }",
    "com.auth0.jwt.interfaces.DecodedJWT kept; void f(String t) { kept = JWT.decode(t); }"])
def test_other_decode_shapes_are_review(tmp_path, body):
    out = run(tmp_path, AUTH0, body)
    assert levels(out, "JAVA-SESS-003") == ["REVIEW"]


def test_parse_only_processor_is_review(tmp_path):
    out = run(tmp_path, "import com.nimbusds.jwt.proc.*;\nimport com.nimbusds.jwt.*;\n",
              "public JWTClaimsSet process(SignedJWT jwt, Object c) throws Exception { return jwt.getJWTClaimsSet(); }",
              "class A extends DefaultJWTProcessor<Object>")
    assert levels(out, "JAVA-SESS-003") == ["REVIEW"]


# -- profiles, request guards, encoded digests ------------------------------

PROFILE = "import org.springframework.context.annotation.Profile;\n"
ANON = ("AuthenticationProvider ap() {{ return new AuthenticationProvider() {{"
        " public Authentication authenticate(Authentication authentication) {{"
        " return new UsernamePasswordAuthenticationToken(authentication.getName(), null, l); }}"
        " public boolean supports(Class<?> c) {{ return true; }} }}; }}")


@pytest.mark.parametrize("profile,level", [
    ('"dev"', "REVIEW"), ('"test"', "REVIEW"), ('"local"', "REVIEW"), ('"!prod"', "REVIEW"),
    ('{"dev", "test"}', "REVIEW"), ('"dev & h2"', "REVIEW"), ('"!(prod | staging)"', "REVIEW"),
    ('"oracle"', "CERTAIN"), ('"!dev"', "CERTAIN"), ('{"dev", "eu"}', "CERTAIN"), ('"dev | eu"', "CERTAIN"),
    ('"prod"', "CERTAIN"), ('"!(prod & eu)"', "CERTAIN")])
@pytest.mark.parametrize("shape", ["anon-method", "anon-class", "named-class", "named-method"])
def test_only_a_development_profile_lowers_a_provider(tmp_path, profile, level, shape):
    ann = f"@Profile({profile}) "
    anon = ANON.format()
    named = ("public Authentication authenticate(Authentication authentication) {"
             " return new UsernamePasswordAuthenticationToken(authentication.getName(), null, l); }")
    body, head = {
        "anon-method": (ann + anon, "class A"),
        "anon-class": (anon, ann + "class A"),
        "named-class": (named, ann + "class A implements AuthenticationProvider"),
        "named-method": (ann + named, "class A implements AuthenticationProvider")}[shape]
    out = run(tmp_path, USERS + PROFILE, body, head)
    assert levels(out, "JAVA-SESS-004") == [level]


GUARDED = 'String token = svc.resolve(request); String user = JWT.decode(token).getSubject(); ' + AUTHED


@pytest.mark.parametrize("body", [
    "if (!svc.isValid(request)) return; " + GUARDED,
    "svc.validate(request); " + GUARDED,
    "boolean ok = svc.isFine(request); if (!ok) return; " + GUARDED,
    "if (!svc.isFine()) return; String token = svc.getToken(); String user = JWT.decode(token).getSubject(); "
    + AUTHED,
    'if (!svc.isFine(request)) return; String token = request.getHeader("Authorization").substring(7); '
    "String user = JWT.decode(token).getSubject(); " + AUTHED])
def test_a_guard_on_the_request_is_review(tmp_path, body):
    out = run(tmp_path, AUTH0, f"Svc svc; void f(HttpServletRequest request) {{ {body} }}")
    assert levels(out, "JAVA-SESS-003") == ["REVIEW"]


def test_a_guard_in_the_caller_is_review(tmp_path):
    out = run(tmp_path, AUTH0, "Svc svc; void g(HttpServletRequest request) { if (!svc.isValid(request)) return; "
              f"f(request); }} void f(HttpServletRequest request) {{ {GUARDED} }}")
    assert levels(out, "JAVA-SESS-003") == ["REVIEW"]


@pytest.mark.parametrize("body", [
    GUARDED + " chain.doFilter(request, response);",
    "if (skip(request)) return; " + GUARDED])
def test_passing_the_request_on_is_not_a_guard(tmp_path, body):
    out = run(tmp_path, AUTH0, f"Svc svc; boolean skip(Object r) {{ return false; }} "
              f"void f(HttpServletRequest request) {{ {body} }}")
    assert levels(out, "JAVA-SESS-003") == ["REVIEW"]
    assert [f.severity for f in out if f.check_id == "JAVA-SESS-003"] == ["high"]


@pytest.mark.parametrize("encode", [
    "return java.util.Base64.getEncoder().encodeToString(DigestUtils.sha256(raw.toString()));",
    "return Base64.getEncoder().encodeToString(DigestUtils.sha512(raw.toString()));",
    "return Hex.encodeHexString(DigestUtils.md5(raw.toString()));",
    "return new String(Base64.getEncoder().encode(DigestUtils.sha1(raw.toString())));"])
def test_encoded_digest_is_reported_like_hex(tmp_path, encode):
    out = run(tmp_path, ENCODERS + DIGEST + "import java.util.Base64;\nimport org.apache.commons.codec.binary.Hex;\n",
              f"public String encode(CharSequence raw) {{ {encode} }}", "class A implements PasswordEncoder")
    assert levels(out, "JAVA-CRY-001") == ["CERTAIN"]


def test_digest_through_an_unread_helper_is_review(tmp_path):
    out = encoder(tmp_path, "public String encode(CharSequence raw) "
                  "{ return helper.stretch(DigestUtils.sha256(raw.toString())); }")
    assert levels(out, "JAVA-CRY-001") == ["REVIEW"]


def test_long_concatenation_does_not_overflow(tmp_path):
    long = " + ".join(['"a"'] * 1000)
    out = run(tmp_path, AUTH0, f"void f(Svc s) {{ String user = JWT.decode(s.token({long})).getSubject(); "
              f"other({long}); s.verify(s.token({long})); {AUTHED} }}")
    assert len(out) <= 1


FILTER = """Svc svc; void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
    throws Exception { HttpServletRequest req = (HttpServletRequest) request; if (!svc.isValid(req)) return;
    String user = JWT.decode(req.getHeader("Authorization").substring(7)).getSubject(); LOGIN }"""
CAST_AUTHENTICATION = """Svc svc; void auth(Object authentication) { BearerToken bearer = (BearerToken) authentication;
    if (!svc.isValid(bearer)) return; String token = bearer.getToken();
    String user = JWT.decode(token).getSubject(); LOGIN }"""
IF_PRESENT = """Svc svc; void auth(HttpServletRequest request) { svc.token(request).ifPresent(token -> {
    String user = JWT.decode(token).getSubject(); LOGIN }); }"""
DIRECT = """void auth(String header) { String token = header.substring(7);
    String user = JWT.decode(token).getSubject(); LOGIN }"""


@pytest.mark.parametrize("body", [FILTER, CAST_AUTHENTICATION, IF_PRESENT, DIRECT])
def test_an_unverified_read_that_decides_the_user_is_review(tmp_path, body):
    out = run(tmp_path, TOKENS, body.replace("LOGIN", LOGIN))
    found = [f for f in out if f.check_id == "JAVA-SESS-003"]
    assert [(f.confidence, f.severity) for f in found] == [("REVIEW", "high")]
    assert "may be" in found[0].title and "another method verified the token" in found[0].description


def test_the_higher_severity_is_kept_for_two_reads_on_one_line(tmp_path):
    out = run(tmp_path, TOKENS, """Lib v; void auth(String a, String b) { v.check(a);
        String x = JWT.decode(a).getSubject(); String user = JWT.decode(b).getSubject(); LOGIN }""".replace(
        "LOGIN", LOGIN.replace("user", "user + x", 1)))
    assert [f.severity for f in out if f.check_id == "JAVA-SESS-003"] == ["high"]
