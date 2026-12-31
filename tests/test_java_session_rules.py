"""JAVA-SESS-001..004 and JAVA-CRY-001: cookies, sessions, JWT, login code and password storage."""
from __future__ import annotations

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
    assert levels(out, "JAVA-SESS-003") == ["CERTAIN", "CERTAIN"]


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
        Object maybe(String t) { return Jwts.parser().setSigningKey(k).parse(t).getBody(); }
        Object good(String t) { return Jwts.parser().setSigningKey(k).parseClaimsJws(t).getBody(); }
        Object good2(String t) { return Jwts.parser().verifyWith(null).build().parseSignedClaims(t); }""")
    assert got(out, "JAVA-SESS-003") == [(9, "CERTAIN"), (11, "CERTAIN"), (14, "REVIEW")]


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
    assert levels(out, "JAVA-SESS-003") == ["CERTAIN", "REVIEW"]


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
