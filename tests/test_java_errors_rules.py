"""JAVA-LOG-001..004 and JAVA-ERR-001..004 (checks/javaengine/rules_errors.py)."""
import pytest

from checks.javaengine import rules_errors
from checks.javaengine.frontend import lower_file
from languages.java import engine_analyzers as ea
from javaengine_util import fresh_model, write_tree

J = "src/main/java/app/"
PROPS = "src/main/resources/application.properties"
IMPORTS = """
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import java.io.IOException;
import java.util.Map;
import java.util.UUID;
import jakarta.servlet.*;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.bind.annotation.*;
import org.springframework.http.ResponseEntity;
import org.springframework.http.HttpStatus;
"""
LOG = "static final Logger log = LoggerFactory.getLogger(A.class);\n"


def java(body, name="A", head="@RestController", extra=""):
    return f"package app;\n{IMPORTS}\n{extra}\n{head}\npublic class {name} {{\n{LOG}{body}\n}}\n"


def scan(root, files):
    write_tree(root, {(k if "/" in k else J + k): v for k, v in files.items()})
    m = fresh_model(root)
    routes = ea._discover(m)
    return rules_errors.check(m, routes)


def run(root, files, rule):
    return [f for f in scan(root, files) if f.check_id == rule]


def one(root, files, rule):
    found = run(root, files, rule)
    assert len(found) == 1, [(f.file, f.line, f.description) for f in found]
    return found[0]


def test_catch_clauses_carry_their_line_and_comment():
    src = b"class A { void f() { try { g(); }\n catch (Exception e) {\n // why\n }\n catch (Error x) {} } }"
    f = lower_file("A.java", src.decode())
    catches = f.types[0].methods[0].body[0]["catches"]
    assert [(c["line"], c["comment"]) for c in catches] == [(2, True), (5, False)]


# ------------------------------------------------------------- LOG-001

def test_log_injection_is_review_low_and_once_per_handler(tmp_path):
    f = one(tmp_path, {"A.java": java("""
        @GetMapping("/a") public void a(@RequestParam String name, HttpServletRequest req) {
            String agent = req.getHeader("User-Agent");
            log.info("name {}", name);
            log.info("agent " + agent);
        }""")}, "JAVA-LOG-001")
    assert (f.severity, f.confidence) == ("low", "REVIEW")


@pytest.mark.parametrize("body", [
    '@GetMapping("/a") public void a(@RequestParam String n) { log.info("{}", sanitize(n)); }',
    '@GetMapping("/a") public void a(@RequestParam Long n, @PathVariable UUID u) { log.info("{} {}", n, u); }',
    '@GetMapping("/a") public void a(@RequestParam String n) { n = n.replaceAll("[\\r\\n]", ""); log.info(n); }',
    '@GetMapping("/a") public void a(@RequestParam String n) { log.info("len {}", n.length()); }',
    'public void helper(String n) { log.info("{}", n); }',
    '@GetMapping("/a") public void a(HttpServletRequest r) { int i = Integer.parseInt(r.getParameter("i")); log.info("{}", i); }',
])
def test_log_injection_safe(tmp_path, body):
    assert not run(tmp_path, {"A.java": java(body)}, "JAVA-LOG-001")


def test_log_injection_not_reported_when_every_pattern_escapes(tmp_path):
    body = '@GetMapping("/a") public void a(@RequestParam String n) { log.info("{}", n); }'
    files = {"A.java": java(body), "src/main/resources/logback.xml":
             "<configuration><appender><encoder><pattern>%replace(%msg){'[\\r\\n]',''}%n</pattern>"
             "</encoder></appender></configuration>"}
    assert not run(tmp_path, files, "JAVA-LOG-001")


# ------------------------------------------------------------- LOG-002

@pytest.mark.parametrize("body", [
    'void f(User user) { log.info("pw {}", user.getPassword()); }',
    'void f(String password) { log.info("login with " + password); }',
    'void f(String apiKey) { log.debug("key {}", apiKey); }',
    'void f(HttpServletRequest r) { log.info("{}", r.getHeader("Authorization")); }',
    'void f(HttpServletRequest r) { String h = r.getHeader("Authorization"); log.info("{}", h.substring(7)); }',
    'void f(String password) { System.out.println("pw " + password); }',
    '@GetMapping("/a") public void a(@RequestHeader("Authorization") String h) { log.info("{}", h); }',
])
def test_secret_logged_is_certain(tmp_path, body):
    f = one(tmp_path, {"A.java": java(body)}, "JAVA-LOG-002")
    assert f.confidence is None


@pytest.mark.parametrize("body", [
    'void f(String username) { log.info("password changed for {}", username); }',
    'void f(int tokenCount, String passwordResetUrl, String tokenType) { log.info("{} {} {}", tokenCount, passwordResetUrl, tokenType); }',
    'void f(User u) { log.info("{}", u.isPasswordExpired()); }',
    'void f(String password) { log.info("{}", mask(password)); log.info("{}", password.length()); }',
    'void f(String raw) { String password = encoder.encode(raw); log.info("{}", password); }',
    'static final String PASSWORD = "password"; void f() { log.info("field {}", PASSWORD); }',
    'void f(int password) { log.info("{}", password); }',
])
def test_secret_look_alikes(tmp_path, body):
    assert not run(tmp_path, {"A.java": java(body)}, "JAVA-LOG-002")


def test_whole_bodies_and_entities_are_review(tmp_path):
    files = {"A.java": java("""
        @PostMapping("/a") public void a(@RequestBody Map<String, String> body) { log.info("{}", body); }
        @PostMapping("/b") public void b(@RequestBody Login login) { log.info("{}", login); }
        @PostMapping("/c") public void c(@RequestBody Quiet quiet) { log.info("{}", quiet); }
        @GetMapping("/d") public void d(@RequestHeader Map<String, String> headers) { log.info("{}", headers); }
        """), "Login.java": "package app; public record Login(String user, String password) {}",
        "Quiet.java": "package app; public class Quiet { String password; }"}
    found = run(tmp_path, files, "JAVA-LOG-002")
    assert len(found) == 3 and all(f.confidence == "REVIEW" for f in found)


def test_bare_token_outside_security_code_is_review(tmp_path):
    f = one(tmp_path, {"A.java": java("void f(String token) { log.info(\"{}\", token); }")}, "JAVA-LOG-002")
    assert f.confidence == "REVIEW"


# ------------------------------------------------------------- LOG-003

HANDLER = ("package app;\nimport org.springframework.security.web.access.AccessDeniedHandler;\n"
           "public class Denied implements AccessDeniedHandler {\n"
           " public void handle(Object a, jakarta.servlet.http.HttpServletResponse r, Object e) {\n"
           "  r.setStatus(403);\n BODY }\n}\n")


def test_silent_denial_handler_is_one_review(tmp_path):
    f = one(tmp_path, {"Denied.java": HANDLER.replace("BODY", ""),
                       "Other.java": HANDLER.replace("Denied", "Other").replace("BODY", "")}, "JAVA-LOG-003")
    assert (f.severity, f.confidence) == ("low", "REVIEW")


def test_logging_handler_or_listener_is_quiet(tmp_path):
    assert not run(tmp_path, {"Denied.java": HANDLER.replace("BODY", 'log.warn("denied");')}, "JAVA-LOG-003")
    listener = ("package app; public class L { @org.springframework.context.event.EventListener "
                "void on(AbstractAuthenticationFailureEvent e) { audit(e); } }")
    assert not run(tmp_path / "b", {"Denied.java": HANDLER.replace("BODY", ""), "L.java": listener},
                   "JAVA-LOG-003")


def test_login_route_without_any_log_is_review(tmp_path):
    body = ('@PostMapping("/login") public ResponseEntity<String> login(@RequestParam String u) '
            '{ if (!ok(u)) return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build(); return ResponseEntity.ok("y"); }')
    assert one(tmp_path, {"A.java": java(body)}, "JAVA-LOG-003").confidence == "REVIEW"
    logged = body.replace("if (!ok(u)) ", 'if (!ok(u)) log.warn("failed"); if (!ok(u)) ')
    assert not run(tmp_path / "b", {"A.java": java(logged)}, "JAVA-LOG-003")


# ------------------------------------------------------------- LOG-004

LAYOUT = ('<Configuration><Appenders><Console name="c"><PatternLayout pattern="%d $${ctx:user} %m%n"/>'
          "</Console></Appenders></Configuration>")


def test_context_lookup_fed_from_the_request_is_review(tmp_path):
    body = ('@GetMapping("/a") public void a(HttpServletRequest r) '
            '{ org.apache.logging.log4j.ThreadContext.put("user", r.getHeader("X-User")); }')
    f = one(tmp_path, {"A.java": java(body), "src/main/resources/log4j2.xml": LAYOUT}, "JAVA-LOG-004")
    assert (f.severity, f.confidence, f.line) == ("medium", "REVIEW", 1)


def test_context_lookup_safe_and_unknown(tmp_path):
    safe = LAYOUT.replace("$${ctx:user}", "%X{user}")
    assert not run(tmp_path, {"A.java": java(""), "src/main/resources/log4j2.xml": safe}, "JAVA-LOG-004")
    f = one(tmp_path / "b", {"A.java": java(""), "src/main/resources/log4j2.xml": LAYOUT}, "JAVA-LOG-004")
    assert (f.severity, f.confidence) == ("low", "REVIEW")


# ------------------------------------------------------------- ERR-001

def handler(catch, ex="Exception"):
    return f'@GetMapping("/a") public void a() {{ try {{ work(); }} catch ({ex} e) {{ {catch} }} }}'


def test_empty_catch_in_a_route_is_certain(tmp_path):
    f = one(tmp_path, {"A.java": java(handler(""))}, "JAVA-ERR-001")
    assert (f.severity, f.confidence) == ("low", None)


@pytest.mark.parametrize("body", [
    handler('log.warn("x", e);'), handler("throw new RuntimeException(e);"),
    handler("", "InterruptedException"), handler("", "NumberFormatException"),
    '@GetMapping("/a") public void a() { try { in.close(); } catch (Exception e) {} }',
])
def test_handled_catches_are_quiet(tmp_path, body):
    assert not run(tmp_path, {"A.java": java(body)}, "JAVA-ERR-001")


def test_util_class_is_not_reported(tmp_path):
    body = "void f() { try { work(); } catch (Exception e) {} }"
    assert not run(tmp_path, {"Util.java": java(body, "Util", "")}, "JAVA-ERR-001")


@pytest.mark.parametrize("name,head,body", [
    ("A", "@RestController", handler("e.printStackTrace();")),
    ("A", "@RestController", handler("\n // fine\n ")),
    ("A", "@RestController", handler("", "IOException")),
    ("TokenService", "", "void f() { try { work(); } catch (Exception e) {} }"),
])
def test_uncertain_swallows_are_review(tmp_path, name, head, body):
    assert one(tmp_path, {name + ".java": java(body, name, head)}, "JAVA-ERR-001").confidence == "REVIEW"


# ------------------------------------------------------------- ERR-002

@pytest.mark.parametrize("body", [
    '@GetMapping("/a") public String a() { try { return work(); } catch (Exception e) { return e.getMessage(); } }',
    '@GetMapping("/a") public void a(HttpServletResponse r) throws IOException '
    '{ try { work(); } catch (Exception e) { r.getWriter().println(e.toString()); } }',
    '@GetMapping("/a") public void a(HttpServletResponse r) throws IOException '
    '{ try { work(); } catch (Exception e) { e.printStackTrace(r.getWriter()); } }',
    '@GetMapping("/a") public void a(HttpServletResponse r) throws IOException '
    '{ try { work(); } catch (java.sql.SQLException e) { r.sendError(500, "bad " + e.getMessage()); } }',
    '@ExceptionHandler(Exception.class) public ResponseEntity<String> h(Exception e) '
    '{ return ResponseEntity.status(500).body(e.getMessage()); }',
    '@ExceptionHandler public ResponseEntity<Object> h(Throwable e) '
    '{ String m = e.getMessage(); return new ResponseEntity<>(Map.of("e", m), HttpStatus.INTERNAL_SERVER_ERROR); }',
])
def test_exception_details_to_the_client_are_certain(tmp_path, body):
    assert one(tmp_path, {"A.java": java(body)}, "JAVA-ERR-002").confidence is None


@pytest.mark.parametrize("body,extra", [
    ('@ExceptionHandler(AppException.class) public ResponseEntity<String> h(AppException e) '
     '{ return ResponseEntity.badRequest().body(e.getMessage()); }', ""),
    ('@ExceptionHandler(MethodArgumentNotValidException.class) public String h(MethodArgumentNotValidException e) '
     '{ return e.getMessage(); }', ""),
    ('@ExceptionHandler(Exception.class) public String h(Exception e) { log.error(e.getMessage()); return "error"; }', ""),
    ('void helper() { try { work(); } catch (Exception e) { throw new IllegalStateException(e.getMessage()); } }', ""),
])
def test_business_and_logged_messages_are_quiet(tmp_path, body, extra):
    files = {"A.java": java(body), "AppException.java":
             "package app; public class AppException extends RuntimeException {}"}
    assert not run(tmp_path, files, "JAVA-ERR-002")


@pytest.mark.parametrize("body", [
    '@ExceptionHandler(IllegalArgumentException.class) public ResponseEntity<String> h(IllegalArgumentException e) '
    '{ return ResponseEntity.badRequest().body(e.getMessage()); }',
    '@ExceptionHandler(Exception.class) public Object h(Exception e) { return Result.error(e.getMessage()); }',
])
def test_exception_details_uncertain(tmp_path, body):
    assert one(tmp_path, {"A.java": java(body)}, "JAVA-ERR-002").confidence == "REVIEW"


def test_exception_mapper(tmp_path):
    src = ("package app;\nimport jakarta.ws.rs.ext.*;\nimport jakarta.ws.rs.core.Response;\n@Provider\n"
           "public class M implements ExceptionMapper<Throwable> {\n public Response toResponse(Throwable t) {\n"
           "  return Response.status(500).entity(t.toString()).build();\n }\n}\n")
    f = one(tmp_path, {"M.java": src}, "JAVA-ERR-002")
    assert f.confidence is None and f.line == 7


def test_server_error_settings(tmp_path):
    files = {"A.java": java(""), PROPS: "server.error.include-stacktrace=always\n"
             "server.error.include-message=on_param\n",
             "src/main/resources/application-dev.properties": "server.error.include-exception=true\n"}
    found = sorted(run(tmp_path, files, "JAVA-ERR-002"), key=lambda f: f.line)
    assert [(f.line, f.confidence) for f in found] == [(1, None), (2, "REVIEW")]
    quiet = {"A.java": java(""), PROPS: "server.error.include-stacktrace=never\n"}
    assert not run(tmp_path / "b", quiet, "JAVA-ERR-002")


# ------------------------------------------------------------- ERR-003

FILTER = ("package app;\nimport jakarta.servlet.*;\nimport jakarta.servlet.http.*;\n"
          "public class F extends org.springframework.web.filter.OncePerRequestFilter {\n"
          " protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain) "
          "throws Exception {\n BODY }\n}\n")
INTERCEPTOR = ("package app;\npublic class I implements org.springframework.web.servlet.HandlerInterceptor {\n"
               " public boolean preHandle(Object req, Object res, Object h) {\n BODY }\n}\n")


@pytest.mark.parametrize("name,src", [
    ("I", INTERCEPTOR.replace("BODY", "try { return verifyToken(req); } catch (Exception e) { return true; }")),
    ("P", "package app;\npublic class P implements org.springframework.security.access.PermissionEvaluator {\n"
          " public boolean hasPermission(Object a, Object t, Object p) {\n"
          "  try { return check(a); } catch (Exception e) { log(e); return true; } }\n}\n"),
    ("M", "package app;\nimport org.springframework.security.authorization.*;\n"
          "public class M implements AuthorizationManager<Object> {\n public AuthorizationDecision check(Object a, Object o) {\n"
          "  try { verify(a); return new AuthorizationDecision(false); }\n"
          "  catch (Exception e) { return new AuthorizationDecision(true); } }\n}\n"),
])
def test_grant_from_a_catch_is_certain(tmp_path, name, src):
    f = one(tmp_path, {name + ".java": src}, "JAVA-ERR-003")
    assert (f.severity, f.confidence) == ("high", None)
    assert not run(tmp_path, {name + ".java": src}, "JAVA-ERR-001")


@pytest.mark.parametrize("name,src", [
    ("I", INTERCEPTOR.replace("BODY", "try { return verifyToken(req); } catch (Exception e) { return false; }")),
    ("F", FILTER.replace("BODY", "try { SecurityContextHolder.getContext().setAuthentication(parse(req)); } "
                                 "catch (Exception e) { logger.warn(e); }\n chain.doFilter(req, res);")),
    ("F", FILTER.replace("BODY", "try { parse(req); } catch (Exception e) { res.sendError(401); return; }\n"
                                 " chain.doFilter(req, res);")),
    ("TokenService", "package app; public class TokenService { public boolean isTokenExpired(String t) "
                     "{ try { return parse(t); } catch (Exception e) { return true; } } }"),
])
def test_fail_closed_is_quiet(tmp_path, name, src):
    assert not run(tmp_path, {name + ".java": src}, "JAVA-ERR-003")


@pytest.mark.parametrize("name,src", [
    ("F", FILTER.replace("BODY", "if (req.getHeader(\"k\") == null) { res.sendError(401); return; }\n"
                                 " try { check(req); } catch (Exception e) { logger.warn(e); }\n"
                                 " chain.doFilter(req, res);")),
    ("I", INTERCEPTOR.replace("BODY", "try { if (!verify(req)) return false; } catch (Exception e) {}\n return true;")),
    ("I", INTERCEPTOR.replace("BODY", "try { audit(req); } catch (Exception e) { return true; }\n return verify(req);")),
])
def test_uncertain_fail_open_is_review(tmp_path, name, src):
    assert one(tmp_path, {name + ".java": src}, "JAVA-ERR-003").confidence == "REVIEW"


def test_a_security_check_outside_auth_classes_is_review(tmp_path):
    src = ("package app; public class Urls { public static boolean checkSSRF(String u) "
           "{ try { return isInternal(u); } catch (Exception e) { return true; } } }")
    assert one(tmp_path, {"Urls.java": src}, "JAVA-ERR-003").confidence == "REVIEW"


def test_a_secret_printed_by_main_is_review(tmp_path):
    body = 'public static void main(String[] args) { String token = make(); System.out.println(token); }'
    assert one(tmp_path, {"JwtTool.java": java(body, "JwtTool", "")}, "JAVA-LOG-002").confidence == "REVIEW"


# ------------------------------------------------------------- ERR-004

def test_no_global_handler_once(tmp_path):
    body = '@GetMapping("/a") public String a() { return "a"; }\n@GetMapping("/b") public String b() { return "b"; }'
    f = one(tmp_path, {"A.java": java(body)}, "JAVA-ERR-004")
    assert (f.severity, f.confidence) == ("low", "REVIEW")


@pytest.mark.parametrize("extra", [
    {"H.java": "package app; @org.springframework.web.bind.annotation.RestControllerAdvice class H {}"},
    {PROPS: "server.error.include-message=never\n"},
])
def test_global_handler_or_error_config_is_quiet(tmp_path, extra):
    body = '@GetMapping("/a") public String a() { return "a"; }'
    assert not run(tmp_path, {"A.java": java(body), **extra}, "JAVA-ERR-004")


def test_a_handler_shipped_with_the_module_covers_it(tmp_path):
    def pom(name, deps=""):
        return ("<project><modelVersion>4.0.0</modelVersion><groupId>g</groupId><version>1</version>"
                f"<artifactId>{name}</artifactId><dependencies>{deps}</dependencies></project>")

    def dep(name):
        return f"<dependency><groupId>g</groupId><artifactId>{name}</artifactId></dependency>"

    advice = "package app; @org.springframework.web.bind.annotation.RestControllerAdvice class H {}"
    api = java('@GetMapping("/a") public String a() { return "a"; }')
    root = ("<project><modelVersion>4.0.0</modelVersion><groupId>g</groupId><version>1</version>"
            "<artifactId>root</artifactId><packaging>pom</packaging><modules><module>app</module>"
            "<module>web</module><module>api</module></modules></project>")
    files = {"pom.xml": root, "app/pom.xml": pom("app", dep("web") + dep("api")), "web/pom.xml": pom("web"),
             "api/pom.xml": pom("api"), f"web/{J}H.java": advice, f"api/{J}A.java": api}
    write_tree(tmp_path, files)
    m = fresh_model(tmp_path)
    assert not [f for f in rules_errors.check(m, ea._discover(m)) if f.check_id == "JAVA-ERR-004"]


def test_registered_and_mapped(tmp_path):
    from core.owasp_web import RULES

    assert any(name == "rules_errors" for name, _check, _missing in ea.RULE_MODULES)
    for rule in [f"JAVA-LOG-00{n}" for n in range(1, 5)] + [f"JAVA-ERR-00{n}" for n in range(1, 5)]:
        assert rule in RULES


# ------------------------------------------------------------- review round 1

def cls(name, body, head="", imports=""):
    return f"package app;\n{IMPORTS}\n{imports}\n{head}\npublic class {name} {{\n{LOG}{body}\n}}\n".replace(
        "getLogger(A.class)", f"getLogger({name}.class)")


def prehandle(body):
    return cls("I", "public boolean preHandle(HttpServletRequest request, HttpServletResponse response, "
                    f"Object h) {{ {body} }}", "",
               "").replace("public class I {", "public class I implements "
                           "org.springframework.web.servlet.HandlerInterceptor {")


@pytest.mark.parametrize("body", [
    'try { request.setAttribute("l", parseLocale(request.getParameter("lang"))); } '
    'catch (IllegalArgumentException e) { return true; } return true;',
    'try { request.setAttribute("sid", request.getSession(false).getId()); } '
    'catch (Exception e) { return true; } return true;',
])
def test_an_interceptor_that_never_refuses_is_no_access_check(tmp_path, body):
    assert not run(tmp_path, {"I.java": prehandle(body)}, "JAVA-ERR-003")


@pytest.mark.parametrize("body", [
    'try { verifyToken(request); } catch (Exception e) { return true; } return true;',
    'try { if (stale(request)) return false; } catch (Exception e) { return true; } return true;',
])
def test_an_interceptor_short_of_proof_is_review(tmp_path, body):
    assert one(tmp_path, {"I.java": prehandle(body)}, "JAVA-ERR-003").confidence == "REVIEW"


@pytest.mark.parametrize("method", ["checkToken", "checkTokenExpiration"])
def test_a_name_alone_is_never_certain(tmp_path, method):
    src = (f"package app; public class JwtUtil {{ public boolean {method}(String t) "
           "{ try { return parseClaims(t); } catch (ExpiredJwtException e) { return true; } } }")
    assert one(tmp_path, {"JwtUtil.java": src}, "JAVA-ERR-003").confidence == "REVIEW"


@pytest.mark.parametrize("head", ['@org.springframework.stereotype.Component("docGuard")',
                                  "@org.springframework.stereotype.Service"])
def test_a_bean_used_in_preauthorize_is_a_guard_whatever_its_name(tmp_path, head):
    bean = "docGuard" if "Component" in head else "documentGuard"
    files = {"DocumentGuard.java": f"package app; {head} public class DocumentGuard {{ "
             "public boolean canEdit(Long id) { try { return repo.checkOwner(id); } "
             "catch (Exception e) { return true; } } }",
             "A.java": java(f'@org.springframework.security.access.prepost.PreAuthorize("@{bean}.canEdit(#id)") '
                            '@PostMapping("/d/{id}") public void d(@PathVariable Long id) {}')}
    assert one(tmp_path, files, "JAVA-ERR-003").confidence is None


@pytest.mark.parametrize("catch", ["chain.doFilter(req, res); return;", "return;"])
def test_filter_catch_that_returns(tmp_path, catch):
    src = FILTER.replace("BODY", 'if (req.getHeader("k") == null) { res.sendError(401); return; }\n'
                                 f" try {{ verify(req); }} catch (Exception e) {{ {catch} }}\n"
                                 " chain.doFilter(req, res);")
    found = run(tmp_path, {"F.java": src}, "JAVA-ERR-003")
    assert [f.confidence for f in found] == (["REVIEW"] if "doFilter" in catch else [])


def test_webflux_filter_passing_from_the_catch_is_review(tmp_path):
    src = ("package app; public class F implements org.springframework.web.server.WebFilter { "
           "public Object filter(Object ex, org.springframework.web.server.WebFilterChain chain) { "
           "if (none(ex)) { throw new SecurityException(); } "
           "try { verifyToken(ex); } catch (Exception e) { return chain.filter(ex); } return chain.filter(ex); } }")
    assert one(tmp_path, {"F.java": src}, "JAVA-ERR-003").confidence == "REVIEW"


def test_a_filter_with_no_other_refusal_is_review(tmp_path):
    src = FILTER.replace("BODY", 'try { verifier.verifySignature(req.getHeader("X-Sig")); }\n'
                                 ' catch (Exception e) { logger.warn("bad", e); }\n chain.doFilter(req, res);')
    assert one(tmp_path, {"F.java": src}, "JAVA-ERR-003").confidence == "REVIEW"
    plain = src.replace("verifier.verifySignature", "metrics.record")
    assert not run(tmp_path / "b", {"F.java": plain}, "JAVA-ERR-003")


def test_an_anonymous_token_from_a_catch_is_review(tmp_path):
    src = ("package app; public class P implements org.springframework.security.authentication."
           "AuthenticationProvider { public Object authenticate(Object a) { try { return verify(a); } "
           'catch (Exception e) { return new AnonymousAuthenticationToken("k", "anon", roles()); } } }')
    assert one(tmp_path, {"P.java": src}, "JAVA-ERR-003").confidence == "REVIEW"


@pytest.mark.parametrize("finally_", [
    "try { if (in != null) in.close(); } catch (Exception e) {}",
    "try { if (in != null) { in.close(); } if (out != null) out.close(); } catch (Exception e) {}",
])
def test_guarded_close_is_skipped(tmp_path, finally_):
    body = f'@GetMapping("/a") public void a() {{ try {{ work(); }} finally {{ {finally_} }} }}'
    assert not run(tmp_path, {"A.java": java(body)}, "JAVA-ERR-001")


@pytest.mark.parametrize("body", [
    'void f() { log.warn("missing field {}", Fields.PASSWORD); }',
    'void f() { String pwd = System.getProperty("user.dir"); log.info("dir {}", pwd); }',
    'void f(String user) { String password = "********"; log.info("{} {}", user, password); }',
])
def test_labels_directories_and_masks_are_not_secrets(tmp_path, body):
    files = {"A.java": java(body), "Fields.java":
             'package app; public class Fields { public static final String PASSWORD = "password"; }'}
    assert not run(tmp_path, files, "JAVA-LOG-002")


def test_a_password_from_a_system_property_is_still_reported(tmp_path):
    body = 'void f() { String password = System.getProperty("db.password"); log.info("{}", password); }'
    assert run(tmp_path, {"A.java": java(body)}, "JAVA-LOG-002")


def caught(body):
    return ('@GetMapping("/a") public ResponseEntity<?> a() { try { work(); return ResponseEntity.ok("y"); } '
            f"catch (Exception e) {{ {body} }} }}")


@pytest.mark.parametrize("body", [
    'Map<String,String> m = new java.util.HashMap<>(); m.put("error", e.getMessage()); '
    "return ResponseEntity.status(500).body(m);",
    'ErrorDto d = new ErrorDto(); d.setMessage(e.getMessage()); return ResponseEntity.status(500).body(d);',
    "ProblemDetail p = ProblemDetail.forStatus(500); p.setDetail(e.getMessage()); "
    "return ResponseEntity.of(p).body(p);",
])
def test_details_stored_in_an_object_that_is_sent(tmp_path, body):
    assert one(tmp_path, {"A.java": java(caught(body))}, "JAVA-ERR-002")


def test_returned_problem_detail(tmp_path):
    body = ("@ExceptionHandler(Exception.class) public ProblemDetail h(Exception e) { "
            "ProblemDetail p = ProblemDetail.forStatus(500); p.setDetail(e.getMessage()); return p; }")
    assert one(tmp_path, {"A.java": java(body)}, "JAVA-ERR-002").confidence is None


@pytest.mark.parametrize("body", [
    'boolean retry = e.getMessage().contains("deadlock"); '
    'return ResponseEntity.status(500).body(Map.of("retryable", retry));',
    'return ResponseEntity.status(e.getMessage().contains("timeout") ? 503 : 500)'
    '.header("Retry", String.valueOf(e.getMessage().startsWith("x"))).body("Database error");',
    'Map<String,Object> m = new java.util.HashMap<>(); m.put("n", e.getMessage().length()); '
    "return ResponseEntity.status(500).body(m);",
])
def test_a_test_of_the_message_is_not_the_message(tmp_path, body):
    assert not run(tmp_path, {"A.java": java(caught(body))}, "JAVA-ERR-002")


ADVICE = ('@ExceptionHandler(Exception.class) public ResponseEntity<String> h(Exception e) '
          '{ return ResponseEntity.status(500).body(e.getMessage()); }')


@pytest.mark.parametrize("src", [
    java(ADVICE, head='@org.springframework.context.annotation.Profile("dev") @RestControllerAdvice'),
    java('@ExceptionHandler(Exception.class) public ResponseEntity<String> h(Exception e) { '
         'if (env.acceptsProfiles(Profiles.of("dev"))) { return ResponseEntity.status(500).body(e.getMessage()); } '
         'return ResponseEntity.status(500).body("Internal error"); }'),
])
def test_details_sent_only_outside_production_are_review(tmp_path, src):
    assert one(tmp_path, {"A.java": src}, "JAVA-ERR-002").confidence == "REVIEW"


def test_a_not_dev_profile_is_still_production(tmp_path):
    src = java(ADVICE, head='@org.springframework.context.annotation.Profile("!dev") @RestControllerAdvice')
    assert one(tmp_path, {"A.java": src}, "JAVA-ERR-002").confidence is None


@pytest.mark.parametrize("name,value", [
    ("password", 'System.getenv("DB_PASS")'),
    ("password", 'System.getenv("DB_PW")'),
    ("password", 'System.getenv("SMTP_PASS")'),
    ("password", 'System.getProperty("mail.smtp.pass")'),
    ("password", 'System.getProperty("spring.datasource.pass")'),
    ("password", 'System.getProperty("db.pass", "x")'),
    ("apiSecret", 'System.getenv("STRIPE_SK")'),
    ("clientSecret", 'System.getenv("OAUTH_CS")'),
    ("password", 'System.getenv("APP_PIN")'),
])
def test_a_key_without_secret_words_still_holds_a_secret(tmp_path, name, value):
    body = 'void f() { String %s = %s; log.info("using {}", %s); }' % (name, value, name)
    assert one(tmp_path, {"A.java": java(body)}, "JAVA-LOG-002")


@pytest.mark.parametrize("value", [
    'System.getProperty("user.home")', 'System.getProperty("user.name", "x")',
    'System.getProperty("java.io.tmpdir")', 'System.getProperty("os.name")',
    'System.getProperty("line.separator")', 'System.getenv("PWD")', 'System.getenv("HOME")',
    'System.getenv("PATH")',
])
def test_the_few_ordinary_system_keys_are_not_secrets(tmp_path, value):
    body = 'void f() { String pwd = %s; log.info("dir {}", pwd); }' % value
    assert not run(tmp_path, {"A.java": java(body)}, "JAVA-LOG-002")


def _interceptor(body):
    return java("""
        public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object h)
                throws Exception { %s }""" % body,
                head="", extra="", name="A").replace(
        "public class A {", "public class A implements org.springframework.web.servlet.HandlerInterceptor {")


@pytest.mark.parametrize("body", [
    'try { jwtUtil.parse(request.getHeader("Authorization")); return true; } '
    'catch (JwtException e) { response.setStatus(401); return false; } catch (Exception e) { return true; }',
    'try { sessions.validate(request); return true; } '
    'catch (InvalidSessionException e) { response.sendError(401); return false; } '
    'catch (Exception e) { return true; }',
    'try { sessions.validate(request.getSession()); return true; } '
    'catch (ExpiredException e) { response.sendRedirect("/login"); return false; } '
    'catch (Exception e) { return true; }',
    'try { sessions.check(request); } '
    'catch (InvalidSessionException e) { response.sendRedirect("/login"); } '
    'catch (RuntimeException e) { return true; } return true;',
])
def test_an_interceptor_that_refuses_only_in_a_catch_is_review(tmp_path, body):
    assert one(tmp_path, {"A.java": _interceptor(body)}, "JAVA-ERR-003").confidence == "REVIEW"


def test_a_language_interceptor_stays_silent(tmp_path):
    body = ('try { request.setAttribute("locale", parse(request.getParameter("lang"))); } '
            'catch (IllegalArgumentException e) { return true; } return true;')
    assert not run(tmp_path, {"A.java": _interceptor(body)}, "JAVA-ERR-003")


@pytest.mark.parametrize("body", [
    "ErrorDto d = new ErrorDto(); d.message = e.getMessage(); return ResponseEntity.status(500).body(d);",
    "ErrorDto d = new ErrorDto(); d.getErrors().add(e.getMessage()); return ResponseEntity.status(500).body(d);",
    "ErrorDto d = new ErrorDto(); d.detail.message = e.getMessage(); return ResponseEntity.status(500).body(d);",
])
def test_details_put_through_a_field_or_getter_are_review(tmp_path, body):
    assert one(tmp_path, {"A.java": java(caught(body))}, "JAVA-ERR-002").confidence == "REVIEW"


def test_a_field_of_an_object_that_is_not_sent_is_not_reported(tmp_path):
    body = ('AuditRow a = new AuditRow(); a.detail = e.getMessage(); a.getNotes().add(e.getMessage()); repo.save(a); '
            'return ResponseEntity.status(500).body("Internal error");')
    assert not run(tmp_path, {"A.java": java(caught(body))}, "JAVA-ERR-002")
