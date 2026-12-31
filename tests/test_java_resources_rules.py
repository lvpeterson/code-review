"""JAVA-RES-001..006, JAVA-DES-001 and JAVA-CONSUME-001/002."""
import pytest

from checks.javaengine import rules_auth, rules_resources
from core.owasp_web import RULES
from javaengine_util import fresh_model, write_tree
from languages.java import engine_analyzers

WEB = """import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.RestTemplate;
import jakarta.servlet.http.*;
import java.util.regex.Pattern;
import org.springframework.data.domain.PageRequest;
"""


def run(root, files, *ids):
    write_tree(root, files)
    model = fresh_model(root)
    routes = engine_analyzers._discover(model)
    rules_auth.check(model, routes)
    return [f for f in rules_resources.check(model, routes) if not ids or f.check_id in ids]


def java(body, name="A", head=WEB, ann="@RestController"):
    return {f"src/main/java/app/{name}.java": f"package app;\n{head}\n{ann}\npublic class {name} {{\n{body}\n}}\n"}


def got(findings):
    return [(f.check_id, f.confidence) for f in findings]


def test_ids_are_mapped():
    for i in ("RES-001", "RES-002", "RES-003", "RES-004", "RES-005", "RES-006", "DES-001", "CONSUME-001",
              "CONSUME-002"):
        assert "JAVA-" + i in RULES
    assert any(name == "rules_resources" for name, _c, _m in engine_analyzers.RULE_MODULES)


# -- RES-001

def props(text, name="application.properties"):
    return {f"src/main/resources/{name}": text}


@pytest.mark.parametrize("line", [
    "spring.servlet.multipart.max-file-size=-1", "spring.servlet.multipart.max-request-size=5GB",
    "server.tomcat.max-swallow-size=-1", "server.tomcat.max-http-form-post-size=-1",
    "spring.codec.max-in-memory-size=-1", "quarkus.http.limits.max-body-size=4G"])
def test_res001_unlimited_is_certain(tmp_path, line):
    assert got(run(tmp_path, props(line), "JAVA-RES-001")) == [("JAVA-RES-001", None)]


@pytest.mark.parametrize("text,name", [
    ("spring.servlet.multipart.max-file-size=10MB", "application.properties"),
    ("spring.servlet.multipart.max-file-size=1GB", "application.properties"),
    ("spring.servlet.multipart.max-file-size=-1", "application-dev.properties"),
    ("spring.servlet.multipart.max-file-size=${MAX}", "application.properties")])
def test_res001_bounded_or_not_production(tmp_path, text, name):
    assert not run(tmp_path, props(text, name), "JAVA-RES-001")


def test_res001_placeholder_default_is_review(tmp_path):
    out = run(tmp_path, props("spring.servlet.multipart.max-file-size=${MAX:-1}"), "JAVA-RES-001")
    assert got(out) == [("JAVA-RES-001", "REVIEW")]


# -- RES-002 / DES-001

LOGIN = '@PostMapping("/login") public String login(@RequestBody String b) { return b; }'
CHECKOUT = '@PostMapping("/checkout") public String checkout(@RequestBody String b) { return b; }'
SIGNUP = '@PostMapping("/signup") public String signup(@RequestBody String b) { return b; }'


def test_res002_one_per_module_and_des001_lists_the_other_flows(tmp_path):
    reset = '@PostMapping("/password/reset") public void reset(@RequestBody String b) {}'
    out = run(tmp_path, java(LOGIN + reset + CHECKOUT + SIGNUP), "JAVA-RES-002", "JAVA-DES-001")
    assert got(out) == [("JAVA-RES-002", "REVIEW"), ("JAVA-DES-001", "REVIEW")]
    assert "/login" in out[0].description and "/password/reset" in out[0].description
    assert "proxy" in out[0].description and "proxy" in out[1].description
    assert "/checkout" in out[1].description and "/signup" in out[1].description
    assert "/login" not in out[1].description


@pytest.mark.parametrize("extra", [
    "@RateLimiter(name = \"x\") public void a() {}",
    "private Object captchaService; void v(String c) { captchaService.hashCode(); }"])
def test_res002_and_des001_suppressed_by_throttling(tmp_path, extra):
    assert not run(tmp_path, java(LOGIN + CHECKOUT + extra), "JAVA-RES-002", "JAVA-DES-001")


def test_a_lockout_counter_covers_logins_only(tmp_path):
    out = run(tmp_path, java(LOGIN + CHECKOUT + "int loginAttempts; void f() { registerLoginFailedCount(); }"),
              "JAVA-RES-002", "JAVA-DES-001")
    assert got(out) == [("JAVA-DES-001", "REVIEW")]


def test_res002_not_for_get_pages_or_logout(tmp_path):
    body = ('@GetMapping("/login") public String page() { return "login"; }'
            '@PostMapping("/logout") public void logout() {}')
    assert not run(tmp_path, java(body), "JAVA-RES-002", "JAVA-DES-001")


def test_res002_form_login_is_a_login_endpoint(tmp_path):
    head = ("import org.springframework.security.config.annotation.web.builders.HttpSecurity;")
    body = "void c(HttpSecurity http) throws Exception { http.formLogin(f -> {}); }"
    assert got(run(tmp_path, java(body, head=head, ann=""), "JAVA-RES-002")) == [("JAVA-RES-002", "REVIEW")]


# -- RES-003

def test_res003_page_size_from_the_request(tmp_path):
    body = ('@GetMapping("/a") public Object a(@RequestParam int page, @RequestParam int size) '
            '{ return PageRequest.of(page, size); }')
    assert got(run(tmp_path, java(body), "JAVA-RES-003")) == [("JAVA-RES-003", "REVIEW")]


@pytest.mark.parametrize("body", [
    "return PageRequest.of(page, Math.min(size, 100));",
    "if (size > 100) { throw new IllegalArgumentException(); } return PageRequest.of(page, size);",
    "return PageRequest.of(page, 20);"])
def test_res003_capped_size(tmp_path, body):
    source = '@GetMapping("/a") public Object a(@RequestParam int page, @RequestParam int size) {' + body + '}'
    assert not run(tmp_path, java(source), "JAVA-RES-003")


def test_res003_one_hop_and_lower_bound_is_no_cap(tmp_path):
    files = java('S s; @GetMapping("/a") public Object a(@RequestParam int size) { return s.list(size); }')
    files.update(java("public Object list(int n) { if (n < 1) { n = 1; } return PageRequest.of(0, n); }",
                      name="S", ann=""))
    assert got(run(tmp_path, files, "JAVA-RES-003")) == [("JAVA-RES-003", "REVIEW")]


def test_res003_find_all_returned_from_an_api(tmp_path):
    body = ('ItemRepository repo; @GetMapping("/a") public Object a() { return repo.findAll(); }'
            '@GetMapping("/b") public Object b() { return repo.findAll().stream().findFirst(); }')
    out = run(tmp_path, java(body), "JAVA-RES-003")
    assert got(out) == [("JAVA-RES-003", "REVIEW")] and out[0].severity == "low"


def test_res003_graphql_without_depth_limit(tmp_path):
    pom = {"pom.xml": "<project><dependencies><dependency><groupId>org.springframework.boot</groupId>"
           "<artifactId>spring-boot-starter-graphql</artifactId></dependency></dependencies></project>"}
    pom.update(java("", ann=""))
    assert got(run(tmp_path, pom, "JAVA-RES-003")) == [("JAVA-RES-003", "REVIEW")]
    pom.update(java("Object o = new graphql.analysis.MaxQueryDepthInstrumentation(5);", ann=""))
    assert not run(tmp_path, pom, "JAVA-RES-003")


# -- RES-004

def handler(body, params="@RequestParam String p, @RequestParam String s"):
    return java(f'@GetMapping("/a") public Object a({params}) {{ {body} }}')


@pytest.mark.parametrize("body", [
    "return Pattern.compile(p);", "return s.matches(p);", "return s.replaceAll(p, \"\");",
    "return s.split(p);", 'return Pattern.compile("(a+)+").matcher(s).matches();',
    'return s.matches("([a-z]+)*");'])
def test_res004_certain(tmp_path, body):
    assert got(run(tmp_path, handler(body), "JAVA-RES-004")) == [("JAVA-RES-004", None)]


@pytest.mark.parametrize("body", [
    "return Pattern.compile(Pattern.quote(p));", "return Pattern.compile(p, Pattern.LITERAL);",
    'return s.matches("([a-z]+\\\\.)*[a-z]+");', 'return s.matches("(\\\\s+[a-z]+)*");',
    'return s.matches("[a-z]+");', 'return p.replace("a", "b");'])
def test_res004_safe(tmp_path, body):
    assert not run(tmp_path, handler(body), "JAVA-RES-004")


@pytest.mark.parametrize("body", [
    "if (p.length() > 20) { return null; } return Pattern.compile(p);",
    "return Pattern.compile(escape(p));",
    'return s.matches("(a+b?)+");',
    'return java.util.UUID.randomUUID().toString().matches("(a+)+");'])
def test_res004_uncertain(tmp_path, body):
    assert got(run(tmp_path, handler(body), "JAVA-RES-004")) == [("JAVA-RES-004", "REVIEW")]


# -- RES-005

def test_res005_local_rest_template_in_a_handler_is_certain(tmp_path):
    files = java('@GetMapping("/a") public Object a() { RestTemplate r = new RestTemplate(); '
                 'return r.getForObject("http://x.test", String.class); }')
    assert got(run(tmp_path, files, "JAVA-RES-005")) == [("JAVA-RES-005", None)]


def test_res005_field_that_leaves_the_class_is_review(tmp_path):
    files = java("RestTemplate make() { return new RestTemplate(); }", ann="")
    assert got(run(tmp_path, files, "JAVA-RES-005")) == [("JAVA-RES-005", "REVIEW")]


def test_res005_timeouts_set(tmp_path):
    files = java('''@GetMapping("/a") public Object a() throws Exception {
        RestTemplate r = new RestTemplate(new org.springframework.http.client.SimpleClientHttpRequestFactory());
        java.net.HttpURLConnection c = (java.net.HttpURLConnection) new java.net.URL("http://x.test").openConnection();
        c.setConnectTimeout(1); c.setReadTimeout(1);
        java.net.http.HttpClient.newBuilder().connectTimeout(java.time.Duration.ofSeconds(1)).build();
        return new java.net.URL("file:/tmp/x").openStream(); }''')
    assert not run(tmp_path, files, "JAVA-RES-005")


def test_res005_url_and_http_client(tmp_path):
    files = java('''@GetMapping("/a") public Object a(@RequestParam String u) throws Exception {
        new java.net.URL(u).openConnection().getInputStream();
        java.net.http.HttpClient h = java.net.http.HttpClient.newHttpClient();
        h.send(null, null); return null; }''')
    assert got(run(tmp_path, files, "JAVA-RES-005")) == [("JAVA-RES-005", None)] * 2


def test_res005_connection_handed_on_is_review(tmp_path):
    files = java('''@GetMapping("/a") public Object a(@RequestParam String u) throws Exception {
        java.net.URLConnection c = new java.net.URL(u).openConnection(); configure(c); return null; }''')
    assert got(run(tmp_path, files, "JAVA-RES-005")) == [("JAVA-RES-005", "REVIEW")]


# -- RES-006

UPLOAD = WEB + "import java.util.zip.*; import org.springframework.web.multipart.MultipartFile;"


def test_res006_upload_unzipped_without_counting(tmp_path):
    files = java('@PostMapping("/u") public void u(MultipartFile f) throws Exception {'
                 ' ZipInputStream z = new ZipInputStream(f.getInputStream());'
                 ' int len; byte[] b = new byte[10]; while ((len = z.read(b)) > 0) {} }', head=UPLOAD)
    assert got(run(tmp_path, files, "JAVA-RES-006")) == [("JAVA-RES-006", "REVIEW")]


def test_res006_counted_or_not_from_the_request(tmp_path):
    files = java('@PostMapping("/u") public void u(MultipartFile f) throws Exception {'
                 ' ZipInputStream z = new ZipInputStream(f.getInputStream());'
                 ' long total = 0; while (z.getNextEntry() != null) { total++; if (total > 100) { break; } } }'
                 ' void own(byte[] d) throws Exception { new GZIPInputStream(new java.io.FileInputStream("x")); }',
                 head=UPLOAD)
    assert not run(tmp_path, files, "JAVA-RES-006")


# -- CONSUME

HEAD = WEB + "import org.springframework.jdbc.core.JdbcTemplate;"


@pytest.mark.parametrize("use", [
    'jdbc.execute("select * from t where a = \'" + v + "\'");',
    "Runtime.getRuntime().exec(v);", "new java.io.File(v);"])
def test_consume001_sinks(tmp_path, use):
    files = java('JdbcTemplate jdbc; RestTemplate rest; @GetMapping("/a") public void a() throws Exception {'
                 ' String v = rest.getForObject("http://x.test", String.class); ' + use + ' }', head=HEAD)
    assert got(run(tmp_path, files, "JAVA-CONSUME-001")) == [("JAVA-CONSUME-001", "REVIEW")]


def test_consume001_html_and_safe(tmp_path):
    body = ('RestTemplate rest; JdbcTemplate jdbc; @GetMapping("/a") public void a(HttpServletResponse r) '
            'throws Exception { r.setContentType("text/html");'
            ' r.getWriter().write(rest.getForObject("http://x.test", String.class)); }')
    assert got(run(tmp_path, java(body, head=HEAD), "JAVA-CONSUME-001")) == [("JAVA-CONSUME-001", "REVIEW")]
    safe = ('RestTemplate rest; JdbcTemplate jdbc; @GetMapping("/a") public Object a() {'
            ' String v = rest.getForObject("http://x.test", String.class);'
            ' jdbc.update("update t set a = ?", v); jdbc.execute("x " + Integer.parseInt(v)); return v; }')
    assert not run(tmp_path, java(safe, head=HEAD), "JAVA-CONSUME-001")


def test_consume002(tmp_path):
    files = java('''void a(java.net.HttpURLConnection c) {
        java.net.http.HttpClient.newBuilder()
            .followRedirects(java.net.http.HttpClient.Redirect.ALWAYS).build();
        c.setInstanceFollowRedirects(true);
        c.setInstanceFollowRedirects(false);
        java.net.http.HttpClient.newBuilder()
            .followRedirects(java.net.http.HttpClient.Redirect.NORMAL).build(); }''', ann="")
    out = run(tmp_path, files, "JAVA-CONSUME-002")
    assert sorted(got(out), key=str) == [("JAVA-CONSUME-002", "REVIEW"), ("JAVA-CONSUME-002", None)]


def test_consume002_lax_redirect_strategy(tmp_path):
    files = java("Object s = new LaxRedirectStrategy();", ann="",
                 head="import org.apache.http.impl.client.LaxRedirectStrategy;")
    assert got(run(tmp_path, files, "JAVA-CONSUME-002")) == [("JAVA-CONSUME-002", None)]
