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
    'Object captchaService; @PostMapping("/signin") public void in(String c) { captchaService.hashCode(); }'])
def test_res002_and_des001_suppressed_by_throttling(tmp_path, extra):
    assert not run(tmp_path, java(LOGIN + CHECKOUT + extra), "JAVA-RES-002", "JAVA-DES-001")


def test_a_lockout_counter_covers_logins_only(tmp_path):
    login = ('int loginAttempts; @PostMapping("/login") public void login(@RequestBody String b) '
             '{ loginAttempts++; }')
    out = run(tmp_path, java(login + CHECKOUT), "JAVA-RES-002", "JAVA-DES-001")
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


# -- review round 1

AUTH = java('@PostMapping("/login") public String login(@RequestBody String b) { return b; }\n'
            '@PostMapping("/register") public String register(@RequestBody String b) { return b; }', name="Auth")
BOTH = [("JAVA-RES-002", "REVIEW"), ("JAVA-DES-001", "REVIEW")]


def cls(name, body, extra=""):
    return {f"src/main/java/app/{name}.java": f"package app;\npublic class {name} {extra} {{ {body} }}\n"}


@pytest.mark.parametrize("extra", [
    cls("WorkflowController", ""), cls("X", "void getWorkflowControls() {}"),
    cls("X", "void generateLimitReport() {}"), cls("X", "int separateLimit;"), cls("X", "int moderateLimit;"),
    cls("X", "void blockUser(long id) {}"), cls("X", "void blockAccount() {}"), cls("X", "void clockOut() {}"),
    cls("X", "void lockUserRow() {}"), cls("X", "int scrollThrottleMs;"), cls("X", "int githubRateLimitRemaining;"),
    {"src/main/resources/application.properties": "app.workflow.control.enabled=true\n"},
    {"pom.xml": "<project><dependencies><dependency><groupId>com.bucket4j</groupId><artifactId>bucket4j-core"
                "</artifactId></dependency></dependencies></project>"}])
def test_unrelated_or_unused_names_do_not_silence(tmp_path, extra):
    out = run(tmp_path, {**AUTH, **extra}, "JAVA-RES-002", "JAVA-DES-001")
    assert sorted(got(out), reverse=True) == BOTH


def test_an_unused_throttling_name_is_mentioned(tmp_path):
    out = run(tmp_path, {**AUTH, **cls("RateLimiterHelper", "")}, "JAVA-RES-002")
    assert "RateLimiterHelper" in out[0].description


@pytest.mark.parametrize("extra", [
    cls("RateLimitFilter", "", "implements jakarta.servlet.Filter"),
    cls("CaptchaInterceptor", "", "implements org.springframework.web.servlet.HandlerInterceptor"),
    {"src/main/webapp/WEB-INF/web.xml": "<web-app><filter><filter-name>d</filter-name><filter-class>"
                                        "org.eclipse.jetty.servlets.DoSFilter</filter-class></filter></web-app>"}])
def test_a_throttling_filter_silences(tmp_path, extra):
    assert not run(tmp_path, {**AUTH, **extra}, "JAVA-RES-002", "JAVA-DES-001")


def test_a_lockout_one_call_from_the_login_handler(tmp_path):
    files = java('Svc svc; @PostMapping("/login") public void login(@RequestBody String b) { svc.in(b); }')
    files.update(cls("Svc", "Object loginAttemptService; void in(String b) { loginAttemptService.hashCode(); }"))
    assert not run(tmp_path, files, "JAVA-RES-002")


@pytest.mark.parametrize("params", [
    "@PathVariable Long id", "@RequestParam int id", "@RequestParam char id", "@RequestParam boolean id",
    "@PathVariable java.util.UUID id", "@RequestParam Kind id"])
def test_res004_a_typed_value_cannot_carry_a_pattern(tmp_path, params):
    files = handler('String t = String.valueOf(id); t.split(t); return "x".replaceAll("a" + id, "v");', params)
    files.update({"src/main/java/app/Kind.java": "package app;\npublic enum Kind { A }\n"})
    assert not run(tmp_path, files, "JAVA-RES-004")


@pytest.mark.parametrize("body,params", [
    ('q = SEPS.get(q); return "a".split(q);', "@RequestParam String q"),
    ('return "a".split(q);', '@RequestParam @jakarta.validation.constraints.Pattern(regexp="[,;|]") String q'),
    ('return "a".split(q);', "@RequestParam Custom q"),
    ('return names.stream().filter(n -> n.matches(q)).count();',
     "@RequestParam String q, @RequestParam java.util.List<String> names")])
def test_res004_restricted_or_unknown_is_review(tmp_path, body, params):
    assert got(run(tmp_path, handler(body, params), "JAVA-RES-004")) == [("JAVA-RES-004", "REVIEW")]


def test_res004_map_lookup_is_not_the_request_value(tmp_path):
    assert not run(tmp_path, handler('return "a".split(SEPS.get(p));'), "JAVA-RES-004")


def service(guard, use, params="@RequestParam String q", arg="q"):
    files = java(f'S s; @GetMapping("/a") public Object a({params}) {{ {guard} return s.find({arg}); }}')
    files.update(java(f"public Object find({params.split()[-2]} {arg}) {{ {use} }}", name="S", ann=""))
    return files


def test_res004_minimum_length_guard_does_not_hide_the_service(tmp_path):
    files = service("if (q.length() < 3) return null;", "return Pattern.compile(q);")
    assert got(run(tmp_path, files, "JAVA-RES-004")) == [("JAVA-RES-004", "REVIEW")]


@pytest.mark.parametrize("guard", [
    "if (size < 10) size = 10;", "if (size < 10) return null;", "for (int i = 0; i < size; i++) {}",
    "int n = size < 10 ? 10 : size;"])
def test_res003_lower_bound_is_no_cap(tmp_path, guard):
    body = f'@GetMapping("/a") public Object a(@RequestParam int size) {{ {guard} return PageRequest.of(0, size); }}'
    assert got(run(tmp_path, java(body), "JAVA-RES-003")) == [("JAVA-RES-003", "REVIEW")]


@pytest.mark.parametrize("guard", [
    "if (size > 100) size = 100;", "if (size < 0 || size > 100) return null;", "if (!(size <= 100)) return null;",
    "size = size > 100 ? 100 : size;", "if (size <= 100) { return PageRequest.of(0, size); } size = 100;"])
def test_res003_upper_bound_is_a_cap(tmp_path, guard):
    body = f'@GetMapping("/a") public Object a(@RequestParam int size) {{ {guard} return PageRequest.of(0, size); }}'
    assert not run(tmp_path, java(body), "JAVA-RES-003")


def fetch(body, params="@RequestParam String q"):
    return java(f'@GetMapping("/a") public Object a({params}) throws Exception {{ {body} }}')


@pytest.mark.parametrize("body", [
    'return new java.io.File("/data/a.txt").toURI().toURL().openStream();',
    'java.io.File f = new java.io.File(q); java.net.URL u = f.toURI().toURL(); return u.openStream();',
    'return java.nio.file.Paths.get("a").toUri().toURL().openStream();',
    'return new java.net.URL("file", "", q).openStream();',
    'String s = "file:///etc/x"; return new java.net.URL(s).openConnection();'])
def test_res005_local_files(tmp_path, body):
    assert not run(tmp_path, fetch(body), "JAVA-RES-005")


CLIENT = "java.net.http.HttpClient c = java.net.http.HttpClient.newHttpClient(); "


@pytest.mark.parametrize("body", [
    CLIENT + "return c.sendAsync(null, null).get(5, java.util.concurrent.TimeUnit.SECONDS);",
    CLIENT + "return c.sendAsync(null, null).orTimeout(5, java.util.concurrent.TimeUnit.SECONDS).join();"])
def test_res005_bounded_wait_is_review(tmp_path, body):
    assert got(run(tmp_path, fetch(body), "JAVA-RES-005")) == [("JAVA-RES-005", "REVIEW")]


def test_res005_jvm_argument_in_the_build_is_review(tmp_path):
    files = fetch('RestTemplate r = new RestTemplate(); return r.getForObject(q, String.class);')
    files["build.gradle"] = "bootRun { jvmArgs '-Dsun.net.client.defaultReadTimeout=5000' }\n"
    assert got(run(tmp_path, files, "JAVA-RES-005")) == [("JAVA-RES-005", "REVIEW")]


def post(params, body):
    return java(f'@PostMapping("/u") public void u({params}) throws Exception {{ {body} }}', head=UPLOAD)


@pytest.mark.parametrize("params,body", [
    ("MultipartFile f", "java.nio.file.Path p = java.nio.file.Files.createTempFile(\"a\", \"b\");"
     " java.nio.file.Files.copy(f.getInputStream(), p); new ZipFile(p.toFile());"),
    ("MultipartFile f", "java.io.File t = java.io.File.createTempFile(\"a\", \"b\");"
     " java.io.FileOutputStream o = new java.io.FileOutputStream(t); o.write(f.getBytes()); new ZipFile(t);"),
    ("java.io.InputStream in", "new GZIPInputStream(in);"),
    ("org.springframework.http.HttpEntity<byte[]> e",
     "new GZIPInputStream(new java.io.ByteArrayInputStream(e.getBody()));")])
def test_res006_copied_file_and_raw_body(tmp_path, params, body):
    assert got(run(tmp_path, post(params, body), "JAVA-RES-006")) == [("JAVA-RES-006", "REVIEW")]


def test_res006_jaxrs_entity(tmp_path):
    files = {"src/main/java/app/R.java": "package app;\nimport jakarta.ws.rs.*;\nimport java.util.zip.*;\n"
             "@Path(\"/r\")\npublic class R { @POST public void u(java.io.InputStream in) throws Exception "
             "{ new GZIPInputStream(in); } }\n"}
    assert got(run(tmp_path, files, "JAVA-RES-006")) == [("JAVA-RES-006", "REVIEW")]


def test_consume001_through_a_string_builder(tmp_path):
    files = java('JdbcTemplate jdbc; RestTemplate rest; @GetMapping("/a") public void a() {'
                 ' String v = rest.getForObject("http://x.test", String.class);'
                 ' StringBuilder sb = new StringBuilder("select "); sb.append(v); jdbc.execute(sb.toString()); }',
                 head=HEAD)
    assert got(run(tmp_path, files, "JAVA-CONSUME-001")) == [("JAVA-CONSUME-001", "REVIEW")]


def test_consume002_lax_instance(tmp_path):
    files = java("void a(Object b) { b.setRedirectStrategy(LaxRedirectStrategy.INSTANCE); }", ann="",
                 head="import org.apache.http.impl.client.LaxRedirectStrategy;")
    assert got(run(tmp_path, files, "JAVA-CONSUME-002")) == [("JAVA-CONSUME-002", None)]


def test_res005_a_reassigned_url_is_not_taken_as_local(tmp_path):
    body = ('java.net.URL u = new java.io.File("a").toURI().toURL(); u = new java.net.URL(q);'
            ' return u.openStream();')
    assert got(run(tmp_path, fetch(body), "JAVA-RES-005")) == [("JAVA-RES-005", "REVIEW")]


def test_res005_bounded_wait_with_a_unit_variable(tmp_path):
    body = CLIENT + "java.util.concurrent.TimeUnit unit = null; return c.sendAsync(null, null).get(5, unit);"
    assert got(run(tmp_path, fetch(body), "JAVA-RES-005")) == [("JAVA-RES-005", "REVIEW")]


# -- an exemption needs positive proof

def size_route(body, extra=""):
    return java(extra + f' @GetMapping("/s") public Object s(@RequestParam int size) {{ {body} }}')


@pytest.mark.parametrize("body,extra", [
    ("return PageRequest.of(0, Math.max(size, 1));", ""),
    ("size = Math.max(size, 1); return PageRequest.of(0, size);", ""),
    ("int s2 = Math.max(1, size); return PageRequest.of(0, s2);", ""),
    ("return PageRequest.of(0, pageSize(size));", "int pageSize(int s) { return Math.max(s, 10); }"),
    ("Math.min(size, 100); return PageRequest.of(0, size);", ""),
    ("Preconditions.checkArgument(size > 0); return PageRequest.of(0, size);", ""),
    ("validator.validate(size); return PageRequest.of(0, size);", ""),
    ("return PageRequest.of(0, Math.min(size, size + 1));", "")])
def test_res003_a_lower_bound_or_an_unread_call_is_no_cap(tmp_path, body, extra):
    assert got(run(tmp_path, size_route(body, extra), "JAVA-RES-003")) == [("JAVA-RES-003", "REVIEW")]


@pytest.mark.parametrize("body,extra", [
    ("return PageRequest.of(0, Math.max(1, Math.min(size, 100)));", ""),
    ("size = Math.min(Math.max(size, 1), 100); return PageRequest.of(0, size);", ""),
    ("int s2 = Math.min(size, 100); return PageRequest.of(0, s2);", ""),
    ("return PageRequest.of(0, Math.clamp(size, 1, 100));", ""),
    ("size = clamp(size); return PageRequest.of(0, size);", ""),
    ("return PageRequest.of(0, pageSize(size));", "int pageSize(int s) { return Math.min(s, 100); }"),
    ("check(size); return PageRequest.of(0, size);",
     "void check(int s) { if (s > 100) throw new IllegalArgumentException(); }"),
    ("Preconditions.checkArgument(size <= 100); return PageRequest.of(0, size);", "")])
def test_res003_a_bound_from_above_is_a_cap(tmp_path, body, extra):
    assert not run(tmp_path, size_route(body, extra), "JAVA-RES-003")


def test_res003_range_with_only_a_minimum_is_no_cap(tmp_path):
    files = java('@GetMapping("/s") public Object s(@RequestParam @Range(min = 1) int size) '
                 '{ return PageRequest.of(0, size); }')
    assert got(run(tmp_path, files, "JAVA-RES-003")) == [("JAVA-RES-003", "REVIEW")]


def test_res003_filter_does_not_limit_find_all(tmp_path):
    files = java('UserRepository users; @GetMapping("/a") public Object a() '
                 '{ return users.findAll().stream().filter(u -> u != null).toList(); }')
    assert got(run(tmp_path, files, "JAVA-RES-003")) == [("JAVA-RES-003", "REVIEW")]


@pytest.mark.parametrize("body,extra", [
    ("return buildUrl(q).openStream();", "java.net.URL buildUrl(String q) throws Exception "
     "{ return new java.net.URL(q); }"),
    ("java.net.URL u = buildUrl(q); return u.openConnection().getInputStream();",
     "java.net.URL buildUrl(String q) throws Exception { return new java.net.URL(q); }"),
    ("return props.getEndpoint().openConnection().getInputStream();", ""),
    ("return java.net.URL.of(java.net.URI.create(q), null).openStream();", ""),
    ("java.net.URL u = URLS.get(q); return u.openStream();", "static java.util.Map<String, java.net.URL> URLS;"),
    ("java.net.URL u = find(q).orElseThrow(); return u.openStream();", ""),
    ('return new java.net.URL("ftp://host/" + q).openStream();', ""),
    ("return getResource(q).openStream();", "java.net.URL getResource(String q) throws Exception "
     "{ return new java.net.URL(q); }")])
def test_res005_a_url_of_unknown_origin_is_not_local(tmp_path, body, extra):
    files = java(extra + f' @GetMapping("/a") public Object a(@RequestParam String q) throws Exception {{ {body} }}')
    assert "JAVA-RES-005" in [f.check_id for f in run(tmp_path, files)]


@pytest.mark.parametrize("body", [
    'return A.class.getResource("/a").openStream();',
    'return new org.springframework.core.io.ClassPathResource("a").getURL().openStream();',
    'return new java.net.URL("file:/tmp/" + q).openStream();'])
def test_res005_a_known_file_url_is_local(tmp_path, body):
    files = java(f'@GetMapping("/a") public Object a(@RequestParam String q) throws Exception {{ {body} }}')
    assert not run(tmp_path, files, "JAVA-RES-005")


@pytest.mark.parametrize("body", [
    "store.createBucket(b);", "String n = props.getBucket();", "s3.putObject(bucket, b, b);"])
def test_res002_a_storage_bucket_is_no_rate_limit(tmp_path, body):
    files = java(LOGIN + f' @PostMapping("/register") public void register(@RequestBody String b) {{ {body} }}')
    assert [f.check_id for f in run(tmp_path, files, "JAVA-RES-002", "JAVA-DES-001")] == [
        "JAVA-RES-002", "JAVA-DES-001"]


@pytest.mark.parametrize("make", ["Bucket bucket = make();", "var bucket = make();"])
def test_res002_a_bucket4j_bucket_is_a_rate_limit(tmp_path, make):
    files = java(f'@PostMapping("/login") public String login(@RequestBody String b) {{ {make} '
                 'if (!bucket.tryConsume(1)) return null; return b; }', head=WEB + "import io.github.bucket4j.Bucket;")
    assert not run(tmp_path, files, "JAVA-RES-002")


@pytest.mark.parametrize("cls,body", [
    ("UserClient", "int maxRetries = 3;"), ("AuthService", "RetryTemplate.builder().maxAttempts(3).build();"),
    ("UserService", "redis.opsForValue().increment(\"views\");")])
def test_res002_retry_settings_and_other_counters_are_no_login_limit(tmp_path, cls, body):
    files = {**java(f'{cls} s; @PostMapping("/login") public String login(@RequestBody String b) '
                    '{ return s.login(b); }'),
             **java(f"org.springframework.data.redis.core.StringRedisTemplate redis; "
                    f"public String login(String b) {{ {body} return b; }}", name=cls, ann="@Service")}
    assert got(run(tmp_path, files, "JAVA-RES-002")) == [("JAVA-RES-002", "REVIEW")]


def test_res004_only_pattern_quote_makes_a_value_literal(tmp_path):
    files = java('@GetMapping("/a") public void a(@RequestParam String q) { Pattern.compile(shell.quote(q)); }')
    assert got(run(tmp_path, files, "JAVA-RES-004")) == [("JAVA-RES-004", "REVIEW")]


def test_res006_the_compressed_size_is_no_cap(tmp_path):
    body = "if (f.getSize() > MAX_SIZE) throw new IOException(); new ZipInputStream(f.getInputStream());"
    assert got(run(tmp_path, post("MultipartFile f", body), "JAVA-RES-006")) == [("JAVA-RES-006", "REVIEW")]


# -- RES-005: jar: URLs, lookups opened in one expression, one connection at a time

def route(body, extra=""):
    return java(extra + f' @GetMapping("/a") public Object a(@RequestParam String q) throws Exception {{ {body} }}')


@pytest.mark.parametrize("body", [
    'return new java.net.URL("jar:" + new java.io.File("/opt/p.jar").toURI().toURL() + "!/a").openStream();',
    'java.io.File j = new java.io.File("p.jar"); java.net.URL x = new java.net.URL("jar:" + j.toURI() + "!/a");'
    ' return x.openStream();',
    'java.io.File j = new java.io.File("p.jar"); String s = "jar:" + j.toURI().toString() + "!/a";'
    ' return new java.net.URL(s).openConnection();',
    'return new java.net.URL("jar:" + "file:/opt/p.jar!/a").openStream();',
    'return new java.net.URL("jar", "", "file:/opt/p.jar!/a").openStream();'])
def test_res005_jar_around_a_local_file(tmp_path, body):
    assert not run(tmp_path, route(body), "JAVA-RES-005")


@pytest.mark.parametrize("body", [
    'return new java.net.URL("jar:" + q + "!/a").openStream();',
    'return new java.net.URL("jar:" + new java.net.URL(q) + "!/a").openStream();',
    'return new java.net.URL("jar", "", q).openStream();'])
def test_res005_jar_around_the_unknown_is_review(tmp_path, body):
    assert got(run(tmp_path, route(body), "JAVA-RES-005")) == [("JAVA-RES-005", "REVIEW")]


def test_res005_jar_around_http_is_not_local(tmp_path):
    body = 'return new java.net.URL("jar:" + "http://h.test/p.jar!/a").openStream();'
    assert got(run(tmp_path, route(body), "JAVA-RES-005")) == [("JAVA-RES-005", None)]


@pytest.mark.parametrize("body,extra", [
    ("return URLS.get(q).openStream();", "static java.util.Map<String, java.net.URL> URLS;"),
    ("return find(q).orElseThrow().openStream();",
     "java.util.Optional<java.net.URL> find(String s) { return java.util.Optional.empty(); }"),
    ("return mirrors.get(0).openConnection().getInputStream();", "java.util.List<java.net.URL> mirrors;"),
    ("return mirrors.stream().findFirst().get().openStream();", "java.util.List<java.net.URL> mirrors;"),
    ("var u = URLS.get(q); return u.openStream();", "static java.util.Map<String, java.net.URL> URLS;"),
    ("return registry.lookup(q).openStream();", ""),
    ("return registry.lookup(q).openConnection().getInputStream();", "")])
def test_res005_a_url_looked_up_and_opened_at_once_is_review(tmp_path, body, extra):
    assert got(run(tmp_path, route(body, extra), "JAVA-RES-005")) == [("JAVA-RES-005", "REVIEW")]


@pytest.mark.parametrize("body,extra", [
    ("return SOURCES.get(q).openStream();", "static java.util.Map<String, ByteSource> SOURCES;"),
    ("return find(q).orElseThrow().openStream();",
     "java.util.Optional<ByteSource> find(String s) { return java.util.Optional.empty(); }"),
    ("return items.get(0).openStream();", "java.util.List<FileItemStream> items;"),
    ("return Resources.asByteSource(q).openStream();", ""),
    ("return registry.openConnection(q);", ""),
    ("return pool.get(q).openConnection();", "java.util.Map<String, Broker> pool;")])
def test_res005_another_type_with_the_same_method_is_no_url(tmp_path, body, extra):
    assert not run(tmp_path, route(body, extra), "JAVA-RES-005")


SAFE = ('@GetMapping("/s") public Object s() throws Exception { java.net.URLConnection c = '
        'new java.net.URL("http://a.test").openConnection(); c.setConnectTimeout(1); c.setReadTimeout(1);'
        ' return c.getInputStream(); } ')


@pytest.mark.parametrize("body", [
    'java.net.URLConnection c = new java.net.URL("http://b.test").openConnection(); return c.getInputStream();',
    'java.net.URLConnection d = new java.net.URL("http://b.test").openConnection(); return d.getInputStream();',
    'return new java.net.URL("http://b.test").openConnection().getInputStream();'])
def test_res005_another_connections_timeouts_silence_nothing(tmp_path, body):
    out = run(tmp_path, java(SAFE + f'@GetMapping("/b") public Object b() throws Exception {{ {body} }}'),
              "JAVA-RES-005")
    assert got(out) == [("JAVA-RES-005", None)]


OPEN = 'java.net.URLConnection c = new java.net.URL("http://b.test").openConnection(); '
TIMED = "c.setConnectTimeout(1); c.setReadTimeout(1); "


@pytest.mark.parametrize("body,extra", [
    (OPEN + "tune(c); return c.getInputStream();",
     "void tune(java.net.URLConnection x) { x.setConnectTimeout(1); x.setReadTimeout(1); }"),
    ('return tune(new java.net.URL("http://b.test").openConnection()).getInputStream();',
     "java.net.URLConnection tune(java.net.URLConnection x) "
     "{ x.setConnectTimeout(1); x.setReadTimeout(1); return x; }"),
    (OPEN + "java.net.HttpURLConnection h = (java.net.HttpURLConnection) c; h.setConnectTimeout(1);"
     " h.setReadTimeout(1); return h.getInputStream();", ""),
    (OPEN + "if (c instanceof java.net.HttpURLConnection h) { h.setConnectTimeout(1); h.setReadTimeout(1); }"
     " return c.getInputStream();", ""),
    ("java.net.URLConnection c = null; try { c = new java.net.URL(\"http://b.test\").openConnection(); "
     + TIMED + "return c.getInputStream(); } finally {}", ""),
    (OPEN + TIMED + 'c = new java.net.URL("http://c.test").openConnection(); ' + TIMED
     + "return c.getInputStream();", ""),
    ('conn = new java.net.URL("http://b.test").openConnection(); tune(); return conn.getInputStream();',
     "java.net.URLConnection conn; void tune() { conn.setConnectTimeout(1); conn.setReadTimeout(1); }")])
def test_res005_timeouts_on_that_connection(tmp_path, body, extra):
    assert not run(tmp_path, route(body, extra), "JAVA-RES-005")


@pytest.mark.parametrize("body,extra", [
    (OPEN + TIMED + 'c = new java.net.URL("http://c.test").openConnection(); return c.getInputStream();', ""),
    (OPEN + "tune(c); return c.getInputStream();", "void tune(java.net.URLConnection x) { x.getDate(); }"),
    (OPEN + "other.apply(c); return c.getInputStream();", ""),
    ('return other.wrap(new java.net.URL("http://b.test").openConnection());', ""),
    (OPEN + "Object[] all = { c }; return c.getInputStream();", ""),
    ('conn = new java.net.URL("http://b.test").openConnection(); return conn.getInputStream();',
     "java.net.URLConnection conn; void t(java.net.URL u) throws Exception "
     "{ java.net.URLConnection conn = u.openConnection(); conn.setConnectTimeout(1); conn.setReadTimeout(1); }")])
def test_res005_a_connection_that_cannot_be_told(tmp_path, body, extra):
    out = run(tmp_path, route(body, extra), "JAVA-RES-005")
    assert out and all(f.confidence == "REVIEW" for f in out)


FACTORY = "org.springframework.http.client.SimpleClientHttpRequestFactory"


@pytest.mark.parametrize("body,extra", [
    (f"{FACTORY} f = new {FACTORY}(); f.setReadTimeout(1); RestTemplate r = new RestTemplate();"
     " r.setRequestFactory(f); return r;", ""),
    ("RestTemplate r = new RestTemplate(); r.setRequestFactory(factory()); return r;",
     f"{FACTORY} factory() {{ {FACTORY} f = new {FACTORY}(); f.setReadTimeout(1); return f; }}"),
    ("RestTemplate r = new RestTemplate(); r.setRequestFactory(shared); return r;",
     f"{FACTORY} shared = new {FACTORY}(); void init() {{ shared.setConnectTimeout(1); }}")])
def test_res005_rest_template_with_the_timed_factory(tmp_path, body, extra):
    assert not run(tmp_path, route(body, extra), "JAVA-RES-005")


@pytest.mark.parametrize("body", [
    f"{FACTORY} f = new {FACTORY}(); f.setReadTimeout(1); RestTemplate r = new RestTemplate();"
    f" r.setRequestFactory(new {FACTORY}()); return r.getForObject(q, String.class);",
    f"{FACTORY} f = new {FACTORY}(); f.setReadTimeout(1); {FACTORY} g = new {FACTORY}();"
    " RestTemplate r = new RestTemplate(); r.setRequestFactory(g); return r.getForObject(q, String.class);"])
def test_res005_rest_template_with_another_factory_is_review(tmp_path, body):
    assert got(run(tmp_path, route(body), "JAVA-RES-005")) == [("JAVA-RES-005", "REVIEW")]
