"""The injection rules on real-code shapes: a host that is not request input is never certain, a
sink name on a value of unknown type does not bring in another family, and the rules run in live
scans beside the older Spring checks without reporting one line twice."""
from __future__ import annotations

import pytest

from checks.javaengine import project, rules_taint
from core.registry import get_analyzer
from languages.java import engine_analyzers as E
from tests.javaengine_util import fresh_model, write_tree
from tests.test_java_ssrf_configured_base import FIELDS, IMPORTS, OTHER, PROPS, SRC, check

HELPERS = """
  static class Lookup { String base() { return null; }
    private String kept; String kept() { return kept; } void keep(String s) { kept = s; } }
  private String mine;
  void viaField(String i) { rest.getForObject(mine + "/x/" + i, String.class); }
  private Lookup lookup;
  String join(String b, String i) { return b + "/x/" + i; }
  void call(String b, String i) { rest.getForObject(b + "/x/" + i, String.class); }
  void outer(String b, String i) { call(b, i); }
  void trimmed(String b, String i) { rest.getForObject(b.trim() + "/x/" + i, String.class); }
  void glued(String b, String i) { rest.getForObject(b + i, String.class); }
  void open(String u) { rest.getForObject(u, String.class); }
  String pick(String a, String b) { if (a.isEmpty()) return b; return "https://api.example.com/" + a; }
"""


@pytest.mark.parametrize("body", [
    "call(base, id);",
    "outer(base, id);",
    "trimmed(base, id);",
    'call("https://api.example.com", id);',
    'call(System.getenv("API"), id);',
    "call(lookup.base(), id);",
    "rest.getForObject(join(base, id), String.class);",
    "open(join(base, id));",
    'open("https://api.example.com/" + id);',
    "rest.getForObject(pick(id, base), String.class);",
    'rest.getForObject(pick(id, "https://b.example.com/"), String.class);',
    'rest.getForObject(System.getenv("API") + "/x/" + id, String.class);',
    'rest.getForObject(System.getProperty("api", "https://b.example.com") + "/x/" + id, String.class);',
    'rest.getForObject(lookup.base() + "/x/" + id, String.class);',
    'rest.getForObject(lookup.kept() + "/x/" + id, String.class);',
    "viaField(id);",
    'rest.getForObject(join(base, id) + "&q=" + q, String.class);',
    'String b = lookup.base(); rest.getForObject(b + "/x/" + id, String.class);',
    'rest.getForObject("/x/" + id, String.class);',
    'String u = base; u += "/x/"; u += id; rest.getForObject(u, String.class);',
    'String u = "https://api.example.com"; u += "/x/"; u += id; rest.getForObject(u, String.class);',
    'rest.getForObject(new StringBuilder(base).append("/x/").append(id).toString(), String.class);',
    'StringBuilder b = new StringBuilder(base); b.append("/x/"); b.append(id); '
    "rest.getForObject(b.toString(), String.class);",
    'StringBuilder b = new StringBuilder(); b.append("https://api.example.com").append("/x/").append(id); '
    "String u = b.toString(); rest.getForObject(u, String.class);",
    'StringBuilder b = new StringBuilder(64); b.append("https://api.example.com/"); '
    'for (String s : id.split(",")) { b.append(s); } rest.getForObject(b.toString(), String.class);',
])
def test_a_host_that_is_not_request_input_is_review(tmp_path, body):
    found = check(tmp_path, body, members=HELPERS)
    assert found, "the flow must still be reported"
    assert [f.confidence for f in found if f.confidence != "REVIEW"] == [], [f.description for f in found]
    assert "the request controls the path or query" in found[0].description


@pytest.mark.parametrize("body", [
    "call(q, id);",
    "outer(q, id);",
    "trimmed(q, id);",
    'call("https://" + q, id);',
    "glued(lookup.base(), id);",
    "open(join(q, id));",
    "open(q);",
    "lookup.keep(q); rest.getForObject(lookup.kept() + \"/x/\" + id, String.class);",
    "mine = q; viaField(id);",
    "rest.getForObject(pick(id, q), String.class);",
    "rest.getForObject(pick(id, base) + q, String.class);",
    "String u = pick(id, base); u += q; rest.getForObject(u, String.class);",
    'call(base, id); call(q, id);',
    'rest.getForObject(lookup.base() + id, String.class);',
    'rest.getForObject(lookup.base() + ":" + id + "/x", String.class);',
    'rest.getForObject(lookup.base() + "//" + id, String.class);',
    'rest.getForObject(base + "//" + id, String.class);',
    'rest.getForObject(System.getProperty("api", q) + "/x", String.class);',
    'rest.getForObject("/" + q, String.class);',
    'String u = "https://a.example.com"; u += q; rest.getForObject(u, String.class);',
    'String u = "https://"; if (id.isEmpty()) { u += "a.example.com/"; } u += q; rest.getForObject(u, String.class);',
    'String u = base; if (id.isEmpty()) { u = q; } u += "/x/"; rest.getForObject(u, String.class);',
    'rest.getForObject(new StringBuilder(base).append(q).toString(), String.class);',
    'StringBuilder b = new StringBuilder("https://"); b.append(q).append("/x/"); '
    "rest.getForObject(b.toString(), String.class);",
    'StringBuilder b = new StringBuilder("https://api.example.com"); String s = b.append(q).toString(); '
    "rest.getForObject(s, String.class);",
    'StringBuilder b = new StringBuilder("https://a.example.com/"); b.setLength(0); b.append(q); '
    "rest.getForObject(b.toString(), String.class);",
    'StringBuilder b = new StringBuilder("/x/" + id); b.insert(0, q); rest.getForObject(b.toString(), String.class);',
    'StringBuilder b = new StringBuilder("https://"); if (id.isEmpty()) { b.append("a.example.com/"); } b.append(q); '
    "rest.getForObject(b.toString(), String.class);",
])
def test_a_host_the_request_can_move_stays_certain(tmp_path, body):
    found = check(tmp_path, body, members=HELPERS)
    assert ("high", None) in [(f.severity, f.confidence) for f in found], [f.description for f in found]


def injected(tmp_path, files):
    write_tree(tmp_path, files)
    model = fresh_model(tmp_path)
    return [f for f in rules_taint.check(model, E._discover(model)) if f.check_id in rules_taint._TITLES]


def controller(imports, fields, body):
    return {SRC + "C.java": "package com.example;\nimport org.springframework.web.bind.annotation.*;\n" + imports
            + "@RestController\npublic class C extends Base {\n" + fields
            + '  @GetMapping("/a") Object a(@RequestParam int page, @RequestParam String q) throws Exception {\n    '
            + body + "\n  }\n}\n"}


def test_a_spring_data_page_is_not_an_opened_url(tmp_path):
    found = injected(tmp_path, controller(
        "import org.springframework.data.domain.*;\n", "  private ItemRepository items;\n",
        "Page<Item> found = items.findByName(q, PageRequest.of(page, 10));\n"
        "    return found.map(Item::getId).getContent();"))
    assert found == [], [f.description for f in found]


def test_get_content_counts_only_on_a_url(tmp_path):
    found = injected(tmp_path, controller("import java.net.URL;\n", "", "return client().send(q).getContent();"))
    assert found == [], [f.description for f in found]
    found = injected(tmp_path, controller("import java.net.URL;\n", "", "return new URL(q).getContent();"))
    assert [(f.check_id, f.confidence) for f in found] == [("JAVA-SSRF-001", None)]


@pytest.mark.parametrize("imports, rules", [
    ("", ["JAVA-INJ-001"]),
    ("import org.springframework.jdbc.core.JdbcTemplate;\n", ["JAVA-INJ-001"]),
    ("import org.springframework.web.client.RestTemplate;\n", ["JAVA-INJ-001", "JAVA-SSRF-001"]),
    ("import org.springframework.web.client.*;\n", ["JAVA-INJ-001", "JAVA-SSRF-001"]),
])
def test_execute_on_an_unknown_receiver(tmp_path, imports, rules):
    found = injected(tmp_path, controller(imports, "", 'getTemplate().execute("delete from t where a = " + q);'
                                                       " return null;"))
    assert sorted(f.check_id for f in found) == rules
    assert {f.confidence for f in found} == {"REVIEW"}


@pytest.mark.parametrize("imports, call", [
    ("import org.jsoup.Jsoup;\n", "Jsoup.connect(q).get();"),
    ("import org.apache.http.client.fluent.Request;\n", "Request.Get(q).execute();"),
    ("import org.apache.hc.client5.http.fluent.Request;\n", "Request.post(q).execute();"),
    ("import com.squareup.okhttp.*;\n", "new Request.Builder().url(q).build();"),
    ("import java.net.URL;\nimport javax.imageio.ImageIO;\n", "ImageIO.read(new URL(q));"),
    ("import java.net.*;\nimport org.apache.commons.io.IOUtils;\n", "IOUtils.toByteArray(URI.create(q));"),
    ("import java.net.*;\nimport org.apache.commons.io.IOUtils;\n", 'IOUtils.toString(new URL(q), "UTF-8");'),
    ("import org.apache.commons.httpclient.methods.GetMethod;\n", "new GetMethod(q);"),
    ("import cn.hutool.http.HttpUtil;\n", "HttpUtil.get(q);"),
    ("import cn.hutool.http.HttpRequest;\n", "HttpRequest.post(q).execute();"),
])
def test_more_http_clients(tmp_path, imports, call):
    found = injected(tmp_path, controller(imports, "", call + " return null;"))
    assert [(f.check_id, f.confidence) for f in found] == [("JAVA-SSRF-001", None)]


@pytest.mark.parametrize("imports, call", [
    ("import java.io.File;\nimport javax.imageio.ImageIO;\n", 'ImageIO.read(new File("/srv/a.png"));'),
    ("import java.io.*;\nimport org.apache.commons.io.IOUtils;\n",
     "IOUtils.toByteArray(new ByteArrayInputStream(q.getBytes()));"),
    ("import java.io.*;\nimport javax.imageio.ImageIO;\n", "ImageIO.read(new ByteArrayInputStream(q.getBytes()));"),
    ("import org.apache.commons.io.IOUtils;\n", 'IOUtils.toString(q.getBytes(), "UTF-8");'),
])
def test_reading_a_stream_is_not_a_request(tmp_path, imports, call):
    found = injected(tmp_path, controller(imports, "", call + " return null;"))
    assert found == [], [f.description for f in found]


FILES = """package com.example;
import java.io.*;
class Files2 {
  static void write(String path, OutputStream out) throws IOException { new FileInputStream(path).transferTo(out); }
  static void write(byte[] data, String dir) throws IOException { new FileOutputStream(dir).write(data); }
  static void any(Object data, String dir) throws IOException { new FileOutputStream(dir).write(1); }
  static void any(byte[] data, String dir) throws IOException { new FileInputStream(dir); }
}
"""


def test_an_overload_the_arguments_cannot_reach_is_not_followed(tmp_path):
    files = controller("", "", "Files2.write(q, out(q)); return null;") | {SRC + "Files2.java": FILES}
    assert [f.line for f in injected(tmp_path, files)] == [4]


def test_overloads_that_may_be_meant_are_all_followed(tmp_path):
    files = controller("", "", "Files2.any(load(), q); return null;") | {SRC + "Files2.java": FILES}
    assert [f.line for f in injected(tmp_path, files)] == [6, 7]


SCOPED = """package com.example;
import org.springframework.jdbc.core.JdbcTemplate;
@Service class Items {
  private JdbcTemplate jdbc;
  @Scoped public void find(Query q) { jdbc.execute("select a from t where " + q.where); }
  public void inner(Query q) { this.find(q); }
}
class Query { public String where; public String getWhere() { return where; } }
"""
ASPECT = """package com.example;
@Aspect @Component class Scope {
  @Pointcut("@annotation(com.example.Scoped)") public void scoped() {}
  @%s public void before(JoinPoint jp%s) { apply(jp); }
  private void apply(JoinPoint jp) { %s }
}
"""


def scoped(tmp_path, call, advice, extra, body):
    files = controller("", f"  private Items items;\n  @GetMapping(\"/b\") void b(Query x) {{ {call}; }}\n", "return null;")
    files |= {SRC + "Items.java": SCOPED, SRC + "Scope.java": ASPECT % (advice, extra, body)}
    return [(f.check_id, f.confidence) for f in injected(tmp_path, files)]


WRITES = 'Object a = jp.getArgs()[0]; if (a instanceof Query) { Query x = (Query) a; x.setWhere(""); }'


@pytest.mark.parametrize("advice, extra", [
    ('Before("@annotation(s)")', ", Scoped s"), ('Before("scoped()")', ""),
    ('Around(value = "@annotation(Scoped)")', ""),
])
@pytest.mark.parametrize("body", [WRITES, "Object[] a = jp.getArgs(); a[0] = null; jp.proceed(a);",
                                  "for (Object a : jp.getArgs()) { ((Query) a).where = null; }"])
def test_an_aspect_that_rewrites_the_arguments_makes_it_review(tmp_path, advice, extra, body):
    assert scoped(tmp_path, "items.find(x)", advice, extra, body) == [("JAVA-INJ-001", "REVIEW")]


@pytest.mark.parametrize("call, advice, body", [
    ("items.find(x)", 'Before("scoped()")', "Object a = jp.getArgs()[0]; log.setText(a.toString()); jp.proceed();"),
    ("items.find(x)", 'After("scoped()")', WRITES),
    ("items.find(x)", 'Before("!@annotation(Scoped)")', WRITES),
    ("items.inner(x)", 'Before("scoped()")', WRITES),      # `this.find` skips the proxy
])
def test_other_aspects_change_nothing(tmp_path, call, advice, body):
    assert scoped(tmp_path, call, advice, "", body) == [("JAVA-INJ-001", None)]


HOSTED = "\n".join([
    "private void two(String a, String b) { rest.getForObject(a + \"/\" + b, String.class); }",
    "private void three(String a, String b) { rest.getForObject(a + \"/x/\" + b, String.class); }"])


@pytest.mark.parametrize("body", [
    'three(request.getServerName(), id);',
    'String h = request.getServerName(); rest.getForObject("http://" + h + "/x/" + id, String.class);',
    'rest.getForObject(org.springframework.web.servlet.support.ServletUriComponentsBuilder.fromCurrentContextPath()'
    '.toUriString() + "/x/" + id, String.class);',
    'String u = "https://a.example.com"; boolean z = id.isEmpty() && (u += "/") != null; u += q; '
    "rest.getForObject(u, String.class);",
    'String u = "https://a.example.com"; String z = id.isEmpty() ? (u += "/") : null; u += q; '
    "rest.getForObject(u, String.class);",
    'StringBuilder b = new StringBuilder(); boolean z = id.isEmpty() && b.append("https://a.example.com/") != null; '
    "b.append(q); rest.getForObject(b.toString(), String.class);",
    'two("https:", q);', 'two("", q);', 'two("https:/", q);', 'two("https://", q);',
])
def test_a_host_from_the_host_header_or_a_skipped_step_stays_certain(tmp_path, body):
    body = body.replace("request.", "((jakarta.servlet.http.HttpServletRequest) request).")
    found = check(tmp_path, "Object request = null; " + body if "request)" in body else body, members=HOSTED)
    assert ("high", None) in [(f.severity, f.confidence) for f in found], [f.description for f in found]


def test_a_constant_host_argument_is_still_review(tmp_path):
    found = check(tmp_path, 'three("https://a.example.com", q);', members=HOSTED)
    assert [f.confidence for f in found] == ["REVIEW"]


@pytest.mark.parametrize("call", [
    'java.net.URL u = C.class.getClassLoader().getResource("img/" + q); ImageIO.read(u);',
    'java.net.URL u = C.class.getResource("/img/" + q); u.openStream();',
])
def test_a_classpath_url_is_not_a_request(tmp_path, call):
    found = injected(tmp_path, controller("import javax.imageio.ImageIO;\n", "", call + " return null;"))
    assert "JAVA-SSRF-001" not in [f.check_id for f in found], [f.description for f in found]


def test_a_servlet_context_resource_is_still_a_path(tmp_path):
    found = injected(tmp_path, controller(
        "import javax.imageio.ImageIO;\n", "  @Autowired private jakarta.servlet.ServletContext context;\n",
        'ImageIO.read(context.getResource("/img/" + q)); return null;'))
    assert [(f.check_id, f.confidence) for f in found] == [("JAVA-PATH-001", None)]


HANDLER = "  @Scoped @GetMapping(\"/h\") void h(@RequestParam String c) { Runtime.getRuntime().exec(c); }\n"


@pytest.mark.parametrize("body, confidence", [
    ("Object[] a = jp.getArgs(); a[0] = clean(a[0]); return jp.proceed(a);", "REVIEW"),
    ("return jp.proceed(new Object[] {clean(jp.getArgs()[0])});", "REVIEW"),
    ("Object[] a = jp.getArgs(); log(a); return jp.proceed(a);", None),
    ('log(jp.getArgs()[0].toString().replaceAll("x", "y")); return jp.proceed();', None),
])
def test_an_aspect_around_the_handler_itself(tmp_path, body, confidence):
    files = controller("", HANDLER, "return null;") | {SRC + "Scope.java": ASPECT % ('Around("scoped()")', "", body)}
    assert [(f.check_id, f.confidence) for f in injected(tmp_path, files)] == [("JAVA-INJ-003", confidence)]


LIVE = ("package com.example;\nimport java.io.*;\nimport org.springframework.web.bind.annotation.*;\n"
        "@RestController\npublic class C {\n"
        '  @GetMapping("/ping") void ping(@RequestParam String host) throws Exception {\n'
        '    Runtime.getRuntime().exec("ping " + host);\n  }\n'
        "  void nightly(String name) throws Exception {\n    new ProcessBuilder(name).start();\n  }\n}\n")
POM = ("<project><groupId>a</groupId><artifactId>b</artifactId><dependencies><dependency>"
       "<groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId>"
       "</dependency></dependencies></project>")


def live(tmp_path):
    write_tree(tmp_path, {"pom.xml": POM, SRC + "C.java": LIVE})
    project.clear_cache()
    return get_analyzer("java", "spring")(tmp_path).analyze()


def line_of(text):
    return next(i for i, line in enumerate(LIVE.splitlines(), 1) if text in line)


def test_live_scan_reports_a_line_once_and_keeps_the_rest_of_the_old_findings(tmp_path):
    found = [(f.check_id, f.line) for f in live(tmp_path).findings if f.check_id in ("CMD-001", "JAVA-INJ-003")]
    assert sorted(found) == [("CMD-001", line_of("ProcessBuilder")), ("JAVA-INJ-003", line_of("getRuntime"))]


def test_old_findings_stay_when_the_injection_step_fails(tmp_path, monkeypatch):
    def crash(*_):
        raise ValueError("boom")
    monkeypatch.setattr(rules_taint, "check", crash)
    result = live(tmp_path)
    assert sorted(f.line for f in result.findings if f.check_id == "CMD-001") == [
        line_of("getRuntime"), line_of("ProcessBuilder")]
    assert "rules_taint" in result.degraded
