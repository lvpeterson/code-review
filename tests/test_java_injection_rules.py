"""Data-flow injection rules beyond SQL, command, path and SSRF."""
from __future__ import annotations

import time

import pytest

from core.registry import get_analyzer
from tests.javaengine_util import write_tree
from tests.test_java_rules_taint import HEAD, SRC, brief, check, line_of

IMPORTS = ("import jakarta.servlet.http.*;\nimport org.springframework.stereotype.Controller;\n"
           "import org.springframework.web.bind.annotation.*;\nimport java.util.*;\n")


def web(body, extra="", annotation="@RestController", imports=""):
    return (HEAD + IMPORTS + imports + annotation + "\npublic class C {\n" + extra + body + "\n}\n")


def run(tmp_path, text, **files):
    found, _ = check(tmp_path, {"C.java": text, **files})
    return found


def rules(found):
    return [(f.line, f.check_id, f.confidence) for f in found]


def expect(tmp_path, body, want, **kw):
    """`want`: [(text of the line, rule, confidence)]"""
    text = web(body, **kw)
    assert rules(run(tmp_path, text)) == [(line_of(text, n), r, c) for n, r, c in want]


def test_redirect_send_redirect(tmp_path):
    expect(tmp_path, '''
  @GetMapping("/a") void a(@RequestParam String u, HttpServletResponse r) throws Exception {
    r.sendRedirect(u); }
  @GetMapping("/b") void b(@RequestParam String u, HttpServletResponse r) throws Exception {
    r.sendRedirect("https://own.example/" + u); }
  @GetMapping("/c") void c(@RequestParam String u, HttpServletResponse r) throws Exception {
    r.sendRedirect("/users/" + u); }
  @GetMapping("/d") void d(@RequestParam String u, HttpServletResponse r) throws Exception {
    r.sendRedirect("/" + u); }
  @GetMapping("/e") void e(@RequestParam String u, HttpServletResponse r, HttpServletRequest q) throws Exception {
    r.sendRedirect(q.getContextPath() + "/x?n=" + u); }
  @GetMapping("/f") void f(@RequestParam String u, HttpServletResponse r) throws Exception {
    if (hosts.contains(u)) r.sendRedirect(u); }
  @GetMapping("/g") void g(@RequestParam String u, HttpServletResponse r) throws Exception {
    if (ALLOWED.contains(u)) r.sendRedirect(u); }
''', [("r.sendRedirect(u); }", "JAVA-REDIR-001", None),
      ('r.sendRedirect("/" + u)', "JAVA-REDIR-001", None),
      ("if (hosts.contains(u))", "JAVA-REDIR-001", "REVIEW")],
        extra='  List<String> hosts;\n  private static final Set<String> ALLOWED = Set.of("/a", "/b");')


def test_a_check_on_a_value_derived_from_the_target_is_review(tmp_path):
    expect(tmp_path, '''
  @GetMapping("/a") void a(@RequestParam String u, HttpServletResponse r) throws Exception {
    java.net.URL url = new java.net.URL(u);
    String host = url.getHost();
    if (host.endsWith(".example.com")) r.sendRedirect(u); }
''', [("sendRedirect", "JAVA-REDIR-001", "REVIEW")])


def test_redirect_view_name_location_header_and_response_entity(tmp_path):
    expect(tmp_path, '''
  @GetMapping("/a") String a(@RequestParam String u) {
    return "redirect:" + u; }
  @GetMapping("/b") String b(@RequestParam String u) {
    return "redirect:/owners/" + u; }
  @GetMapping("/c") void c(@RequestParam String u, HttpServletResponse r) {
    r.setHeader("Location", u); }
  @GetMapping("/d") Object d(@RequestParam String u) {
    return org.springframework.http.ResponseEntity.status(302).location(java.net.URI.create(u)).build(); }
  @GetMapping("/e") Object e(@RequestParam String u) {
    return new org.springframework.web.servlet.view.RedirectView(u); }
''', [('return "redirect:" + u', "JAVA-REDIR-001", None), ('r.setHeader("Location", u)', "JAVA-REDIR-001", None),
      (".location(", "JAVA-REDIR-001", None), ("new org.springframework", "JAVA-REDIR-001", None)],
        annotation="@Controller")


def test_view_name_injection_is_certain_only_with_thymeleaf(tmp_path):
    body = '''
  @GetMapping("/a") String a(@RequestParam String lang) {
    return "pages/" + lang; }
  @GetMapping("/b") String b(@RequestParam String lang) {
    return "pages/home"; }
  @GetMapping("/c") String c(@RequestParam String lang) {
    if (KNOWN.contains(lang)) return "p/" + lang;
    return "p"; }
'''
    extra = '  static final Set<String> KNOWN = Set.of("en", "fr");'
    text = web(body, extra=extra, annotation="@Controller")
    assert rules(run(tmp_path, text)) == [(line_of(text, '"pages/" + lang'), "JAVA-INJ-005", "REVIEW")]
    (tmp_path / "pom.xml").write_text(
        "<project><modelVersion>4.0.0</modelVersion><groupId>g</groupId><artifactId>a</artifactId>"
        "<version>1</version><dependencies><dependency><groupId>org.springframework.boot</groupId>"
        "<artifactId>spring-boot-starter-thymeleaf</artifactId></dependency></dependencies></project>")
    assert rules(run(tmp_path, text)) == [(line_of(text, '"pages/" + lang'), "JAVA-INJ-005", None)]


def test_expression_engines(tmp_path):
    expect(tmp_path, '''
  @GetMapping("/a") void a(@RequestParam String q) {
    new SpelExpressionParser().parseExpression(q); }
  @GetMapping("/b") void b(@RequestParam String q) {
    new SpelExpressionParser().parseExpression("1 + 1"); }
  @GetMapping("/c") void c(@RequestParam String q, javax.script.ScriptEngine engine) throws Exception {
    engine.eval(q); }
  @GetMapping("/d") void d(@RequestParam String q) {
    new groovy.lang.GroovyShell().evaluate(q); }
  @GetMapping("/e") void e(@RequestParam String q) {
    var w = lib.thing();
    w.parseExpression(q); }
''', [("parseExpression(q); }", "JAVA-INJ-004", None), ("engine.eval", "JAVA-INJ-004", None),
      ("evaluate(q)", "JAVA-INJ-004", None), ("w.parseExpression", "JAVA-INJ-004", "REVIEW")],
        imports="import org.springframework.expression.spel.standard.SpelExpressionParser;\n")


def test_template_from_input(tmp_path):
    expect(tmp_path, '''
  @GetMapping("/a") void a(@RequestParam String q) throws Exception {
    new freemarker.template.Template("t", new java.io.StringReader(q), null); }
  @GetMapping("/b") void b(@RequestParam String q) throws Exception {
    new freemarker.template.Template(q, new java.io.StringReader("x"), null); }
  @GetMapping("/c") void c(@RequestParam String q, org.thymeleaf.TemplateEngine engine) {
    engine.process(q, null); }
''', [('new java.io.StringReader(q)', "JAVA-INJ-005", None), ("engine.process", "JAVA-INJ-005", "REVIEW")])


def test_ldap_xpath_jndi_and_header(tmp_path):
    expect(tmp_path, '''
  @GetMapping("/a") void a(@RequestParam String q, javax.naming.directory.DirContext d) throws Exception {
    d.search("o=x", "(uid=" + q + ")", null); }
  @GetMapping("/b") void b(@RequestParam String q, javax.naming.directory.DirContext d) throws Exception {
    d.search("o=x", "(uid={0})", new Object[] {q}, null); }
  @GetMapping("/c") void c(@RequestParam String q, javax.naming.directory.DirContext d) throws Exception {
    d.search("o=x", "(uid=" + org.springframework.ldap.support.LdapEncoder.filterEncode(q) + ")", null); }
  @GetMapping("/d") void d(@RequestParam String q, javax.xml.xpath.XPath x) throws Exception {
    x.evaluate("//u[@n='" + q + "']", (Object) null); }
  @GetMapping("/e") void e(@RequestParam String q) throws Exception {
    new javax.naming.InitialContext().lookup(q); }
  @GetMapping("/f") void f(@RequestParam String q) throws Exception {
    new javax.naming.InitialContext().lookup("java:comp/env/" + q); }
  @GetMapping("/g") void g(@RequestParam String q, HttpServletResponse r) {
    r.setHeader("Set-Cookie", q); }
''', [('"(uid=" + q', "JAVA-INJ-006", None), ("x.evaluate", "JAVA-INJ-006", None),
      ("lookup(q)", "JAVA-INJ-007", None), ('r.setHeader("Set-Cookie"', "JAVA-INJ-008", "REVIEW")])


def test_xss_from_a_servlet_writer(tmp_path):
    expect(tmp_path, '''
  @GetMapping("/a") void a(@RequestParam String q, HttpServletResponse r) throws Exception {
    r.setContentType("text/html");
    r.getWriter().write("<p>" + q); }
  @GetMapping("/b") void b(@RequestParam String q, HttpServletResponse r) throws Exception {
    r.setContentType("application/json");
    r.getWriter().write("{" + q); }
  @GetMapping("/c") void c(@RequestParam String q, HttpServletResponse r) throws Exception {
    java.io.PrintWriter out = r.getWriter();
    out.println(q); }
  @GetMapping("/d") void d(@RequestParam String q, HttpServletResponse r) throws Exception {
    r.setContentType("text/html");
    r.getWriter().print(org.springframework.web.util.HtmlUtils.htmlEscape(q)); }
''', [('r.getWriter().write("<p>"', "JAVA-XSS-001", None), ("out.println(q)", "JAVA-XSS-001", "REVIEW")])


def test_xss_from_a_returned_string(tmp_path):
    expect(tmp_path, '''
  @GetMapping(value = "/a", produces = "text/html") String a(@RequestParam String q) {
    return "<p>" + q; }
  @GetMapping(value = "/b", produces = MediaType.APPLICATION_JSON_VALUE) String b(@RequestParam String q) {
    return "<b>" + q; }
  @GetMapping("/c") String c(@RequestParam String q) {
    return "<i>" + q; }
  @GetMapping("/d") Object d(@RequestParam String q) {
    return java.util.Map.of("q", q); }
''', [('return "<p>"', "JAVA-XSS-001", None), ('return "<i>"', "JAVA-XSS-001", "REVIEW")])


def test_sort_into_a_native_query(tmp_path):
    repo = (HEAD + "import org.springframework.data.domain.*;\n"
            "import org.springframework.data.jpa.repository.Query;\n"
            "public interface Repo {\n"
            '  @Query(value = "select * from t", nativeQuery = true) Object all(Pageable p);\n'
            '  @Query("from T") Object jpql(Pageable p);\n}\n')
    text = web('''
  @GetMapping("/a") Object a(Pageable page) {
    return repo.all(page); }
  @GetMapping("/b") Object b(Pageable page) {
    return repo.jpql(page); }
  @GetMapping("/c") Object c(@RequestParam int n) {
    return repo.all(PageRequest.of(n, 10, Sort.by("name"))); }
  Object helper(Pageable p) {
    return repo.all(p); }
  @GetMapping("/d") Object d(@RequestParam String s) {
    return repo.all(PageRequest.of(0, 10, Sort.by(s))); }
''', extra="  Repo repo;\n", imports="import org.springframework.data.domain.*;\n")
    found = run(tmp_path, text, **{"Repo.java": repo})
    assert [b for b in rules(found) if b[1] == "JAVA-INJ-002"] == [
        (line_of(text, "return repo.all(page)"), "JAVA-INJ-002", None),
        (line_of(text, "return repo.all(p)"), "JAVA-INJ-002", "REVIEW"),
        (line_of(text, "Sort.by(s)"), "JAVA-INJ-002", None)]


def test_sort_object_without_a_native_query_is_nothing(tmp_path):
    expect(tmp_path, '''
  @GetMapping("/a") Object a(@RequestParam String s) {
    return repo.findAll(org.springframework.data.domain.Sort.by(s)); }
''', [], extra="  Object repo;\n")


def test_jpa_sort_unsafe(tmp_path):
    expect(tmp_path, '''
  @GetMapping("/a") Object a(@RequestParam String s) {
    return org.springframework.data.jpa.domain.JpaSort.unsafe(s); }
''', [("JpaSort.unsafe", "JAVA-INJ-002", None)])


def test_a_method_that_evaluates_with_the_simple_context_is_review(tmp_path):
    text = web("""
  @GetMapping("/a") Object a(@RequestParam String q) {
    var context = new StandardEvaluationContext();
    return new SpelExpressionParser().parseExpression(q).getValue(context); } // standard
  @GetMapping("/b") Object b(@RequestParam String q) {
    var context = SimpleEvaluationContext.forReadOnlyDataBinding().build();
    return new SpelExpressionParser().parseExpression(q).getValue(context); } // simple
""", imports="import org.springframework.expression.spel.standard.SpelExpressionParser;\n"
             "import org.springframework.expression.spel.support.SimpleEvaluationContext;\n"
             "import org.springframework.expression.spel.support.StandardEvaluationContext;\n")
    found = [r for r in rules(run(tmp_path, text)) if r[1] == "JAVA-INJ-004"]
    assert found == [(line_of(text, "// standard"), "JAVA-INJ-004", None),
                     (line_of(text, "// simple"), "JAVA-INJ-004", "REVIEW")]


# -- certain only where the value surely arrives unchecked -----------------

SCRIPTS = ("import javax.script.*;\nimport javax.xml.xpath.*;\n"
           "import org.springframework.expression.spel.standard.SpelExpressionParser;\n")


@pytest.mark.parametrize("before", [
    "if (q != null) log();",
    "boolean ok = q.matches(\"[a-z]+\"); if (!ok) return;",
    "assert q.length() < 9;",
    "switch (q) { case \"a\" -> log(); default -> log(); }",
    "while (q.isEmpty()) log();",
    "check(q);",
    "other.verify(q);",
    "org.springframework.util.Assert.hasText(q, \"x\");",
    "q = q.replace(\"a\", \"\");",
    "q = q.substring(1);",
    "q = escape(q);",
    "String copy = q.trim(); check(copy);",
])
@pytest.mark.parametrize("sink,rule", [
    ("new SpelExpressionParser().parseExpression(q);", "JAVA-INJ-004"),
    ("r.sendRedirect(q);", "JAVA-REDIR-001"),
])
def test_a_value_looked_at_or_changed_is_review(tmp_path, before, sink, rule):
    expect(tmp_path, f'''
  @GetMapping("/a") void a(@RequestParam String q, HttpServletResponse r) throws Exception {{
    {before}
    {sink} }}
''', [(sink, rule, "REVIEW")], imports=SCRIPTS,
        extra="  Object other;\n  void check(String s) {}\n  String escape(String s) { return s; }\n  void log() {}\n")


@pytest.mark.parametrize("before", [
    "q = q.trim();",
    "String t = \"x\".concat(q); q = String.valueOf(t);",
    "log.info(\"q {}\", q);",
    "new SpelExpressionParser().parseExpression(\"1\");",
])
def test_neutral_steps_stay_certain(tmp_path, before):
    expect(tmp_path, f'''
  @GetMapping("/a") void a(@RequestParam String q) throws Exception {{
    {before}
    new SpelExpressionParser().parseExpression(q); }}
''', [("parseExpression(q)", "JAVA-INJ-004", None)], imports=SCRIPTS,
        extra="  org.slf4j.Logger log;\n")


def test_a_check_inside_the_method_that_holds_the_sink_is_review(tmp_path):
    text = web('''
  @GetMapping("/a") void a(@RequestParam String q) throws Exception {
    run(q); }
  void run(String s) {
    if (s.isEmpty()) return;
    new SpelExpressionParser().parseExpression(s); } // checked
  @GetMapping("/b") void b(@RequestParam String z) throws Exception {
    go(z); }
  void go(String s) {
    new SpelExpressionParser().parseExpression(s); } // open
''', imports=SCRIPTS)
    assert rules(run(tmp_path, text)) == [(line_of(text, "// checked"), "JAVA-INJ-004", "REVIEW"),
                                          (line_of(text, "// open"), "JAVA-INJ-004", None)]


def test_script_engines_and_xpath_made_through_factories(tmp_path):
    expect(tmp_path, '''
  @GetMapping("/a") void a(@RequestParam String q) throws Exception {
    var en = new ScriptEngineManager().getEngineByName("js"); en.eval(q); }
  @GetMapping("/b") void b(@RequestParam String q) throws Exception {
    new ScriptEngineManager().getEngineByName("js").eval(q); }
  @GetMapping("/c") void c(@RequestParam String q) throws Exception {
    XPathFactory.newInstance().newXPath().evaluate(q, new Object()); }
''', [("en.eval", "JAVA-INJ-004", None), ('("js").eval(q)', "JAVA-INJ-004", None),
      ("newXPath().evaluate", "JAVA-INJ-006", None)], imports=SCRIPTS)


def test_redirects_that_stay_on_this_host_are_nothing(tmp_path):
    expect(tmp_path, '''
  @GetMapping("/a") String a(@RequestParam String v) { return "redirect:items/" + v; }
  @GetMapping("/b") void b(@RequestParam String v, HttpServletResponse r) throws Exception {
    r.sendRedirect("items?q=" + v); r.sendRedirect("page.jsp?q=" + v); }
  @GetMapping("/c") void c(@RequestParam String v, HttpServletResponse r) throws Exception {
    r.sendRedirect(UriComponentsBuilder.fromPath("/x").queryParam("q", v).toUriString()); }
  @GetMapping("/d") void d(@RequestParam String v, HttpServletResponse r) throws Exception {
    r.sendRedirect(ServletUriComponentsBuilder.fromCurrentContextPath().path("/x/{id}").buildAndExpand(v)
        .toUriString()); }
  @GetMapping("/e") void e(@RequestParam String v, HttpServletResponse r) throws Exception {
    r.sendRedirect(safe(v)); }
  @GetMapping("/f") void f(@RequestParam String v, HttpServletResponse r) throws Exception {
    r.sendRedirect(!ALLOWED.contains(v) ? "/" : v); }
  private String safe(String s) { return ALLOWED.contains(s) ? s : "/"; }
''', [], annotation="@Controller", extra='  private static final Set<String> ALLOWED = Set.of("/a");\n',
        imports="import org.springframework.web.util.UriComponentsBuilder;\n"
                "import org.springframework.web.servlet.support.ServletUriComponentsBuilder;\n")


def test_reactive_and_header_redirects_and_redirect_view(tmp_path):
    expect(tmp_path, '''
  @GetMapping("/a") Mono<String> a(@RequestParam String v) { return Mono.just("redirect:" + v); }
  @GetMapping("/b") void b(@RequestParam String v, ServerHttpResponse r) {
    r.getHeaders().setLocation(java.net.URI.create(v)); }
  @GetMapping("/c") ModelAndView c(@RequestParam String v) {
    return new ModelAndView(new RedirectView(v)); }
''', [('Mono.just("redirect:"', "JAVA-REDIR-001", None), ("setLocation", "JAVA-REDIR-001", None),
      ("new RedirectView", "JAVA-REDIR-001", None)], annotation="@Controller",
        imports="import reactor.core.publisher.Mono;\nimport org.springframework.web.servlet.ModelAndView;\n"
                "import org.springframework.web.servlet.view.RedirectView;\n"
                "import org.springframework.http.server.reactive.ServerHttpResponse;\n")


def test_a_forward_has_its_own_wording(tmp_path):
    found = run(tmp_path, web('''
  @GetMapping("/a") String a(@RequestParam String v) { return "forward:" + v; }
''', annotation="@Controller"))
    assert [(f.check_id, f.title) for f in found] == [("JAVA-INJ-005", "Internal forward to a path from the request")]


def test_only_headers_that_matter_are_reported(tmp_path):
    expect(tmp_path, '''
  @GetMapping("/a") void a(@RequestParam String q, HttpServletResponse r) {
    r.setHeader("Content-Disposition", q);
    r.addHeader("X-Trace", q);
    r.setHeader(HttpHeaders.CONTENT_DISPOSITION, q); }
  @GetMapping("/b") void b(@RequestParam String q, HttpServletResponse r) {
    r.setHeader("Access-Control-Allow-Origin", q); }
  @GetMapping("/c") void c(@RequestParam String q, HttpServletResponse r) {
    r.setHeader("Content-Type", q); }
  @GetMapping("/d") void d(@RequestParam String q, @RequestParam String n, HttpServletResponse r) {
    r.addHeader(n, q); }
''', [("Access-Control", "JAVA-INJ-008", "REVIEW"), ('"Content-Type"', "JAVA-INJ-008", "REVIEW"),
      ("r.addHeader(n, q)", "JAVA-INJ-008", "REVIEW")], imports="import org.springframework.http.HttpHeaders;\n")


@pytest.mark.parametrize("imports,call", [
    ("import java.net.*;\n", 'URLEncoder.encode(q, "UTF-8")'),
    ("import org.owasp.encoder.*;\n", "Encode.forHtml(q)"),
    ("import com.thoughtworks.xstream.*;\nimport com.github.pagehelper.*;\n", "PageHelper.orderBy(q)"),
    ("import javax.naming.*;\n", "new InitialContext().lookup(q)"),
])
def test_names_the_newer_rules_added_do_not_change_the_older_ones(tmp_path, imports, call):
    """A wildcard import of a type only the newer rules know: the older rules read it as before."""
    text = web(f'''
  @GetMapping("/a") void a(@RequestParam String q) throws Exception {{
    st.executeQuery("x" + {call}); }}
''', imports=imports, extra="  Statement st;\n")
    found = [r for r in rules(run(tmp_path, text)) if r[1] == "JAVA-INJ-001"]
    assert found == [(line_of(text, "executeQuery"), "JAVA-INJ-001", "REVIEW")]


def test_many_sinks_long_texts_and_long_chains_are_quick(tmp_path):
    many = "".join(f"    r.sendRedirect(q{' + q' * (i % 3)});\n" for i in range(1500))
    deep = "q" + " + q" * 300
    chain = "".join(f"  void h{i}(String s, HttpServletResponse r) throws Exception {{ h{i + 1}(s, r); }}\n"
                    for i in range(30))
    text = web(f'''
  @GetMapping("/a") void a(@RequestParam String q, HttpServletResponse r) throws Exception {{
{many}    r.sendRedirect({deep});
    h0(q, r); }}
{chain}  void h30(String s, HttpServletResponse r) throws Exception {{ r.sendRedirect(s); }}
''')
    started = time.monotonic()
    found = run(tmp_path, text)
    assert time.monotonic() - started < 20
    assert len(found) == 1502


READ = ('  String next(HttpServletRequest q) { String n = q.getParameter("next");\n'
        '    if (n == null || !n.matches("/[a-z]+")) throw new IllegalArgumentException(); return n; }\n')
HELPERS = [
    READ,
    # through two helpers
    READ.replace("String next(", "String inner(") + "  String next(HttpServletRequest q) { return inner(q); }\n",
    # checked by another method, changed, or kept in a local on the way out
    '  String next(HttpServletRequest q) { String n = q.getParameter("next"); check(n); return n; }\n'
    "  void check(String s) {}\n",
    '  String next(HttpServletRequest q) { return q.getParameter("next").replace("//", "/"); }\n',
    # stored in a field by the helper that checked it
    '  String held;\n  String next(HttpServletRequest q) { String n = q.getParameter("next");\n'
    '    if (!n.startsWith("/a")) return "/"; this.held = n; return this.held; }\n',
]


@pytest.mark.parametrize("helper", HELPERS)
@pytest.mark.parametrize("sink,rule", [
    ("r.sendRedirect(next(q));", "JAVA-REDIR-001"),
    ("new SpelExpressionParser().parseExpression(next(q));", "JAVA-INJ-004"),
    ('r.setContentType("text/html"); r.getWriter().print(next(q));', "JAVA-XSS-001"),
])
def test_doubt_inside_a_helper_goes_with_what_it_returns(tmp_path, helper, sink, rule):
    expect(tmp_path, f'''
  @GetMapping("/a") void a(HttpServletRequest q, HttpServletResponse r) throws Exception {{
    {sink} }}
''', [(sink, rule, "REVIEW")], imports=SCRIPTS, extra=helper)


def test_doubt_inside_a_helper_of_another_class_and_a_plain_helper(tmp_path):
    body = '''
  @GetMapping("/a") void a(HttpServletRequest q, HttpServletResponse r) throws Exception {
    r.sendRedirect(Params.next(q)); }
  @GetMapping("/b") void b(HttpServletRequest q, HttpServletResponse r) throws Exception {
    r.sendRedirect(Params.plain(q)); }
'''
    params = (HEAD + IMPORTS + "public class Params {\n  static " + READ.strip()
              + '\n  static String plain(HttpServletRequest q) { return q.getParameter("p"); }\n}\n')
    text = web(body)
    assert rules(run(tmp_path, text, **{"Params.java": params})) == [
        (line_of(text, "Params.next(q)"), "JAVA-REDIR-001", "REVIEW"),
        (line_of(text, "Params.plain(q)"), "JAVA-REDIR-001", None)]


BUILDERS = ("import org.springframework.web.util.UriComponentsBuilder;\n"
            "import org.springframework.web.servlet.support.ServletUriComponentsBuilder;\n")


@pytest.mark.parametrize("sink", [
    'UriComponentsBuilder b = UriComponentsBuilder.fromPath("/cb"); b.host(v); r.sendRedirect(b.toUriString());',
    'var b = UriComponentsBuilder.fromPath("/cb"); b.queryParam("u", v); r.sendRedirect(b.toUriString());',
    'r.sendRedirect(UriComponentsBuilder.fromPath("/cb").replacePath(v).toUriString());',
    'r.sendRedirect(UriComponentsBuilder.fromPath("/cb").queryParam("u", v).build().getQueryParams().getFirst("u"));',
    'r.sendRedirect(UriComponentsBuilder.fromPath("/cb").queryParam("u", v).toUriString().substring(6));',
    'String s = UriComponentsBuilder.fromPath("/cb").queryParam("u", v).toUriString(); r.sendRedirect(s.substring(6));',
    'r.sendRedirect(UriComponentsBuilder.fromPath("/cb").queryParam("u", v).build().toUri().getQuery());',
])
def test_only_an_unbroken_builder_chain_stays_on_this_host(tmp_path, sink):
    found = run(tmp_path, web(f'''
  @GetMapping("/a") void a(@RequestParam String v, HttpServletResponse r) throws Exception {{
    {sink} }}
''', annotation="@Controller", imports=BUILDERS))
    assert [f.check_id for f in found] == ["JAVA-REDIR-001"]


def test_builder_chains_that_only_add_stay_quiet(tmp_path):
    expect(tmp_path, '''
  @GetMapping("/a") void a(@RequestParam String v, HttpServletResponse r) throws Exception {
    r.sendRedirect(UriComponentsBuilder.fromPath("/cb").pathSegment(v).queryParam("q", v).fragment(v)
        .build().encode().toUriString()); }
  @GetMapping("/b") void b(@RequestParam String v, HttpServletResponse r) throws Exception {
    r.sendRedirect(ServletUriComponentsBuilder.fromCurrentRequest().replaceQueryParam("q", v).build().toString()); }
  @GetMapping("/c") void c(@RequestParam String v, HttpServletResponse r) throws Exception {
    String s = UriComponentsBuilder.fromPath("/cb").queryParam("q", v).build().toUri().toString();
    r.sendRedirect(s); }
  @GetMapping("/d") void d(@RequestParam String v, HttpServletResponse r) throws Exception {
    r.sendRedirect(home(v)); }
  private String home(String v) { return UriComponentsBuilder.fromPath("/h").queryParam("q", v).toUriString(); }
''', [], annotation="@Controller", imports=BUILDERS)


@pytest.mark.parametrize("chain", [
    'UriComponentsBuilder.fromPath("/orders/").path(v)',
    'UriComponentsBuilder.fromPath("/orders").path("/" + v).build()',
    'UriComponentsBuilder.fromPath("/cb").pathSegment(v)',
    'UriComponentsBuilder.fromPath("/").path("orders/").path(v)',
    'UriComponentsBuilder.fromUriString("/orders/").path(v)',
    'UriComponentsBuilder.fromUriString("https://a.example").path(v)',
    'UriComponentsBuilder.fromHttpUrl("https://a.example/cb").pathSegment(v)',
    'ServletUriComponentsBuilder.fromCurrentContextPath().path("/orders/" + v)',
    'ServletUriComponentsBuilder.fromCurrentRequest().pathSegment(v).build()',
])
def test_a_path_added_after_a_fixed_target_stays_quiet(tmp_path, chain):
    expect(tmp_path, f'''
  @GetMapping("/a") String a(@RequestParam String v) {{
    return "redirect:" + {chain}.toUriString(); }}
  @GetMapping("/b") void b(@RequestParam String v, HttpServletResponse r) throws Exception {{
    r.sendRedirect({chain}.toUriString()); }}
''', [], annotation="@Controller", imports=BUILDERS)


@pytest.mark.parametrize("pre,chain,confidence", [
    ("", 'UriComponentsBuilder.fromPath("").path(v)', "REVIEW"),
    ("", 'UriComponentsBuilder.fromPath("/").path(v)', "REVIEW"),
    ("", 'UriComponentsBuilder.fromPath("/").pathSegment(v)', "REVIEW"),
    ("", 'UriComponentsBuilder.fromPath("orders/").path(v)', "REVIEW"),
    ("", 'UriComponentsBuilder.fromUriString("https:").path(v)', "REVIEW"),
    ("", 'UriComponentsBuilder.fromUriString(base).path(v)', "REVIEW"),
    ('UriComponentsBuilder b = UriComponentsBuilder.fromPath("/orders/"); b.path(v); ', "b", "REVIEW"),
    ("", 'UriComponentsBuilder.fromPath("/cb").host(v).path(v)', "REVIEW"),
    ("", 'UriComponentsBuilder.fromPath("/").host(v).path("/x/" + v)', "REVIEW"),
    ("", 'UriComponentsBuilder.fromUriString(v).path(v)', "REVIEW"),
    ("", 'UriComponentsBuilder.fromPath(v).path("x")', "REVIEW"),
])
def test_a_path_added_to_an_open_target(tmp_path, pre, chain, confidence):
    found = run(tmp_path, web(f'''
  String base;
  @GetMapping("/a") String a(@RequestParam String v) {{
    {pre}return "redirect:" + {chain}.toUriString(); }}
''', annotation="@Controller", imports=BUILDERS))
    assert [(f.check_id, f.confidence) for f in found] == [("JAVA-REDIR-001", confidence)]


@pytest.mark.parametrize("chain", [
    'UriComponentsBuilder.fromPath("/").queryParam("error", v)',
    'UriComponentsBuilder.fromUriString("/").queryParam("error", v)',
    'UriComponentsBuilder.fromPath("/").path("login").queryParam("error", v)',
    'UriComponentsBuilder.fromPath("/").path("login").path("x").queryParam("e", v).fragment(v).build().encode()',
    'UriComponentsBuilder.fromPath("/").pathSegment("login").queryParam("error", v)',
    'UriComponentsBuilder.fromPath("/").fragment(v)',
    'UriComponentsBuilder.fromPath("/").path("x").path(v)',
])
def test_a_query_or_constant_path_after_the_root_stays_quiet(tmp_path, chain):
    expect(tmp_path, f'''
  @GetMapping("/a") String a(@RequestParam String v) {{
    return "redirect:" + {chain}.toUriString(); }}
  @GetMapping("/b") void b(@RequestParam String v, HttpServletResponse r) throws Exception {{
    r.sendRedirect({chain}.toUriString()); }}
''', [], annotation="@Controller", imports=BUILDERS)


@pytest.mark.parametrize("chain", [
    'UriComponentsBuilder.fromPath("/").path("/evil").queryParam("e", v)',
    'UriComponentsBuilder.fromPath("/").path("\\\\evil").queryParam("e", v)',
    'UriComponentsBuilder.fromPath("/").path("\\t/evil").queryParam("e", v)',
    'UriComponentsBuilder.fromPath("/").path("").path("/evil").queryParam("e", v)',
    'UriComponentsBuilder.fromPath("/").path("{h}").queryParam("e", "1").buildAndExpand(v)',
    'UriComponentsBuilder.fromPath("/").pathSegment("/evil").queryParam("e", v)',
    'UriComponentsBuilder.fromPath("/").path(v)',
    'UriComponentsBuilder.fromPath("/").host(v).queryParam("e", "1")',
    'UriComponentsBuilder.fromPath("//").queryParam("e", v)',
    'UriComponentsBuilder.fromPath(v)',
    'UriComponentsBuilder.fromUriString(v).queryParam("e", "1")',
])
def test_the_look_alikes_of_a_root_chain_are_reported_for_review(tmp_path, chain):
    expect(tmp_path, f'''
  @GetMapping("/a") String a(@RequestParam String v) {{
    return "redirect:" + {chain}.toUriString(); }}
  @GetMapping("/b") void b(@RequestParam String v, HttpServletResponse r) throws Exception {{
    r.sendRedirect({chain}.toUriString()); }}
''', [('return "redirect:"', "JAVA-REDIR-001", "REVIEW"), ("r.sendRedirect", "JAVA-REDIR-001", "REVIEW")],
        annotation="@Controller", imports=BUILDERS)


@pytest.mark.parametrize("body", [
    'String s = UriComponentsBuilder.fromUriString(v).toUriString(); return "redirect:" + s;',
    'UriComponentsBuilder b = UriComponentsBuilder.fromUriString(v); b.queryParam("e", "1"); '
    'return "redirect:" + b.build().toUri();',
    'return "redirect:" + via(v);',
    'return "redirect:" + UriComponentsBuilder.fromPath("/x").toUriString() + "?e=" + v;',
    'String s = UriComponentsBuilder.fromPath("/x").toUriString(); return "redirect:" + s + v;',
    'return "redirect:" + new org.apache.http.client.utils.URIBuilder(v).toString();',
])
def test_an_address_made_with_a_builder_is_never_certain(tmp_path, body):
    found = run(tmp_path, web(f'''
  @GetMapping("/a") String a(@RequestParam String v) throws Exception {{
    {body} }}
  private String via(String v) {{ return UriComponentsBuilder.fromUriString(v).toUriString(); }}
''', annotation="@Controller", imports=BUILDERS))
    assert [(f.check_id, f.confidence) for f in found] == [("JAVA-REDIR-001", "REVIEW")]


def test_a_direct_flow_stays_certain_beside_a_builder_flow(tmp_path):
    expect(tmp_path, '''
  @GetMapping("/a") String a(@RequestParam String v) { return "redirect:" + v; }
  @GetMapping("/b") void b(@RequestParam String v, HttpServletResponse r) throws Exception { send(r, v); }
  @GetMapping("/c") void c(@RequestParam String v, HttpServletResponse r) throws Exception {
    send(r, UriComponentsBuilder.fromUriString(v).toUriString()); }
  private void send(HttpServletResponse r, String to) throws Exception { r.sendRedirect(to); }
''', [('return "redirect:" + v', "JAVA-REDIR-001", None), ("private void send", "JAVA-REDIR-001", None)],
        annotation="@Controller", imports=BUILDERS)


def test_the_older_redirect_finding_stays_beside_a_builder_review(tmp_path):
    text = web('''
  @GetMapping("/a") void a(@RequestParam String v, HttpServletResponse r) throws Exception {
    r.sendRedirect(UriComponentsBuilder.fromUriString(v).toUriString()); }
''', annotation="@Controller", imports=BUILDERS)
    write_tree(tmp_path, {SRC + "C.java": text})
    found = get_analyzer("java", "spring")(tmp_path).analyze().findings
    assert sorted((f.check_id, f.confidence or "") for f in found if "REDIR" in f.check_id) == [
        ("JAVA-REDIR-001", "REVIEW"), ("REDIRECT-001", "")]
