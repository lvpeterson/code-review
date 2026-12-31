"""Data-flow injection rules beyond SQL, command, path and SSRF."""
from __future__ import annotations

from tests.test_java_rules_taint import HEAD, brief, check, line_of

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
    r.setHeader("X-Name", q); }
''', [('"(uid=" + q', "JAVA-INJ-006", None), ("x.evaluate", "JAVA-INJ-006", None),
      ("lookup(q)", "JAVA-INJ-007", None), ('r.setHeader("X-Name"', "JAVA-INJ-008", "REVIEW")])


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
