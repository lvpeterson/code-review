"""XML parsers, deserializers, templates, validation wiring and CDN tags."""
from __future__ import annotations

from checks.javaengine import rules_parsers
from languages.java import engine_analyzers as E
from tests.javaengine_util import fresh_model, write_tree
from tests.test_java_rules_taint import HEAD, line_of

SRC = "src/main/java/com/example/"
TPL = "src/main/resources/templates/"
WEB = ("import org.springframework.stereotype.Controller;\nimport org.springframework.web.bind.annotation.*;\n"
       "import org.springframework.ui.Model;\n")


def run(tmp_path, files):
    write_tree(tmp_path, files)
    model = fresh_model(tmp_path)
    return rules_parsers.check(model, E._discover(model))


def java(body, imports="", extra=""):
    return (HEAD + WEB + imports + "@RestController\npublic class C {\n" + extra + body + "\n}\n")


def rules(found, rule):
    return sorted(((f.line, f.severity, f.confidence) for f in found if f.check_id == rule), key=str)


def at(text, rows):
    return sorted(((line_of(text, n), s, c) for n, s, c in rows), key=str)


def pom(*deps):
    body = "".join(f"<dependency><groupId>{g}</groupId><artifactId>{a}</artifactId><version>{v}</version></dependency>"
                   for g, a, v in deps)
    return ("<project><modelVersion>4.0.0</modelVersion><groupId>g</groupId><artifactId>a</artifactId>"
            f"<version>1</version><dependencies>{body}</dependencies></project>")


XML = ("import javax.xml.parsers.*;\nimport javax.xml.transform.*;\nimport javax.xml.stream.*;\n"
       "import javax.xml.XMLConstants;\nimport java.io.*;\n")


def test_xxe(tmp_path):
    text = java('''
  void bad(InputStream in) throws Exception {
    DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
    f.newDocumentBuilder().parse(in); }
  void chain(InputStream in) throws Exception {
    SAXParserFactory.newInstance().newSAXParser().parse(in, null); }
  void safe(InputStream in) throws Exception {
    DocumentBuilderFactory g = DocumentBuilderFactory.newInstance();
    g.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    g.newDocumentBuilder().parse(in); }
  void stax(InputStream in) throws Exception {
    XMLInputFactory s = XMLInputFactory.newInstance();
    s.setProperty(XMLInputFactory.SUPPORT_DTD, false);
    s.createXMLStreamReader(in); }
  void helper(InputStream in) throws Exception {
    DocumentBuilderFactory h = DocumentBuilderFactory.newInstance();
    harden(h);
    h.newDocumentBuilder().parse(in); }
  private void harden(DocumentBuilderFactory x) throws Exception {
    x.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
    x.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true); }
  void external(InputStream in) throws Exception {
    DocumentBuilderFactory u = DocumentBuilderFactory.newInstance();
    Hardener.apply(u);
    u.newDocumentBuilder().parse(in); }
  void bundled() throws Exception {
    DocumentBuilderFactory b = DocumentBuilderFactory.newInstance();
    b.newDocumentBuilder().parse(getClass().getResourceAsStream("/a.xml")); }
  void builds() throws Exception {
    DocumentBuilderFactory n = DocumentBuilderFactory.newInstance();
    n.newDocumentBuilder().newDocument(); }
  void writes(org.w3c.dom.Document d) throws Exception {
    Transformer t = TransformerFactory.newInstance().newTransformer();
    t.transform(new javax.xml.transform.dom.DOMSource(d), null); }
  DocumentBuilderFactory made() {
    return DocumentBuilderFactory.newInstance(); }
  @PostMapping("/x") void req(@RequestBody String body) throws Exception {
    SAXParserFactory r = SAXParserFactory.newInstance();
    SAXParser p = r.newSAXParser();
    p.parse(body, null); }
''', imports=XML)
    found = run(tmp_path, {SRC + "C.java": text})
    assert rules(found, "JAVA-XXE-001") == at(text, [
        ("f = DocumentBuilderFactory", "medium", None), ("SAXParserFactory.newInstance().newSAXParser", "medium", None),
        ("u = DocumentBuilderFactory", "medium", "REVIEW"), ("return DocumentBuilderFactory", "medium", "REVIEW"),
        ("r = SAXParserFactory", "high", None)])


def test_java_serialization(tmp_path):
    text = java('''
  @PostMapping("/a") void a(jakarta.servlet.http.HttpServletRequest r) throws Exception {
    new ObjectInputStream(r.getInputStream()).readObject(); }
  void cache() throws Exception {
    ObjectInputStream in = new ObjectInputStream(new FileInputStream("c.bin"));
    in.readObject(); }
  void filtered(InputStream s) throws Exception {
    ObjectInputStream o = new ObjectInputStream(s);
    o.setObjectInputFilter(null);
    o.readObject(); }
  void bundled() throws Exception {
    new ObjectInputStream(getClass().getResourceAsStream("/x.bin")).readObject(); }
''', imports="import java.io.*;\n")
    found = run(tmp_path, {SRC + "C.java": text})
    assert rules(found, "JAVA-DESER-001") == at(text, [
        ("r.getInputStream", "high", None), ("in.readObject", "medium", "REVIEW"),
        ("o.readObject", "medium", "REVIEW")])


def test_snakeyaml_by_version(tmp_path):
    text = java('''
  @PostMapping("/a") Object a(@RequestBody String b) {
    return new Yaml().load(b); }
  Object safe(String b) {
    return new Yaml(new SafeConstructor()).load(b); }
''', imports="import org.yaml.snakeyaml.Yaml;\nimport org.yaml.snakeyaml.constructor.SafeConstructor;\n")
    files = {SRC + "C.java": text}
    for version, want in (("1.33", [("new Yaml().load", "high", None)]), ("2.2", [])):
        found = run(tmp_path, {**files, "pom.xml": pom(("org.yaml", "snakeyaml", version))})
        assert rules(found, "JAVA-DESER-001") == at(text, want), version
    (tmp_path / "pom.xml").unlink()
    found = run(tmp_path, files)
    assert rules(found, "JAVA-DESER-001") == at(text, [("new Yaml().load", "medium", "REVIEW")])


def test_xstream_kryo_jackson_and_type_info(tmp_path):
    text = java('''
  @PostMapping("/a") Object a(@RequestBody String b) {
    XStream x = new XStream();
    x.allowTypesByWildcard(new String[] {"**"});
    return x.fromXML(b); }
  Object listed(String b) {
    XStream y = new XStream();
    y.allowTypes(new Class[] {String.class});
    return y.fromXML(b); }
  void typing(ObjectMapper m) {
    m.enableDefaultTyping(); }
  void checked(ObjectMapper m, PolymorphicTypeValidator v) {
    m.activateDefaultTyping(v); }
  @JsonTypeInfo(use = JsonTypeInfo.Id.CLASS)
  private Object any;
''', imports="import com.thoughtworks.xstream.XStream;\nimport com.fasterxml.jackson.databind.ObjectMapper;\n"
             "import com.fasterxml.jackson.databind.jsontype.PolymorphicTypeValidator;\n"
             "import com.fasterxml.jackson.annotation.JsonTypeInfo;\n")
    found = run(tmp_path, {SRC + "C.java": text})
    assert rules(found, "JAVA-DESER-001") == at(text, [
        ("return x.fromXML", "high", None), ("enableDefaultTyping", "high", None),
        ("activateDefaultTyping", "medium", "REVIEW"), ("@JsonTypeInfo", "medium", "REVIEW")])


def test_template_output_linked_to_the_model(tmp_path):
    text = (HEAD + WEB + '''@Controller
public class C {
  @GetMapping("/a") String a(@RequestParam String q, Model model) {
    model.addAttribute("term", q);
    model.addAttribute("title", "Search");
    model.addAttribute("bio", service.bio());
    return "search"; }
  Svc service;
}
''')
    page = ('<html xmlns:th="x">\n<p th:utext="${term}"></p>\n<p th:utext="${title}"></p>\n'
            '<p th:utext="#{msg.hello}"></p>\n<p th:text="${term}"></p>\n<p th:utext="${bio}"></p>\n</html>\n')
    other = '<p th:utext="${thing.x}"></p>\n'
    found = run(tmp_path, {SRC + "C.java": text, TPL + "search.html": page, TPL + "other.html": other})
    got = sorted((f.file.rsplit("/", 1)[-1], f.line, f.confidence or "") for f in found if f.check_id == "JAVA-XSS-002")
    assert got == [("other.html", 1, "REVIEW"), ("search.html", 2, ""), ("search.html", 6, "REVIEW")]


def test_jsp_and_freemarker(tmp_path):
    jsp = ('<a href="${pageContext.request.contextPath}/x">\n<c:out value="${name}"/>\n${param.q}\n'
           '<%= request.getParameter("a") %>\n${bean.name}\n<c:out value="x" escapeXml="false"/>\n')
    found = run(tmp_path, {"src/main/webapp/a.jsp": jsp, TPL + "m.ftlh": "${a}\n${b?no_esc}\n"})
    got = sorted((f.file.rsplit("/", 1)[-1], f.line, f.confidence or "") for f in found if f.check_id == "JAVA-XSS-002")
    assert got == [("a.jsp", 3, ""), ("a.jsp", 4, ""), ("a.jsp", 5, "REVIEW"), ("m.ftlh", 2, "REVIEW")]


def test_validation_wiring(tmp_path):
    dto = (HEAD + "import jakarta.validation.constraints.*;\npublic class Dto { @NotBlank String name; }\n")
    text = java('''
  @PostMapping("/a") void a(@RequestBody Dto d) {}
  @PostMapping("/b") void b(@Valid @RequestBody Dto d) {}
  @PostMapping("/c") void c(@RequestBody Plain p) {}
  @PostMapping("/d") void d(@RequestBody Dto d) { validator.validate(d); }
  @GetMapping("/e") void e(@RequestParam @Size(max = 3) String s) {}
''', imports="import jakarta.validation.Valid;\nimport jakarta.validation.constraints.Size;\n")
    files = {SRC + "C.java": text, SRC + "Dto.java": dto, SRC + "Plain.java": HEAD + "public class Plain {}\n"}
    deps = (("org.springframework.boot", "spring-boot-starter-web", "3.3.0"),
            ("org.springframework.boot", "spring-boot-starter-validation", "3.3.0"))
    found = run(tmp_path, {**files, "pom.xml": pom(*deps)})
    assert rules(found, "JAVA-VALID-001") == at(text, [('"/a"', "medium", None)])
    found = run(tmp_path, {**files, "pom.xml": pom(("org.springframework.boot", "spring-boot-starter-web", "2.7.0"),
                                                   deps[1])})
    assert rules(found, "JAVA-VALID-001") == at(text, [('"/a"', "medium", None), ('"/e"', "medium", None)])
    (tmp_path / "pom.xml").unlink()
    found = run(tmp_path, files)
    assert rules(found, "JAVA-VALID-001") == at(text, [('"/a"', "medium", "REVIEW"), ('"/e"', "medium", "REVIEW")])


def test_cdn_tags(tmp_path):
    page = ('<script src="https://cdn.example.com/a.js"></script>\n'
            '<script src="https://cdn.example.com/b.js" integrity="sha384-x"></script>\n'
            '<script src="/js/local.js"></script>\n'
            '<link rel="stylesheet" href="//cdn.example.com/c.css">\n'
            '<link href="https://fonts.googleapis.com/css?x" rel="stylesheet">\n'
            '<link rel="canonical" href="https://example.com/">\n')
    found = run(tmp_path, {TPL + "p.html": page, TPL + "q.html": "<p>no</p>\n"})
    got = [f for f in found if f.check_id == "JAVA-INT-001"]
    assert [(f.line, f.confidence) for f in got] == [(1, None)]
    assert "c.css" in got[0].description and "b.js" not in got[0].description


def xss_rows(found):
    return sorted((f.file.rsplit("/", 1)[-1], f.line, f.confidence or "") for f in found
                  if f.check_id in ("JAVA-XSS-002", "JAVA-INT-001"))


def test_jsp_certain_only_where_the_request_value_itself_is_written(tmp_path):
    jsp = ('<c:if test="${param.q == \'x\'}">y</c:if>\n'
           '<c:set var="a" value="${a > 1 ? param.q : 0}"/>\n'
           '<c:out value="1"/> <input value="${param.q}">\n'
           '${param.q == "1" ? "checked" : ""}\n'
           '<%= StringEscapeUtils.escapeHtml4(request.getParameter("a")) %>\n'
           '<%-- ${param.q} --%>\n'
           '<my:tag v="${param.q}"/>\n'
           '${row.param.name}\n'
           '<c:out value="${param.q}"/> <c:out value="${a}" default="${param.d}"/>\n')
    found = run(tmp_path, {"src/main/webapp/a.jsp": jsp})
    assert xss_rows(found) == [("a.jsp", 3, ""), ("a.jsp", 4, "REVIEW")]      # one REVIEW per file
    review = next(f for f in found if f.confidence).description
    assert all(f"line {n}:" in review for n in (4, 5, 7, 8)) and "line 1:" not in review and "line 6:" not in review


def test_commented_out_page_parts_are_not_read(tmp_path):
    page = ('<!-- <p th:utext="${x}"></p> -->\n<!--\n<script src="https://cdn.example.com/a.js"></script>\n-->\n'
            '<!--/*/ <p th:utext="${y}"></p> /*/-->\n')
    found = run(tmp_path, {TPL + "b.html": page, TPL + "f.ftlh": "<#-- ${a?no_esc} -->\n",
                           "src/main/webapp/c.jsp": '<!-- <script src="https://cdn.example.com/a.js"></script> -->\n'})
    assert xss_rows(found) == [("b.html", 5, "REVIEW")]


def test_object_stream_over_a_local_file_is_review_even_when_input_names_it(tmp_path):
    text = java('''
  @GetMapping("/a") void a(@RequestParam String n) throws Exception {
    new ObjectInputStream(new FileInputStream("/data/" + n)).readObject(); }
  @GetMapping("/b") void b(@RequestParam String n) throws Exception {
    InputStream s = Files.newInputStream(Path.of("/data", n));
    ObjectInputStream o = new ObjectInputStream(s);
    o.readObject(); }
''', imports="import java.io.*;\nimport java.nio.file.*;\n")
    found = run(tmp_path, {SRC + "C.java": text})
    assert rules(found, "JAVA-DESER-001") == at(text, [
        ('"/data/" + n', "medium", "REVIEW"), ("o.readObject", "medium", "REVIEW")])


def test_an_older_finding_goes_only_when_the_new_one_says_as_much(tmp_path):
    from core.models import Finding
    from languages.java import spring_combined as S

    def one(check_id, severity, text, line=3, confidence=None):
        return Finding(check_id=check_id, severity=severity, title="t", description=text, file="C.java",
                       line=line, route=None, confidence=confidence)

    def kept(old, new):
        return [f.check_id for f in S._carry([old], None, [new])]

    old = one("REDIRECT-001", "low", "")
    assert kept(old, one("JAVA-REDIR-001", "medium", "")) == []
    assert kept(old, one("JAVA-REDIR-001", "medium", "", line=4)) == ["REDIRECT-001"]
    assert kept(old, one("JAVA-REDIR-001", "medium", "", confidence="REVIEW")) == ["REDIRECT-001"]
    assert kept(one("DESER-001", "high", ""), one("JAVA-DESER-001", "medium", "")) == ["DESER-001"]
    both = one("VALID-002", "medium", "")
    both.title = "@RequestBody param(s) a, b missing @Valid -- can't cascade into field constraints"
    assert kept(both, one("JAVA-VALID-001", "medium", "a (Dto) declares constraints, but the parameter has no @Valid")) \
        == ["VALID-002"]
    assert kept(both, one("JAVA-VALID-001", "medium", "a (Dto), b (Dto) declares constraints, but the parameter has "
                                                      "no @Valid")) == []
    params = one("VALID-001", "medium", "")
    params.title = "Constraint annotation(s) on body, id are not enforced -- controller isn't @Validated"
    assert kept(params, one("JAVA-VALID-001", "medium", "Constraints on id need @Validated on the class")) \
        == ["VALID-001"]
    assert kept(params, one("JAVA-VALID-001", "medium", "Constraints on body, id need @Validated on the class")) == []


def test_a_project_subclass_of_object_input_stream_is_review(tmp_path):
    safe = HEAD + "import java.io.*;\npublic class Safe extends ObjectInputStream { Safe(InputStream s) {} }\n"
    text = java("""
  void a(InputStream s) throws Exception {
    Safe in = new Safe(s);
    in.readObject(); }
""", imports="import java.io.*;\n")
    found = run(tmp_path, {SRC + "C.java": text, SRC + "Safe.java": safe})
    assert rules(found, "JAVA-DESER-001") == at(text, [("in.readObject", "medium", "REVIEW")])


def test_an_escaped_model_attribute_is_not_reported(tmp_path):
    text = java('''
  @GetMapping("/a") String a(@RequestParam String q, Model m) {
    String safe = HtmlUtils.htmlEscape(q);
    m.addAttribute("a", HtmlUtils.htmlEscape(q));
    m.addAttribute("b", safe);
    return "page"; }
''', imports="import org.springframework.web.util.HtmlUtils;\n").replace("@RestController", "@Controller")
    found = run(tmp_path, {SRC + "C.java": text, TPL + "page.html": '<p th:utext="${a}"></p>\n<p th:utext="${b}"></p>\n'})
    assert rules(found, "JAVA-XSS-002") == []


def test_jsp_expressions_that_are_switched_off_are_review(tmp_path):
    webxml = ("<web-app><jsp-config><jsp-property-group><url-pattern>*.jsp</url-pattern>"
              "<el-ignored>true</el-ignored></jsp-property-group></jsp-config></web-app>")
    found = run(tmp_path, {"src/main/webapp/a.jsp": "<p>${param.q}</p>\n", "src/main/webapp/WEB-INF/web.xml": webxml})
    assert [c for _, _, c in rules(found, "JAVA-XSS-002")] == ["REVIEW"]


def test_xxe_fully_qualified_factory_without_an_import(tmp_path):
    text = java('''
  void bad(java.io.InputStream in) throws Exception {
    javax.xml.parsers.DocumentBuilderFactory f = javax.xml.parsers.DocumentBuilderFactory.newInstance();
    f.newDocumentBuilder().parse(in); }
  void safe(java.io.InputStream in) throws Exception {
    javax.xml.parsers.SAXParserFactory g = javax.xml.parsers.SAXParserFactory.newInstance();
    g.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    g.newSAXParser().parse(in, null); }
''')
    found = run(tmp_path, {SRC + "C.java": text})
    assert rules(found, "JAVA-XXE-001") == at(text, [("f = javax.xml", "medium", None)])
    assert found[0].title == "XML external entities allowed by DocumentBuilderFactory"
