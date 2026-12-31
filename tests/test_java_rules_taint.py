"""Taint findings and their wiring into the Java analyzers."""
from __future__ import annotations

import pytest

from checks.javaengine import rules_taint, taint, taint_solver, taint_tables
from languages.java import engine_analyzers as E
from tests.javaengine_util import fresh_model, write_tree
from tests.test_java_plan2_e2e import scan, scan_tree

SRC = "src/main/java/com/example/"
HEAD = ("package com.example;\nimport java.sql.*;\nimport lombok.*;\n"
        "import org.springframework.web.bind.annotation.*;\n")


def controller(body):
    return HEAD + "@RestController\npublic class C {\n  Statement st;\n" + body + "\n}\n"


def cls(name, text):
    return HEAD + text + "\n"


def check(tmp_path, files):
    write_tree(tmp_path, {SRC + k: v for k, v in files.items()})
    model = fresh_model(tmp_path)
    return rules_taint.check(model, E._discover(model)), model


def line_of(text, needle):
    return next(i for i, x in enumerate(text.splitlines(), 1) if needle in x)


def brief(findings):
    return [(f.file.rsplit("/", 1)[-1], f.line, f.check_id, f.confidence) for f in findings]


def test_direct_flow_is_certain_and_carries_the_route(tmp_path):
    text = controller('  @GetMapping("/a") void a(@RequestParam String q) throws Exception {\n'
                      '    st.executeQuery("x" + q);\n  }')
    found, _ = check(tmp_path, {"C.java": text})
    assert brief(found) == [("C.java", line_of(text, "executeQuery"), "JAVA-INJ-001", None)]
    f = found[0]
    assert (f.title, f.severity, f.route.path) == ("SQL injection via Statement.executeQuery", "high", "/a")
    assert "request parameter q" in f.description and "Path:" in f.description
    assert f"C.java:{line_of(text, 'executeQuery')}" in f.description


def test_dto_getter_and_record_accessor_tainted(tmp_path):
    text = controller(
        '  @PostMapping("/a") void a(@ModelAttribute Form form) throws Exception {\n'
        '    st.executeQuery("x" + form.getName());\n  }\n'
        '  @PostMapping("/b") void b(@RequestBody Rec rec) throws Exception {\n'
        '    st.executeQuery("x" + rec.term());\n  }\n'
        '  @PostMapping("/c") void c(Lom lom) throws Exception {\n'
        '    st.executeQuery("x" + lom.getName());\n  }\n'
        '  @PostMapping("/d") void d(Lom lom) throws Exception {\n'
        '    st.executeQuery("x" + lom.getCount());\n  }\n'
        '  @PostMapping("/e") void e(Form form) throws Exception {\n'
        '    st.executeQuery("x" + form.fixed());\n  }')
    found, _ = check(tmp_path, {
        "C.java": text,
        "Form.java": cls("Form", "public class Form { private String name;\n"
                                 "  public String getName() { return name; }\n"
                                 '  public String fixed() { return "a"; } }'),
        "Rec.java": cls("Rec", "public record Rec(String term) {}"),
        "Lom.java": cls("Lom", "@Data public class Lom { private String name; private int count; }")})
    # a no-argument method of a tainted object keeps the object's taint (plan), `fixed()` included
    assert brief(found) == [("C.java", line_of(text, n), "JAVA-INJ-001", None)
                            for n in ("form.getName()", "rec.term()", "lom.getName()", "form.fixed()")]


def test_lombok_set_then_get_across_methods(tmp_path):
    text = controller(
        '  Lom kept;\n  Lom read;\n'
        '  @GetMapping("/set") void set(@RequestParam String q) { kept.setName(q); kept.setOk(q); }\n'
        '  @GetMapping("/get") void get() throws Exception {\n'
        '    st.executeQuery("x" + read.getName());\n  }\n'
        '  @GetMapping("/other") void other() throws Exception {\n'
        '    st.executeQuery("x" + read.getOther());\n  }')
    found, _ = check(tmp_path, {
        "C.java": text,
        "Lom.java": cls("Lom", "public class Lom { @Getter @Setter private String name;\n"
                               "  @Setter private String ok; @Getter private String other; }")})
    assert brief(found) == [("C.java", line_of(text, "getName"), "JAVA-INJ-001", None)]
    assert found[0].route.path == "/set"


def test_lombok_set_through_a_helper_parameter(tmp_path):
    text = controller(
        '  @GetMapping("/set") void set(@RequestParam String q, Store store) { fill(store, q); }\n'
        '  void fill(Store s, String v) { s.setName(v); }\n'
        '  Store kept;\n'
        '  @GetMapping("/get") void get() throws Exception {\n'
        '    st.executeQuery("x" + kept.getName());\n  }')
    found, _ = check(tmp_path, {"C.java": text,
                                "Store.java": cls("Store", "@Data public class Store { private String name; }")})
    assert [(b[1], b[3]) for b in brief(found)] == [(line_of(text, "getName"), None)]


def test_record_implicit_constructor_writes_fields(tmp_path):
    job = cls("Job", "public record Job(String sql, int n, Statement st) implements Runnable {\n"
                     "  Job { if (st == null) throw new IllegalStateException(); }\n"
                     "  public void run() {\n"
                     "    try { st.executeQuery(sql); } catch (Exception e) {}\n  }\n}")
    text = controller(
        '  @GetMapping("/a") void a(@RequestParam String q) { new Thread(new Job(q, 1, st)).start(); }')
    found, _ = check(tmp_path, {"C.java": text, "Job.java": job})
    assert brief(found) == [("Job.java", line_of(job, "executeQuery"), "JAVA-INJ-001", None)]
    assert found[0].route.path == "/a"


def test_servlet_getparameter_source(tmp_path):
    text = ("package com.example;\nimport java.sql.*;\nimport jakarta.servlet.http.*;\n"
            "public class S extends HttpServlet {\n  Statement st;\n"
            "  protected void doGet(HttpServletRequest req, HttpServletResponse res) {\n"
            '    try { st.executeQuery("x" + req.getParameter("q")); } catch (Exception e) {}\n  }\n}\n')
    found, _ = check(tmp_path, {"S.java": text})
    assert brief(found) == [("S.java", line_of(text, "executeQuery"), "JAVA-INJ-001", None)]
    assert "getParameter" in found[0].description and found[0].route is None


def test_certain_vs_review(tmp_path):
    text = controller(
        '  Helper helper;\n'
        '  @GetMapping("/a") void a(@RequestParam String q) throws Exception {\n'
        '    st.executeQuery("x" + q);\n  }\n'
        '  @GetMapping("/b") void b(@RequestParam String q) throws Exception {\n'
        '    st.executeQuery("y" + helper.clean(q));\n  }')
    found, _ = check(tmp_path, {"C.java": text})
    assert [(b[1], b[3]) for b in brief(found)] == [(line_of(text, '"x"'), None), (line_of(text, '"y"'), "REVIEW")]
    assert ".clean(...)" in found[1].description
    assert "could not resolve" in found[1].description


def test_cut_method_is_review(tmp_path, monkeypatch):
    monkeypatch.setattr(taint, "METHOD_STEPS", 12)
    text = controller('  @GetMapping("/a") void a(@RequestParam String q) throws Exception {\n'
                      '    st.executeQuery("x" + q);\n'
                      '    int a = 1; int b = 2; int c = 3; int d = 4; int e = 5; int f = 6;\n  }')
    found, model = check(tmp_path, {"C.java": text})
    assert [b[3] for b in brief(found)] == ["REVIEW"]
    assert "cut short in C.a: steps" in found[0].description
    assert any("could not finish C.a" in n for n in model.notes)


def test_truncated_hit_without_origins_is_review(tmp_path, monkeypatch):
    sink = taint_tables.lookup_sinks("java.sql.Statement", "executeQuery")[0]
    hit = taint.SinkHit(sink, taint.Taint(frozenset(), truncated=True), "C.java", 3, "C#a:2")
    monkeypatch.setattr(taint_solver, "solve", lambda *a: taint_solver.SolveResult([hit], ["a note"], {}))
    found, model = check(tmp_path, {"C.java": controller("")})
    assert [(f.line, f.confidence) for f in found] == [(3, "REVIEW")] and "a note" in model.notes


def test_one_finding_per_sink_line(tmp_path):
    text = controller(
        '  @GetMapping("/a") void a(@RequestParam String q) throws Exception { run(q); }\n'
        '  @GetMapping("/b") void b(@RequestParam String r) throws Exception { run(r); }\n'
        '  void run(String s) throws Exception {\n'
        '    st.executeQuery("x" + s);\n  }')
    found, _ = check(tmp_path, {"C.java": text})
    assert brief(found) == [("C.java", line_of(text, "executeQuery"), "JAVA-INJ-001", None)]


def test_step_crash_is_contained(tmp_path, monkeypatch):
    def boom(*args):
        raise RuntimeError("no")
    monkeypatch.setattr(taint_solver, "solve", boom)
    res = scan_tree(tmp_path, {SRC + "C.java": controller('  @GetMapping("/a") void a(String q) {}')})
    spring = res["spring"]
    ids = [f.check_id for f in spring.findings]
    assert ids.count("JAVA-AUTHZ-001") == 1
    assert not [i for i in ids if i.startswith(("JAVA-INJ-", "JAVA-PATH-", "JAVA-SSRF-"))]
    assert "rules_taint" in spring.degraded
    assert any("taint analysis failed" in n and "no injection finding was checked" in n for n in spring.notes)


def test_analyzers_report_taint_findings(tmp_path):
    res = scan_tree(tmp_path, {SRC + "C.java": controller(
        '  @GetMapping("/a") void a(@RequestParam String q) throws Exception { st.executeQuery("x" + q); }')})
    assert "JAVA-INJ-001" in [f.check_id for f in res["spring"].findings]


# -- review fixes -------------------------------------------------------

_TASK = ("public class W implements Runnable {%s\n"
         "  public void run() {\n"
         "    Statement st = null;\n"
         "    try { st.executeQuery(t); } catch (Exception e) {}\n  }\n}")


@pytest.mark.parametrize("ann, fields", [
    ("@AllArgsConstructor", " private String other; private String t;"),
    ("@RequiredArgsConstructor", " private String skipped; private final String k = \"k\"; @NonNull private String t;"),
    ("@Value", " static String s; String t;"),
    ("@Data", " private int n; private final String t;"),
])
def test_lombok_generated_constructor_writes_fields(tmp_path, ann, fields):
    args = "\"c\", q" if ann == "@AllArgsConstructor" else "q"
    job = cls("W", ann + " " + _TASK % fields)
    text = controller('  @GetMapping("/a") void a(@RequestParam String q) { new Thread(new W(%s)).start(); }' % args)
    found, _ = check(tmp_path, {"C.java": text, "W.java": job})
    assert brief(found) == [("W.java", line_of(job, "executeQuery"), "JAVA-INJ-001", None)]


def test_request_getter_on_untyped_lambda_parameter_is_review(tmp_path):
    text = ("package com.example;\nimport java.sql.*;\npublic class F {\n  Statement st;\n"
            "  void f() {\n    jakarta.servlet.Filter x = (req, res, chain) ->\n"
            '        st.executeQuery(req.getParameter("q"));\n  }\n}\n')
    found, _ = check(tmp_path, {"F.java": text})
    assert brief(found) == [("F.java", line_of(text, "executeQuery"), "JAVA-INJ-001", "REVIEW")]
    assert "receiver type" in found[0].description


def test_input_stream_of_unknown_receiver_needs_another_request_call(tmp_path):
    body = ("package com.example;\nimport java.sql.*;\npublic class %s {\n  Statement st;\n  void f() {\n"
            "    Object x = (java.util.function.Consumer<Object>) (s) -> {\n"
            "      st.executeQuery(\"a\" + s.getInputStream());\n%s    };\n  }\n}\n")
    alone = body % ("A", "")
    both = body % ("B", "      s.getHeader(\"h\");\n")
    found, _ = check(tmp_path, {"A.java": alone, "B.java": both})
    assert [b[0] for b in brief(found)] == ["B.java"]


def test_jaxrs_field_and_setter_injection(tmp_path):
    head = ("package com.example;\nimport java.sql.*;\nimport jakarta.ws.rs.*;\n"
            "@Path(\"/r\")\npublic class R {\n  Statement st;\n")
    for i, ann in enumerate(("QueryParam", "PathParam", "HeaderParam", "CookieParam", "FormParam", "MatrixParam")):
        text = head + ('  @%s("x") private String v;\n  @GET public void a() throws Exception {\n'
                       '    st.executeQuery("x" + v);\n  }\n}\n' % ann)
        found, _ = check(tmp_path / str(i), {"R.java": text})
        assert brief(found) == [("R.java", line_of(text, "executeQuery"), "JAVA-INJ-001", None)], ann
    bean = head + ('  @BeanParam private B bean;\n  @GET public void a() throws Exception {\n'
                   '    st.executeQuery("x" + bean.getName());\n  }\n}\n')
    found, _ = check(tmp_path / "bean", {"R.java": bean, "B.java": cls(
        "B", "public class B { private String name; public String getName() { return name; } }")})
    assert [b[3] for b in brief(found)] == [None]
    setter = head + ('  private String v;\n  @QueryParam("x") public void setV(String value) { v = value; }\n'
                     '  @GET public void a() throws Exception {\n    st.executeQuery("x" + v);\n  }\n}\n')
    found, _ = check(tmp_path / "set", {"R.java": setter})
    assert brief(found) == [("R.java", line_of(setter, "executeQuery"), "JAVA-INJ-001", None)]


def test_review_cause_does_not_blame_an_unrelated_cut_method(tmp_path):
    text = controller('  @GetMapping("/a") void a(@RequestParam String q) throws Exception {\n'
                      '    String s = q; if (q.isEmpty()) s = this.nothing(q);\n'
                      '    st.executeQuery(s);\n  }')
    other = ("package com.example;\nimport jakarta.servlet.http.*;\n"
             'class Z { void z(HttpServletRequest r) { r.getParameter("a"); int = = ; } }\n')
    found, model = check(tmp_path, {"C.java": text, "Z.java": other})
    assert [b[3] for b in brief(found)] == ["REVIEW"]
    assert "Z.z" not in found[0].description and any("Z.z" in n for n in model.notes)


def test_field_initialiser_lambda_is_walked(tmp_path):
    text = ("package com.example;\nimport java.sql.*;\nimport jakarta.servlet.http.*;\n"
            "public class F {\n  static Statement st;\n"
            "  java.util.function.Consumer<HttpServletRequest> f = (HttpServletRequest req) ->\n"
            '      st.executeQuery(req.getParameter("q"));\n}\n')
    found, _ = check(tmp_path, {"F.java": text})
    assert brief(found) == [("F.java", line_of(text, "executeQuery"), "JAVA-INJ-001", None)]


@pytest.mark.parametrize("params, expr", [
    ("@RequestParam Map<String,String> m", 'm.get("q")'),
    ("@RequestParam HashMap<String,String> m", 'm.getOrDefault("q", "")'),
    ("@RequestParam Map<String,String> m", "m.values().iterator().next()"),
    ("@RequestParam Map<String,String> m", "m.keySet().stream()"),
    ("@RequestHeader org.springframework.util.MultiValueMap<String,String> m", 'm.getFirst("q")'),
    ("@RequestParam List<String> m", "m.get(0)"),
    ("@RequestParam List<String> m", "m.toArray()"),
    ("@RequestParam Optional<String> m", "m.get()"),
    ("@RequestParam Optional<String> m", 'm.orElse("")'),
    ("@RequestParam Optional<String> m", "m.orElseThrow()"),
    ("@RequestParam Optional<String> m", 'm.map(v -> v + "a").orElseGet(() -> "")'),
    ("@RequestParam String q", 'new HashMap<String,String>().getOrDefault("k", q)'),
    ("@RequestParam String q", "Optional.<String>empty().orElse(q)"),
])
def test_container_reads_are_certain(tmp_path, params, expr):
    pre = "import java.util.*;\n"
    text = controller('  @GetMapping("/a") void a(%s) throws Exception {\n    st.executeQuery("x" + %s);\n  }'
                      % (params, expr)).replace("import lombok.*;\n", "import lombok.*;\n" + pre)
    if expr.startswith("Optional."):
        text = text.replace("Optional.<String>empty()", "opt").replace(
            "  Statement st;", "  Statement st;\n  Optional<String> opt;")
    found, _ = check(tmp_path, {"C.java": text})
    assert [b[3] for b in brief(found)] == [None]


@pytest.mark.parametrize("first, second", [("clean", "raw"), ("raw", "clean")])
def test_certain_flow_wins_over_review_flow(tmp_path, first, second):
    handlers = {"raw": '  @GetMapping("/raw") void raw(@RequestParam String q) throws Exception { run(q); }\n',
                "clean": '  @GetMapping("/clean") void clean(@RequestParam String r) throws Exception '
                         "{ run(helper.clean(r)); }\n"}
    text = controller("  Helper helper;\n" + handlers[first] + handlers[second] +
                      '  void run(String s) throws Exception {\n    st.executeQuery("x" + s);\n  }')
    found, _ = check(tmp_path, {"C.java": text})
    assert [b[3] for b in brief(found)] == [None]
    assert found[0].route.path == "/raw" and ".clean(" not in found[0].description


def test_certain_flow_wins_within_one_method(tmp_path):
    text = controller('  Helper helper;\n  @GetMapping("/a") void a(@RequestParam String q) throws Exception {\n'
                      "    run(helper.clean(q));\n    run(q);\n  }\n"
                      '  void run(String s) throws Exception {\n    st.executeQuery("x" + s);\n  }')
    found, _ = check(tmp_path, {"C.java": text})
    assert [b[3] for b in brief(found)] == [None]


def test_source_call_in_a_handler_gets_its_route(tmp_path):
    text = controller('  @GetMapping("/a") void a(jakarta.servlet.http.HttpServletRequest r) throws Exception {\n'
                      '    st.executeQuery("x" + r.getParameter("q"));\n  }')
    found, _ = check(tmp_path, {"C.java": text})
    assert found[0].route.path == "/a"


def test_parse_error_on_the_flow_is_review(tmp_path):
    text = controller('  @GetMapping("/a") void a(@RequestParam String q) throws Exception {\n'
                      "    st.executeQuery(q);\n    int = = ;\n  }")
    found, model = check(tmp_path, {"C.java": text})
    assert [b[3] for b in brief(found)] == ["REVIEW"]
    assert any("could not finish C.a (parse error)" in n for n in model.notes)


def test_boot3_app_parse_error_note():
    notes = [n for r in scan("boot3_app").values() for n in r.notes]
    assert ("taint analysis could not finish BrokenController.broken (parse error): findings through it are "
            "REVIEW; sinks in the part that was not read are not reported") in notes


def _elseif(n):
    return ('    String s = q;\n    if (q.length() == -1) { s = "a"; }\n'
            + "".join(f'    else if (q.length() == {i}) {{ s = s + "i"; }}\n' for i in range(n)))


def _ternary(n):
    return "    String s = " + "".join(f'q.length() == {i} ? "x" : ' for i in range(n)) + "q;\n"


def _nested(n):
    return "    String s = q;\n" + "if (q.length() > 0) {\n" * n + 's = s + "i";\n' + "}\n" * n


def reported(found):
    """(file, line, rule) of each finding: past the lowering depth cap the confidence may be REVIEW."""
    return [x[:3] for x in brief(found)]


@pytest.mark.parametrize("body", [_elseif(2000), _ternary(2000), _nested(1000)],
                         ids=["else-if", "ternary", "nested-if"])
def test_very_deep_branches_are_not_missed(tmp_path, body):
    text = controller('  @GetMapping("/a") void a(@RequestParam String q) throws Exception {\n'
                      + body + "    st.execute(s);\n  }")
    found, _ = check(tmp_path, {"C.java": text})
    assert reported(found) == [("C.java", line_of(text, "st.execute"), "JAVA-INJ-001")]


def test_sink_inside_very_deep_ifs(tmp_path):
    """The sink itself is past the depth cap, so it is reported as REVIEW where the reading stopped,
    not at its own line."""
    text = controller('  @GetMapping("/a") void a(@RequestParam String q) throws Exception {\n'
                      + "if (q.length() > 0) {\n" * 1000 + "st.execute(q);\n" + "}\n" * 1000 + "  }")
    found, _ = check(tmp_path, {"C.java": text})
    hits = [x for x in brief(found) if x[2] == "JAVA-INJ-001"]
    assert [x[3] for x in hits] == ["REVIEW"]
    assert hits[0][1] <= line_of(text, "st.execute")


@pytest.mark.parametrize("n", [200, 250, 600])
def test_sink_after_very_deep_try_nesting(tmp_path, n):
    text = controller('  @GetMapping("/a") void a(@RequestParam String q) throws Exception {\n'
                      + 'String x = "a";\n' + "try {\n" * n + "x = q;\n"
                      + "} catch (RuntimeException e) {} finally {}\n" * n + "st.execute(x);\n  }")
    found, _ = check(tmp_path, {"C.java": text})
    assert reported(found) == [("C.java", line_of(text, "st.execute"), "JAVA-INJ-001")]


def test_request_getter_past_the_depth_cap_is_review(tmp_path):
    text = controller('  @GetMapping("/a") void a(jakarta.servlet.http.HttpServletRequest request) throws Exception {\n'
                      + "if (st != null) {\n" * 400 + 'st.execute(request.getParameter("z"));\n' + "}\n" * 400
                      + "  }")
    found, _ = check(tmp_path, {"C.java": text})
    assert [x[3] for x in brief(found) if x[2] == "JAVA-INJ-001"] == ["REVIEW"]


@pytest.mark.parametrize("opening,closing", [
    ("try {\nif (q == null) {}\n", "} catch (RuntimeException e) {} finally {}\n"),
    ("try {\nif (q != null) {\n", "}\n} catch (RuntimeException e) {}\n"),
    ("while (q.length() > 9) {\ntry {\nif (q == null) {}\n", "} finally {}\n}\n"),
    ("switch (q) { case \"a\":\nif (q == null) {}\nfor (;;) {\n", "}\n}\n"),
], ids=["try-if-sibling", "try-if-nest", "loop-try", "switch-for"])
def test_sink_after_a_very_deep_mix(tmp_path, opening, closing):
    text = controller('  @GetMapping("/a") void a(@RequestParam String q) throws Exception {\n'
                      + 'String x = "a";\n' + opening * 2000 + "x = q;\n" + closing * 2000 + "st.execute(x);\n  }")
    found, model = check(tmp_path, {"C.java": text})
    assert reported(found) == [("C.java", line_of(text, "st.execute(x)"), "JAVA-INJ-001")]
    assert not any("(recursion)" in n for n in model.notes)


SECURE_POM = ("<project><modelVersion>4.0.0</modelVersion><groupId>com.example</groupId>"
              "<artifactId>deep</artifactId><version>1</version><dependencies><dependency>"
              "<groupId>org.springframework.boot</groupId>"
              "<artifactId>spring-boot-starter-security</artifactId></dependency></dependencies></project>")
APPLICATION = ("package com.example;\n"
               "import org.springframework.boot.autoconfigure.SpringBootApplication;\n"
               "import org.springframework.boot.web.servlet.ServletComponentScan;\n"
               "@SpringBootApplication\n@ServletComponentScan\npublic class Application {}\n")


def _chain(n):
    return ("if (k == 0) { k++; }\n" + "".join(f"else if (k == {i}) {{ k++; }}\n" for i in range(1, n))
            + "else { k--; }\n")


SPRING_DEEP = controller('  @GetMapping("/a") void a(@RequestParam String q) {\n    int k = q.length();\n'
                         + _chain(2000) + '  }\n  @PostMapping("/b") void b() {}')
SERVLET_DEEP = ("package com.example;\nimport jakarta.servlet.annotation.WebServlet;\n"
                "import jakarta.servlet.http.*;\n@WebServlet(\"/gen\")\n"
                "public class GenServlet extends HttpServlet {\n"
                "  protected void doGet(HttpServletRequest request, HttpServletResponse response) {\n"
                '    int k = request.getParameter("q").length();\n' + _chain(2000) + "  }\n}\n")


@pytest.mark.parametrize("name,text,routes", [
    ("C.java", SPRING_DEEP, {("GET", "/a"), ("POST", "/b")}),
    ("GenServlet.java", SERVLET_DEEP, {("GET", "/gen")}),
], ids=["spring", "servlet"])
def test_very_deep_handler_keeps_the_security_model(tmp_path, name, text, routes):
    results = scan_tree(tmp_path, {"pom.xml": SECURE_POM, SRC + "Application.java": APPLICATION, SRC + name: text})
    states = {(r.methods[0], r.path): r.meta["auth"]["state"] for x in results.values() for r in x.routes}
    assert states == {route: "protected" for route in routes}
    notes = [n for x in results.values() for n in x.notes]
    assert not any("security model failed" in n or "guard check failed" in n for n in notes)


def test_time_budget_keeps_the_hits_of_an_unfinished_method(tmp_path, monkeypatch):
    monkeypatch.setattr(taint_solver, "SOLVE_SECONDS", 0)
    text = controller('  @GetMapping("/a") void a(@RequestParam String q) throws Exception {\n'
                      "    st.execute(q);\n  }")
    found, model = check(tmp_path, {"C.java": text})
    assert brief(found) == [("C.java", line_of(text, "st.execute"), "JAVA-INJ-001", "REVIEW")]
    assert "Review: analysis stopped at the time budget." in found[0].description
    assert "taint analysis stopped at the time budget: 1 entry methods not finished" in model.notes
