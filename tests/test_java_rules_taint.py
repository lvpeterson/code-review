"""Taint findings and their wiring into the Java analyzers."""
from __future__ import annotations

from checks.javaengine import rules_taint, taint, taint_solver, taint_tables
from languages.java import engine_analyzers as E
from tests.javaengine_util import fresh_model, write_tree
from tests.test_java_plan2_e2e import scan_tree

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
    assert (f.title, f.severity, f.route.path) == ("SQL injection", "high", "/a")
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
    monkeypatch.setattr(taint_solver, "solve", lambda m, s: taint_solver.SolveResult([hit], ["a note"], {}))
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
    def boom(model, seeds):
        raise RuntimeError("no")
    monkeypatch.setattr(taint_solver, "solve", boom)
    res = scan_tree(tmp_path, {SRC + "C.java": controller('  @GetMapping("/a") void a(String q) {}')})
    spring = res["spring"]
    assert [f.check_id for f in spring.findings] == ["JAVA-AUTHZ-001"]
    assert "rules_taint" in spring.degraded
    assert any("taint analysis failed" in n and "no injection finding was checked" in n for n in spring.notes)


def test_analyzers_report_taint_findings(tmp_path):
    res = scan_tree(tmp_path, {SRC + "C.java": controller(
        '  @GetMapping("/a") void a(@RequestParam String q) throws Exception { st.executeQuery("x" + q); }')})
    assert "JAVA-INJ-001" in [f.check_id for f in res["spring"].findings]
