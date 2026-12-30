"""Method summaries and the interprocedural taint solver."""
from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from checks.javaengine import taint, taint_solver
from checks.javaengine.ir import iter_types
from checks.javaengine.taint import Origin, Taint
from checks.javaengine.taint_solver import Seed, solve
from tests.javaengine_util import fresh_model, write_tree

SRC = "src/main/java/com/example/"
IMPORTS = ("import java.sql.*;\nimport java.util.*;\nimport java.io.File;\nimport java.io.FileInputStream;\n"
           "import org.apache.commons.io.FilenameUtils;\n")


def cls(name, body, head=None):
    return f"package com.example;\n{IMPORTS}{head or 'public class ' + name} {{\n{body}\n}}\n"


def app(body, members="", params="String q, Statement st"):
    return cls("App", f"{members}\n  void run({params}) throws Exception {{\n{body}\n  }}")


def build(tmp_path, files):
    write_tree(tmp_path, {SRC + k: v for k, v in files.items()})
    return fresh_model(tmp_path)


def method_of(model, type_name, name):
    for f in model.files:
        for t in iter_types(f):
            if t.name == type_name:
                return t, next(m for m in t.methods if m.name == name)
    raise AssertionError(name)


def seed(model, type_name="App", name="run", params=("q",)):
    t, m = method_of(model, type_name, name)
    taints = {i: Taint(frozenset({Origin("request", p.name, t.file, m.line)}))
              for i, p in enumerate(m.params) if p.name in params}
    return Seed(t.file, t.qualified, m, taints, None)


def run(tmp_path, files, **kw):
    model = build(tmp_path, files)
    return solve(model, [seed(model, **kw)])


def where(result):
    return [(h.file.rsplit("/", 1)[-1], h.line, h.sink.rule) for h in result.hits]


def line_of(text, needle):
    return next(i for i, line in enumerate(text.splitlines(), 1) if needle in line)


DAO = cls("Dao", '  void find(Statement st, String n) throws Exception {\n'
                 '    String sql = "select " + n;\n    st.executeQuery(sql);\n  }')


def test_helper_param_to_sink(tmp_path):
    result = run(tmp_path, {"App.java": app("dao.find(st, q);", "  Dao dao;"), "Dao.java": DAO})
    assert where(result) == [("Dao.java", line_of(DAO, "executeQuery"), "JAVA-INJ-001")]
    hit = result.hits[0]
    assert [o.kind for o in hit.taint.origins] == ["request"] and not hit.taint.via_unknown
    assert {h.file.rsplit("/", 1)[-1] for h in hit.taint.hops} == {"App.java", "Dao.java"}
    assert result.notes == [] and result.cut_methods == {}


def test_helper_return_flows_back(tmp_path):
    files = {"App.java": app('st.execute(wrap(q));', '  String wrap(String v) { return "x" + v; }')}
    result = run(tmp_path, files)
    assert [h.sink.rule for h in result.hits] == ["JAVA-INJ-001"] and not result.hits[0].taint.via_unknown


def test_interface_dispatch_merges_implementations(tmp_path):
    iface = cls("Repo", "  void save(Statement st, String n) throws Exception;", "public interface Repo")
    one = cls("One", "  public void save(Statement st, String n) throws Exception {\n    st.execute(n);\n  }",
              "public class One implements Repo")
    two = cls("Two", "  public void save(Statement st, String n) throws Exception {\n    st.execute(n);\n  }",
              "public class Two implements Repo")
    result = run(tmp_path, {"App.java": app("repo.save(st, q);", "  Repo repo;"), "Repo.java": iface,
                            "One.java": one, "Two.java": two})
    assert [w[0] for w in where(result)] == ["One.java", "Two.java"]
    assert not any(h.taint.via_unknown for h in result.hits)


def test_clean_argument_drops_symbolic_origin(tmp_path):
    result = run(tmp_path, {"App.java": app('dao.find(st, "const");', "  Dao dao;"), "Dao.java": DAO})
    assert result.hits == []


def test_mutual_recursion_terminates(tmp_path):
    members = ("  String a(String v, int n) { if (n == 0) { return v; } return b(v, n - 1); }\n"
               "  String b(String v, int n) { return a(v, n - 1); }")
    result = run(tmp_path, {"App.java": app("st.execute(a(q, 3));", members)})
    assert [h.sink.rule for h in result.hits] == ["JAVA-INJ-001"]
    assert not result.hits[0].taint.via_unknown and result.notes == []


def test_deep_chain_300(tmp_path):
    members = "\n".join(f"  void f{i}(Statement st, String v) throws Exception {{ f{i + 1}(st, v); }}"
                        for i in range(300))
    members += "\n  void f300(Statement st, String v) throws Exception { st.execute(v); }"
    model = build(tmp_path, {"App.java": app("f0(st, q);", members)})
    start = time.monotonic()
    result = solve(model, [seed(model)])
    assert time.monotonic() - start < 10
    assert [h.sink.rule for h in result.hits] == ["JAVA-INJ-001"]
    assert result.cut_methods == {}


def test_field_written_then_read_in_other_method(tmp_path):
    members = ("  String last;\n  void remember(String v) { this.last = v; }\n"
               "  void replay(Statement st) throws Exception {\n    st.execute(last);\n  }")
    model = build(tmp_path, {"App.java": app("remember(q);", members)})
    result = solve(model, [seed(model, name="replay", params=()), seed(model)])
    assert [h.sink.rule for h in result.hits] == ["JAVA-INJ-001"]
    assert [o.kind for o in result.hits[0].taint.origins] == ["request"]


def test_time_budget_note(tmp_path, monkeypatch):
    monkeypatch.setattr(taint_solver, "SOLVE_SECONDS", 0)
    result = run(tmp_path, {"App.java": app("dao.find(st, q);", "  Dao dao;"), "Dao.java": DAO})
    assert result.hits == []
    assert result.notes == ["taint analysis stopped at the time budget: 1 entry methods not finished"]
    assert list(result.cut_methods.values()) == ["time budget"]


def test_unresolved_in_repo_call_marks_via_unknown(tmp_path):
    iface = cls("Helper", "  String build(String v);", "public interface Helper")
    result = run(tmp_path, {"App.java": app("st.execute(helper.build(q));", "  Helper helper;"),
                            "Helper.java": iface})
    assert [h.sink.rule for h in result.hits] == ["JAVA-INJ-001"] and result.hits[0].taint.via_unknown


def test_helper_fills_builder_argument(tmp_path):
    members = "  void appendWhere(StringBuilder b, String v) { b.append(v); }"
    body = 'StringBuilder sb = new StringBuilder("x");\nappendWhere(sb, q);\nst.execute(sb.toString());'
    result = run(tmp_path, {"App.java": app(body, members)})
    assert [h.sink.rule for h in result.hits] == ["JAVA-INJ-001"] and not result.hits[0].taint.via_unknown


def test_symbolic_origin_through_two_levels(tmp_path):
    mid = cls("Mid", "  Dao dao;\n  void pass(Statement st, String a, String b) throws Exception {\n"
                     "    dao.find(st, b);\n  }")
    dirty = run(tmp_path / "a", {"App.java": app('mid.pass(st, "c", q);', "  Mid mid;"), "Mid.java": mid,
                                 "Dao.java": DAO})
    clean = run(tmp_path / "b", {"App.java": app('mid.pass(st, q, "c");', "  Mid mid;"), "Mid.java": mid,
                                 "Dao.java": DAO})
    assert [w[0] for w in where(dirty)] == ["Dao.java"] and clean.hits == []


def test_cleansed_in_callee_cleans_only_that_class(tmp_path):
    members = "  String base(String v) { return FilenameUtils.getName(v); }"
    body = "String n = base(q);\nnew FileInputStream(n);\nst.execute(n);"
    result = run(tmp_path, {"App.java": app(body, members)})
    assert [h.sink.rule for h in result.hits] == ["JAVA-INJ-001"]


def test_cut_callee_marks_flow(tmp_path, monkeypatch):
    big = "".join(f'    String x{i} = "a" + "b";\n' for i in range(60))
    members = f"  String big(String v) {{\n{big}    return v;\n  }}"
    model = build(tmp_path, {"App.java": app("st.execute(big(q));", members)})
    monkeypatch.setattr(taint, "METHOD_STEPS", 50)
    result = solve(model, [seed(model)])
    assert [h.sink.rule for h in result.hits] == ["JAVA-INJ-001"] and result.hits[0].taint.via_unknown
    assert list(result.cut_methods.values()) == ["steps"]
    assert result.notes == [
        "taint analysis could not finish App.big (steps): findings through it are REVIEW; "
        "sinks in the part that was not read are not reported"]


def test_no_fixpoint_note(tmp_path, monkeypatch):
    members = ("  String a(String v, String w) { if (v == null) { return w; } return b(w, v); }\n"
               "  String b(String v, String w) { return a(v, w) + v; }")
    model = build(tmp_path, {"App.java": app('st.execute(a(q, "c"));', members)})
    monkeypatch.setattr(taint_solver, "SCC_ROUNDS", 1)
    result = solve(model, [seed(model)])
    assert set(result.cut_methods.values()) == {"no fixpoint"}
    assert len(result.cut_methods) == 2 and len(result.notes) == 2
    assert result.hits and result.hits[0].taint.via_unknown
    assert all("did not settle" in n for n in result.notes)


def test_tainted_object_taints_its_getter(tmp_path):
    form = cls("Form", '  private String name;\n  String clause() { return "n=" + this.name; }')
    result = run(tmp_path, {"App.java": app("st.execute(form.clause());", "", "Form form, Statement st"),
                            "Form.java": form}, params=("form",))
    assert [h.sink.rule for h in result.hits] == ["JAVA-INJ-001"]


def test_constructor_field_reaches_sink(tmp_path):
    job = cls("Job", "  private final String cmd;\n  Job(String c) { this.cmd = c; }\n"
                     "  void go(Statement st) throws Exception {\n    st.execute(cmd);\n  }")
    result = run(tmp_path, {"App.java": app("Job j = new Job(q);\nj.go(st);"), "Job.java": job})
    assert verdicts(result) == [("Job.java", "JAVA-INJ-001", False)]


def test_fluent_method_keeps_the_receiver(tmp_path):
    b = cls("B", '  private String w = "";\n  B where(String v) { this.w = v; return this; }\n'
                 "  String build() { return w; }")
    result = run(tmp_path, {"App.java": app("st.execute(new B().where(q).build());"), "B.java": b})
    assert [h.sink.rule for h in result.hits] == ["JAVA-INJ-001"]


def test_output_is_deterministic(tmp_path):
    model = build(tmp_path, {"App.java": app("dao.find(st, q);\nst.execute(q);", "  Dao dao;"), "Dao.java": DAO})
    assert solve(model, [seed(model)]) == solve(model, [seed(model)])


def test_override_of_a_concrete_class_is_followed(tmp_path):
    base = cls("Base", "  void go(Statement st, String v) throws Exception { }")
    sub = cls("Sub", "  void go(Statement st, String v) throws Exception {\n    st.execute(v);\n  }",
              "public class Sub extends Base")
    result = run(tmp_path, {"App.java": app("base.go(st, q);", "  Base base;"), "Base.java": base,
                            "Sub.java": sub})
    assert [w[0] for w in where(result)] == ["Sub.java"]


def verdicts(result):
    return [(h.file.rsplit("/", 1)[-1], h.sink.rule, h.taint.via_unknown or h.taint.truncated) for h in result.hits]


@pytest.mark.parametrize("decl,make,use", [
    ("void add(StringJoiner j, String v) { j.add(v); }", 'StringJoiner j = new StringJoiner(",");', "j.toString()"),
    ("void add(java.io.StringWriter j, String v) { j.write(v); }",
     "java.io.StringWriter j = new java.io.StringWriter();", "j.toString()"),
    ('void add(MultiValueMap<String, String> j, String v) { j.add("a", v); }',
     "MultiValueMap<String, String> j = new LinkedMultiValueMap<>();", 'j.getFirst("a")'),
])
def test_helper_fills_any_mutable_argument(tmp_path, decl, make, use):
    result = run(tmp_path, {"App.java": app(f"{make}\nadd(j, q);\nst.execute({use});", "  " + decl)})
    assert [h.sink.rule for h in result.hits] == ["JAVA-INJ-001"]


def test_data_class_with_collaborator_like_name_is_tainted(tmp_path):
    files = {"App.java": app("st.execute(order.label());", "", "Order order, Statement st"),
             "Order.java": cls("Order", "  private Client client;\n  String label() { return client.name; }"),
             "Client.java": cls("Client", "  String name;")}
    result = run(tmp_path, files, params=("order",))
    assert verdicts(result) == [("App.java", "JAVA-INJ-001", False)]


@pytest.mark.parametrize("body,params,tainted", [
    ("Named n = new R(q);\nst.execute(n.name());", "String q, Statement st", ("q",)),
    ("st.execute(n.name());", "Named n, Statement st", ("n",)),
])
def test_record_accessor_among_other_targets(tmp_path, body, params, tainted):
    files = {"App.java": app(body, "", params),
             "Named.java": cls("Named", "  String name();", "public interface Named"),
             "R.java": "package com.example;\npublic record R(String name) implements Named {}\n",
             "C.java": cls("C", '  public String name() { return "c"; }', "public class C implements Named")}
    result = run(tmp_path, files, params=tainted)
    assert [h.sink.rule for h in result.hits] == ["JAVA-INJ-001"]


@pytest.mark.parametrize("iface,method,start", [
    ("Runnable", "public void run()", "new Thread(new Job(q)).start();"),
    ("java.util.concurrent.Callable<Object>", "public Object call()",
     "java.util.concurrent.Executors.newSingleThreadExecutor().submit(new Job(q));"),
])
def test_framework_invoked_method_reads_tainted_field(tmp_path, iface, method, start):
    end = "" if "void" in method else "    return null;\n"
    job = cls("Job", f"  private final String c;\n  Job(String c) {{ this.c = c; }}\n  {method} {{\n"
                     f"    try {{ Runtime.getRuntime().exec(c); }} catch (Exception e) {{}}\n{end}  }}",
              f"public class Job implements {iface}")
    result = run(tmp_path, {"App.java": app(start), "Job.java": job})
    assert [(h.file.rsplit("/", 1)[-1], h.line, h.taint.via_unknown) for h in result.hits] \
        == [("Job.java", line_of(job, ".exec("), False)]
    assert [o.kind for o in result.hits[0].taint.origins] == ["request"]


def test_framework_invoked_method_reads_field_through_getter(tmp_path):
    job = cls("Job", "  private final String c;\n  Job(String c) { this.c = c; }\n  String cmd() { return c; }")
    task = cls("Task", "  Job job;\n  public void run() {\n"
                       "    try { Runtime.getRuntime().exec(job.cmd()); } catch (Exception e) {}\n  }",
               "public class Task implements Runnable")
    result = run(tmp_path, {"App.java": app("Object o = new Job(q);"), "Job.java": job, "Task.java": task})
    assert [w[0] for w in where(result)] == ["Task.java"]


def test_framework_method_reads_field_copied_by_another(tmp_path):
    job = cls("Job", "  private final String c;\n  private String d;\n  Job(String c) { this.c = c; }\n"
                     "  public void prepare() { d = c; }\n"
                     "  public void fire(Statement st) throws Exception { st.execute(d); }")
    result = run(tmp_path, {"App.java": app("Object o = new Job(q);"), "Job.java": job})
    assert verdicts(result) == [("Job.java", "JAVA-INJ-001", False)]


@pytest.mark.parametrize("body", [
    "new Thread(new Runnable() { public void run() { st(c); } }).start();",
    "class Local { void fire() { st(c); } }\n    new Local().fire();",
])
def test_framework_method_reads_field_in_an_inner_class(tmp_path, body):
    job = cls("Job", "  private final String c;\n  Job(String c) { this.c = c; }\n"
                     f"  public void run() {{\n    {body}\n  }}\n"
                     "  static void st(String v) { try { Runtime.getRuntime().exec(v); } catch (Exception e) {} }",
              "public class Job implements Runnable")
    result = run(tmp_path, {"App.java": app("new Thread(new Job(q)).start();"), "Job.java": job})
    assert [h.sink.rule for h in result.hits] == ["JAVA-INJ-003"]


@pytest.mark.parametrize("down", [True, False])
def test_long_recursive_ring(tmp_path, down):
    n = 50
    members = []
    for i in range(n):
        nxt = (i + 1) % n if down else (i - 1) % n
        sink = "st.execute(v); " if i == (n - 1 if down else 1) else ""
        members.append(f"  void f{i}(Statement st, String v, int k) throws Exception "
                       f"{{ {sink}if (k > 0) f{nxt}(st, v, k - 1); }}")
    result = run(tmp_path, {"App.java": app("f0(st, q, 100);", "\n".join(members))})
    assert verdicts(result) == [("App.java", "JAVA-INJ-001", False)]
    assert result.cut_methods == {}


def test_dropped_origins_stay_tainted(tmp_path):
    fields = "".join(f"  static String f{i:02d};\n" for i in range(40))
    big = cls("Big", fields + "  static String all() { return " + " + ".join(f"f{i:02d}" for i in range(40)) + "; }")
    result = run(tmp_path, {"App.java": app("Big.f39 = q;\nst.execute(Big.all());"), "Big.java": big})
    assert [h.sink.rule for h in result.hits] == ["JAVA-INJ-001"] and result.hits[0].taint.truncated


_DETERMINISM = """
import sys
from tests.javaengine_util import fresh_model
from tests.test_java_taint_solver import seed
from checks.javaengine.taint_solver import solve
model = fresh_model(__import__("pathlib").Path(sys.argv[1]))
r = solve(model, [seed(model)])
print([(h.file, h.line, h.sink.rule, sorted(map(str, h.taint.origins)), sorted(h.taint.cleansed),
        h.taint.via_unknown, h.taint.truncated, h.taint.hops, h.method_key) for h in r.hits],
      r.notes, list(r.cut_methods.items()))
"""


def test_output_does_not_depend_on_hash_seed(tmp_path):
    dao = cls("Dao", "  String x, y;\n"
                     "  void a(Statement st, String v) throws Exception { x = v; st.execute(y); b(st, v); }\n"
                     "  void b(Statement st, String v) throws Exception {\n"
                     "    y = x + v; if (v != null) a(st, y); st.execute(v); }\n"
                     "  String c() { return x + y; }")
    build(tmp_path, {"App.java": app("dao.a(st, q);\ndao.b(st, q);\nst.execute(dao.c());", "  Dao dao;"),
                     "Dao.java": dao})
    outputs = [subprocess.run([sys.executable, "-c", _DETERMINISM, str(tmp_path)], capture_output=True, text=True,
                              check=True, cwd=Path(__file__).parent.parent,
                              env={**os.environ, "PYTHONHASHSEED": str(n), "PYTHONDONTWRITEBYTECODE": "1"}).stdout
               for n in (1, 2)]
    assert outputs[0] == outputs[1] and "JAVA-INJ-001" in outputs[0]
