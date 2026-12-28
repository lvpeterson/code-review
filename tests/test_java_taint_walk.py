"""Per-method taint walk (intra-procedural)."""
from __future__ import annotations

import pytest

from checks.javaengine import taint
from checks.javaengine.ir import iter_types
from checks.javaengine.jtypes import TypeEnv
from checks.javaengine.taint import CallOutcome, Origin, Taint, analyze_method
from tests.javaengine_util import fresh_model, write_tree

SRC = "src/main/java/com/example/"
IMPORTS = ("import java.sql.*;\nimport java.util.*;\nimport java.util.Optional;\nimport java.nio.file.*;\n"
           "import java.io.InputStream;\nimport java.lang.reflect.Method;\n"
           "import org.springframework.jdbc.core.JdbcTemplate;\n")
PARAMS = "String q, Statement st, List<String> list"


def app(body, params=PARAMS, members=""):
    return (f"package com.example;\n{IMPORTS}public class App {{\n{members}\n"
            f"  void run({params}) throws Exception {{\n{body}\n  }}\n}}\n")


def no_call(call, recv, args):
    return CallOutcome(None, None, [], False)


def build(tmp_path, text, files=None):
    write_tree(tmp_path, {SRC + "App.java": text, **{SRC + k: v for k, v in (files or {}).items()}})
    model = fresh_model(tmp_path)
    for f in model.files:
        for t in iter_types(f):
            if t.name == "App":
                m = next(x for x in t.methods if x.name == "run")
                return model, f, t, m
    raise AssertionError("App not found")


def seeds():
    return {"q": Taint(frozenset({Origin("request", "q", "A.java", 3)}))}


def analyze(built, fields=lambda key: None, on_call=no_call):
    model, f, t, m = built
    return analyze_method(TypeEnv(model.index, f, t, m), f, t, m, seeds(), fields, on_call)


def run(tmp_path, body, params=PARAMS, members="", files=None):
    return analyze(build(tmp_path, app(body, params, members), files))


def rules(facts):
    return [h.sink.rule for h in facts.sink_hits]


def test_concat_reaches_statement_execute(tmp_path):
    facts = run(tmp_path, 'String s = "a" + q;\nst.execute(s);')
    assert rules(facts) == ["JAVA-INJ-001"]
    hit = facts.sink_hits[0]
    assert hit.file == SRC + "App.java" and hit.taint.origins and not hit.taint.via_unknown
    assert hit.taint.hops and hit.method_key.startswith("com.example.App#run")


def test_string_builder_and_format(tmp_path):
    facts = run(tmp_path, 'StringBuilder b = new StringBuilder("x");\n'
                          'b.append(" y ").append(q).append("z");\nst.execute(b.toString());\n'
                          'st.executeQuery(String.format("a %s", q));')
    assert rules(facts) == ["JAVA-INJ-001", "JAVA-INJ-001"]


def test_branch_sanitizer_does_not_clean(tmp_path):
    facts = run(tmp_path, 'String v = q;\nif (q.isEmpty()) { v = String.valueOf(Integer.parseInt(q)); }\n'
                          'st.execute(v);')
    assert rules(facts) == ["JAVA-INJ-001"]


def test_parse_int_cleans(tmp_path):
    facts = run(tmp_path, 'int n = Integer.parseInt(q);\nst.execute("a" + n);\n'
                          'st.execute("b" + UUID.fromString(q));')
    assert rules(facts) == []


def test_unknown_library_call_passes_taint(tmp_path):
    facts = run(tmp_path, 'String a = Optional.of(q).map(x -> x).orElse("");\n'
                          'String b = String.join(",", a);\nst.execute(b);')
    assert rules(facts) == ["JAVA-INJ-001"]
    assert not facts.sink_hits[0].taint.via_unknown


def test_reassigned_variable_is_clean(tmp_path):
    assert rules(run(tmp_path, 'q = "x";\nst.execute(q);')) == []


def test_loop_carries_taint(tmp_path):
    facts = run(tmp_path, 'String a = ""; String b = ""; String c = "";\n'
                          'for (int i = 0; i < 3; i++) { st.execute(c); c = b; b = a; a = q; }')
    assert rules(facts) == ["JAVA-INJ-001"]


def test_break_state_survives_the_loop(tmp_path):
    facts = run(tmp_path, 'String x = "";\nwhile (true) { if (q.isEmpty()) { x = q; break; } x = "c"; }\n'
                          'st.execute(x);')
    assert rules(facts) == ["JAVA-INJ-001"]


def test_field_write_recorded(tmp_path):
    facts = run(tmp_path, "this.saved = q;", members="private String saved;")
    assert list(facts.field_writes) == ["com.example.App#saved"]
    assert facts.field_writes["com.example.App#saved"].origins


def test_field_read_uses_callable(tmp_path):
    built = build(tmp_path, app("st.execute(saved);", members="private String saved;"))
    facts = analyze(built, fields=lambda key: seeds()["q"] if key == "com.example.App#saved" else None)
    assert rules(facts) == ["JAVA-INJ-001"]


def test_lambda_body_sink(tmp_path):
    assert rules(run(tmp_path, "list.forEach(x -> st.execute(q));")) == ["JAVA-INJ-001"]


def test_method_reference_sink(tmp_path):
    assert rules(run(tmp_path, "Optional.of(q).ifPresent(st::execute);")) == ["JAVA-INJ-001"]


def test_anonymous_class_body_sink(tmp_path):
    facts = run(tmp_path, "Runnable r = new Runnable() { public void run() { "
                          "try { st.execute(q); } catch (Exception e) { } } };")
    assert rules(facts) == ["JAVA-INJ-001"]


def test_steps_cut_reports_reason(tmp_path, monkeypatch):
    monkeypatch.setattr(taint, "METHOD_STEPS", 5)
    assert run(tmp_path, 'String a = q; String b = a; st.execute(b + "x" + a);').cut == "steps"
    monkeypatch.setattr(taint, "METHOD_STEPS", 12)
    facts = run(tmp_path, 'st.execute(q);\nString a = q; String b = a; String c = b; String d = c;\n'
                          'st.executeQuery(d + d + d + d + d + d);')
    assert facts.cut == "steps" and [h.sink.rule for h in facts.sink_hits] == ["JAVA-INJ-001"]


def test_opaque_expression_keeps_taint(tmp_path):
    built = build(tmp_path, app('st.execute("x");'))
    built[3].body[0]["e"]["args"][0] = {"k": "unknown", "text": "weird(q) ??", "line": 1}
    facts = analyze(built)
    assert rules(facts) == ["JAVA-INJ-001"]
    assert facts.sink_hits[0].taint.via_unknown


def test_opaque_statement_taints_its_target(tmp_path):
    built = build(tmp_path, app('String s = "";\ns = "x";\nst.execute(s);'))
    built[3].body[1] = {"k": "unknown", "text": "s = weird(q);", "line": 1}
    assert rules(analyze(built)) == ["JAVA-INJ-001"]


def test_batch_update_marker_checks_strings_only(tmp_path):
    jdbc = "private JdbcTemplate jdbc;"
    facts = run(tmp_path, 'List<Object[]> rows = new ArrayList<>(); rows.add(new Object[]{q});\n'
                          'jdbc.batchUpdate("insert ?", rows);', members=jdbc)
    assert rules(facts) == []
    facts = run(tmp_path, 'jdbc.batchUpdate("x", "delete " + q);', members=jdbc)
    assert rules(facts) == ["JAVA-INJ-001"]


def test_files_copy_marker_skips_stream(tmp_path):
    params = "String q, InputStream in, Path dest"
    facts = run(tmp_path, 'InputStream s = Files.newInputStream(Paths.get(q));\nFiles.copy(s, dest);',
                params=params)
    assert [h.line for h in facts.sink_hits] == [12]      # the open, not the copy of the tainted stream
    built = build(tmp_path, app("Files.copy(in, dest);", params))
    model, f, t, m = built
    facts = analyze_method(TypeEnv(model.index, f, t, m), f, t, m, {"in": seeds()["q"]},
                           lambda key: None, no_call)
    assert rules(facts) == []
    assert rules(run(tmp_path, "Files.copy(Paths.get(q), dest);", params=params)) == ["JAVA-PATH-001"]


def test_reflection_marks_via_unknown(tmp_path):
    facts = run(tmp_path, "Object o = m.invoke(null, q);\nst.execute(\"a\" + o);",
                params="String q, Statement st, Method m")
    assert rules(facts) == ["JAVA-INJ-001"]
    assert facts.sink_hits[0].taint.via_unknown


def test_unresolved_in_repo_call_is_via_unknown(tmp_path):
    other = "package com.example;\npublic class Helper { String fix(String s) { return s; } }\n"
    facts = run(tmp_path, "st.execute(h.fix(q));", params="String q, Statement st, Helper h",
                files={"Helper.java": other})
    taint_ = facts.sink_hits[0].taint
    assert taint_.via_unknown
    assert any("Helper.fix(...) (unresolved)" in hop.text for hop in taint_.hops)


def test_sanitizer_on_other_variable_does_not_clean(tmp_path):
    facts = run(tmp_path, 'String other = "1"; int n = Integer.parseInt(other);\nst.execute("a" + q);')
    assert rules(facts) == ["JAVA-INJ-001"]


def test_foreach_over_tainted_list(tmp_path):
    facts = run(tmp_path, "list.add(q);\nfor (var item : list) { st.execute(item); }")
    assert rules(facts) == ["JAVA-INJ-001"]


def test_prepared_statement_binding_does_not_taint_statement(tmp_path):
    facts = run(tmp_path, 'jdbc.update(c -> { var ps = c.prepareStatement("insert ?"); ps.setString(1, q); '
                          'return ps; });', members="private JdbcTemplate jdbc;")
    assert rules(facts) == []


def test_partial_method_cut(tmp_path):
    facts = run(tmp_path, "st.execute(q);\nint x = ;")
    assert facts.cut == "parse error"
    assert rules(facts) == ["JAVA-INJ-001"]


def test_on_call_outcome_is_used(tmp_path):
    def resolver(call, recv, args):
        if call.get("name") == "clean":
            return CallOutcome(None, None, [], True)
        return CallOutcome(None, None, [], False)

    built = build(tmp_path, app("st.execute(clean(q));", members="String clean(String s) { return s; }"))
    assert rules(analyze(built, on_call=resolver)) == []


def test_return_and_merge(tmp_path):
    facts = run(tmp_path, "if (q == null) { return; }\nst.execute(q);\n"
                          "st.execute(q);")
    assert [h.line for h in facts.sink_hits] == sorted(h.line for h in facts.sink_hits)
    a = Taint(frozenset({Origin("request", "a", "A.java", 1)}), frozenset({"sql", "cmd"}))
    b = Taint(frozenset({Origin("request", "b", "A.java", 2)}), frozenset({"sql"}), via_unknown=True)
    merged = Taint.merge(a, b)
    assert merged.cleansed == {"sql"} and merged.via_unknown and len(merged.origins) == 2
    assert merged.clean_for("sql") and not merged.clean_for("cmd")
    assert Taint.merge(None, a) == a and Taint.merge(None, None) is None


def test_origin_cap_sets_truncated():
    parts = [Taint(frozenset({Origin("request", str(i), "A.java", i)})) for i in range(taint.MAX_ORIGINS + 3)]
    out = None
    for part in parts:
        out = Taint.merge(out, part)
    assert len(out.origins) == taint.MAX_ORIGINS and out.truncated


# -- review fixes ------------------------------------------------------

HELPER = ("package com.example;\nimport java.util.*;\npublic class Helper {\n"
          "  static void appendWhere(StringBuilder b, String s) { b.append(s); }\n"
          "  static void fill(List<String> c, String s) { c.add(s); }\n}\n")
BUILDER = "package com.example;\npublic interface Builder { void where(StringBuilder b, String s); }\n"


@pytest.mark.parametrize("body", [
    "App.buf.append(q); st.execute(App.buf.toString());",
    "App.cache.add(q); for (String s : App.cache) st.execute(s);",
    "App.ARR[0] = q; st.execute(App.ARR[0]);",
    "Constants.LIST.add(q); st.execute(Constants.LIST.get(0));",
])
def test_class_qualified_field_keeps_taint(tmp_path, body):
    facts = run(tmp_path, body,
                members="static StringBuilder buf; static List<String> cache; static String[] ARR;",
                files={"Constants.java": "package com.example;\nimport java.util.*;\n"
                                         "public class Constants { static List<String> LIST; }\n"})
    assert rules(facts) == ["JAVA-INJ-001"]


@pytest.mark.parametrize("body, rule", [
    ("Optional.of(q).map(ProcessBuilder::new);", "JAVA-INJ-003"),
    ("list.add(q); list.stream().map(java.io.FileInputStream::new).count();", "JAVA-PATH-001"),
    ("java.io.File f = new java.io.File(q); new Thread(f::delete).start();", "JAVA-PATH-001"),
    ("java.io.File f = new java.io.File(q); Runnable r = f::delete; r.run();", "JAVA-PATH-001"),
    ("java.net.URL u = new java.net.URL(q); pool.submit(u::openStream);", "JAVA-SSRF-001"),
])
def test_method_reference_shapes_reach_sinks(tmp_path, body, rule):
    params = PARAMS + ", java.util.concurrent.ExecutorService pool"
    assert rules(run(tmp_path, body, params=params)) == [rule]


@pytest.mark.parametrize("body", [
    'StringBuilder sb = new StringBuilder("s"); Helper.appendWhere(sb, q); st.execute(sb.toString());',
    'List<String> cmd = new ArrayList<>(); Helper.fill(cmd, q); new ProcessBuilder(cmd).start();',
    'StringBuilder sb = new StringBuilder("s"); builder.where(sb, q); st.execute(sb.toString());',
    'String[] out = new String[1]; builder.copyInto(out, q); st.execute(out[0]);',
    'var out = make(); builder.copyInto(out, q); st.execute("" + out);',
])
def test_unresolved_call_taints_mutable_arguments(tmp_path, body):
    facts = run(tmp_path, body, params=PARAMS + ", Builder builder",
                files={"Helper.java": HELPER, "Builder.java": BUILDER})
    assert len(facts.sink_hits) == 1
    assert facts.sink_hits[0].taint.via_unknown


def test_unresolved_call_leaves_immutable_arguments(tmp_path):
    facts = run(tmp_path, 'String s = "a"; builder.where(s, q); st.execute(s);', params=PARAMS + ", Builder builder",
                files={"Builder.java": BUILDER})
    assert rules(facts) == []


def test_args_after_is_merged_into_the_argument(tmp_path):
    def resolver(call, recv, args):
        if call.get("name") == "fill":
            return CallOutcome(None, None, [], True, args_after=(args[1], None))
        return CallOutcome(None, None, [], False)

    built = build(tmp_path, app('StringBuilder sb = new StringBuilder(q); fill(sb, "x"); st.execute(sb.toString());\n'
                                'StringBuilder other = new StringBuilder(); fill(other, q);\n'
                                'st.executeQuery(other.toString());',
                                members="void fill(StringBuilder b, String s) { }"))
    facts = analyze(built, on_call=resolver)
    assert [h.line for h in facts.sink_hits] == [12, 14]


def test_loop_runs_until_the_state_is_stable(tmp_path):
    facts = run(tmp_path, 'String a="",b="",c="",d="";\n'
                          'for (int i=0;i<9;i++) { st.execute(d); d=c; c=b; b=a; a=q; }')
    assert rules(facts) == ["JAVA-INJ-001"] and facts.cut == ""


def test_loop_pass_cap_is_reported(tmp_path):
    n = taint.LOOP_PASSES_MAX + 6
    decl = "".join(f'String v{i} = "";' for i in range(n))
    shift = "".join(f"v{i} = v{i - 1};" for i in range(n - 1, 0, -1))
    facts = run(tmp_path, f"st.execute(q);\n{decl}\nwhile (list.isEmpty()) {{ {shift} v0 = q; }}")
    assert facts.cut == "loop" and rules(facts) == ["JAVA-INJ-001"]


@pytest.mark.parametrize("body, want", [
    ("jdbc.update(c -> c.createStatement().execute(q));", ["JAVA-INJ-001", "JAVA-SSRF-001"]),
    ("var db = make(); db.executeQuery(q);", ["JAVA-INJ-001"]),
    ("var db = make(); Optional.of(q).ifPresent(db::executeQuery);", ["JAVA-INJ-001"]),
    ("var db = make(q); db.openStream();", ["JAVA-SSRF-001"]),
    ('var db = make(); db.executeQuery("x"); db.openStream();', []),
])
def test_sink_on_unknown_receiver_is_review(tmp_path, body, want):
    facts = run(tmp_path, body, members="private JdbcTemplate jdbc;")
    assert rules(facts) == want
    assert all(h.taint.via_unknown for h in facts.sink_hits)


@pytest.mark.parametrize("text, rule", [
    ("conn.createStatement().executeQuery(q) ??", "JAVA-INJ-001"),
    ("new java.io.FileInputStream(q) ??", "JAVA-PATH-001"),
    ("new ProcessBuilder(q).start() ??", "JAVA-INJ-003"),
])
def test_sink_inside_opaque_text_is_review(tmp_path, text, rule):
    built = build(tmp_path, app("int x = 0;"))
    built[3].body[0] = {"k": "unknown", "text": text, "line": 11}
    facts = analyze(built)
    assert [(h.sink.rule, h.line, h.taint.via_unknown) for h in facts.sink_hits] == [(rule, 11, True)]


def test_one_hit_per_line_and_rule_keeps_highest_severity(tmp_path):
    for body in ("Runtime.getRuntime().exec(q); new ProcessBuilder(q).start();",
                 "new ProcessBuilder(q).start(); Runtime.getRuntime().exec(q);"):
        facts = run(tmp_path, body)
        assert [(h.sink.rule, h.sink.severity) for h in facts.sink_hits] == [("JAVA-INJ-003", "high")]


@pytest.mark.parametrize("body", [
    "try { throw new Exception(q); } catch (Exception e) { st.execute(e.getMessage()); }",
    "try { if (q.isEmpty()) throw new IllegalStateException(\"a\" + q); } "
    "catch (RuntimeException e) { st.execute(e.getMessage()); }",
    "items().add(q); st.execute(items().get(0));",
    "java.io.StringWriter sw = new java.io.StringWriter(); java.io.PrintWriter pw = new java.io.PrintWriter(sw);"
    " pw.print(q); st.execute(sw.toString());",
    "java.io.StringWriter sw = new java.io.StringWriter(); java.io.PrintWriter pw; "
    "pw = new java.io.PrintWriter(new java.io.BufferedWriter(sw)); pw.println(q); st.execute(sw.toString());",
    "Object o = new Object() { String s = q; void f() throws Exception { st.execute(s); } };",
])
def test_minor_flows(tmp_path, body):
    facts = run(tmp_path, body, members="List<String> items() { return null; }")
    assert rules(facts) == ["JAVA-INJ-001"]


def test_catch_parameter_without_tainted_throw_is_clean(tmp_path):
    facts = run(tmp_path, 'try { st.execute("a"); throw new Exception("x"); } '
                          "catch (Exception e) { st.execute(e.getMessage()); }")
    assert rules(facts) == []


def test_recursion_cut_keeps_hits(tmp_path, monkeypatch):
    real = taint._Walk.stmt

    def stmt(self, s):
        if s.get("line", 0) >= 13:
            raise RecursionError
        real(self, s)

    monkeypatch.setattr(taint._Walk, "stmt", stmt)
    facts = run(tmp_path, "st.execute(q);\nst.executeQuery(q);")
    assert facts.cut == "recursion" and [h.line for h in facts.sink_hits] == [12]


def test_walk_is_deterministic(tmp_path):
    built = build(tmp_path, app("var db = make(); db.execute(q); st.execute(q);\nRuntime.getRuntime().exec(q);\n"
                                "this.a = q; this.b = q;", members="String a; String b;"))
    first, second = analyze(built), analyze(built)
    assert first.sink_hits == second.sink_hits and len(first.sink_hits) == 3
    assert list(first.field_writes) == list(second.field_writes) == ["com.example.App#a", "com.example.App#b"]


def test_common_names_are_not_sinks_on_unknown_receivers(tmp_path):
    facts = run(tmp_path, "var params = make(); Object v = params.get(q); params.put(q, q); params.delete(q);")
    assert rules(facts) == []
