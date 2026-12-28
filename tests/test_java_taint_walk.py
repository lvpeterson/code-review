"""Per-method taint walk (intra-procedural)."""
from __future__ import annotations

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
    facts = run(tmp_path, 'InputStream s = Files.newInputStream(dest);\nFiles.copy(in, dest);', params=params)
    assert rules(facts) == []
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
