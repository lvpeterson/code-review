"""Findings behind the app's own filter: kept, named and marked for review. A helper that refuses
nothing, a check that can be skipped and a second unchecked input leave the finding certain."""
import time

import pytest

from checks.javaengine import rules_taint
from checks.javaengine.taint_solver import certain
from tests.test_java_taint_solver import app, cls, run

HELPERS = cls("Safe", """
  private static final java.util.regex.Pattern OK = java.util.regex.Pattern.compile("^[a-z]+$");
  private static final Set<String> ALLOWED = Set.of("a", "b");
  static boolean isName(String v) { return OK.matcher(v).matches(); }
  static boolean isListed(String v) { return ALLOWED.contains(v); }
  static boolean nested(String v) { String t = v.trim(); return isName(t); }
  static Boolean boxed(String v) { return !v.contains(".."); }
  static boolean isHttp(String v) { return v.startsWith("http://") || v.startsWith("https://"); }
  static boolean isEmpty(String v) { return v == null || "".equals(v.trim()); }
  static boolean isLong(String v) { return v.length() > 100; }
  static boolean other(String v, String mode) { return mode.contains("x"); }
  static boolean loops(String v) { return loops(v); }
  static boolean hasQuery(String v) { return v.contains("?"); }
  static String orNull(String v) { if (!OK.matcher(v).matches()) { return null; } return v; }
  static String orThrow(String v) { if (v.contains("'")) throw new IllegalArgumentException(v); return v; }
  static String onlyIf(String v) { if (OK.matcher(v).matches()) { return v; } return ""; }
  static String listed(String v) { for (String a : ALLOWED) { if (v.startsWith(a)) { return v; } } return null; }
  static String ternary(String v) { return v.contains("'") ? "" : v; }
  static String strip(String v) { return v.replaceAll("[^a-z]", ""); }
  static String quote(String v) { return v.replace("'", "''"); }
  static String viaCheck(String v) { if (!isName(v)) { return null; } return v; }
  static String orElse(String v, String d) { return v == null || v.isEmpty() ? d : v; }
  static String pick(String v, String d) { if (v.contains("x")) { return d; } return v; }
  static String pickMode(String v, String mode) { if (mode.contains("x")) { return null; } return v; }
  static String prefix(String v) { if (v.startsWith("/")) { return v; } return "/" + v; }
  static String tidy(String v) { return v.replace("\\\\", "/").replace(" ", ""); }
  static String unlessStrict(String v, boolean strict) { if (strict && !isName(v)) { throw new IllegalArgumentException(); } return v; }
  static String onlyStrict(String v, boolean strict) { if (strict) { if (!isName(v)) { return null; } } return v; }
  static String longPasses(String v) { if (v.length() > 3) { return v; } if (!isName(v)) { return null; } return v; }
  static String swallowed(String v) { try { if (v.contains("x")) { throw new Exception(); } } catch (Exception e) { log(e); } return v; }
  static String caughtNull(String v) { try { if (!isName(v)) { throw new Exception(); } return v; } catch (Exception e) { return null; } }
  static boolean lax(String v, boolean strict) { if (strict) { return isName(v); } return true; }
  static boolean always(String v) { if (v.contains("x")) { log(v); } return true; }
  static boolean viaLocal(String v) { boolean ok = v != null && isName(v); return ok; }
  static boolean steps(String v) { if (v == null) { return false; } for (String a : ALLOWED) { if (v.endsWith(a)) { return true; } } return false; }
  static boolean dto(Dto d) { return isName(d.name); }
  static Dto dtoOrThrow(Dto d) { if (!isName(d.name)) { throw new IllegalArgumentException(); } return d; }
  static String spaces(String v) { return v.replaceAll("\\\\s+", ""); }
  static String bearer(String v) { return v.replace("Bearer ", ""); }
  static String lead(String v) { return v.replaceFirst("^/+", ""); }
  static String cleanLog(String v) { System.out.println(v.replaceAll("[^a-z]", "")); return v; }
  static String cleanCopy(String v) { String k = v.replaceAll("[^a-z]", ""); log(k); return v; }
  static String useCopy(String v) { String k = v.replaceAll("[^a-z]", ""); return "x" + k; }
  static String sameName(String v) { v = v.replaceAll("[^a-z]", ""); return v; }
  static String builder(String v) { if (v.startsWith("/")) { return v; } StringBuilder b = new StringBuilder("/"); b.append(v); return b.toString(); }
  static String prefixTry(String v) { if (v.startsWith("/")) { return v; } try { return "/" + v; } catch (Exception e) { throw new RuntimeException(e); } }
  static String prefixMax(String v) { if (v.startsWith("/")) { return v; } if (v.length() > 9) { return null; } return "/" + v; }
  static String star(String v) { if (v.contains("*")) { return "id"; } return v; }
  static String afterColon(String v) { return v.contains(":") ? v.substring(v.indexOf(':') + 1) : ""; }
  static String nullFirst(String v) { if (v == null) { return ""; } if (v.startsWith("/")) { return v; } return "/" + v; }
""")


HELPERS = HELPERS.replace("import java.util.*;", "import java.util.*;\nimport java.net.URLDecoder;")


def flows(tmp_path, body, members="", params="String q, Statement st", names=("q",), helpers=HELPERS):
    result = run(tmp_path, {"App.java": app(body, members, params).replace("import java.io.File;", "import java.net.URLDecoder;\nimport java.io.File;"),
                            "Safe.java": helpers}, params=names)
    return [(certain(h, result.cut_methods), rules_taint._description(h, result.cut_methods, False))
            for h in result.hits]


REVIEW = {
    "early return": ("if (!Safe.isName(q)) { return; }\nst.execute(q);", "isName"),
    "early throw": ("if (!Safe.isName(q)) throw new Exception(\"bad \" + q);\nst.execute(q);", "isName"),
    "logged refusal": ("if (!Safe.isName(q)) { log.warn(\"bad {}\", q); return; }\nst.execute(q);", "isName"),
    "inside the if": ("if (Safe.isName(q)) { st.execute(q); }", "isName"),
    "in the else": ("if (!Safe.isName(q)) { return; } else { st.execute(q); }", "isName"),
    "set of names": ("if (!Safe.isListed(q)) { return; }\nst.execute(q);", "isListed"),
    "helper of a helper": ("if (!Safe.nested(q)) { return; }\nst.execute(q);", "nested"),
    "boxed": ("if (!Safe.boxed(q)) { return; }\nst.execute(q);", "boxed"),
    "== false": ("if (Safe.isName(q) == false) { return; }\nst.execute(q);", "isName"),
    "null test first": ("if (q == null || !Safe.isName(q)) { return; }\nst.execute(q);", "isName"),
    "only when not null": ("if (q != null && !Safe.isName(q)) { return; }\nst.execute(q);", "isName"),
    "replaced by a default": ("if (!Safe.isName(q)) { q = \"id\"; }\nst.execute(q);", "isName"),
    "built after the check": ("if (!Safe.isName(q)) { return; }\nString s = \"select \" + q;\nst.execute(s);", "isName"),
    "in a loop": ("for (String x : q.split(\",\")) { if (!Safe.isName(x)) { continue; } st.execute(x); }", "isName"),
    "returns null": ("st.execute(Safe.orNull(q));", "orNull"),
    "throws": ("st.execute(\"select \" + Safe.orThrow(q));", "orThrow"),
    "returns only if": ("st.execute(Safe.onlyIf(q));", "onlyIf"),
    "allowed prefixes": ("st.execute(Safe.listed(q));", "listed"),
    "ternary": ("st.execute(Safe.ternary(q));", "ternary"),
    "strips": ("st.execute(Safe.strip(q));", "strip"),
    "quotes": ("st.execute(Safe.quote(q));", "quote"),
    "throws and returns null": ("st.execute(Safe.caughtNull(q));", "caughtNull"),
    "answer in a local": ("if (!Safe.viaLocal(q)) { return; }\nst.execute(q);", "viaLocal"),
    "looks in a loop": ("if (!Safe.steps(q)) { return; }\nst.execute(q);", "steps"),
    "uses the stripped copy": ("st.execute(Safe.useCopy(q));", "useCopy"),
    "strips in place": ("st.execute(Safe.sameName(q));", "sameName"),
    "checks through a helper": ("st.execute(Safe.viaCheck(q));", "Safe"),
}

CERTAIN = {
    "no check": "st.execute(q);",
    "default for empty": "st.execute(Safe.orElse(q, \"id\"));",
    "picks between two values": "String d = st.toString();\nst.execute(Safe.pick(q, d));",
    "checks the other argument": "st.execute(Safe.pickMode(q, \"m\"));",
    "adds a prefix": "st.execute(Safe.prefix(q));",
    "adds a prefix after a null test": "st.execute(Safe.nullFirst(q));",
    "tidies separators": "st.execute(Safe.tidy(q));",
    "scheme only": "if (!Safe.isHttp(q)) { return; }\nst.execute(q);",
    "empty test": "if (Safe.isEmpty(q)) { return; }\nst.execute(q);",
    "length test": "if (Safe.isLong(q)) { return; }\nst.execute(q);",
    "check of the other argument": "if (!Safe.other(q, \"m\")) { return; }\nst.execute(q);",
    "endless helper": "if (!Safe.loops(q)) { return; }\nst.execute(q);",
    "answer not used": "Safe.isName(q);\nst.execute(q);",
    "check can be skipped": "if (st == null || Safe.isName(q)) { st.execute(q); }",
    "check only in one mode": "if (st != null && !Safe.isName(q)) { return; }\nst.execute(q);",
    "check on one way only": "if (st != null) { if (!Safe.isName(q)) { return; } }\nst.execute(q);",
    "refuses nothing": "if (!Safe.isName(q)) { System.out.println(\"odd\"); }\nst.execute(q);",
    "both ways use it": "if (Safe.hasQuery(q)) { st.execute(q + \"&a\"); } else { st.execute(q + \"?a\"); }",
    "both ways use it and leave": "if (Safe.hasQuery(q)) { st.execute(q); return; }\nst.executeQuery(q);",
    "before the check": "st.execute(q);\nif (!Safe.isName(q)) { return; }",
    "new value after the check": "if (!Safe.isName(q)) { return; }\nq = r.getParameter(\"b\");\nst.execute(q);",
    "check the helper can skip": "st.execute(Safe.unlessStrict(q, false));",
    "check in one mode of the helper": "st.execute(Safe.onlyStrict(q, false));",
    "long text passes": "st.execute(Safe.longPasses(q));",
    "swallowed refusal": "st.execute(Safe.swallowed(q));",
    "yes without looking": "if (!Safe.lax(q, false)) { return; }\nst.execute(q);",
    "always yes": "if (!Safe.always(q)) { return; }\nst.execute(q);",
    "strips spaces": "st.execute(Safe.spaces(q));",
    "strips a word": "st.execute(Safe.bearer(q));",
    "strips leading slashes": "st.execute(Safe.lead(q));",
    "stripped for the log": "st.execute(Safe.cleanLog(q));",
    "stripped copy not returned": "st.execute(Safe.cleanCopy(q));",
    "prefix with a builder": "st.execute(Safe.builder(q));",
    "prefix in a try": "st.execute(Safe.prefixTry(q));",
    "prefix and a length limit": "st.execute(Safe.prefixMax(q));",
    "default for a star": "st.execute(Safe.star(q));",
    "text after a colon": "st.execute(Safe.afterColon(q));",
    "both ways, through a local": "if (Safe.hasQuery(q)) { st.execute(q + \"&a\"); return; }\nString s = q + \"?a\";\nst.execute(s);",
    "both ways, outer block": "if (st != null) { if (Safe.hasQuery(q)) { st.execute(q); return; } }\nst.executeQuery(q);",
    "decoded after the check": "if (!Safe.isName(q)) { return; }\nst.execute(URLDecoder.decode(q));",
    "label skips the check": "l: { if (st == null) { break l; } if (!Safe.isName(q)) { return; } }\nst.execute(q);",
    "one way filtered": "String s = st == null ? q : Safe.strip(q);\nst.execute(s);",
}


@pytest.mark.parametrize("name", REVIEW)
def test_a_flow_through_the_apps_own_filter_is_kept_for_review_and_names_it(tmp_path, name):
    body, helper = REVIEW[name]
    found = flows(tmp_path, body, "  org.slf4j.Logger log;")
    assert [c for c, _ in found] == [False], (name, found)
    assert "the app's own Safe." in found[0][1] and helper in found[0][1].partition("Review:")[2]


@pytest.mark.parametrize("name", CERTAIN)
def test_what_refuses_nothing_leaves_the_finding_certain(tmp_path, name):
    found = flows(tmp_path, CERTAIN[name], params="String q, Statement st, javax.servlet.http.HttpServletRequest r")
    assert found and all(c for c, _ in found), (name, found)


def test_a_second_input_nobody_checked_keeps_the_finding_certain(tmp_path):
    params, names = "String q, String p, Statement st", ("q", "p")
    one = "if (!Safe.isName(q)) { return; }\n"
    assert [c for c, _ in flows(tmp_path / "a", one + "st.execute(q + p);", params=params, names=names)] == [True]
    both = one + "if (!Safe.isListed(p)) { return; }\nst.execute(q + p);"
    (is_certain, text), = flows(tmp_path / "b", both, params=params, names=names)
    assert not is_certain and "Safe.isListed(...), Safe.isName(...) check or clean this value" in text


def test_an_unchecked_caller_of_the_same_sink_keeps_the_finding_certain(tmp_path):
    members = "  void sink(Statement s, String v) throws Exception { s.execute(v); }"
    checked = "if (Safe.isName(q)) { sink(st, q); }\n"
    assert [c for c, _ in flows(tmp_path / "a", checked, members)] == [False]
    assert [c for c, _ in flows(tmp_path / "b", checked + "sink(st, q);", members)] == [True]


def test_a_filter_with_one_implementation_that_checks_nothing_is_no_filter(tmp_path):
    files = {"App.java": app("if (!rule.ok(q)) { return; }\nst.execute(q);", "  Rule rule;"),
             "Rule.java": cls("Rule", "  boolean ok(String v);", "public interface Rule"),
             "A.java": cls("A", '  public boolean ok(String v) { return !v.contains(".."); }',
                           "public class A implements Rule"),
             "B.java": cls("B", "  public boolean ok(String v) { return true; }", "public class B implements Rule")}
    result = run(tmp_path / "a", files)
    assert [certain(h, result.cut_methods) for h in result.hits] == [True]
    del files["B.java"]
    result = run(tmp_path / "b", files)
    assert [certain(h, result.cut_methods) for h in result.hits] == [False]


def test_a_filtered_value_kept_in_a_field_stays_marked(tmp_path):
    keep = "  String f;\n  void later(Statement s) throws Exception { s.execute(f); }\n"
    assert [c for c, _ in flows(tmp_path / "a", "f = Safe.orNull(q);\nlater(st);", keep)] == [False]
    assert [c for c, _ in flows(tmp_path / "b", "f = Safe.orNull(q);\nf = q;\nlater(st);", keep)] == [True]


DTO = cls("Dto", "  String name;\n  String query;\n  String getName() { return name; }\n  String getQuery() { return query; }")


@pytest.mark.parametrize("body", ["if (!Safe.dto(d)) { return; }\nst.execute(d.query);",
                                  "if (!Safe.dto(d)) { return; }\nst.execute(d.getQuery());",
                                  "st.execute(Safe.dtoOrThrow(d).getQuery());"])
def test_a_check_of_one_part_of_an_object_says_nothing_about_the_others(tmp_path, body):
    result = run(tmp_path, {"App.java": app(body, "", "Dto d, Statement st"), "Safe.java": HELPERS, "Dto.java": DTO},
                 params=("d",))
    assert result.hits and not any(h.taint.filtered for h in result.hits)


def test_helpers_that_call_each_other_and_long_conditions_stay_fast(tmp_path):
    n = 14
    calls = " || ".join(f"h{j}(v)" for j in range(n))
    many = cls("Safe", "\n".join(f"  static boolean h{i}(String v) {{ return {calls}; }}" for i in range(n)))
    start = time.perf_counter()
    assert [c for c, _ in flows(tmp_path / "a", "if (!Safe.h0(q)) { return; }\nst.execute(q);", helpers=many)] == [True]
    long = " || ".join(["!Safe.isName(q)"] * 300)
    assert flows(tmp_path / "b", f"if ({long}) {{ return; }}\nst.execute(q);")
    assert time.perf_counter() - start < 20


N, C = "if (!isName(v)) { return null; }", 'String c = v.replaceAll("[^a-z]", "");'


@pytest.mark.parametrize("body", [
    f"while (s) {{ {N} break; }} return v;",
    f"for (int i = 0; s; i++) {{ {N} break; }} return v;",
    f"l: {{ if (s) break l; {N} }} return v;",
    f"out: for (String a : ALLOWED) {{ for (String b : ALLOWED) {{ if (s) break out; }} {N} }} return v;",
    f'for (String a : ALLOWED) {{ switch (a) {{ case "a": continue; }} {N} }} return v;',
    f'{C} switch (c) {{ case "a": c = v; break; }} return c;',
    'StringBuilder b = new StringBuilder(v.replaceAll("[^a-z]", "")); b.append(v); return b.toString();',
    f"{C} try {{ c = v; throw new Exception(); }} catch (Exception e) {{ }} return c;",
    f"{C} if ((c = v) != null) {{ }} return c;",
    f"{C} c += v; return c;",
    'return v.replaceFirst("[^a-z]", "");',
    'return v.replace("[^a-z]", "");',
    f"{N} v = URLDecoder.decode(v); return v;",
    f"{N} return URLDecoder.decode(v);",
    f"{N} String t = URLDecoder.decode(v); return t;",
    "String t = v.substring(0, 1); if (!OK.matcher(t).matches()) { return null; } return v;",
    "if (!(s ? isName(v) : true)) { return null; } return v;",
    f"try {{ if (s) {{ throw new Exception(); }} {N} }} finally {{ return v; }}",
    "try { try { if (!isName(v)) { throw new Exception(); } } catch (java.io.IOException e) { return null; } } "
    "catch (Exception e) { } return v;",
    "try { if (!isName(v)) { throw new Exception(); } } catch (Exception e) { if (s) { return null; } } return v;",
])
def test_a_helper_with_an_unchecked_way_through_is_no_filter(tmp_path, body):
    head, tail = HELPERS.rstrip().rsplit("}", 1)
    helper = f"{head}  static String f(String v, boolean s) throws Exception {{ {body} }}\n}}{tail}\n"
    found = flows(tmp_path, "st.execute(Safe.f(q, false));", helpers=helper)
    assert [c for c, _ in found] == [True], found


@pytest.mark.parametrize("body", [
    f"{N} return v;", f"{N} String t = v.trim(); return t;", f"{C} return c;",
    f"{C} StringBuilder b = new StringBuilder(); b.append(c); return b.toString();",
    f"for (String a : ALLOWED) {{ {N} }} return v;", f"do {{ {N} }} while (s); return v;",
    f"try {{ {N} }} catch (Exception e) {{ return null; }} finally {{ log(v); }} return v;",
])
def test_the_same_helper_without_that_way_is_a_filter(tmp_path, body):
    head, tail = HELPERS.rstrip().rsplit("}", 1)
    helper = f"{head}  static String f(String v, boolean s) throws Exception {{ {body} }}\n}}{tail}\n"
    found = flows(tmp_path, "st.execute(Safe.f(q, false));", helpers=helper)
    assert [c for c, _ in found] == [False], found
