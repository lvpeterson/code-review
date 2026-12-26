from pathlib import Path

import pytest

from checks.sqlcode import dialect, engine
from checks.sqlcode.dialect import PLSQL
from checks.sqlcode.ords import source_line_spans
from checks.sqlcode import plsql_rules
from enumerator import enumerate_target


@pytest.fixture(autouse=True)
def _clear():
    dialect.classify_project.cache_clear()
    yield
    dialect.classify_project.cache_clear()


def w(root, name, text, newline="\n"):
    p = root / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(text.replace("\n", newline).encode("utf-8"))
    return p


HEAD = """BEGIN
  ORDS.DEFINE_MODULE(p_module_name => 'hr', p_base_path => '/hr/');
  ORDS.DEFINE_TEMPLATE(p_module_name => 'hr', p_pattern => 'emp/:id');
"""
TAIL = "  COMMIT;\nEND;\n/\n"


def handler(source_arg, st="ORDS.source_type_plsql", method="get"):
    return (f"  ORDS.DEFINE_HANDLER(p_module_name => 'hr', p_pattern => 'emp/:id', p_method => '{method}',\n"
            f"    p_source_type => {st},\n"
            f"    p_source => {source_arg});\n")


def run(root, force=None):
    out = enumerate_target(root, force_language="sql" if force else None, force_framework=force)
    res = {r.framework: r for r in out}
    return res


def inj(res):
    return [f for f in res.values() for f in f.findings if f.check_id.startswith("PLSQL-INJ")]


def file_line(text, needle, nth=1):
    n = 0
    for i, ln in enumerate(text.split("\n"), 1):
        if needle in ln:
            n += 1
            if n == nth:
                return i
    raise AssertionError(needle)


SRC_INJ = "BEGIN\n    EXECUTE IMMEDIATE 'SELECT * FROM emp WHERE n = ' || :p;\n  END;"


def test_embedded_hit_has_route_line_and_api8(tmp_path):
    text = HEAD + handler("q'[" + SRC_INJ + "]'") + TAIL
    w(tmp_path, "m.sql", text)
    res = run(tmp_path)
    hits = [f for f in res["ords"].findings if f.check_id.startswith("PLSQL-INJ")]
    assert hits, [f.check_id for f in res["ords"].findings]
    f = hits[0]
    assert f.route is not None and f.route.handler_name == "hr/emp/:id"
    assert f.line == file_line(text, "EXECUTE IMMEDIATE")
    assert any("API8:2023" in v for v in f.owasp.values()) or "API8:2023" in str(f.owasp)
    assert not [x for x in res["plsql"].findings if x.check_id.startswith("PLSQL-INJ")]


def test_forced_plsql_reports_it_without_route(tmp_path):
    text = HEAD + handler("q'[" + SRC_INJ + "]'") + TAIL
    w(tmp_path, "m.sql", text)
    res = run(tmp_path, force="plsql")
    assert "ords" not in res
    hits = [f for f in res["plsql"].findings if f.check_id.startswith("PLSQL-INJ")]
    assert len(hits) == 1 and hits[0].route is None
    assert hits[0].line == file_line(text, "EXECUTE IMMEDIATE")


def test_long_q_quote_source_maps_to_line_37(tmp_path):
    body = "\n".join(f"    v{i} := {i};" for i in range(1, 37))
    src = "BEGIN\n" + body + "\n    EXECUTE IMMEDIATE 'SELECT 1 FROM t WHERE n = ' || :p;\n  END;"
    # the literal opens on the line of p_source: its line 1 is "BEGIN", the hit is on its 38th
    text = HEAD + handler("q'[" + src + "]'") + TAIL
    w(tmp_path, "m.sql", text)
    hits = inj(run(tmp_path))
    assert [h.line for h in hits] == [file_line(text, "EXECUTE IMMEDIATE")]


def test_source_on_its_own_lines(tmp_path):
    text = HEAD + handler("\n    q'[\n  BEGIN\n    NULL;\n    EXECUTE IMMEDIATE 'x' || :p;\n  END;\n  ]'") + TAIL
    w(tmp_path, "m.sql", text)
    hits = inj(run(tmp_path))
    assert [h.line for h in hits] == [file_line(text, "EXECUTE IMMEDIATE")]


def test_crlf_file(tmp_path):
    text = HEAD + handler("q'[" + SRC_INJ + "]'") + TAIL
    w(tmp_path, "m.sql", text, newline="\r\n")
    hits = inj(run(tmp_path))
    assert [h.line for h in hits] == [file_line(text, "EXECUTE IMMEDIATE")]


def test_doubled_quote_source_keeps_lines(tmp_path):
    src = "'BEGIN\n  EXECUTE IMMEDIATE ''SELECT 1 WHERE a = '' || :p;\nEND;'"
    text = HEAD + handler(src) + TAIL
    w(tmp_path, "m.sql", text)
    res = run(tmp_path)
    hits = inj(res)
    assert [h.line for h in hits] == [file_line(text, "EXECUTE IMMEDIATE")]
    assert hits[0].route is not None


def test_query_source_wrapped_as_statement(tmp_path):
    text = HEAD + handler("'select * from emp where id = :id'", st="ORDS.source_type_collection_feed") + TAIL
    w(tmp_path, "m.sql", text)
    res = run(tmp_path)
    assert res["ords"].routes and not inj(res)


def test_define_service_source_scanned(tmp_path):
    text = ("BEGIN\n  ORDS.DEFINE_SERVICE(p_module_name => 'svc', p_base_path => '/svc/', p_pattern => 'x',\n"
            "    p_method => 'POST', p_source_type => ORDS.source_type_plsql,\n"
            "    p_source => q'[\nBEGIN\n  EXECUTE IMMEDIATE 'DROP TABLE ' || :t;\nEND;\n]');\nEND;\n/\n")
    w(tmp_path, "s.sql", text)
    hits = inj(run(tmp_path))
    assert hits and hits[0].route.handler_name == "svc/x"
    assert hits[0].line == file_line(text, "EXECUTE IMMEDIATE")


def test_dynamic_source_not_scanned_and_noted(tmp_path):
    text = HEAD + handler("l_src") + "  EXECUTE IMMEDIATE 'x' || l_src;\n" + TAIL
    w(tmp_path, "m.sql", text)
    res = run(tmp_path)
    assert any("dynamic" in n and "m.sql:4" in n for n in res["ords"].notes), res["ords"].notes
    # the dynamic source is not scanned; the unrelated line outside any source is still the PL/SQL analyzer's
    assert [h.line for h in inj(res)] == [file_line(text, "EXECUTE IMMEDIATE")]
    assert all(h.route is None for h in inj(res))


def test_hit_outside_source_stays_with_plsql_analyzer(tmp_path):
    text = HEAD + handler("q'[" + SRC_INJ + "]'") + "  EXECUTE IMMEDIATE 'y' || l_x;\n" + TAIL
    w(tmp_path, "m.sql", text)
    res = run(tmp_path)
    p = [f for f in res["plsql"].findings if f.check_id.startswith("PLSQL-INJ")]
    o = [f for f in res["ords"].findings if f.check_id.startswith("PLSQL-INJ")]
    assert [f.line for f in p] == [file_line(text, "'y'")]
    assert [f.line for f in o] == [file_line(text, ":p")]


def test_one_line_source_reported_once(tmp_path):
    text = HEAD + handler("'BEGIN EXECUTE IMMEDIATE ''x'' || :p; END;'") + TAIL
    w(tmp_path, "m.sql", text)
    res = run(tmp_path)
    assert len(inj(res)) == 1 and inj(res)[0].route is not None


def test_scan_text_offset_and_label():
    hits, _d, _u, _l = engine.scan_text("BEGIN\n  EXECUTE IMMEDIATE 'a' || x;\nEND;\n", "z.sql",
                                        plsql_rules.RULES, PLSQL, engine.ProjectFacts(), 10)
    assert hits and all(h.file == "z.sql" for h in hits)
    assert [h.line_no for h in hits if h.rule.id.startswith("PLSQL-INJ")] == [12]


def test_scan_file_equals_scan_text(tmp_path):
    text = "BEGIN\n  EXECUTE IMMEDIATE 'a' || x;\nEND;\n/\n"
    p = w(tmp_path, "a.sql", text)
    a = engine.scan_file(p, plsql_rules.RULES, PLSQL, engine.ProjectFacts())
    b = engine.scan_text(text, str(p), plsql_rules.RULES, PLSQL, engine.ProjectFacts())
    key = lambda r: [(h.rule.id, h.line_no, h.confidence, h.line) for h in r[0]]
    assert key(a) == key(b) and a[1:] == b[1:]


def test_source_line_spans(tmp_path):
    text = HEAD + handler("q'[\nA\nB]'") + TAIL
    p = w(tmp_path, "m.sql", text)
    a = file_line(text, "q'[")
    assert source_line_spans(p) == [(a, a + 2)]


# -- realistic forms ----------------------------------------------------------------------------------
UNSAFE = [
    "BEGIN EXECUTE IMMEDIATE 'select 1 from t where a = ' || :p; END;",
    "begin execute immediate 'select 1 from t where a = ' || :p; end;",
    "BEGIN\n  EXECUTE IMMEDIATE 'select 1 from t where a = ' || :p;\nEND;",
    "BEGIN\n  EXECUTE IMMEDIATE 'select 1 from t where a = ' ||\n    :p;\nEND;",
    "DECLARE l_s VARCHAR2(200);\nBEGIN\n  l_s := 'select 1 from t where a = ' || :p;\n  EXECUTE IMMEDIATE l_s;\nEND;",
    "BEGIN\n  EXECUTE IMMEDIATE 'select 1 from ' || :tbl;\nEND;",
    "BEGIN\n  EXECUTE /* c */ IMMEDIATE 'update t set a = ' || :p;\nEND;",
    "BEGIN\n  EXECUTE IMMEDIATE 'delete from t where id = ' || to_char(:p);\nEND;",
    "BEGIN\n  EXECUTE IMMEDIATE 'begin ' || :p || '; end;';\nEND;",
    "BEGIN\n  EXECUTE IMMEDIATE 'select * from t where n = ''' || :p || '''';\nEND;",
    "BEGIN\n  EXECUTE IMMEDIATE 'insert into t values (' || :a || ',' || :b || ')';\nEND;",
    "BEGIN\n  NULL;\n  NULL;\n  EXECUTE IMMEDIATE 'drop table ' || :t;\nEND;",
]
SAFE = [
    "BEGIN EXECUTE IMMEDIATE 'select 1 from t where a = :1' USING :p; END;",
    "BEGIN\n  EXECUTE IMMEDIATE 'select 1 from dual';\nEND;",
    "BEGIN\n  NULL;\nEND;",
    "BEGIN\n  UPDATE t SET a = :p WHERE id = :id;\nEND;",
    "BEGIN\n  EXECUTE IMMEDIATE 'truncate table t';\nEND;",
    "BEGIN\n  -- EXECUTE IMMEDIATE 'x' || :p;\n  NULL;\nEND;",
    "BEGIN\n  l := 'select a || b from dual';\nEND;",
]


def _wrap(src, form):
    if form == "q":
        return "q'[" + src + "]'"
    if form == "q-brace":
        return "q'{" + src + "}'"
    return "'" + src.replace("'", "''") + "'"


@pytest.mark.parametrize("form", ["q", "q-brace", "quoted"])
@pytest.mark.parametrize("i", range(len(UNSAFE)))
def test_unsafe_embedded_forms_report_under_route(tmp_path, form, i):
    src = UNSAFE[i]
    if form == "q-brace" and "}" in src:
        pytest.skip("brace in source")
    text = HEAD + handler(_wrap(src, form)) + TAIL
    w(tmp_path, "m.sql", text)
    res = run(tmp_path)
    o = [f for f in res["ords"].findings if f.check_id.startswith("PLSQL-INJ")]
    assert o and all(f.route is not None for f in o), src
    # every hit maps to a line that really holds part of the source
    lines = text.split("\n")
    s0 = file_line(text, "p_source")
    for f in o:
        assert s0 <= f.line <= len(lines)
        assert "EXECUTE" in lines[f.line - 1].upper() or "IMMEDIATE" in lines[f.line - 1].upper() \
            or "l_s" in lines[f.line - 1] or "||" in lines[f.line - 1], (src, f.line, lines[f.line - 1])
    assert not [f for f in res["plsql"].findings if f.check_id.startswith("PLSQL-INJ")], src


@pytest.mark.parametrize("src", SAFE)
def test_safe_embedded_forms_report_nothing(tmp_path, src):
    text = HEAD + handler("q'[" + src + "]'") + TAIL
    w(tmp_path, "m.sql", text)
    res = run(tmp_path)
    assert not inj(res), src


def test_positional_arguments(tmp_path):
    text = HEAD + ("  ORDS.DEFINE_HANDLER('hr', 'emp/:id', 'POST', ORDS.source_type_plsql,\n"
                   "    q'[BEGIN EXECUTE IMMEDIATE 'x' || :p; END;]', 25);\n") + TAIL
    w(tmp_path, "m.sql", text)
    hits = inj(run(tmp_path))
    assert len(hits) == 1 and hits[0].route.methods == ["POST"]
    assert hits[0].line == file_line(text, "EXECUTE IMMEDIATE")


def test_two_handlers_each_keep_their_route(tmp_path):
    h1 = handler("q'[BEGIN EXECUTE IMMEDIATE 'x' || :p; END;]'", method="get")
    h2 = handler("q'[BEGIN EXECUTE IMMEDIATE 'y' || :q; END;]'", method="post")
    text = HEAD + h1 + h2 + TAIL
    w(tmp_path, "m.sql", text)
    hits = sorted(inj(run(tmp_path)), key=lambda f: f.line)
    assert [f.route.methods for f in hits] == [["GET"], ["POST"]]
    assert [f.line for f in hits] == [file_line(text, "'x'"), file_line(text, "'y'")]


def test_source_with_no_source_type_uses_block_start(tmp_path):
    text = HEAD + ("  ORDS.DEFINE_HANDLER(p_module_name => 'hr', p_pattern => 'emp/:id', p_method => 'GET',\n"
                   "    p_source => q'[BEGIN EXECUTE IMMEDIATE 'x' || :p; END;]');\n") + TAIL
    w(tmp_path, "m.sql", text)
    assert len(inj(run(tmp_path))) == 1


def _split(res):
    p = [f for f in res["plsql"].findings if f.check_id.startswith("PLSQL-INJ")] if "plsql" in res else []
    o = [f for f in res["ords"].findings if f.check_id.startswith("PLSQL-INJ")] if "ords" in res else []
    return p, o


def test_code_after_literal_on_closing_line_reported_by_plsql(tmp_path):
    text = (HEAD + "  ORDS.DEFINE_HANDLER(p_module_name => 'hr', p_pattern => 'emp/:id', p_method => 'get',\n"
            "    p_source_type => ORDS.source_type_query,\n"
            "    p_source => q'[select 1 from dual]'); EXECUTE IMMEDIATE 'x' || v;\n" + TAIL)
    w(tmp_path, "m.sql", text)
    p, o = _split(run(tmp_path))
    assert [f.line for f in p] == [file_line(text, "'x' || v")] and o == []


def test_code_before_literal_on_opening_line_reported_by_plsql(tmp_path):
    text = (HEAD + "  EXECUTE IMMEDIATE 'x' || v; ORDS.DEFINE_HANDLER(p_module_name => 'hr', p_pattern => 'emp/:id',"
            " p_method => 'get', p_source_type => ORDS.source_type_query, p_source => q'[select 1 from dual]');"+"\n" + TAIL)
    w(tmp_path, "m.sql", text)
    p, o = _split(run(tmp_path))
    assert [f.line for f in p] == [file_line(text, "'x' || v")] and o == []


def test_one_line_source_sink_reported_once_by_ords(tmp_path):
    text = HEAD + handler("q'[BEGIN EXECUTE IMMEDIATE 'x' || :p; END;]'") + TAIL
    w(tmp_path, "m.sql", text)
    p, o = _split(run(tmp_path))
    assert p == [] and len(o) == 1 and o[0].route is not None


def test_multiline_source_sinks_on_boundary_lines_once_each_by_ords(tmp_path):
    src = ("q'[BEGIN EXECUTE IMMEDIATE 'a' || :p;\n    NULL;\n    EXECUTE IMMEDIATE 'b' || :q; END;]'")
    text = HEAD + handler(src) + TAIL
    w(tmp_path, "m.sql", text)
    p, o = _split(run(tmp_path))
    assert p == [] and sorted(f.line for f in o) == [file_line(text, "'a'"), file_line(text, "'b'")]
    assert all(f.route is not None for f in o)


def test_forced_plsql_keeps_boundary_hits(tmp_path):
    text = (HEAD + "  ORDS.DEFINE_HANDLER(p_module_name => 'hr', p_pattern => 'emp/:id', p_method => 'get',\n"
            "    p_source_type => ORDS.source_type_query,\n"
            "    p_source => q'[select 1 from dual]'); EXECUTE IMMEDIATE 'x' || v;\n" + TAIL)
    w(tmp_path, "m.sql", text)
    p, o = _split(run(tmp_path, force="plsql"))
    assert [f.line for f in p] == [file_line(text, "'x' || v")]


def _hr_handler(src, tail=""):
    return (HEAD + "  ORDS.DEFINE_HANDLER(p_module_name => 'hr', p_pattern => 'emp/:id', p_method => 'get',\n"
            "    p_source_type => ORDS.source_type_plsql,\n"
            f"    p_source => {src}){tail};\n" + TAIL)


def test_outside_rule_folded_into_inside_hit_is_kept_on_closing_line(tmp_path):
    text = _hr_handler("q'[BEGIN NULL;\n EXECUTE IMMEDIATE 'k' || :p; END;]'", "; EXECUTE IMMEDIATE v")
    w(tmp_path, "m.sql", text)
    p, o = _split(run(tmp_path))
    last = file_line(text, "END;]'")
    assert [(f.check_id, f.line) for f in p] == [("PLSQL-INJ-004", last)]
    assert [(f.check_id, f.line) for f in o if f.line == last] == [("PLSQL-INJ-001", last)]
    assert all(f.route is not None for f in o) and all(f.route is None for f in p)


def test_outside_rule_folded_into_inside_hit_is_kept_on_opening_line(tmp_path):
    text = (HEAD + "  EXECUTE IMMEDIATE v; ORDS.DEFINE_HANDLER(p_module_name => 'hr', p_pattern => 'emp/:id',"
            " p_method => 'get', p_source_type => ORDS.source_type_plsql,"
            " p_source => q'[BEGIN EXECUTE IMMEDIATE 'k' || :p;\n NULL; END;]');\n" + TAIL)
    w(tmp_path, "m.sql", text)
    p, o = _split(run(tmp_path))
    first = file_line(text, "EXECUTE IMMEDIATE v")
    assert [(f.check_id, f.line) for f in p] == [("PLSQL-INJ-004", first)]
    assert [(f.check_id, f.line) for f in o] == [("PLSQL-INJ-001", first)]


def test_kept_boundary_hit_also_matched_excludes_inside_only_rules(tmp_path):
    text = _hr_handler("q'[BEGIN NULL;\n EXECUTE IMMEDIATE 'k' || :p; END;]'", "; EXECUTE IMMEDIATE v")
    w(tmp_path, "m.sql", text)
    p, _o = _split(run(tmp_path))
    assert len(p) == 1 and "PLSQL-INJ-001" not in p[0].title and "PLSQL-INJ-001" not in str(p[0].__dict__)


# -- Branch fix: a q-quoted handler source with an odd number of apostrophes must not hide later code ------
LATER = ("CREATE OR REPLACE PROCEDURE later(p_x VARCHAR2) IS\nBEGIN\n"
         "  EXECUTE IMMEDIATE 'delete from t where c = ' || p_x;\n"
         "EXCEPTION WHEN OTHERS THEN NULL;\nEND;\n/\n")


def _apos_file(word):
    return ("BEGIN\n  ORDS.DEFINE_MODULE(p_module_name => 'm', p_base_path => '/m/');\n"
            "  ORDS.DEFINE_HANDLER(\n    p_module_name => 'm', p_pattern => 'a', p_method => 'GET',\n"
            "    p_source_type => ORDS.source_type_plsql,\n    p_source => q'[\nBEGIN\n"
            f"  -- {word} forget\n  htp.p('x');\nEND;\n]');\nEND;\n/\n" + LATER)


def _plsql_view(res):
    return sorted((f.check_id, f.line, str(f.confidence)) for f in res["plsql"].findings)


def test_apostrophe_in_handler_source_does_not_hide_later_findings(tmp_path):
    clean = tmp_path / "clean"
    odd = tmp_path / "odd"
    w(clean, "i.sql", _apos_file("do not"))
    w(odd, "i.sql", _apos_file("don't"))
    a, b = run(clean), run(odd)
    ids = [(c, l, cf) for c, l, cf in _plsql_view(b) if c in ("PLSQL-INJ-001", "PLSQL-EXC-001")]
    assert sorted(c for c, _l, _cf in ids) == ["PLSQL-EXC-001", "PLSQL-INJ-001"], ids
    # same findings as the file without the apostrophe, each once, at the same confidence
    assert _plsql_view(a) == _plsql_view(b)


def test_two_procedures_after_odd_apostrophe_source(tmp_path):
    text = _apos_file("don't") + LATER.replace("later", "later2")
    w(tmp_path, "i.sql", text)
    ids = sorted(f.check_id for f in run(tmp_path)["plsql"].findings)
    assert ids.count("PLSQL-EXC-001") == 2 and ids.count("PLSQL-INJ-001") == 2, ids


def test_forced_plsql_with_odd_apostrophe_is_unchanged(tmp_path):
    w(tmp_path, "i.sql", _apos_file("don't"))
    ids = [f.check_id for f in run(tmp_path, force="plsql")["plsql"].findings]
    assert "PLSQL-EXC-001" not in ids      # the PL/SQL masker's existing limit; forced plsql is not changed
