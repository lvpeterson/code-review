"""Task 1 (SQL Plan 4): the ORDS definition parser (checks/sqlcode/ords.py)."""
from __future__ import annotations

import re
import time

import pytest

from checks.sqlcode import ords
from checks.sqlcode.ords import POSITIONAL, parse_ords, source_spans
from sql_growth import assert_growth

DYN = object()      # expected: a dynamic value


def write(tmp_path, text, name="s.sql", newline="\n"):
    p = tmp_path / name
    p.write_bytes(text.replace("\n", newline).encode("utf-8"))
    return p


def check(call, proc, want):
    assert call.proc == proc, (call.proc, proc)
    for k, v in want.items():
        got = call.args.get(k)
        assert got is not None, (k, sorted(call.args))
        if v is DYN:
            assert got.dynamic and got.text is None, (k, got)
        else:
            assert got.text == v and not got.dynamic, (k, got)


# -- The brief's cases ----------------------------------------------------------------------------
def test_named_handler_with_q_quote(tmp_path):
    p = write(tmp_path, "BEGIN\n  ORDS.DEFINE_HANDLER(\n    p_module_name => 'hr',\n    p_pattern => 'emp/:id',\n"
              "    p_method => 'GET',\n    p_source_type => ORDS.source_type_query,\n"
              "    p_source => q'[SELECT * FROM emp WHERE id = :id]');\nEND;\n/\n")
    h = parse_ords(p).handlers()[0]
    assert h.args["module_name"].text == "hr" and h.args["pattern"].text == "emp/:id"
    assert h.args["source"].text == "SELECT * FROM emp WHERE id = :id" and not h.args["source"].dynamic
    assert h.args["source_type"].text == "ORDS.source_type_query" and not h.args["source_type"].dynamic
    assert h.line == 2 and h.end_line == 7


def test_positional_and_doubled_quotes(tmp_path):
    p = write(tmp_path, "BEGIN ORDS.define_handler('hr', 'emp/:id', 'GET', ORDS.source_type_plsql, "
              "'BEGIN htp.p(''it''''s''); END;', 0, NULL, 'it''s a note'); END;\n")
    h = parse_ords(p).handlers()[0]
    check(h, "define_handler", {"module_name": "hr", "pattern": "emp/:id", "method": "GET", "items_per_page": "0",
                                "mimes_allowed": "NULL", "comments": "it's a note",
                                "source": "BEGIN htp.p('it''s'); END;"})


def test_dynamic_pattern_is_marked(tmp_path):
    p = write(tmp_path, "BEGIN\nORDS.DEFINE_HANDLER(p_module_name=>'m', p_pattern => v_pat, p_method=>'GET',\n"
              " p_source_type=>ORDS.source_type_query, p_source=>'select 1 from dual');\n"
              "ORDS.DEFINE_TEMPLATE(p_module_name=>'m', p_pattern => 'emp/' || v_x);\nEND;\n")
    f = parse_ords(p)
    check(f.handlers()[0], "define_handler", {"module_name": "m", "pattern": DYN, "source": "select 1 from dual"})
    check(f.templates()[0], "define_template", {"module_name": "m", "pattern": DYN})


def test_call_in_comment_or_string_is_ignored(tmp_path):
    p = write(tmp_path, "-- ORDS.DEFINE_HANDLER(p_module_name => 'x');\n/* ORDS.DEFINE_MODULE('a','b'); */\n"
              "BEGIN DBMS_OUTPUT.PUT_LINE('ORDS.DEFINE_HANDLER(''x'')'); END;\n")
    assert parse_ords(p).calls == []


def test_ords_services_names_map(tmp_path):
    p = write(tmp_path, "BEGIN ORDS_SERVICES.define_handler(p_module_name=>'a', p_pattern=>'b');\n"
              "ords_services.ENABLE_OBJECT(TRUE, 'HR', 'EMP', 'TABLE'); END;\n")
    f = parse_ords(p)
    assert [c.proc for c in f.calls] == ["define_handler", "enable_object"]
    check(f.enables()[0], "enable_object", {"enabled": "TRUE", "schema": "HR", "object": "EMP",
                                           "object_type": "TABLE"})


def test_ords_services_other_names_not_mapped(tmp_path):
    p = write(tmp_path, "BEGIN ORDS_SERVICES.create_module('a'); ORDS_SERVICES.set_x(1); END;\n")
    assert parse_ords(p).calls == []


def test_source_spans_cover_literal_contents(tmp_path):
    body = "SELECT 'a' FROM dual"
    text = f"BEGIN\nORDS.define_handler(p_module_name=>'m', p_pattern=>'p', p_source=>q'{{{body}}}');\nEND;\n"
    p = write(tmp_path, text)
    spans = source_spans(p)
    assert len(spans) == 1
    norm = "\n".join(text.splitlines())
    assert norm[spans[0][0]:spans[0][1]] == body
    # a dynamic source gives no span
    p2 = write(tmp_path, "BEGIN ORDS.define_handler(p_source => v_src); END;\n", name="d.sql")
    assert source_spans(p2) == []


def test_spans_use_the_engine_text_with_crlf(tmp_path):
    p = write(tmp_path, "BEGIN\nORDS.define_handler(p_module_name=>'m',\n p_source=>'select 1');\nEND;\n", newline="\r\n")
    f = parse_ords(p)
    (s, e), = source_spans(p)
    norm = "\n".join(p.read_text().splitlines())
    assert norm[s:e] == "select 1"
    assert f.handlers()[0].line == 2 and f.handlers()[0].end_line == 3


# -- Delimiters, order, case, length ---------------------------------------------------------------
@pytest.mark.parametrize("q,body", [
    ("q'[{b}]'", "SELECT it's [x] FROM t"), ("q'{{{b}}}'", "SELECT it's FROM t"),
    ("q'({b})'", "SELECT (it's) FROM t"), ("q'<{b}>'", "SELECT it's FROM t"),
    ("q'!{b}!'", "SELECT it's FROM t"), ("Q'#{b}#'", "SELECT it's FROM t"),
    ("q'|{b}|'", "SELECT it''s FROM t"), ("nq'[{b}]'", "SELECT 1 FROM t"),
    ("q'~{b}~'", "SELECT ']' FROM t"),
])
def test_q_quote_delimiters(tmp_path, q, body):
    lit = q.replace("{{{b}}}", "{" + body + "}").replace("{b}", body)
    p = write(tmp_path, f"BEGIN ORDS.DEFINE_HANDLER(p_module_name=>'m',p_pattern=>'p',p_source=>{lit}); END;\n"
              "ORDS.DEFINE_MODULE(p_module_name=>'after', p_base_path=>'/a/');\n")
    f = parse_ords(p)
    assert f.handlers()[0].args["source"].text == body
    assert f.modules()[0].args["module_name"].text == "after"       # the apostrophe did not leak


def test_named_args_any_case_and_order(tmp_path):
    p = write(tmp_path, "BEGIN ORDS.Define_Handler(P_SOURCE=>'select 1', p_Method => 'POST',\n"
              "  P_Pattern=>'x', p_module_name  =>  'm' ,\n   p_source_type => ords.SOURCE_TYPE_PLSQL); END;\n")
    check(parse_ords(p).handlers()[0], "define_handler",
          {"source": "select 1", "method": "POST", "pattern": "x", "module_name": "m",
           "source_type": "ords.SOURCE_TYPE_PLSQL"})


def test_mixed_positional_then_named(tmp_path):
    p = write(tmp_path, "BEGIN ORDS.define_handler('m', 'p', p_method => 'PUT', p_source => 'x'); END;\n")
    check(parse_ords(p).handlers()[0], "define_handler", {"module_name": "m", "pattern": "p", "method": "PUT", "source": "x"})


def test_call_over_thirty_lines(tmp_path):
    args = ",\n".join(f"    -- note {i}\n    p_comments => 'c{i}'" for i in range(14))
    p = write(tmp_path, "BEGIN\n  ORDS.DEFINE_HANDLER(\n    p_module_name => 'm',\n" + args +
              ",\n    p_source => q'[\nSELECT 1\n  FROM dual\n]'\n  );\nEND;\n")
    h = parse_ords(p).handlers()[0]
    assert h.line == 2 and h.end_line >= 32 and h.args["comments"].text == "c13"
    assert h.args["source"].text == "\nSELECT 1\n  FROM dual\n"


def test_three_modules_in_one_script_with_slash_lines(tmp_path):
    parts = []
    for m in ("a", "b", "c"):
        parts.append(f"BEGIN\n  ORDS.DEFINE_MODULE(p_module_name=>'{m}', p_base_path=>'/{m}/');\n"
                     f"  ORDS.DEFINE_TEMPLATE(p_module_name=>'{m}', p_pattern=>'emp/:id');\n"
                     f"  ORDS.DEFINE_HANDLER(p_module_name=>'{m}', p_pattern=>'emp/:id', p_method=>'GET', p_source=>'select {m}');\n"
                     "  COMMIT;\nEND;\n/\n")
    p = write(tmp_path, "SET DEFINE OFF\n" + "\n".join(parts))
    f = parse_ords(p)
    assert [c.args["module_name"].text for c in f.modules()] == ["a", "b", "c"]
    assert [c.args["source"].text for c in f.handlers()] == ["select a", "select b", "select c"]
    assert len(f.templates()) == 3 and [c.line for c in f.modules()] == [3, 11, 19]


# -- Realistic definitions (each must be read) -------------------------------------------------------
H = "'m', 'p/:id', 'GET', ORDS.source_type_query, 'select 1 from t', 25, NULL, NULL"
POSITIVE = [
    ("module-named", "BEGIN ORDS.DEFINE_MODULE(p_module_name=>'hr', p_base_path=>'/hr/', p_items_per_page=>25, p_status=>'PUBLISHED'); END;\n/",
     "define_module", {"module_name": "hr", "base_path": "/hr/", "items_per_page": "25", "status": "PUBLISHED"}),
    ("module-positional", "ORDS.DEFINE_MODULE('hr', '/hr/', 10, 'NOT_PUBLISHED', 'c');",
     "define_module", {"module_name": "hr", "base_path": "/hr/", "items_per_page": "10", "status": "NOT_PUBLISHED",
                       "comments": "c"}),
    ("template-positional", "BEGIN ORDS.define_template('hr', 'emp/:id', 5); END;", "define_template",
     {"module_name": "hr", "pattern": "emp/:id", "priority": "5"}),
    ("handler-positional-eight", f"BEGIN ORDS.define_handler({H}); END;\n/", "define_handler",
     {"module_name": "m", "pattern": "p/:id", "method": "GET", "items_per_page": "25", "source": "select 1 from t"}),
    ("handler-lowercase-sql*plus", "begin\n  ords.define_handler(p_module_name=>'m',p_pattern=>'p',p_method=>'DELETE',p_source=>'begin null; end;');\nend;\n/",
     "define_handler", {"method": "DELETE", "source": "begin null; end;"}),
    ("service-positional", "BEGIN ORDS.DEFINE_SERVICE('m', '/m/', 'p', 'GET', ORDS.source_type_query, 'select 1', 0); END;",
     "define_service", {"module_name": "m", "base_path": "/m/", "pattern": "p", "method": "GET",
                        "source": "select 1", "items_per_page": "0"}),
    ("service-named", "ORDS.DEFINE_SERVICE(p_module_name=>'m', p_base_path=>'/m/', p_pattern=>'p', p_source=>'select 2');",
     "define_service", {"base_path": "/m/", "source": "select 2"}),
    ("privilege-named", "BEGIN ORDS.DEFINE_PRIVILEGE(p_privilege_name=>'priv', p_roles=>'r', p_patterns=>'/hr/*', p_label=>'L', p_description=>'D'); END;",
     "define_privilege", {"privilege_name": "priv", "roles": "r", "patterns": "/hr/*", "label": "L"}),
    ("privilege-positional", "ORDS.define_privilege('priv', 'role1', '/emp/*', 'hr', 'L', 'D', 'C');", "define_privilege",
     {"privilege_name": "priv", "roles": "role1", "patterns": "/emp/*", "modules": "hr", "label": "L"}),
    ("privilege-dynamic-patterns", "ORDS.define_privilege(p_privilege_name=>'p', p_patterns=>v_pat);", "define_privilege",
     {"privilege_name": "p", "patterns": DYN}),
    ("privilege-patterns-chain", "ORDS.define_privilege(p_privilege_name=>'p', p_patterns=>'/a/' || v || '/*');", "define_privilege",
     {"patterns": DYN}),
    ("role", "BEGIN ORDS.CREATE_ROLE(p_role_name => 'emp_reader'); END;", "create_role", {"role_name": "emp_reader"}),
    ("role-positional", "ORDS.create_role('emp_writer');", "create_role", {"role_name": "emp_writer"}),
    ("enable-schema-named", "BEGIN ORDS.ENABLE_SCHEMA(p_enabled => TRUE, p_schema => 'HR', p_url_mapping_type => 'BASE_PATH', "
     "p_url_mapping_pattern => 'hr', p_auto_rest_auth => FALSE); COMMIT; END;", "enable_schema",
     {"enabled": "TRUE", "schema": "HR", "url_mapping_pattern": "hr", "auto_rest_auth": "FALSE"}),
    ("enable-schema-positional", "ORDS.enable_schema(true, 'HR', 'hr', 'hr', false);", "enable_schema",
     {"enabled": "true", "schema": "HR", "url_mapping_type": "hr", "auto_rest_auth": "false"}),
    ("enable-object-named", "ORDS.ENABLE_OBJECT(p_enabled=>TRUE, p_schema=>'HR', p_object=>'EMP', p_object_type=>'TABLE', p_object_alias=>'emp', p_auto_rest_auth=>FALSE);",
     "enable_object", {"object": "EMP", "object_alias": "emp", "auto_rest_auth": "FALSE"}),
    ("enable-object-positional", "ORDS.ENABLE_OBJECT(TRUE, 'HR', 'EMP', 'TABLE', 'emp', FALSE);", "enable_object",
     {"object": "EMP", "object_type": "TABLE", "object_alias": "emp", "auto_rest_auth": "FALSE"}),
    ("comment-between-words", "ORDS /* c */ . /* d */ DEFINE_MODULE -- x\n  ( p_module_name => 'a', p_base_path => 'b');",
     "define_module", {"module_name": "a", "base_path": "b"}),
    ("spaces-around-dot", "ORDS . define_module ('a', 'b')", "define_module", {"module_name": "a"}),
    ("comment-inside-args", "ORDS.define_module(\n 'a', -- the name, with a ) paren\n /* , */ 'b');", "define_module",
     {"module_name": "a", "base_path": "b"}),
    ("paren-in-string", "ORDS.define_handler(p_module_name=>'m', p_pattern=>'p', p_source=>'select (a, b) from ) x');",
     "define_handler", {"source": "select (a, b) from ) x"}),
    ("comma-in-string", "ORDS.define_module('a,b', '/x,y/')", "define_module", {"module_name": "a,b", "base_path": "/x,y/"}),
    ("function-call-pattern", "ORDS.define_template(p_module_name=>'m', p_pattern=>lower(v_p));", "define_template",
     {"pattern": DYN}),
    ("nested-parens-value", "ORDS.define_template(p_module_name=>'m', p_pattern=>nvl(f(1, 2), 'x'), p_priority=>1);",
     "define_template", {"module_name": "m", "pattern": DYN, "priority": "1"}),
    ("q-source-with-semicolon-slash", "BEGIN\nORDS.define_handler(p_module_name=>'m', p_pattern=>'p',\n p_source=>q'[\nBEGIN\n  x := 1;\nEND;\n/\n]');\nEND;\n/",
     "define_handler", {"source": "\nBEGIN\n  x := 1;\nEND;\n/\n"}),
    ("negative-number", "ORDS.define_template('m', 'p', -1);", "define_template", {"priority": "-1"}),
    ("n-string", "ORDS.define_module(N'm', N'/m/');", "define_module", {"module_name": "m", "base_path": "/m/"}),
    ("variable-method", "ORDS.define_handler(p_module_name=>'m', p_pattern=>'p', p_method=>v_method);", "define_handler",
     {"method": DYN}),
    ("source-chain", "ORDS.define_handler(p_module_name=>'m', p_pattern=>'p', p_source=>'select * from t where a=' || v_a);",
     "define_handler", {"source": DYN}),
    ("source-variable", "ORDS.define_handler(p_module_name=>'m', p_pattern=>'p', p_source=>g_source);", "define_handler",
     {"source": DYN}),
    ("schema-qualified", "ORDS_METADATA.ORDS.define_module('m', '/m/');", "define_module", {"module_name": "m"}),
    ("tabs-and-crlf-style", "ORDS.define_module(\t'm',\t'/m/'\t)\t;", "define_module", {"base_path": "/m/"}),
    ("prefixed-install-script", "SET SERVEROUTPUT ON\nWHENEVER SQLERROR EXIT FAILURE\nPROMPT creating\nBEGIN\n  ORDS.DEFINE_MODULE(p_module_name=>'m', p_base_path=>'/m/');\n  COMMIT;\nEND;\n/\n",
     "define_module", {"base_path": "/m/"}),
    ("no-trailing-semicolon", "ORDS.define_module('m', '/m/')\n/\n", "define_module", {"module_name": "m"}),
]


@pytest.mark.parametrize("name,script,proc,want", POSITIVE, ids=[c[0] for c in POSITIVE])
def test_realistic_definitions(tmp_path, name, script, proc, want):
    f = parse_ords(write(tmp_path, script + "\n"))
    assert len(f.calls) == 1, [c.proc for c in f.calls]
    check(f.calls[0], proc, want)


def test_enough_positive_cases():
    assert len(POSITIVE) >= 30


# -- Nothing to read ------------------------------------------------------------------------------------
NEGATIVE = [
    "-- ORDS.DEFINE_HANDLER(p_module_name => 'x');\nSELECT 1 FROM dual;",
    "/* ORDS.DEFINE_MODULE('a', 'b'); */ SELECT 1 FROM dual;",
    "/*\n  BEGIN ORDS.ENABLE_SCHEMA(p_enabled => TRUE);\n  END;\n*/",
    "BEGIN DBMS_OUTPUT.PUT_LINE('ORDS.DEFINE_HANDLER(p_module_name => ''x'');'); END;",
    "PROMPT ORDS.DEFINE_MODULE('hr', '/hr/');\nSELECT 1 FROM dual;",
    "BEGIN MY_ORDS.DEFINE_HANDLER(p_module_name => 'x'); END;",
    "BEGIN ords_helper.define_handler('a'); XORDS.define_module('a', 'b'); END;",
    "BEGIN pkg.ORDS_API.define_handler(1); myords_services.define_handler(1); END;",
    "EXECUTE IMMEDIATE 'BEGIN ORDS.DEFINE_MODULE(''m'', ''/m/''); END;';",
    "v := q'[ORDS.DEFINE_HANDLER(p_module_name => 'x')]';",
    "v := q'{ it's ORDS.ENABLE_OBJECT(TRUE) }'; -- it's",
    "SELECT \"ORDS.DEFINE_MODULE(\" FROM dual;",
    "BEGIN ORDS.DEFINE_PARAMETER('m', 'p', 'GET', 'x'); ORDS.SET_MODULE_ORIGINS_ALLOWED('m', '*'); END;",
    "BEGIN ORDS.DEFINE_HANDLER; ORDS.define_module; END;",
    "BEGIN x := ORDS.source_type_query; y := ORDS.DEFINE_HANDLER; END;",
    "BEGIN ORDS_ADMIN.ENABLE_SCHEMA(p_enabled => TRUE, p_schema => 'HR'); END;",
]


@pytest.mark.parametrize("script", NEGATIVE)
def test_nothing_to_read(tmp_path, script):
    assert parse_ords(write(tmp_path, script + "\n")).calls == []


def test_enough_negative_cases():
    assert len(NEGATIVE) >= 10


def test_real_call_after_masked_noise_is_read(tmp_path):
    p = write(tmp_path, "-- it's\nv := q'[it's ORDS.DEFINE_MODULE('x','y')]';\n/* ' */\n"
              "ORDS.DEFINE_MODULE('real', '/r/');\nPROMPT ORDS.DEFINE_MODULE('no','n');\n")
    f = parse_ords(p)
    assert [c.args["module_name"].text for c in f.modules()] == ["real"] and f.modules()[0].line == 4


def test_unclosed_call_does_not_swallow_the_next(tmp_path):
    p = write(tmp_path, "ORDS.DEFINE_MODULE('a', '/a/'\nORDS.DEFINE_MODULE('b', '/b/');\n")
    assert [c.args["module_name"].text for c in parse_ords(p).modules()] == ["a", "b"]


def test_unterminated_literal_is_dynamic_and_does_not_raise(tmp_path):
    p = write(tmp_path, "ORDS.DEFINE_HANDLER(p_module_name=>'m', p_source=>q'[select 1\nfrom dual;\n")
    h = parse_ords(p).handlers()[0]
    assert h.args["source"].dynamic and source_spans(p) == []


def test_nested_ords_call_is_not_read_twice(tmp_path):
    p = write(tmp_path, "ORDS.DEFINE_MODULE('a', ORDS.DEFINE_MODULE('b', '/b/'));\n")
    assert len(parse_ords(p).calls) == 1


def test_unreadable_file_raises(tmp_path):
    with pytest.raises(OSError):
        parse_ords(tmp_path / "missing.sql")
    with pytest.raises(OSError):
        parse_ords(tmp_path)          # a directory


def test_cache_follows_the_file(tmp_path):
    p = write(tmp_path, "ORDS.DEFINE_MODULE('a', '/a/');\n")
    first = parse_ords(p)
    assert parse_ords(p) is first
    p.write_bytes(b"ORDS.DEFINE_MODULE('bb', '/bb/'); ORDS.DEFINE_MODULE('c', '/c/');\n")
    assert [c.args["module_name"].text for c in parse_ords(p).modules()] == ["bb", "c"]


def test_positional_table_is_sane():
    for proc, order in POSITIONAL.items():
        assert len(set(order)) == len(order) and not any(o.startswith("p_") for o in order), proc
    assert POSITIONAL["define_handler"][:6] == ("module_name", "pattern", "method", "source_type", "source",
                                                "items_per_page")
    assert POSITIONAL["define_privilege"][:4] == ("privilege_name", "roles", "patterns", "modules")


def test_extra_positional_beyond_order_is_ignored(tmp_path):
    f = parse_ords(write(tmp_path, "ORDS.create_role('a', 'b', 'c');\n"))
    assert list(f.calls[0].args) == ["role_name"]


def test_value_text_keeps_original_case_and_whitespace_free_constant(tmp_path):
    f = parse_ords(write(tmp_path, "ORDS.define_handler(p_module_name=>'M', p_source_type => ORDS . Source_Type_Feed);\n"))
    a = f.calls[0].args
    assert a["module_name"].text == "M" and a["source_type"].text == "ORDS.Source_Type_Feed"


# -- Growth ---------------------------------------------------------------------------------------------
HANDLER = ("BEGIN\n  ORDS.DEFINE_HANDLER(p_module_name=>'m', p_pattern=>'p/:id', p_method=>'GET',\n"
           "    p_source_type=>ORDS.source_type_query, p_source=>q'[select * from t where id = :id -- it's\n]');\nEND;\n/\n")


def _scan(text):
    return ords._parse_text(text)


def test_growth_many_handlers():
    assert_growth(lambda n: HANDLER * n, _scan, small=1000, big=4000, slack=0.25)


def test_growth_many_positional_handlers():
    h = "ORDS.define_handler('m', 'p/:id', 'GET', ORDS.source_type_query, 'select ''x'' from t', 25, NULL, 'c''c');\n"
    assert_growth(lambda n: h * n, _scan, small=1000, big=4000, slack=0.25)


@pytest.mark.parametrize("unit", ["q'[", "q'{it''s", "'", "''", "--", "/*", "ORDS.", "ORDS.DEFINE_HANDLER(",
                                  "ORDS.DEFINE_HANDLER(p_source=>q'[", "ORDS.DEFINE_HANDLER('a', (", "(", ")", "\"",
                                  "ORDS . ", "ORDS.DEFINE_MODULE('a',"])
def test_growth_unclosed_and_repeated(unit):
    assert_growth(lambda n: unit * n, _scan, small=1000, big=4000, slack=0.25)


def test_growth_unclosed_calls_each_on_a_line():
    assert_growth(lambda n: "ORDS.DEFINE_HANDLER(p_module_name=>'m', p_source=>q'[select 1\n" * n, _scan,
                  small=1000, big=4000, slack=0.25)
    assert_growth(lambda n: "ORDS.DEFINE_HANDLER(p_module_name=>'m',\n" * n, _scan, small=1000, big=4000, slack=0.25)


def test_growth_nested_calls_and_long_argument_list():
    assert_growth(lambda n: "ORDS.DEFINE_MODULE(" * n + ")" * n, _scan, small=1000, big=4000, slack=0.25)
    assert_growth(lambda n: "ORDS.define_privilege(" + "'a', " * n + "'b');", _scan, small=1000, big=4000, slack=0.25)


def test_long_single_line_is_fast():
    line = "ORDS.DEFINE_HANDLER(p_module_name=>'m', p_pattern=>'p', p_source=>'select 1'); " * 4000
    t0 = time.process_time()
    f = _scan(line)
    assert len(f.calls) == 4000 and time.process_time() - t0 < 2


def test_module_has_no_em_dash_or_control_bytes():
    from pathlib import Path
    for path in (Path(ords.__file__), Path(__file__)):
        raw = path.read_bytes()
        assert b"\xe2\x80\x94" not in raw
        assert not re.search(rb"[\x00-\x08\x0b\x0c\x0e-\x1f]", raw), path


def test_quoted_identifier_argument_is_dynamic_and_keeps_positions():
    from checks.sqlcode.ords import parse_ords_text
    (c,) = parse_ords_text("ORDS.DEFINE_HANDLER('m', \"pat\", 'GET', 'plsql/block', 'x');").handlers()
    assert c.args["pattern"].dynamic and c.args["method"].text == "GET" and c.args["source"].text == "x"
    (c,) = parse_ords_text("ORDS.DEFINE_HANDLER(p_module_name => 'm', p_pattern => \"pat\");").handlers()
    assert c.args["pattern"].dynamic and c.args["module_name"].text == "m"


# -- Branch fix: positional orders checked against the ORDS 24.4 package reference ---------------------------
def _args(tmp_path, call):
    f = parse_ords(write(tmp_path, call + "\n"))
    return {k: v.text for k, v in f.calls[0].args.items() if not v.dynamic}, f.calls[0]


def test_define_module_has_no_origins_allowed():
    assert POSITIONAL["define_module"] == ("module_name", "base_path", "items_per_page", "status", "comments")


def test_define_service_positional_names(tmp_path):
    a, _c = _args(tmp_path, "ORDS.DEFINE_SERVICE('m','/m/','p','GET',ORDS.source_type_query,'select 1',7,'PUBLISHED',"
                            "'ETAG','q','mime','mc','tc','hc');")
    assert POSITIONAL["define_service"] == ("module_name", "base_path", "pattern", "method", "source_type",
                                            "source", "items_per_page", "status", "etag_type", "etag_query",
                                            "mimes_allowed", "module_comments", "template_comments",
                                            "handler_comments")
    assert a["module_comments"] == "mc" and a["template_comments"] == "tc" and a["handler_comments"] == "hc"
    assert a["mimes_allowed"] == "mime" and a["source"] == "select 1"


@pytest.mark.parametrize("call,expect", [
    ("ORDS.DEFINE_PRIVILEGE('p','r','/a/*','mod','L','D','C');",
     {"patterns": "/a/*", "modules": "mod", "label": "L", "description": "D", "comments": "C"}),
    ("ORDS.DEFINE_PRIVILEGE('p','r','/a/*','L','D','C');",
     {"patterns": "/a/*", "label": "L", "description": "D", "comments": "C"}),
    ("ORDS.DEFINE_PRIVILEGE('p','r','L','D','C');",
     {"label": "L", "description": "D", "comments": "C"}),
])
def test_define_privilege_overload_chosen_by_argument_count(tmp_path, call, expect):
    a, _c = _args(tmp_path, call)
    for k, v in expect.items():
        assert a[k] == v, (k, a)
    assert "ambiguous" not in a
    if "modules" not in expect:
        assert "modules" not in a
    if "patterns" not in expect:
        assert "patterns" not in a


@pytest.mark.parametrize("call", [
    "ORDS.DEFINE_PRIVILEGE('p','r','/a/*','x');",            # 4th: modules or label
    "ORDS.DEFINE_PRIVILEGE('p','r','x');",                   # 3rd: patterns or label
    "ORDS.DEFINE_PRIVILEGE('p','r','/a/*','m','L', p_description => 'D');",
])
def test_define_privilege_ambiguous_positional_is_marked(tmp_path, call):
    _a, c = _args(tmp_path, call)
    assert "ambiguous" in c.args and c.args["ambiguous"].dynamic


def test_define_privilege_named_and_short_forms_are_not_ambiguous(tmp_path):
    for call in ("ORDS.DEFINE_PRIVILEGE(p_privilege_name=>'p', p_roles=>'r', p_patterns=>'/a/*');",
                 "ORDS.DEFINE_PRIVILEGE('p', 'r', p_patterns=>'/a/*');",
                 "ORDS.DEFINE_PRIVILEGE('p');"):
        _a, c = _args(tmp_path, call)
        assert "ambiguous" not in c.args, call
