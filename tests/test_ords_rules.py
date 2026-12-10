"""The five ORDS rules: unsafe and safe variants of each, the AUTH-001 CONFIRM / REVIEW split, the
allowlist, the OWASP tags and the full coverage of the sql family."""
import pytest

from checks.sqlcode import dialect
from checks.sqlcode import ords as ords_mod
from checks.sqlcode.ords import check_rules, check_rules_routed, parse_ords
from core import owasp_web
from core.allowlist import MISSING_AUTH_IDS, apply_allowlist
from enumerator import enumerate_target
from languages.sql.ords_analyzer import build_ords_facts, routes


@pytest.fixture(autouse=True)
def _clear():
    dialect.classify_project.cache_clear()
    yield
    dialect.classify_project.cache_clear()


def w(root, name, text):
    p = root / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return p


def run_rules(root, files):
    """{rule_id: [(confidence, line, message, route)]} for the whole project (every file's hits)."""
    for name, text in files.items():
        w(root, name, text)
    paths = dialect.classify_project(root).files_for("ords")
    facts = build_ords_facts(paths)
    out = {}
    for p in paths:
        got = routes(p, root, facts)
        for rid, conf, line, msg, route in check_rules_routed(parse_ords(p), facts, got):
            out.setdefault(rid, []).append((conf, line, msg, route))
        assert [h[:4] for h in check_rules_routed(parse_ords(p), facts, got)] == check_rules(parse_ords(p), facts, got)
    return out


def script(body):
    return "BEGIN\n" + body + "\nEND;\n/\n"


MOD = "ORDS.DEFINE_MODULE(p_module_name => 'hr', p_base_path => '/hr/');\n"


def handler(source="select * from emp", pattern="emp/:id", st="ORDS.source_type_query", extra="", module="hr",
            method="GET"):
    return (f"ORDS.DEFINE_HANDLER(p_module_name => '{module}', p_pattern => '{pattern}', p_method => '{method}', "
            f"p_source_type => {st}, p_source => '{source}'{extra});\n")


def priv(name="hr.priv", patterns="'/hr/*'", modules="NULL"):
    pats = "NULL" if patterns == "NULL" else f"owa.vc_arr({patterns})"
    return (f"ORDS.DEFINE_PRIVILEGE(p_privilege_name => '{name}', p_roles => owa.vc_arr('r'), "
            f"p_patterns => {pats}, p_modules => {modules});\n")


def ids(res, rid):
    return [h[0] for h in res.get(rid, [])]


# -- ORDS-AUTH-001 ----------------------------------------------------------------------------------------
UNSAFE_AUTH = {
    "no_privilege_anywhere": (script(MOD + handler()), "REVIEW"),
    "privilege_covers_other_path": (script(MOD + handler() + priv(patterns="'/other/*'")), "CONFIRM"),
    "privilege_covers_other_module": (script(MOD + handler() + priv(patterns="NULL", modules="owa.vc_arr('zz')")), "CONFIRM"),
    "positional_handler": (script(MOD + "ORDS.DEFINE_HANDLER('hr', 'emp/:id', 'GET', ORDS.source_type_query, 'select 1 from dual');\n"
                                 + priv(patterns="'/x/*'")), "CONFIRM"),
    "lower_case_calls": (script("ords.define_module(p_module_name => 'hr', p_base_path => '/hr/');\n"
                                + handler().replace("ORDS.", "ords.") + priv(patterns="'/x/*'").replace("ORDS.", "ords.")), "CONFIRM"),
    "privilege_in_comment_only": (script(MOD + handler() + "-- " + priv().replace("\n", "") + "\n"), "REVIEW"),
    "privilege_in_string_only": (script(MOD + handler() + "dbms_output.put_line('ORDS.DEFINE_PRIVILEGE(p_patterns => ''/hr/*'')');\n"), "REVIEW"),
    "wildcard_prefix_mismatch": (script(MOD + handler() + priv(patterns="'/hrx/*'")), "CONFIRM"),
    "pattern_case_differs": (script(MOD + handler() + priv(patterns="'/HR/*'")), "CONFIRM"),
    "service_unprotected": (script("ORDS.DEFINE_SERVICE(p_module_name => 'm', p_base_path => '/m/', p_pattern => 'a', p_method => 'GET', "
                                   "p_source_type => ORDS.source_type_query, p_source => 'select 1 from dual');\n" + priv(patterns="'/x/*'")), "CONFIRM"),
}


@pytest.mark.parametrize("name", sorted(UNSAFE_AUTH))
def test_auth_unsafe(tmp_path, name):
    text, conf = UNSAFE_AUTH[name]
    res = run_rules(tmp_path, {"a.sql": text})
    assert ids(res, "ORDS-AUTH-001") == [conf], name
    h = res["ORDS-AUTH-001"][0]
    assert h[3] is not None and h[3].meta["api_surface"] is True


SAFE_AUTH = {
    "pattern_covers": script(MOD + handler() + priv(patterns="'/hr/*'")),
    "exact_pattern": script(MOD + handler() + priv(patterns="'/hr/emp/:id'")),
    "module_covers": script(MOD + handler() + priv(patterns="NULL", modules="owa.vc_arr('hr')")),
    "case_insensitive_module_call": script(MOD + handler(module="hr") + priv(patterns="'/hr/emp/*'").replace("DEFINE_PRIVILEGE", "define_privilege")),
    "mapping_covers": script(MOD + handler() + priv(patterns="'/x/*'") + "ORDS.CREATE_PRIVILEGE_MAPPING(p_privilege_name => 'hr.priv', p_pattern => '/hr/*');\n"),
    "positional_mapping_covers": script(MOD + handler() + priv(patterns="'/x/*'") + "ORDS.CREATE_PRIVILEGE_MAPPING('hr.priv', '/hr/emp/*');\n"),
}


@pytest.mark.parametrize("name", sorted(SAFE_AUTH))
def test_auth_safe(tmp_path, name):
    res = run_rules(tmp_path, {"a.sql": SAFE_AUTH[name]})
    assert "ORDS-AUTH-001" not in res, name


def test_auth_privilege_in_another_file_covers(tmp_path):
    res = run_rules(tmp_path, {"a.sql": script(MOD + handler()), "b.sql": script(priv())})
    assert "ORDS-AUTH-001" not in res


def test_auth_confirm_when_privileges_exist_but_none_covers(tmp_path):
    res = run_rules(tmp_path, {"a.sql": script(MOD + handler()), "b.sql": script(priv(patterns="'/zz/*'"))})
    assert ids(res, "ORDS-AUTH-001") == ["CONFIRM"]


@pytest.mark.parametrize("bad", [
    "p_privilege_name => v_name",                       # dynamic name
])
def test_auth_unknown_privilege_makes_review(tmp_path, bad):
    other = ("ORDS.DEFINE_PRIVILEGE(" + bad + ", p_roles => owa.vc_arr('r'), p_patterns => owa.vc_arr('/x/*'));\n")
    res = run_rules(tmp_path, {"a.sql": script(MOD + handler() + priv(patterns="'/zz/*'") + other)})
    assert ids(res, "ORDS-AUTH-001") == ["REVIEW"]


@pytest.mark.parametrize("patterns", ["owa.vc_arr(v_pat)", "owa.vc_arr('/ok/*', v_pat)", "v_pats"])
def test_auth_unknown_pattern_list_makes_review(tmp_path, patterns):
    other = f"ORDS.DEFINE_PRIVILEGE(p_privilege_name => 'p2', p_patterns => {patterns});\n"
    res = run_rules(tmp_path, {"a.sql": script(MOD + handler() + priv(patterns="'/zz/*'") + other)})
    assert ids(res, "ORDS-AUTH-001") == ["REVIEW"]


def test_auth_unknown_module_list_makes_review(tmp_path):
    other = "ORDS.DEFINE_PRIVILEGE(p_privilege_name => 'p2', p_patterns => owa.vc_arr('/x/*'), p_modules => v_mods);\n"
    res = run_rules(tmp_path, {"a.sql": script(MOD + handler() + other)})
    assert ids(res, "ORDS-AUTH-001") == ["REVIEW"]


def test_auth_dynamic_route_is_review_even_with_privileges(tmp_path):
    res = run_rules(tmp_path, {"a.sql": script(MOD + handler(pattern="x/' || v || '") + priv(patterns="'/zz/*'"))})
    assert ids(res, "ORDS-AUTH-001") == ["REVIEW"]
    assert "<dynamic>" in res["ORDS-AUTH-001"][0][3].path


def test_auth_dynamic_route_with_variable_pattern(tmp_path):
    t = script(MOD + "ORDS.DEFINE_HANDLER(p_module_name => 'hr', p_pattern => v_p, p_method => 'GET', "
               "p_source_type => ORDS.source_type_query, p_source => 'select 1 from dual');\n" + priv(patterns="'/zz/*'"))
    res = run_rules(tmp_path, {"a.sql": t})
    assert ids(res, "ORDS-AUTH-001") == ["REVIEW"]


def test_auth_mapping_of_privilege_defined_elsewhere_is_review(tmp_path):
    """A mapping adds a pattern to a privilege by name. When the privilege is not defined in the scanned
    files (it may list modules), a route the mapping does not match may still be protected: REVIEW."""
    t = script(MOD + handler() + "ORDS.CREATE_PRIVILEGE_MAPPING(p_privilege_name => 'ext.priv', p_pattern => '/zz/*');\n")
    res = run_rules(tmp_path, {"a.sql": t})
    assert ids(res, "ORDS-AUTH-001") == ["REVIEW"]


def test_auth_mapping_of_defined_privilege_that_misses_is_confirm(tmp_path):
    t = script(MOD + handler() + priv(patterns="'/x/*'") + "ORDS.CREATE_PRIVILEGE_MAPPING('hr.priv', '/zz/*');\n")
    res = run_rules(tmp_path, {"a.sql": t})
    assert ids(res, "ORDS-AUTH-001") == ["CONFIRM"]


def test_auth_mapping_with_dynamic_pattern_is_review(tmp_path):
    t = script(MOD + handler() + priv(patterns="'/x/*'") + "ORDS.CREATE_PRIVILEGE_MAPPING('hr.priv', v_p);\n")
    res = run_rules(tmp_path, {"a.sql": t})
    assert ids(res, "ORDS-AUTH-001") == ["REVIEW"]


def test_auth_dynamic_module_name_is_review(tmp_path):
    t = script("ORDS.DEFINE_MODULE(p_module_name => v_m, p_base_path => '/hr/');\n" + handler() + priv(patterns="'/zz/*'"))
    res = run_rules(tmp_path, {"a.sql": t})
    assert ids(res, "ORDS-AUTH-001") == ["REVIEW"]


def test_auth_one_hit_per_route_with_route_line(tmp_path):
    t = script(MOD + handler() + handler(pattern="emp", method="POST") + handler(pattern="dept"))
    res = run_rules(tmp_path, {"a.sql": t})
    assert len(res["ORDS-AUTH-001"]) == 3
    assert [h[1] for h in res["ORDS-AUTH-001"]] == [h[3].line for h in res["ORDS-AUTH-001"]]
    assert {h[3].path for h in res["ORDS-AUTH-001"]} == {"/hr/emp/:id", "/hr/emp", "/hr/dept"}


# -- ORDS-AUTHZ-001 ---------------------------------------------------------------------------------------
def authz(source, pattern="emp/:id"):
    return script(MOD + handler(source=source, pattern=pattern) + priv())


UNSAFE_AUTHZ = {
    "colon_id": "select * from emp where id = :id",
    "upper_case": "SELECT * FROM EMP WHERE ID = :ID",
    "second_predicate": "select * from emp where dept = 1 and id = :id",
    "identity_only_in_comment": "select * from emp where id = :id -- :current_user",
    "identity_only_in_block_comment": "select * from emp /* owa_util */ where id = :id",
    "identity_only_in_string": "select * from emp where id = :id and note = ''SYS_CONTEXT(''''APEX$SESSION'''',''''APP_USER'''')''",
    "current_user_id_is_not_current_user": "select * from emp where id = :id and owner = :current_user_id",
    "bind_after_in_plsql": "begin for r in (select 1 from emp where id = :id) loop null; end loop; end;",
    "wrong_sys_context": "select * from emp where id = :id and x = sys_context(''USERENV'',''SESSION_USER'')",
    "update_where": "update emp set sal = 1 where id = :id",
}


@pytest.mark.parametrize("name", sorted(UNSAFE_AUTHZ))
def test_authz_unsafe(tmp_path, name):
    res = run_rules(tmp_path, {"a.sql": authz(UNSAFE_AUTHZ[name])})
    assert ids(res, "ORDS-AUTHZ-001") == ["REVIEW"], name
    assert res["ORDS-AUTHZ-001"][0][3].handler_name == "hr/emp/:id"
    assert "package" in res["ORDS-AUTHZ-001"][0][2]


def test_authz_brace_pattern(tmp_path):
    res = run_rules(tmp_path, {"a.sql": authz("select * from emp where id = :id", pattern="emp/{id}")})
    assert ids(res, "ORDS-AUTHZ-001") == ["REVIEW"]


def test_authz_in_q_quote_source_multiline_line(tmp_path):
    t = script(MOD + "ORDS.DEFINE_HANDLER(p_module_name => 'hr', p_pattern => 'emp/:id', p_method => 'GET',\n"
               "  p_source_type => ORDS.source_type_query,\n  p_source => q'[select *\n  from emp\n  where id = :id]');\n" + priv())
    res = run_rules(tmp_path, {"a.sql": t})
    assert ids(res, "ORDS-AUTHZ-001") == ["REVIEW"]
    assert res["ORDS-AUTHZ-001"][0][1] == 3                         # the handler call line


SAFE_AUTHZ = {
    "current_user": "select * from emp where id = :id and owner = :current_user",
    "current_user_upper": "select * from emp where id = :id and owner = :CURRENT_USER",
    "apex_app_user": "select * from emp where id = :id and owner = sys_context(''APEX$SESSION'',''APP_USER'')",
    "apex_app_user_spaced": "select * from emp where id = :id and owner = SYS_CONTEXT ( ''APEX$SESSION'' , ''APP_USER'' )",
    "owa_util": "select * from emp where id = :id and owner = owa_util.get_cgi_env(''REMOTE_USER'')",
    "no_where": "select * from emp",
    "bind_not_in_where": "select :id as x from dual",
    "other_bind": "select * from emp where id = :other",
    "bind_in_string_only": "select * from emp where note = '':id''",
    "bind_in_comment_only": "select * from emp where 1 = 1 -- :id",
    "statement_ended_before_bind": "begin delete from emp where 1 = 0; :out := :id; end;",
}


@pytest.mark.parametrize("name", sorted(SAFE_AUTHZ))
def test_authz_safe(tmp_path, name):
    res = run_rules(tmp_path, {"a.sql": authz(SAFE_AUTHZ[name])})
    assert "ORDS-AUTHZ-001" not in res, name


def test_authz_no_path_bind_in_pattern(tmp_path):
    res = run_rules(tmp_path, {"a.sql": authz("select * from emp where id = :id", pattern="emp")})
    assert "ORDS-AUTHZ-001" not in res


def test_authz_dynamic_source_or_pattern_is_not_guessed(tmp_path):
    t = script(MOD + "ORDS.DEFINE_HANDLER(p_module_name => 'hr', p_pattern => 'emp/:id', p_method => 'GET', "
               "p_source_type => ORDS.source_type_query, p_source => v_sql);\n" + priv())
    res = run_rules(tmp_path, {"a.sql": t})
    assert "ORDS-AUTHZ-001" not in res


# -- ORDS-CFG-001 -----------------------------------------------------------------------------------------
UNSAFE_CFG = {
    "schema_named": "ORDS.ENABLE_SCHEMA(p_enabled => TRUE, p_schema => 'HR', p_auto_rest_auth => FALSE);",
    "schema_lower": "ords.enable_schema(p_enabled => true, p_schema => 'HR', p_auto_rest_auth => false);",
    "schema_positional": "ORDS.ENABLE_SCHEMA(TRUE, 'HR', 'BASE_PATH', 'hr', FALSE);",
    "object_named": "ORDS.ENABLE_OBJECT(p_enabled => TRUE, p_schema => 'HR', p_object => 'EMP', p_auto_rest_auth => FALSE);",
    "object_positional": "ORDS.ENABLE_OBJECT(TRUE, 'HR', 'EMP', 'TABLE', 'emp', FALSE);",
    "object_wrapped_in_block": "BEGIN ORDS.ENABLE_OBJECT(p_object => 'EMP', p_auto_rest_auth => False); END;",
    "services_name": "ORDS_SERVICES.ENABLE_SCHEMA(p_enabled => TRUE, p_auto_rest_auth => FALSE);",
    "spaced_arrow": "ORDS.ENABLE_SCHEMA ( p_auto_rest_auth=>FALSE ) ;",
}


@pytest.mark.parametrize("name", sorted(UNSAFE_CFG))
def test_cfg_unsafe(tmp_path, name):
    res = run_rules(tmp_path, {"a.sql": UNSAFE_CFG[name] + "\n"})
    assert ids(res, "ORDS-CFG-001") == ["CONFIRM"], name
    assert res["ORDS-CFG-001"][0][3] is None


SAFE_CFG = {
    "true": "ORDS.ENABLE_SCHEMA(p_enabled => TRUE, p_schema => 'HR', p_auto_rest_auth => TRUE);",
    "string_true": "ORDS.ENABLE_SCHEMA(p_enabled => TRUE, p_schema => 'HR', p_auto_rest_auth => 'TRUE');",
    "omitted": "ORDS.ENABLE_SCHEMA(p_enabled => TRUE, p_schema => 'HR');",
    "in_comment": "-- ORDS.ENABLE_SCHEMA(p_auto_rest_auth => FALSE);\nNULL;",
    "in_block_comment": "/* ORDS.ENABLE_SCHEMA(p_auto_rest_auth => FALSE); */ NULL;",
    "in_string": "dbms_output.put_line('ORDS.ENABLE_SCHEMA(p_auto_rest_auth => FALSE)');",
    "variable": "ORDS.ENABLE_SCHEMA(p_auto_rest_auth => v_auth);",
    "disabled_call": "ORDS.ENABLE_SCHEMA(p_enabled => FALSE, p_schema => 'HR', p_auto_rest_auth => FALSE);",
    "disabled_object_positional": "ORDS.ENABLE_OBJECT(FALSE, 'HR', 'EMP', 'TABLE', 'emp', FALSE);",
}


@pytest.mark.parametrize("name", sorted(SAFE_CFG))
def test_cfg_safe(tmp_path, name):
    res = run_rules(tmp_path, {"a.sql": script(SAFE_CFG[name])})
    assert "ORDS-CFG-001" not in res, name


def test_cfg_string_false_and_dynamic_enabled_are_review(tmp_path):
    res = run_rules(tmp_path, {"a.sql": script("ORDS.ENABLE_SCHEMA(p_enabled => v_on, p_auto_rest_auth => FALSE);\n"
                                               "ORDS.ENABLE_SCHEMA(p_enabled => TRUE, p_auto_rest_auth => 'false');")})
    assert ids(res, "ORDS-CFG-001") == ["REVIEW", "REVIEW"]


def test_cfg_line_is_the_call_line(tmp_path):
    t = "BEGIN\n  NULL;\n  ORDS.ENABLE_SCHEMA(\n    p_auto_rest_auth => FALSE);\nEND;\n/\n"
    res = run_rules(tmp_path, {"a.sql": t})
    assert res["ORDS-CFG-001"][0][1] == 3


# -- ORDS-EXPOSE-001 --------------------------------------------------------------------------------------
UNSAFE_EXPOSE = {
    "table_named": "ORDS.ENABLE_OBJECT(p_enabled => TRUE, p_schema => 'HR', p_object => 'EMP', p_object_type => 'TABLE');",
    "view_named": "ORDS.ENABLE_OBJECT(p_object => 'EMP_V', p_object_type => 'VIEW');",
    "type_omitted": "ORDS.ENABLE_OBJECT(p_enabled => TRUE, p_schema => 'HR', p_object => 'EMP');",
    "lower_type": "ords.enable_object(p_object => 'EMP', p_object_type => 'table');",
    "positional_table": "ORDS.ENABLE_OBJECT(TRUE, 'HR', 'EMP', 'TABLE', 'emp', TRUE);",
    "positional_short": "ORDS.ENABLE_OBJECT(TRUE, 'HR', 'EMP');",
    "view_lower_mixed": "ORDS.ENABLE_OBJECT(p_object => 'V', p_object_type => 'ViEw');",
    "type_unreadable": "ORDS.ENABLE_OBJECT(p_object => 'EMP', p_object_type => v_type);",
}


@pytest.mark.parametrize("name", sorted(UNSAFE_EXPOSE))
def test_expose_unsafe(tmp_path, name):
    res = run_rules(tmp_path, {"a.sql": script(UNSAFE_EXPOSE[name])})
    assert ids(res, "ORDS-EXPOSE-001") == ["REVIEW"], name
    assert res["ORDS-EXPOSE-001"][0][3] is None


SAFE_EXPOSE = {
    "procedure": "ORDS.ENABLE_OBJECT(p_object => 'P', p_object_type => 'PROCEDURE');",
    "package_positional": "ORDS.ENABLE_OBJECT(TRUE, 'HR', 'PKG', 'PACKAGE');",
    "function": "ORDS.ENABLE_OBJECT(p_object => 'F', p_object_type => 'FUNCTION');",
    "schema_call_is_not_an_object": "ORDS.ENABLE_SCHEMA(p_enabled => TRUE, p_schema => 'HR');",
    "in_comment": "-- ORDS.ENABLE_OBJECT(p_object => 'EMP');\nNULL;",
    "in_string": "x := 'ORDS.ENABLE_OBJECT(p_object => ''EMP'')';",
    "disabled": "ORDS.ENABLE_OBJECT(p_enabled => FALSE, p_object => 'EMP', p_object_type => 'TABLE');",
}


@pytest.mark.parametrize("name", sorted(SAFE_EXPOSE))
def test_expose_safe(tmp_path, name):
    res = run_rules(tmp_path, {"a.sql": script(SAFE_EXPOSE[name])})
    assert "ORDS-EXPOSE-001" not in res, name


# -- ORDS-RES-001 -----------------------------------------------------------------------------------------
def res_handler(st, ipp, extra_args=""):
    return script(MOD + f"ORDS.DEFINE_HANDLER(p_module_name => 'hr', p_pattern => 'emp', p_method => 'GET', "
                  f"p_source_type => {st}, p_source => 'select 1 from dual', p_items_per_page => {ipp}{extra_args});\n" + priv())


UNSAFE_RES = {
    "feed_zero": res_handler("ORDS.source_type_collection_feed", "0"),
    "query_zero": res_handler("ORDS.source_type_query", "0"),
    "collection_query_const": res_handler("ORDS.source_type_collection_query", "0"),
    "lower_const": res_handler("ords.SOURCE_TYPE_COLLECTION_FEED", "0"),
    "literal_json_collection": res_handler("'json/collection'", "0"),
    "literal_json_query": res_handler("'json/query'", "0"),
    "zero_point_zero": res_handler("ORDS.source_type_collection_feed", "0.0"),
    "positional": script(MOD + "ORDS.DEFINE_HANDLER('hr', 'emp', 'GET', ORDS.source_type_collection_feed, 'select 1 from dual', 0);\n" + priv()),
    "mixed_case_args": script(MOD + "ORDS.DEFINE_HANDLER(P_Module_Name => 'hr', P_Pattern => 'emp', P_Method => 'GET', P_Source_Type => ORDS.source_type_query, "
                              "P_Source => 'select 1 from dual', P_Items_Per_Page => 0);\n" + priv()),
    "service_named": script("ORDS.DEFINE_SERVICE(p_module_name => 'm', p_base_path => '/m/', p_pattern => 'a', p_method => 'GET', "
                            "p_source_type => ORDS.source_type_query, p_source => 'select 1 from dual', p_items_per_page => 0);\n"
                            + priv(patterns="'/m/*'")),
}


@pytest.mark.parametrize("name", sorted(UNSAFE_RES))
def test_res_unsafe(tmp_path, name):
    res = run_rules(tmp_path, {"a.sql": UNSAFE_RES[name]})
    assert ids(res, "ORDS-RES-001") == ["CONFIRM"], name
    assert res["ORDS-RES-001"][0][3] is not None


SAFE_RES = {
    "items_25": res_handler("ORDS.source_type_collection_feed", "25"),
    "items_10_query": res_handler("ORDS.source_type_query", "10"),
    "items_omitted": script(MOD + handler(st="ORDS.source_type_collection_feed") + priv()),
    "zero_on_plsql_source": res_handler("ORDS.source_type_plsql", "0"),
    "zero_on_media": res_handler("ORDS.source_type_media", "0"),
    "ten": res_handler("ORDS.source_type_collection_feed", "10"),
    "variable_items": res_handler("ORDS.source_type_collection_feed", "v_n"),
    "zero_in_comment": script(MOD + handler(st="ORDS.source_type_collection_feed") + "-- p_items_per_page => 0\n" + priv()),
}


@pytest.mark.parametrize("name", sorted(SAFE_RES))
def test_res_safe(tmp_path, name):
    res = run_rules(tmp_path, {"a.sql": SAFE_RES[name]})
    assert "ORDS-RES-001" not in res, name


def test_res_service_positional_is_review(tmp_path):
    t = script("ORDS.DEFINE_SERVICE('m', '/m/', 'a', 'GET', ORDS.source_type_query, 'select 1 from dual', 0);\n" + priv(patterns="'/m/*'"))
    res = run_rules(tmp_path, {"a.sql": t})
    assert ids(res, "ORDS-RES-001") == ["REVIEW"]


def test_res_zero_in_a_string_is_review(tmp_path):
    res = run_rules(tmp_path, {"a.sql": res_handler("ORDS.source_type_collection_feed", "'0'")})
    assert ids(res, "ORDS-RES-001") == ["REVIEW"]


# -- end to end: findings, tags, allowlist -----------------------------------------------------------------
def scan(root, files):
    for name, text in files.items():
        w(root, name, text)
    out = enumerate_target(root)
    return [r for r in out if r.framework == "ords"][0]


def test_findings_carry_route_tags_and_severity(tmp_path):
    t = script(MOD + handler(source="select * from emp where id = :id", st="ORDS.source_type_collection_feed",
                             extra=", p_items_per_page => 0")
               + "ORDS.ENABLE_OBJECT(p_object => 'EMP', p_auto_rest_auth => FALSE);\n" + priv(patterns="'/zz/*'"))
    result = scan(tmp_path, {"a.sql": t})
    got = {f.check_id: f for f in result.findings if f.check_id.startswith("ORDS-")}
    assert set(got) == {"ORDS-AUTH-001", "ORDS-AUTHZ-001", "ORDS-CFG-001", "ORDS-EXPOSE-001", "ORDS-RES-001"}
    assert {k: v.severity for k, v in got.items()} == {
        "ORDS-AUTH-001": "high", "ORDS-AUTHZ-001": "medium", "ORDS-CFG-001": "high",
        "ORDS-EXPOSE-001": "medium", "ORDS-RES-001": "medium"}
    assert {k: v.confidence for k, v in got.items()} == {
        "ORDS-AUTH-001": "CONFIRM", "ORDS-AUTHZ-001": "REVIEW", "ORDS-CFG-001": "CONFIRM",
        "ORDS-EXPOSE-001": "REVIEW", "ORDS-RES-001": "CONFIRM"}
    for k in ("ORDS-AUTH-001", "ORDS-AUTHZ-001", "ORDS-RES-001"):
        assert got[k].route is not None and got[k].route.path == "/hr/emp/:id"
    assert got["ORDS-CFG-001"].route is None and got["ORDS-EXPOSE-001"].route is None
    assert got["ORDS-AUTH-001"].owasp["api2023"].startswith("API5")
    assert got["ORDS-AUTHZ-001"].owasp["api2023"].startswith("API1")
    assert got["ORDS-RES-001"].owasp["api2023"].startswith("API4")
    assert got["ORDS-RES-001"].owasp["2025"].startswith("A06") and got["ORDS-RES-001"].owasp["2021"].startswith("A04")
    assert got["ORDS-CFG-001"].owasp["2025"].startswith("A02") and got["ORDS-CFG-001"].owasp["2021"].startswith("A05")
    assert got["ORDS-CFG-001"].owasp["api2023"].startswith("API8")   # file-level, but AutoREST is an API surface
    assert got["ORDS-EXPOSE-001"].owasp["api2023"].startswith("API3")
    assert got["ORDS-EXPOSE-001"].owasp["2025"].startswith("A01")


def test_rule_mappings_are_exactly_the_constraints():
    assert owasp_web.RULES["ORDS-AUTH-001"] == ("A01", "A01", "API5", "api_surface")
    assert owasp_web.RULES["ORDS-AUTHZ-001"] == ("A01", "A01", "API1", "api_surface")
    assert owasp_web.RULES["ORDS-CFG-001"] == ("A02", "A05", "API8", "api_surface")
    assert owasp_web.RULES["ORDS-EXPOSE-001"] == ("A01", "A01", "API3", "api_surface")
    assert owasp_web.RULES["ORDS-RES-001"] == ("A06", "A04", "API4", "api_surface")


def test_allowlist_removes_auth_for_an_allowlisted_route_only(tmp_path):
    t = script(MOD + handler(pattern="health") + handler(pattern="emp"))
    result = scan(tmp_path, {"a.sql": t})
    assert "ORDS-AUTH-001" in MISSING_AUTH_IDS
    before = [f.route.path for f in result.findings if f.check_id == "ORDS-AUTH-001"]
    assert sorted(before) == ["/hr/emp", "/hr/health"]
    apply_allowlist([result], ["/hr/health"])
    after = [f.route.path for f in result.findings if f.check_id == "ORDS-AUTH-001"]
    assert after == ["/hr/emp"]
    apply_allowlist([result], ["/hr/*"])
    assert not [f for f in result.findings if f.check_id == "ORDS-AUTH-001"]


def test_allowlist_keeps_other_ords_findings(tmp_path):
    t = script(MOD + handler(st="ORDS.source_type_collection_feed", extra=", p_items_per_page => 0", pattern="health"))
    result = scan(tmp_path, {"a.sql": t})
    apply_allowlist([result], ["/hr/health"])
    left = {f.check_id for f in result.findings if f.check_id.startswith("ORDS-")}
    assert left == {"ORDS-RES-001"}


def test_files_without_ords_calls_get_no_ords_rules(tmp_path):
    w(tmp_path, "a.sql", "-- ORDS.ENABLE_SCHEMA(p_auto_rest_auth => FALSE)\nbegin null; end;\n/\n")
    out = enumerate_target(tmp_path)
    assert not [f for r in out for f in r.findings if f.check_id.startswith("ORDS-")]


def test_source_is_linear_enough():
    # Pattern with many binds and a long source: the rule scans each once.
    import time
    body = "select * from t where " + " and ".join(f"c{i} = :b{i}" for i in range(3000))
    pat = "/".join(f":b{i}" for i in range(3000))
    ofile = ords_mod.parse_ords_text(script(MOD + handler(source=body, pattern=pat)))
    t0 = time.perf_counter()
    check_rules(ofile, type("F", (), {"privileges": [], "any_unknown": False})(), [])
    assert time.perf_counter() - t0 < 2.0


def test_auth_any_unknown_flag_alone_makes_review(tmp_path):
    """An unreadable ORDS file sets facts.any_unknown (it may hold a privilege): REVIEW, even with a
    readable privilege that does not cover the route."""
    p = w(tmp_path, "a.sql", script(MOD + handler() + priv(patterns="'/zz/*'")))
    facts = build_ords_facts([p])
    got = routes(p, tmp_path, facts)
    assert [h[1] for h in check_rules(parse_ords(p), facts, got) if h[0] == "ORDS-AUTH-001"] == ["CONFIRM"]
    facts.any_unknown = True
    assert [h[1] for h in check_rules(parse_ords(p), facts, got) if h[0] == "ORDS-AUTH-001"] == ["REVIEW"]


def test_file_level_findings_carry_the_exact_owasp_lists(tmp_path):
    from core.owasp_web import owasp_for
    t = script("BEGIN ORDS.ENABLE_OBJECT(p_enabled => TRUE, p_schema => 'HR', p_object => 'EMP', "
               "p_object_type => 'TABLE', p_auto_rest_auth => FALSE); END;")
    result = scan(tmp_path, {"a.sql": t})
    got = {f.check_id: f for f in result.findings if f.check_id.startswith("ORDS-")}
    assert set(got) == {"ORDS-CFG-001", "ORDS-EXPOSE-001"}
    assert got["ORDS-CFG-001"].owasp == owasp_for("ORDS-CFG-001", True)
    assert got["ORDS-EXPOSE-001"].owasp == owasp_for("ORDS-EXPOSE-001", True)
    assert set(got["ORDS-CFG-001"].owasp) == {"2025", "2021", "api2023"}
    assert got["ORDS-CFG-001"].owasp["api2023"].startswith("API8")
    assert got["ORDS-EXPOSE-001"].owasp["api2023"].startswith("API3")
    assert got["ORDS-CFG-001"].route is None and got["ORDS-EXPOSE-001"].route is None
