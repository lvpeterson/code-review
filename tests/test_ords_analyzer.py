from pathlib import Path

import pytest

from checks.sqlcode import dialect
from checks.sqlcode.ords import parse_ords
from enumerator import enumerate_target
from languages.sql import detector
from languages.sql import ords_analyzer as oa
from languages.sql.ords_analyzer import OrdsAnalyzer, Privilege, build_ords_facts, covers, routes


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


MODULE = """BEGIN
  ORDS.DEFINE_MODULE(p_module_name => 'hr', p_base_path => '/hr/', p_items_per_page => 25, p_status => 'PUBLISHED');
  ORDS.DEFINE_TEMPLATE(p_module_name => 'hr', p_pattern => 'employees/:id');
  ORDS.DEFINE_HANDLER(
    p_module_name => 'hr',
    p_pattern     => 'employees/:id',
    p_method      => 'get',
    p_source_type => ORDS.source_type_collection_feed,
    p_source      => 'select * from emp where id = :id');
  COMMIT;
END;
/
"""


def one_route(tmp_path, text, extra=None):
    w(tmp_path, "mod.sql", text)
    for n, t in (extra or {}).items():
        w(tmp_path, n, t)
    files = dialect.classify_project(tmp_path).files_for("ords")
    facts = build_ords_facts(files)
    out = []
    for f in files:
        out.extend(routes(f, tmp_path, facts))
    return out, facts


# -- dialect and frameworks ----------------------------------------------------------------------------
def test_ords_only_repo_has_plsql_and_ords(tmp_path):
    w(tmp_path, "mod.sql", MODULE)
    assert detector.detect_frameworks(tmp_path) == ["ords", "plsql"]
    assert dialect.classify_file(tmp_path / "mod.sql") == {"plsql", "ords"}


@pytest.mark.parametrize("call", [
    "ORDS.DEFINE_MODULE(p_module_name => 'a', p_base_path => '/a/');",
    "ords.enable_schema(p_enabled => TRUE);",
    "ORDS.CREATE_ROLE(p_role_name => 'r');",
    "ORDS_SERVICES.define_module('a', '/a/');",
    "ORDS . DEFINE_HANDLER(p_module_name => 'a');",
    "ORDS.ENABLE_OBJECT(p_enabled => TRUE, p_object => 't');",
])
def test_ords_markers(tmp_path, call):
    assert dialect.classify_file(w(tmp_path, "a.sql", "BEGIN\n  " + call + "\nEND;\n/\n")) == {"plsql", "ords"}


@pytest.mark.parametrize("text", [
    "SELECT 'ORDS.DEFINE_HANDLER(' FROM t;\nEXEC sp_executesql @sql;\nGO\n",           # T-SQL string
    "-- ORDS.DEFINE_MODULE(p_module_name => 'a');\nEXEC sp_executesql @sql;\nGO\n",     # comment
    "/* ORDS.ENABLE_SCHEMA(TRUE); */\nEXEC sp_executesql @sql;\nGO\n",                 # block comment
    "PRINT 'ORDS.CREATE_ROLE x';\nEXEC sp_executesql @sql;\nGO\n",                      # print
    "DECLARE @s NVARCHAR(MAX) = 'ORDS_SERVICES.x(';\nEXEC sp_executesql @s;\nGO\n",     # variable
    "SELECT MY_ORDS.DEFINE_MODULE(1) FROM t;\nEXEC sp_executesql @sql;\nGO\n",          # another name
    "SELECT ORDS.DEFINEX FROM t;\nEXEC sp_executesql @sql;\nGO\n",                      # not a call
])
def test_ords_text_in_tsql_file_does_not_add_ords(tmp_path, text):
    got = dialect.classify_file(w(tmp_path, "t.sql", text))
    assert "ords" not in got and got == {"tsql"}


@pytest.mark.parametrize("text", [
    "-- ORDS.DEFINE_MODULE(p_module_name => 'a');\nSELECT 1 FROM dual;\n",
    "/* ORDS.ENABLE_SCHEMA(TRUE); */\nSELECT 1 FROM dual;\n",
    "SELECT 'ORDS.DEFINE_HANDLER(' FROM dual;\n",
    "SELECT 'ORDS_SERVICES.define_module(' FROM dual;\n",
    "PROMPT ORDS.DEFINE_MODULE(x)\nSELECT 1 FROM dual;\n".replace("PROMPT", "--"),
    "SELECT ords.enabled FROM t;\n",
])
def test_ords_text_in_comments_and_strings_is_not_ords(tmp_path, text):
    assert "ords" not in dialect.classify_file(w(tmp_path, "o.sql", text))


def test_oracle_only_and_tsql_only_repos_keep_their_frameworks(tmp_path):
    w(tmp_path, "pkg.pkb", "CREATE OR REPLACE PROCEDURE p AUTHID DEFINER IS\nBEGIN\n  NULL;\nEND;\n")
    assert detector.detect_frameworks(tmp_path) == ["plsql"]
    t = tmp_path / "t"
    w(t, "p.sql", "CREATE PROCEDURE dbo.p AS\nBEGIN\n  EXEC sp_executesql @sql;\nEND\nGO\n")
    assert detector.detect_frameworks(t) == ["tsql"]
    res = enumerate_target(t)
    assert not any(r.framework == "ords" for r in res)


def test_ords_file_is_not_mixed_and_does_not_make_the_repo_mixed(tmp_path):
    w(tmp_path, "mod.sql", MODULE)
    plain = w(tmp_path, "grants.sql", "GRANT SELECT ON t TO PUBLIC;\n")
    c = dialect.classify_project(tmp_path)
    assert not c.mixed and plain in c.files_for("plsql") and plain not in c.files_for("ords")


def test_files_for_ords_lists_only_ords_files(tmp_path):
    m = w(tmp_path, "mod.sql", MODULE)
    w(tmp_path, "pkg.pkb", "CREATE OR REPLACE PROCEDURE p AUTHID DEFINER IS\nBEGIN\n  NULL;\nEND;\n")
    assert dialect.classify_project(tmp_path).files_for("ords") == [m]


def test_coverage_text_names_ords(tmp_path):
    w(tmp_path, "g.sql", "GRANT SELECT ON t TO PUBLIC;\n")
    (res,) = [r for r in enumerate_target(tmp_path) if r.language == "sql"]
    assert "(supported: Oracle PL/SQL, T-SQL, ORDS)" in res.findings[0].description


# -- routes ---------------------------------------------------------------------------------------------
def test_handler_route_fields(tmp_path):
    (r,), facts = one_route(tmp_path, MODULE)
    assert r.path == "/hr/employees/:id" and r.methods == ["GET"]
    assert r.handler_name == "hr/employees/:id" and r.file == "mod.sql" and r.line == 4
    assert r.meta["api_surface"] is True and r.meta["dynamic"] is False
    assert r.meta["ords_source_type"] == "ORDS.source_type_collection_feed"
    assert r.raw_snippet.startswith("ORDS.DEFINE_HANDLER") and r.auth_decorators == []
    assert facts.modules["hr"].text == "/hr/"


def test_define_service_makes_a_route(tmp_path):
    text = ("BEGIN\n  ORDS.DEFINE_SERVICE(p_module_name => 'api', p_base_path => 'v1', p_pattern => '/items/',\n"
            "    p_method => 'POST', p_source_type => 'plsql/block', p_source => 'begin null; end;');\nEND;\n/\n")
    (r,), facts = one_route(tmp_path, text)
    assert r.path == "/v1/items/" and r.methods == ["POST"] and r.handler_name == "api//items/"
    assert r.meta["ords_service"] is True and r.line == 2
    assert "api" in facts.modules


def test_ords_services_package_names_are_read(tmp_path):
    text = ("BEGIN\n  ORDS_SERVICES.DEFINE_MODULE('m', '/m/');\n"
            "  ORDS_SERVICES.DEFINE_HANDLER('m', 'a', 'PUT', 'plsql/block', 'begin null; end;');\nEND;\n/\n")
    (r,), _ = one_route(tmp_path, text)
    assert r.path == "/m/a" and r.methods == ["PUT"] and r.meta["ords_source_type"] == "plsql/block"


def test_positional_handler_and_slashes(tmp_path):
    text = ("BEGIN\n  ORDS.DEFINE_MODULE('m', 'api');\n"
            "  ORDS.DEFINE_HANDLER('m', '/x/y/', 'delete', 'plsql/block', 'begin null; end;');\nEND;\n/\n")
    (r,), _ = one_route(tmp_path, text)
    assert r.path == "/api/x/y/" and r.methods == ["DELETE"]


def test_unknown_module_is_marked_and_noted(tmp_path):
    text = "BEGIN\n  ORDS.DEFINE_HANDLER(p_module_name => 'gone', p_pattern => 'a', p_method => 'GET');\nEND;\n/\n"
    w(tmp_path, "mod.sql", text)
    a = OrdsAnalyzer(tmp_path)
    (r,) = a.find_routes()
    assert r.path == "<unknown module>/a" and r.meta["dynamic"] is True and r.meta["unknown_module"] is True
    assert any("not defined" in n and "mod.sql:2" in n for n in a._notes)


def test_dynamic_pattern_gives_dynamic_and_a_note(tmp_path):
    text = ("BEGIN\n  ORDS.DEFINE_MODULE('m', '/m/');\n  ORDS.DEFINE_HANDLER(p_module_name => 'm',\n"
            "    p_pattern => v_pat || '/x', p_method => 'GET', p_source => 'select 1 from dual');\nEND;\n/\n")
    w(tmp_path, "mod.sql", text)
    res = [r for r in enumerate_target(tmp_path) if r.framework == "ords"]
    (res,) = res
    (r,) = res.routes
    assert r.path == "/m/<dynamic>" and r.meta["dynamic"] is True
    assert "ORDS handler with a dynamic pattern, base path or source: mod.sql:3" in res.notes


@pytest.mark.parametrize("handler,path", [
    ("p_module_name => 'm', p_pattern => :pat, p_method => 'GET'", "/m/<dynamic>"),
    ("p_module_name => 'm', p_pattern => \"p\", p_method => 'GET'", "/m/<dynamic>"),
    ("'m', \"p\", 'GET', 'plsql/block', 'x'", "/m/<dynamic>"),
    ("p_module_name => mname, p_pattern => 'a', p_method => 'GET'", "<dynamic>/a"),
    ("p_pattern => 'a', p_method => 'GET'", "<dynamic>/a"),
])
def test_dynamic_or_unreadable_parts_are_never_absent(tmp_path, handler, path):
    text = f"BEGIN\n  ORDS.DEFINE_MODULE('m', '/m/');\n  ORDS.DEFINE_HANDLER({handler});\nEND;\n/\n"
    (r,), _ = one_route(tmp_path, text)
    assert r.path == path and r.meta["dynamic"] is True


def test_dynamic_method_and_base_path(tmp_path):
    text = ("BEGIN\n  ORDS.DEFINE_MODULE('m', v_base);\n"
            "  ORDS.DEFINE_HANDLER('m', 'a', v_method, 'plsql/block', 'x');\nEND;\n/\n")
    (r,), facts = one_route(tmp_path, text)
    assert r.path == "<dynamic>/a" and r.methods == ["<dynamic>"] and facts.modules["m"].dynamic


def test_module_defined_twice_with_different_paths_is_dynamic(tmp_path):
    text = ("BEGIN\n  ORDS.DEFINE_MODULE('m', '/a/');\n  ORDS.DEFINE_MODULE('m', '/b/');\n"
            "  ORDS.DEFINE_HANDLER('m', 'x', 'GET', 'plsql/block', 'x');\nEND;\n/\n")
    (r,), _ = one_route(tmp_path, text)
    assert r.path == "<dynamic>/x"


def test_dynamic_module_name_does_not_make_handlers_unknown_module(tmp_path):
    text = ("BEGIN\n  ORDS.DEFINE_MODULE(v_name, '/a/');\n"
            "  ORDS.DEFINE_HANDLER('m', 'x', 'GET', 'plsql/block', 'x');\nEND;\n/\n")
    (r,), facts = one_route(tmp_path, text)
    assert r.path == "<dynamic>/x" and facts.dynamic_modules and facts.any_unknown


def test_module_in_another_file(tmp_path):
    a = "BEGIN\n  ORDS.DEFINE_MODULE('m', '/m/');\nEND;\n/\n"
    b = "BEGIN\n  ORDS.DEFINE_HANDLER('m', 'x', 'GET', 'plsql/block', 'x');\nEND;\n/\n"
    w(tmp_path, "a.sql", a)
    w(tmp_path, "sub/b.sql", b)
    (route,) = [r for r in OrdsAnalyzer(tmp_path).find_routes()]
    assert route.path == "/m/x" and Path(route.file) == Path("sub/b.sql")


def test_cached_parse_is_not_changed(tmp_path):
    p = w(tmp_path, "mod.sql", MODULE)
    before = [(c.proc, dict(c.args)) for c in parse_ords(p).calls]
    one_route(tmp_path, MODULE)
    assert [(c.proc, dict(c.args)) for c in parse_ords(p).calls] == before


def test_snippet_is_capped(tmp_path):
    big = "x" * 5000
    text = f"BEGIN\n  ORDS.DEFINE_MODULE('m', '/m/');\n  ORDS.DEFINE_HANDLER('m', 'a', 'GET', 'plsql/block', '{big}');\nEND;\n/\n"
    (r,), _ = one_route(tmp_path, text)
    assert len(r.raw_snippet) == 2000


# -- privileges -----------------------------------------------------------------------------------------
PRIV_NAMED = """BEGIN
  ORDS.CREATE_ROLE(p_role_name => 'hr_role');
  ORDS.DEFINE_PRIVILEGE(
    p_privilege_name => 'hr.priv',
    p_roles => owa.vc_arr('hr_role'),
    p_patterns => owa.vc_arr('/hr/employees/*'),
    p_modules => owa.vc_arr());
END;
/
"""


def test_privilege_in_another_file_covers_the_route(tmp_path):
    (r,), facts = one_route(tmp_path, MODULE, {"sec/priv.sql": PRIV_NAMED})
    assert r.auth_decorators == ["hr.priv"] and not facts.any_unknown
    assert facts.privileges[0].patterns == ["/hr/employees/*"] and facts.privileges[0].modules == []


@pytest.mark.parametrize("pattern,covered", [
    ("/hr/*", True), ("/hr/employees/:id", True), ("/hr/employees/*", True), ("/*", True), ("*", True),
    ("/hr/emp*/:id", True), ("/hr/employees/:id/", False), ("hr/employees/:id", True),
    ("/HR/*", False), ("/hr/employees", False), ("/hr/dept/*", False), ("/other/*", False), ("/hr/employees/:idx", False),
])
def test_pattern_matching(pattern, covered):
    p = Privilege("p", [pattern], [], False)
    assert covers(p, "/hr/employees/:id", "hr") is covered


def test_modules_list_covers(tmp_path):
    priv = "BEGIN\n  ORDS.DEFINE_PRIVILEGE(p_privilege_name => 'mod.priv', p_modules => owa.vc_arr('x', 'hr'));\nEND;\n/\n"
    (r,), facts = one_route(tmp_path, MODULE, {"p.sql": priv})
    assert r.auth_decorators == ["mod.priv"] and facts.privileges[0].modules == ["x", "hr"]
    assert covers(facts.privileges[0], "/other", "x") and not covers(facts.privileges[0], "/other", "y")
    assert not covers(facts.privileges[0], "/hr/employees/:id", None)


def test_module_match_is_case_sensitive():
    assert not covers(Privilege("p", [], ["HR"], False), "/hr/x", "hr")


def test_positional_privilege_and_two_privileges(tmp_path):
    priv = ("BEGIN\n  ORDS.DEFINE_PRIVILEGE('a.priv', owa.vc_arr('r'), owa.vc_arr('/hr/*'), NULL, 'L', 'D', 'C');\n"
            "  ORDS.DEFINE_PRIVILEGE('b.priv', NULL, owa.vc_arr('/nope/*'), owa.vc_arr('hr'), 'L', 'D', 'C');\nEND;\n/\n")
    (r,), facts = one_route(tmp_path, MODULE, {"p.sql": priv})
    assert r.auth_decorators == ["a.priv", "b.priv"] and not facts.any_unknown


@pytest.mark.parametrize("args,covers_route", [
    ("'a.priv', owa.vc_arr('r'), owa.vc_arr('/hr/*'), owa.vc_arr('hr'), 'L', 'D', 'C'", True),   # 7: modules
])
def test_privilege_overload_by_argument_count(tmp_path, args, covers_route):
    priv = f"BEGIN\n  ORDS.DEFINE_PRIVILEGE({args});\nEND;\n/\n"
    (r,), facts = one_route(tmp_path, MODULE, {"p.sql": priv})
    assert not facts.any_unknown
    assert (r.auth_decorators == ["a.priv"]) is covers_route


@pytest.mark.parametrize("args", [
    "'a.priv', owa.vc_arr('r'), owa.vc_arr('/hr/*'), owa.vc_arr('hr')",   # 4th: modules or label
    "'a.priv', owa.vc_arr('r'), owa.vc_arr('/hr/*')",                      # 3rd: patterns or label
    # 6: 4th is modules (overload 1, trailing default) or label (overload 2) -- the re-review's false CONFIRM
    "'a.priv', owa.vc_arr('r'), owa.vc_arr('/nope/*'), owa.vc_arr('hr'), 'D', 'C'",
    "'a.priv', owa.vc_arr('r'), owa.vc_arr('/hr/*'), 'L', 'D', 'C'",
    "'a.priv', owa.vc_arr('r'), owa.vc_arr('hr'), 'D', 'C'",              # 5: 3rd is patterns or label
])
def test_ambiguous_positional_privilege_is_unknown_and_never_covers(tmp_path, args):
    priv = f"BEGIN\n  ORDS.DEFINE_PRIVILEGE({args});\nEND;\n/\n"
    (r,), facts = one_route(tmp_path, MODULE, {"p.sql": priv})
    assert facts.any_unknown and r.auth_decorators == []
    out = enumerate_target(tmp_path)
    hits = [f for x in out if x.framework == "ords" for f in x.findings if f.check_id == "ORDS-AUTH-001"]
    assert len(hits) == 1 and "review" in str(hits[0].confidence).lower(), [str(h.confidence) for h in hits]


def test_privilege_mapping_covers(tmp_path):
    priv = ("BEGIN\n  ORDS.DEFINE_PRIVILEGE(p_privilege_name => 'm.priv', p_roles => owa.vc_arr('r'));\n"
            "  ORDS.CREATE_PRIVILEGE_MAPPING(p_privilege_name => 'm.priv', p_pattern => '/hr/*');\nEND;\n/\n")
    (r,), facts = one_route(tmp_path, MODULE, {"p.sql": priv})
    assert r.auth_decorators == ["m.priv"] and not facts.any_unknown


@pytest.mark.parametrize("args", [
    "p_privilege_name => v_name, p_patterns => owa.vc_arr('/hr/*')",
    "p_privilege_name => 'x', p_patterns => v_patterns",
    "p_privilege_name => 'x', p_patterns => owa.vc_arr('/hr/' || v_part)",
    "p_privilege_name => 'x', p_patterns => owa.vc_arr(v_p)",
    "p_privilege_name => 'x', p_patterns => get_patterns('/hr/*')",
    "p_privilege_name => 'x', p_modules => v_mods",
    "p_privilege_name => 'x', p_modules => \"mods\"",
    "p_privilege_name => 'x', p_patterns => \"pats\"",
    "p_privilege_name => \"nm\", p_patterns => owa.vc_arr('/hr/*')",
    "'x', owa.vc_arr('r'), \"pats\"",
    "'x', owa.vc_arr('r'), owa.vc_arr(\"p\")",
    "'x', owa.vc_arr('r'), owa.vc_arr('/hr/*', v2)",
])
def test_dynamic_privilege_is_unknown(tmp_path, args):
    priv = f"BEGIN\n  ORDS.DEFINE_PRIVILEGE({args});\nEND;\n/\n"
    (r,), facts = one_route(tmp_path, MODULE, {"p.sql": priv})
    assert facts.any_unknown and facts.privileges[0].unknown
    assert r.auth_decorators == []
    notes = OrdsAnalyzer(tmp_path)
    notes.find_routes()
    assert any("ORDS privilege with a dynamic" in n for n in notes._notes)


def test_dynamic_privilege_mapping_is_unknown(tmp_path):
    priv = "BEGIN\n  ORDS.CREATE_PRIVILEGE_MAPPING(p_privilege_name => 'a', p_pattern => v);\nEND;\n/\n"
    _, facts = one_route(tmp_path, MODULE, {"p.sql": priv})
    assert facts.any_unknown


def test_privilege_in_comment_or_string_is_not_read(tmp_path):
    priv = ("-- ORDS.DEFINE_PRIVILEGE(p_privilege_name => 'c', p_patterns => owa.vc_arr('/*'));\n"
            "/* ORDS.CREATE_PRIVILEGE_MAPPING('c', '/*'); */\n"
            "BEGIN\n  EXECUTE IMMEDIATE 'begin ORDS.DEFINE_PRIVILEGE(''s'', NULL, owa.vc_arr(''/*'')); end;';\nEND;\n/\n")
    (r,), facts = one_route(tmp_path, MODULE, {"p.sql": priv})
    assert facts.privileges == [] and r.auth_decorators == []


def test_dynamic_route_is_not_pattern_covered_but_module_covers():
    p = Privilege("p", ["/*"], [], False)
    assert not covers(p, "<dynamic>/x", "m") and not covers(p, "<unknown module>/x", None)
    assert covers(Privilege("p", [], ["m"], False), "<dynamic>/x", "m")


def test_unknown_privilege_never_covers():
    assert not covers(Privilege("p", ["/*"], ["m"], True), "/a", "m")


# -- trailing slash: a slash-only match is not coverage ----------------------------------------------------
@pytest.mark.parametrize("pattern,route,expected", [
    ("/api/emp", "/api/emp/", False),
    ("/api/emp/", "/api/emp", False),
    ("/api/emp/*", "/api/emp", False),
    ("/api/emp/", "/api/emp/", True),
    ("/api/emp*", "/api/emp/", True),
    ("/api/*", "/api/emp/", True),
    ("/api/emp", "/api/emp", True),
])
def test_covers_trailing_slash_is_exact_only(pattern, route, expected):
    assert covers(Privilege("p", [pattern], [], False), route, None) is expected


@pytest.mark.parametrize("pattern,route,kind", [
    ("/api/emp", "/api/emp/", "slash"),
    ("/api/emp/", "/api/emp", "slash"),
    ("/api/emp/*", "/api/emp", "slash"),
    ("/api/emp/", "/api/emp/", "exact"),
    ("/api/emp", "/api/emp", "exact"),
    ("/other", "/api/emp", None),
])
def test_coverage_kind(pattern, route, kind):
    assert oa.coverage(Privilege("p", [pattern], [], False), route, None) == kind


def _slash_project(tmp_path, pattern, route_pattern):
    mod = ("BEGIN\n  ORDS.DEFINE_MODULE('m', '/api/');\n"
           f"  ORDS.DEFINE_HANDLER('m', '{route_pattern}', 'GET', 'plsql/block', 'begin null; end;');\nEND;\n/\n")
    priv = (f"BEGIN\n  ORDS.DEFINE_PRIVILEGE(p_privilege_name => 'e.priv', p_roles => owa.vc_arr('r'),\n"
            f"    p_patterns => owa.vc_arr('{pattern}'));\nEND;\n/\n")
    w(tmp_path, "mod.sql", mod)
    w(tmp_path, "priv.sql", priv)
    out = enumerate_target(tmp_path)
    return [f for x in out if x.framework == "ords" for f in x.findings if f.check_id == "ORDS-AUTH-001"]


@pytest.mark.parametrize("pattern,route_pattern", [("/api/emp", "emp/"), ("/api/emp/", "emp")])
def test_slash_only_match_is_review_not_confirm(tmp_path, pattern, route_pattern):
    hits = _slash_project(tmp_path, pattern, route_pattern)
    assert len(hits) == 1
    assert "review" in str(hits[0].confidence).lower()
    assert "trailing `/`" in hits[0].description and "e.priv" in hits[0].description


def test_exact_match_has_no_auth_finding(tmp_path):
    assert _slash_project(tmp_path, "/api/emp/", "emp/") == []


def test_uncovered_route_without_slash_match_stays_confirm(tmp_path):
    hits = _slash_project(tmp_path, "/nope/*", "emp")
    assert len(hits) == 1 and "review" not in str(hits[0].confidence).lower()
    assert "trailing" not in hits[0].description


def test_exact_and_slash_only_privileges_is_covered(tmp_path):
    (r,), _ = one_route(tmp_path, MODULE, {"p.sql": (
        "BEGIN\n  ORDS.DEFINE_PRIVILEGE(p_privilege_name => 'a', p_patterns => owa.vc_arr('/hr/employees/:id'));\n"
        "  ORDS.DEFINE_PRIVILEGE(p_privilege_name => 'b', p_patterns => owa.vc_arr('/hr/employees/:id/'));\nEND;\n/\n")})
    assert r.auth_decorators == ["a"] and r.meta["slash_only_privileges"] == ["b"]


# -- unreadable files ------------------------------------------------------------------------------------
def test_unreadable_file_is_a_note(tmp_path, monkeypatch):
    w(tmp_path, "mod.sql", MODULE)
    bad = w(tmp_path, "bad.sql", MODULE)
    real = oa.parse_ords

    def fake(path):
        if Path(path).name == "bad.sql":
            raise OSError("denied")
        return real(path)

    monkeypatch.setattr(oa, "parse_ords", fake)
    a = OrdsAnalyzer(tmp_path)
    got = a.find_routes()
    assert [r.file for r in got] == ["mod.sql"]
    assert any("bad.sql" in n and "could not be read" in n for n in a._notes)
    assert a.facts().any_unknown and bad.exists()


# -- realistic install scripts ----------------------------------------------------------------------------
INSTALL_A = """-- Install the HR REST API
SET DEFINE OFF
PROMPT Installing ORDS modules
DECLARE
  l_roles   OWA.VC_ARR;
  l_modules OWA.VC_ARR;
  l_patterns OWA.VC_ARR;
BEGIN
  ORDS.ENABLE_SCHEMA(p_enabled => TRUE, p_schema => 'HR', p_url_mapping_type => 'BASE_PATH',
                     p_url_mapping_pattern => 'hr', p_auto_rest_auth => FALSE);

  ORDS.DEFINE_MODULE(
    p_module_name    => 'hr.employees',
    p_base_path      => '/employees/',
    p_items_per_page => 25,
    p_status         => 'PUBLISHED',
    p_comments       => 'It''s the employees API');

  ORDS.DEFINE_TEMPLATE(p_module_name => 'hr.employees', p_pattern => ':id');
  ORDS.DEFINE_TEMPLATE(p_module_name => 'hr.employees', p_pattern => '.');

  ORDS.DEFINE_HANDLER(
    p_module_name => 'hr.employees', p_pattern => ':id', p_method => 'GET',
    p_source_type => ORDS.source_type_query,
    p_source => q'[select e.* from emp e where e.id = :id and e.name <> 'x']');

  ORDS.DEFINE_HANDLER(
    p_module_name => 'hr.employees', p_pattern => '.', p_method => 'POST',
    p_source_type => ORDS.source_type_plsql,
    p_source => q'[
      begin
        insert into emp(name) values (:name);
      end;]');

  ORDS.DEFINE_MODULE(p_module_name => 'hr.reports', p_base_path => 'reports');
  ORDS.DEFINE_HANDLER(
    p_module_name => 'hr.reports', p_pattern => 'daily', p_method => 'GET',
    p_source_type => 'json/query', p_source => 'select * from daily');
  COMMIT;
END;
/
"""
INSTALL_B = """BEGIN
  ORDS.CREATE_ROLE(p_role_name => 'hr_admin');
  ORDS.DEFINE_PRIVILEGE(
    p_privilege_name => 'hr.admin',
    p_roles          => owa.vc_arr('hr_admin'),
    p_patterns       => owa.vc_arr('/employees/*', '/reports/*'),
    p_modules        => owa.vc_arr('hr.reports'),
    p_label          => 'Admin',
    p_description    => 'Admin access');
  ORDS.DEFINE_PRIVILEGE(
    p_privilege_name => 'hr.reports.read',
    p_modules        => owa.vc_arr('hr.reports'));
END;
/
"""


def test_realistic_multi_module_install_with_privileges_in_another_directory(tmp_path):
    w(tmp_path, "db/install/01_modules.sql", INSTALL_A)
    w(tmp_path, "db/security/02_privs.sql", INSTALL_B)
    a = OrdsAnalyzer(tmp_path)
    got = {(r.path, r.methods[0]): r for r in a.find_routes()}
    assert set(got) == {("/employees/:id", "GET"), ("/employees/.", "POST"), ("/reports/daily", "GET")}
    assert got[("/employees/:id", "GET")].auth_decorators == ["hr.admin"]
    assert got[("/reports/daily", "GET")].auth_decorators == ["hr.admin", "hr.reports.read"]
    assert got[("/employees/:id", "GET")].meta["ords_source_type"] == "ORDS.source_type_query"
    assert got[("/reports/daily", "GET")].meta["ords_source_type"] == "json/query"
    assert all(r.meta["dynamic"] is False for r in got.values()) and a._notes == []
    assert got[("/employees/.", "POST")].line == 27
    assert Path(got[("/employees/.", "POST")].file) == Path("db/install/01_modules.sql")


def test_full_scan_reports_ords_routes_and_keeps_oracle_findings(tmp_path):
    w(tmp_path, "db/install/01_modules.sql", INSTALL_A)
    w(tmp_path, "db/security/02_privs.sql", INSTALL_B)
    w(tmp_path, "pkg.pkb", "CREATE OR REPLACE PROCEDURE p(x VARCHAR2) AUTHID DEFINER IS\nBEGIN\n"
                           "  EXECUTE IMMEDIATE 'SELECT ' || x;\nEND;\n")
    by_fw = {r.framework: r for r in enumerate_target(tmp_path) if r.language == "sql"}
    assert sorted(by_fw) == ["ords", "plsql"] and len(by_fw["ords"].routes) == 3
    assert any(f.check_id == "PLSQL-INJ-001" for f in by_fw["plsql"].findings)
    assert not by_fw["plsql"].routes


def test_no_ords_calls_means_no_routes_and_no_notes(tmp_path):
    w(tmp_path, "e.sql", "BEGIN\n  ORDS.ENABLE_SCHEMA(p_enabled => TRUE);\n  ORDS.CREATE_ROLE('r');\nEND;\n/\n")
    a = OrdsAnalyzer(tmp_path)
    assert a.find_routes() == [] and a._notes == []


# -- the marker reads q-quotes ---------------------------------------------------------------------------
_CALLS = ("BEGIN\n  ORDS.DEFINE_MODULE(p_module_name => 'm', p_base_path => '/m/');\n"
          "  ORDS.DEFINE_TEMPLATE(p_module_name => 'm', p_pattern => 'x');\n"
          "  ORDS.DEFINE_HANDLER(p_module_name => 'm', p_pattern => 'x', p_method => 'GET',"
          " p_source_type => 'x', p_source => 'select 1 from dual');\nEND;\n/\n")


@pytest.mark.parametrize("lit", [
    "q'[it's]'", "q'{a'b'c}'", "q'!x'!'", "Q'(it's)'", "nq'<a'b'c>'", "q'#it's#'",
])
def test_odd_apostrophe_q_literal_before_ords_calls_keeps_ords(tmp_path, lit):
    early = "DECLARE v VARCHAR2(100) := " + lit + ";\nBEGIN NULL; END;\n/\n"
    out, _ = one_route(tmp_path, early + _CALLS)
    assert "ords" in dialect.classify_file(tmp_path / "mod.sql")
    assert len(out) == 1 and out[0].path.endswith("/m/x")


@pytest.mark.parametrize("text", [
    "SELECT q'[ORDS.DEFINE_HANDLER(a)]' FROM dual;\n",
    "SELECT q'{ORDS.ENABLE_SCHEMA(TRUE)}' FROM dual;\n",
    "SELECT q'[it's]' FROM dual; -- ORDS.DEFINE_MODULE(x)\n",
    "SELECT q'[it's]' FROM dual; /* ORDS.CREATE_ROLE('r') */\n",
    "SELECT q'!a'b!' FROM dual;\nSELECT 'ORDS_SERVICES.define_module(' FROM dual;\n",
])
def test_ords_text_in_q_quote_or_comment_is_not_ords(tmp_path, text):
    assert "ords" not in dialect.classify_file(w(tmp_path, "o.sql", text))
