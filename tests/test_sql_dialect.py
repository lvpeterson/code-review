from pathlib import Path
import pytest
from checks.sqlcode import dialect
from languages.sql import detector
from enumerator import enumerate_target

@pytest.fixture(autouse=True)
def _clear():
    dialect.classify_project.cache_clear()
    yield
    dialect.classify_project.cache_clear()

def w(root, name, text):
    p = root / name; p.parent.mkdir(parents=True, exist_ok=True); p.write_text(text, encoding="utf-8"); return p

TSQL = "CREATE PROCEDURE dbo.p AS\nBEGIN\n  EXEC sp_executesql @sql;\nEND\nGO\n"
ORA = "CREATE OR REPLACE PROCEDURE p AUTHID CURRENT_USER IS\nBEGIN\n  NULL;\nEXCEPTION WHEN OTHERS THEN RAISE;\nEND;\n"
PLAIN = "GRANT SELECT ON t TO PUBLIC;\nCREATE TABLE t (id INT);\n"

def test_classify_file_markers(tmp_path):
    assert dialect.classify_file(w(tmp_path, "a.pkb", "x")) == {"plsql"}
    assert dialect.classify_file(w(tmp_path, "b.sql", TSQL)) == {"tsql"}
    assert dialect.classify_file(w(tmp_path, "c.sql", PLAIN)) == set()
    assert dialect.classify_file(w(tmp_path, "d.sql", "ALTER SERVER AUDIT a WITH (STATE = OFF);\n")) == {"tsql"}
    assert dialect.classify_file(w(tmp_path, "e.sql", "ALTER USER scott ACCOUNT UNLOCK;\n")) == {"plsql"}

def test_unmarked_file_inherits_single_repo_dialect(tmp_path):
    w(tmp_path, "pkg.pkb", ORA); plain = w(tmp_path, "grants.sql", PLAIN)
    c = dialect.classify_project(tmp_path)
    assert plain in c.files_for("plsql") and plain in c.inferred
    assert c.frameworks() == ["plsql"]

def test_unmarked_only_repo_is_reported_unsupported(tmp_path):
    w(tmp_path, "grants.sql", PLAIN)
    c = dialect.classify_project(tmp_path)
    assert c.frameworks() == ["unsupported"]
    (res,) = [r for r in enumerate_target(tmp_path) if r.language == "sql"]
    (f,) = res.findings
    assert f.check_id == "SQL-COV-001" and f.confidence == "REVIEW" and f.severity == "medium"
    assert "grants.sql" in f.description

def test_tsql_files_are_analyzed_and_not_reported_as_a_gap(tmp_path):
    w(tmp_path, "p.sql", TSQL)
    assert detector.detect_frameworks(tmp_path) == ["tsql"]
    assert not [f for r in enumerate_target(tmp_path) for f in r.findings if f.check_id == "SQL-COV-001"]

def test_empty_or_comment_only_sql_is_not_reported(tmp_path):
    w(tmp_path, "empty.sql", ""); w(tmp_path, "notes.sql", "-- nothing here\n")
    assert dialect.classify_project(tmp_path).frameworks() == []

def test_mixed_repo_runs_each_dialect_on_its_own_files_only(tmp_path):
    w(tmp_path, "pkg.pkb", ORA); t = w(tmp_path, "p.sql", TSQL)
    c = dialect.classify_project(tmp_path)
    assert t not in c.files_for("plsql") and t in c.files_for("tsql")
    assert c.frameworks() == ["plsql", "tsql"]

def test_wrapped_header_is_oracle_but_a_comment_word_is_not(tmp_path):
    assert dialect.classify_file(w(tmp_path, "a.sql", "CREATE OR REPLACE PACKAGE BODY p WRAPPED\na000000\n")) == {"plsql"}
    assert dialect.classify_file(w(tmp_path, "b.sql", "-- the file is wrapped later\nSELECT 1 FROM t;\n")) == set()

def test_each_dialect_scans_its_own_files_only_in_a_mixed_repo(tmp_path):
    w(tmp_path, "pkg.pkb", "CREATE OR REPLACE PROCEDURE p(x VARCHAR2) AUTHID DEFINER IS\nBEGIN\n  EXECUTE IMMEDIATE 'SELECT ' || x;\nEND;\n")
    w(tmp_path, "t.sql", TSQL)
    results = [r for r in enumerate_target(tmp_path) if r.language == "sql"]
    assert sorted(r.framework for r in results) == ["plsql", "tsql"]
    by_file = {}
    for r in results:
        for f in r.findings:
            by_file.setdefault(f.file, set()).add(f.check_id)
    assert "PLSQL-INJ-001" in by_file["pkg.pkb"] and not any(i.startswith("TSQL-") for i in by_file["pkg.pkb"])
    assert by_file["t.sql"] and all(i.startswith("TSQL-") for i in by_file["t.sql"])
    assert "SQL-COV-001" not in {i for ids in by_file.values() for i in ids}


def test_comments_do_not_mark_a_dialect(tmp_path):
    t = w(tmp_path, "a.sql", "-- ported from Oracle EXECUTE IMMEDIATE\n" + TSQL)
    assert dialect.classify_file(t) == {"tsql"}
    o = w(tmp_path, "b.sql", "-- old: sp_executesql\n/* DECLARE @x */\n" + ORA)
    assert dialect.classify_file(o) == {"plsql"}


def test_comment_only_file_mentioning_a_marker_is_not_reported(tmp_path):
    w(tmp_path, "c.sql", "-- uses sp_executesql somewhere\n/* GO */\n")
    assert dialect.classify_project(tmp_path).frameworks() == []


def test_oracle_add_member_is_not_tsql(tmp_path):
    p = w(tmp_path, "t.sql", "ALTER TYPE shape ADD MEMBER FUNCTION area RETURN NUMBER CASCADE;\n")
    assert "tsql" not in dialect.classify_file(p)
    assert "tsql" in dialect.classify_file(w(tmp_path, "r.sql", "ALTER ROLE r ADD MEMBER u;\n"))


@pytest.mark.parametrize("sql", [
    "CREATE TABLE t (id INT);\n",
    "TRUNCATE TABLE t;\n",
    "WITH x AS (SELECT 1) SELECT * FROM x;\n",
])
def test_any_unmarked_statement_only_repo_is_reported(tmp_path, sql):
    w(tmp_path, "only.sql", sql)
    assert dialect.classify_project(tmp_path).frameworks() == ["unsupported"]
    (f,) = [f for r in enumerate_target(tmp_path) for f in r.findings if f.check_id == "SQL-COV-001"]
    assert "1 SQL file was" in f.title


def test_mixed_marker_file_is_scanned_by_both_and_not_listed(tmp_path):
    m = w(tmp_path, "both.sql", ORA + "GO\nDECLARE @x INT;\n")
    c = dialect.classify_project(tmp_path)
    assert m in c.files_for("plsql") and m in c.files_for("tsql") and m in c.mixed and m not in c.unknown
    assert c.frameworks() == ["plsql", "tsql"]
    assert not [f for r in enumerate_target(tmp_path) for f in r.findings if f.check_id == "SQL-COV-001"]


def test_inferred_file_in_mixed_repo_is_scanned_by_both_and_not_listed(tmp_path):
    w(tmp_path, "pkg.pkb", ORA); w(tmp_path, "p.sql", TSQL)
    plain = w(tmp_path, "grants.sql", PLAIN)
    c = dialect.classify_project(tmp_path)
    assert plain in c.files_for("plsql") and plain in c.files_for("tsql")
    assert plain in c.inferred and plain in c.mixed and plain not in c.unknown
    assert not [f for r in enumerate_target(tmp_path) for f in r.findings if f.check_id == "SQL-COV-001"]


def test_coverage_hints_mysql_before_tsql_and_pgsql(tmp_path):
    w(tmp_path, "m.sql", "DELIMITER //\nCREATE TABLE t (id INT) ENGINE=InnoDB;\n")
    w(tmp_path, "pg.sql", "CREATE FUNCTION f() RETURNS int AS $$ SELECT 1 $$ LANGUAGE plpgsql;\n")
    (f,) = [f for r in enumerate_target(tmp_path) for f in r.findings if f.check_id == "SQL-COV-001"]
    assert "m.sql (MySQL)" in f.description and "pg.sql (PL/pgSQL)" in f.description


def test_bom_comment_only_file_is_not_reported_but_bom_statement_is(tmp_path):
    (tmp_path / "c.sql").write_bytes(b"\xef\xbb\xbf-- comment\n")
    assert dialect.classify_project(tmp_path).frameworks() == []
    dialect.classify_project.cache_clear()
    (tmp_path / "d.sql").write_bytes(b"\xef\xbb\xbfCREATE TABLE t (id INT);\n")
    assert dialect.classify_project(tmp_path).frameworks() == ["unsupported"]


def test_apostrophe_in_quoted_identifier_does_not_hide_a_comment(tmp_path):
    p = w(tmp_path, "q.sql", 'SELECT "it\'s" FROM t; -- sp_executesql\n')
    assert dialect.classify_file(p) == set()


def test_unclosed_block_comments_classify_in_linear_time(tmp_path):
    import time
    p = w(tmp_path, "u.sql", "/* open\n" * 20000)
    t0 = time.perf_counter()
    assert dialect.classify_file(p) == set()
    assert not dialect.sql_shaped(p)
    assert time.perf_counter() - t0 < 2


from checks.sqlcode import engine, plsql_rules
from checks.sqlcode.dialect import PLSQL


def test_unbalanced_unit_keeps_suppressible_hits_as_review(tmp_path):
    p = w(tmp_path, "trunc.prc",
          "CREATE OR REPLACE PROCEDURE p AUTHID CURRENT_USER IS\nBEGIN\n  BEGIN\n"
          "    UPDATE t SET x = 1;\n  EXCEPTION\n    WHEN OTHERS THEN\n      v := 0;\n"
          "  RAISE;\n")   # truncated: no closing ENDs
    out = engine.scan_files([p], plsql_rules.RULES, PLSQL)
    exc2 = [h for h in out.hits if h.rule.id == "PLSQL-EXC-002"]
    assert exc2 and exc2[0].confidence == "REVIEW"
    assert engine.DEGRADED_NOTE in (exc2[0].block_note or "")
    assert str(p) in out.degraded_files


def test_unterminated_literal_marks_file_degraded(tmp_path):
    p = w(tmp_path, "open.prc",
          "CREATE OR REPLACE PROCEDURE p AUTHID CURRENT_USER IS\nBEGIN\n"
          "  EXECUTE IMMEDIATE 'SELECT 1 FROM t' || v;\n  v := 'never closed;\n")
    out = engine.scan_files([p], plsql_rules.RULES, PLSQL)
    assert str(p) in out.degraded_files


def test_well_formed_file_is_not_degraded(tmp_path):
    p = w(tmp_path, "ok.prc", ORA)
    assert engine.scan_files([p], plsql_rules.RULES, PLSQL).degraded_files == []


def test_degraded_files_appear_in_scan_notes(tmp_path):
    w(tmp_path, "trunc.prc", "CREATE OR REPLACE PROCEDURE p IS\nBEGIN\n  BEGIN\n  WHEN OTHERS THEN NULL;\n")
    (res,) = [r for r in enumerate_target(tmp_path) if r.framework == "plsql"]
    assert any("could not be parsed" in n and "trunc.prc" in n for n in res.notes)


def test_anonymous_block_after_closed_unit_is_not_degraded(tmp_path):
    p = w(tmp_path, "mix.sql",
          "CREATE OR REPLACE PROCEDURE a AUTHID CURRENT_USER IS\nBEGIN\n  NULL;\nEND a;\n/\n"
          "DBMS_NETWORK_ACL_ADMIN.ASSIGN_ACL('acl.xml', 'host');\n"
          "BEGIN\n  r := UTL_HTTP.REQUEST(u);\nEND;\n/\n")
    out = engine.scan_files([p], plsql_rules.RULES, PLSQL)
    assert out.degraded_files == []
    assert not [h for h in out.hits if h.rule.id == "PLSQL-NET-001"]


# -- final-review fixes --------------------------------------------------------
def test_package_spec_with_many_declarations_scans_fast_and_is_not_degraded(tmp_path):
    import time
    decls = "".join(f"  PROCEDURE p{n}(x NUMBER);\n" for n in range(200))
    p = w(tmp_path, "spec.pks",
          "CREATE OR REPLACE PACKAGE pk AUTHID CURRENT_USER AS\n" + decls
          + "  g_pwd VARCHAR2(30) := 'secret';\nEND pk;\n/\n")
    t0 = time.perf_counter()
    out = engine.scan_files([p], plsql_rules.RULES, PLSQL)
    assert time.perf_counter() - t0 < 2
    assert str(p) not in out.degraded_files
    assert [h for h in out.hits if h.rule.id.startswith("PLSQL-CRED")]


def test_forward_declaration_is_not_a_unit_header():
    lines = ["PROCEDURE p(x NUMBER);", "FUNCTION f RETURN NUMBER;", "x := 1;"]
    assert dialect.plsql_block_bounds(lines, 2)[2] is True


def test_many_headers_without_begin_are_polynomial():
    import time
    lines = [f"PROCEDURE p{n}(x NUMBER) IS" for n in range(3000)] + ["x := 1;"]
    t0 = time.perf_counter()
    dialect.plsql_block_bounds(lines, len(lines) - 1)
    assert time.perf_counter() - t0 < 2


def test_blank_lines_classify_and_sniff_in_linear_time(tmp_path):
    import time
    from checks.sqlcode import files
    p = w(tmp_path, "b.sql", "\n" * 40000)
    t = w(tmp_path, "b.txt", "\n" * 40000)
    t0 = time.perf_counter()
    dialect.classify_file(p)
    assert time.perf_counter() - t0 < 2
    t0 = time.perf_counter()
    assert not files.looks_like_sql(t)
    assert time.perf_counter() - t0 < 2


def test_crlf_sniff_still_matches(tmp_path):
    from checks.sqlcode import files
    p = tmp_path / "c.txt"
    p.write_bytes(b"  \r\nCREATE OR REPLACE PROCEDURE p\r\nIS\r\nBEGIN\r\n  NULL;\r\nEND;\r\n")
    assert files.looks_like_sql(p)
    q = tmp_path / "d.txt"
    q.write_bytes(b"\tBEGIN\r\nNULL;\r\n")
    assert files.looks_like_sql(q)


def test_utf16_tsql_file_is_not_inherited_as_plsql(tmp_path):
    w(tmp_path, "pkg.pkb", ORA)
    (tmp_path / "t.sql").write_bytes(TSQL.encode("utf-16"))   # LE + BOM
    c = dialect.classify_project(tmp_path)
    assert tmp_path / "t.sql" not in c.files_for("plsql")
    assert tmp_path / "t.sql" in c.files_for("tsql") and tmp_path / "t.sql" not in c.unknown
    assert c.by_file[tmp_path / "t.sql"] == frozenset({"tsql"})


def test_utf16_be_and_bomless_utf16_decode(tmp_path):
    from checks.sqlcode import files
    a = tmp_path / "a.sql"; a.write_bytes(TSQL.encode("utf-16-be"))      # no BOM, NUL-heavy
    b = tmp_path / "b.sql"; b.write_bytes(b"\xfe\xff" + TSQL.encode("utf-16-be"))
    c = tmp_path / "c.sql"; c.write_bytes(b"\xef\xbb\xbf" + TSQL.encode())
    for p in (a, b, c):
        assert files.read_sql_text(p) == TSQL
    assert dialect.classify_file(a) == {"tsql"}


def test_utf16_oracle_file_is_scanned(tmp_path):
    src = ("CREATE OR REPLACE PROCEDURE p AUTHID CURRENT_USER IS\nBEGIN\n"
           "  EXECUTE IMMEDIATE 'SELECT 1 FROM t WHERE a = ' || v;\nEND;\n/\n")
    p = tmp_path / "u.pkb"; p.write_bytes(src.encode("utf-16"))
    out = engine.scan_files([p], plsql_rules.RULES, PLSQL)
    assert [h for h in out.hits if h.rule.id.startswith("PLSQL-INJ")]


def test_unterminated_literal_has_its_own_note(tmp_path):
    p = w(tmp_path, "open.prc",
          "CREATE OR REPLACE PROCEDURE p AUTHID CURRENT_USER IS\nBEGIN\n"
          "  EXECUTE IMMEDIATE 'SELECT 1 FROM t' || v;\n  v := 'never closed;\n")
    out = engine.scan_files([p], plsql_rules.RULES, PLSQL)
    notes = [h.block_note or "" for h in out.hits]
    assert notes and all(engine.UNTERMINATED_NOTE in n for n in notes)
    assert "unterminated" in engine.UNTERMINATED_NOTE.lower()
    assert str(p) in out.unterminated_files


def test_unterminated_literal_scan_note(tmp_path):
    w(tmp_path, "open.prc", "CREATE OR REPLACE PROCEDURE p IS\nBEGIN\n  v := 'never closed;\n")
    (res,) = [r for r in enumerate_target(tmp_path) if r.framework == "plsql"]
    assert any("unterminated" in n and "open.prc" in n for n in res.notes)


def test_unreadable_sql_file_is_reported(tmp_path, monkeypatch):
    w(tmp_path, "pkg.pkb", ORA)
    bad = w(tmp_path, "bad.sql", PLAIN)
    real = dialect.read_sql_text

    def fake(path):
        if path.name == "bad.sql":
            raise OSError("denied")
        return real(path)
    monkeypatch.setattr(dialect, "read_sql_text", fake)
    c = dialect.classify_project(tmp_path)
    assert bad in c.unknown and bad not in c.files_for("plsql")
    from checks.sqlcode import coverage
    monkeypatch.setattr(coverage, "read_sql_text", fake)
    (f,) = coverage.coverage_findings(tmp_path)
    assert "bad.sql (unreadable)" in f.description


def test_plsql_analyzer_scans_once_per_target(tmp_path, monkeypatch):
    w(tmp_path, "pkg.pkb", ORA)
    calls = []
    real = engine.scan_files
    monkeypatch.setattr(engine, "scan_files", lambda *a, **k: (calls.append(1), real(*a, **k))[1])
    enumerate_target(tmp_path)
    assert len(calls) == 1


def test_package_spec_without_body_is_not_degraded(tmp_path):
    p = w(tmp_path, "spec.pks",
          "CREATE OR REPLACE PACKAGE p AUTHID CURRENT_USER AS\n"
          "  PROCEDURE a(x NUMBER);\n"
          "  c_url CONSTANT VARCHAR2(100) := 'http://x';\n"
          "  FUNCTION f RETURN VARCHAR2;\n"
          "END p;\n/\n"
          "BEGIN\n  v := UTL_HTTP.REQUEST(u);\nEND;\n")
    out = engine.scan_files([p], plsql_rules.RULES, PLSQL)
    assert out.degraded_files == []
    net = [h for h in out.hits if h.rule.id == "PLSQL-NET-001"]
    assert net and engine.DEGRADED_NOTE not in (net[0].block_note or "")


def test_unterminated_note_says_text_may_not_be_fully_scanned():
    assert engine.UNTERMINATED_NOTE == (
        "An unterminated string literal or comment was found; text after it may not "
        "have been fully scanned, and hits there are marked REVIEW. Checked at file scope.")


def test_package_spec_closes_at_end_for_following_script_text(tmp_path):
    p = w(tmp_path, "spec2.pks",
          "CREATE OR REPLACE PACKAGE p AS\n"
          "  FUNCTION f RETURN VARCHAR2;\n"
          "END;\n/\n"
          "v := UTL_HTTP.REQUEST(u);\n")
    out = engine.scan_files([p], plsql_rules.RULES, PLSQL)
    assert out.degraded_files == []


def test_package_spec_never_closed_is_degraded(tmp_path):
    p = w(tmp_path, "spec3.pks",
          "CREATE OR REPLACE PACKAGE p AS\n"
          "  FUNCTION f RETURN VARCHAR2;\n"
          "v := UTL_HTTP.REQUEST(u);\n")
    out = engine.scan_files([p], plsql_rules.RULES, PLSQL)
    assert out.degraded_files == [str(p)]


def test_a_column_named_wrapped_does_not_classify_as_oracle(tmp_path):
    assert dialect.classify_file(w(tmp_path, "c.sql", "CREATE TABLE t (wrapped NUMBER);\n")) == set()


def test_ords_is_an_analyzed_dialect_layered_on_plsql(tmp_path):
    assert dialect.ANALYZED_DIALECTS == frozenset({"plsql", "tsql", "ords"}) and dialect.DIALECT_NAMES["ords"] == "ORDS"
    o = w(tmp_path, "o.sql", "BEGIN\n  ORDS.DEFINE_MODULE(p_module_name => 'm', p_base_path => '/m/');\nEND;\n/\n")
    c = dialect.classify_project(tmp_path)
    assert c.by_file[o] == frozenset({"plsql", "ords"}) and o in c.files_for("ords") and o in c.files_for("plsql")
    assert o not in c.mixed and c.frameworks() == ["ords", "plsql"]


def test_ords_text_in_a_string_or_comment_is_not_a_marker(tmp_path):
    t = w(tmp_path, "t.sql", TSQL + "PRINT 'ORDS.DEFINE_HANDLER(';\n-- ORDS.ENABLE_SCHEMA(TRUE);\n")
    c = dialect.classify_project(tmp_path)
    assert c.by_file[t] == frozenset({"tsql"}) and c.files_for("ords") == []
