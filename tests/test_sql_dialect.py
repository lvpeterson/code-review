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

def test_tsql_files_are_reported_until_analyzed(tmp_path):
    w(tmp_path, "p.sql", TSQL)
    assert detector.detect_frameworks(tmp_path) == ["unsupported"]
    (f,) = [f for r in enumerate_target(tmp_path) for f in r.findings if f.check_id == "SQL-COV-001"]
    assert "T-SQL" in f.description

def test_empty_or_comment_only_sql_is_not_reported(tmp_path):
    w(tmp_path, "empty.sql", ""); w(tmp_path, "notes.sql", "-- nothing here\n")
    assert dialect.classify_project(tmp_path).frameworks() == []

def test_mixed_repo_runs_oracle_on_oracle_files_only(tmp_path):
    w(tmp_path, "pkg.pkb", ORA); t = w(tmp_path, "p.sql", TSQL)
    c = dialect.classify_project(tmp_path)
    assert t not in c.files_for("plsql")
    assert c.frameworks() == ["plsql", "unsupported"]

def test_wrapped_header_is_oracle_but_a_comment_word_is_not(tmp_path):
    assert dialect.classify_file(w(tmp_path, "a.sql", "CREATE OR REPLACE PACKAGE BODY p WRAPPED\na000000\n")) == {"plsql"}
    assert dialect.classify_file(w(tmp_path, "b.sql", "-- the file is wrapped later\nSELECT 1 FROM t;\n")) == set()

def test_plsql_findings_only_come_from_oracle_files_in_a_mixed_repo(tmp_path):
    w(tmp_path, "pkg.pkb", "CREATE OR REPLACE PROCEDURE p(x VARCHAR2) AUTHID DEFINER IS\nBEGIN\n  EXECUTE IMMEDIATE 'SELECT ' || x;\nEND;\n")
    w(tmp_path, "t.sql", TSQL)
    results = [r for r in enumerate_target(tmp_path) if r.language == "sql"]
    assert sorted(r.framework for r in results) == ["plsql", "unsupported"]
    ids = {f.check_id for r in results for f in r.findings}
    assert "PLSQL-INJ-001" in ids and "SQL-COV-001" in ids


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


def test_mixed_marker_file_is_scanned_and_listed_as_partial(tmp_path):
    m = w(tmp_path, "both.sql", ORA + "GO\nDECLARE @x INT;\n")
    c = dialect.classify_project(tmp_path)
    assert m in c.files_for("plsql") and m in c.mixed and m in c.unknown
    assert c.frameworks() == ["plsql", "unsupported"]
    (f,) = [f for r in enumerate_target(tmp_path) for f in r.findings if f.check_id == "SQL-COV-001"]
    assert "partially analyzed: T-SQL not analyzed yet" in f.description


def test_inferred_file_in_mixed_repo_is_listed_as_partial(tmp_path):
    w(tmp_path, "pkg.pkb", ORA); w(tmp_path, "p.sql", TSQL)
    plain = w(tmp_path, "grants.sql", PLAIN)
    c = dialect.classify_project(tmp_path)
    assert plain in c.files_for("plsql") and plain in c.inferred and plain in c.unknown
    (f,) = [f for r in enumerate_target(tmp_path) for f in r.findings if f.check_id == "SQL-COV-001"]
    assert "grants.sql (partially analyzed: T-SQL not analyzed yet)" in f.description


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
