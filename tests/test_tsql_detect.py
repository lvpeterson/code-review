"""Task 11: T-SQL markers, foreign dialects (MySQL, PL/pgSQL), the coverage finding,
.txt sniffing, and growth tests for the new regexes (classify_file, looks_like_sql)."""
from __future__ import annotations

import re

import pytest

from checks.sqlcode import dialect, files
from enumerator import enumerate_target
from languages.sql import detector
from sql_growth import assert_growth
from tsql_cases import CASES, proc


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


ORA = "CREATE OR REPLACE PROCEDURE p AUTHID CURRENT_USER IS\nBEGIN\n  NULL;\nEXCEPTION WHEN OTHERS THEN RAISE;\nEND;\n"
INJ = proc("  EXEC('SELECT * FROM t WHERE n = ''' + @p + '''');\n")
MODULE_RE = re.compile(r"(?i)\bCREATE\s+(?:OR\s+ALTER\s+)?(?:PROC(?:EDURE)?|FUNCTION|TRIGGER|VIEW)\b")

# Positive cases that are also valid in the other dialect, so no T-SQL marker can be asked of them.
# Every entry: a distinctive part of the case text -> why it is shared.
SHARED_SQL: dict[str, str] = {}


# -- markers ------------------------------------------------------------------------------------
def test_every_positive_case_that_creates_no_module_is_marked_tsql(tmp_path):
    missing = []
    for n, (rid, text, positive) in enumerate(CASES):
        if not positive or MODULE_RE.search(text):
            continue
        if any(key in text for key in SHARED_SQL):
            continue
        p = w(tmp_path, f"c{n}.sql", text)
        if "tsql" not in dialect.classify_file(p):
            missing.append((n, rid, text[:60]))
    assert not missing, missing


def test_marker_check_fails_on_text_that_is_not_tsql(tmp_path):
    # The marker test above only means something if classify_file can say "not T-SQL":
    # plain ANSI SQL and Oracle text must not be marked tsql.
    for n, text in enumerate(["SELECT a, b FROM t WHERE a = 1;\n", ORA]):
        assert "tsql" not in dialect.classify_file(w(tmp_path, f"n{n}.sql", text))


def test_shared_sql_entries_are_real_and_explained():
    assert SHARED_SQL == {}, "an entry needs a reason; the loop below checks it"
    for key, why in SHARED_SQL.items():
        assert why.strip()
        assert any(key in t for _, t, pos in CASES if pos), key


@pytest.mark.parametrize("text", [
    "CREATE ASSEMBLY a FROM 0x4D5A WITH PERMISSION_SET = SAFE;\n",
    "SELECT HASHBYTES('MD5', c) FROM t;\n",
    "BULK INSERT dbo.t FROM 'c:\\x.csv';\n",
    "ALTER DATABASE d SET DB_CHAINING ON;\n",
    "SET DB_CHAINING ON;\n",
    "DECLARE @n INT;\n",
    "SELECT @@ROWCOUNT;\n",
    "SELECT 1\nGO 5\n",
    "SELECT 1\nGO\n",
])
def test_oracle_repo_file_with_only_a_tsql_statement_is_tsql(tmp_path, text):
    w(tmp_path, "pkg.pkb", ORA)
    p = w(tmp_path, "t.sql", text)
    assert dialect.classify_file(p) == {"tsql"}
    c = dialect.classify_project(tmp_path)
    assert c.by_file[p] == frozenset({"tsql"}) and p not in c.inferred


@pytest.mark.parametrize("text", [
    "ALTER TABLE t DISABLE TRIGGER ALL;\n",                        # also PostgreSQL
    "ALTER DATABASE app SET search_path TO x;\n",                  # also PostgreSQL
    "@@install.sql\n@utils.sql\nCREATE OR REPLACE PACKAGE p AS END;\n",   # SQL*Plus runs scripts with @ and @@
    "SELECT * FROM emp@remote_db WHERE hire_date > SYSDATE;\n",
    "SELECT * FROM emp@remote_db DATE;\n",
    "SET SERVEROUTPUT ON\nGRANT SELECT ON t TO PUBLIC;\n",
])
def test_statements_valid_in_other_dialects_do_not_mark_tsql(tmp_path, text):
    assert "tsql" not in dialect.classify_file(w(tmp_path, "s.sql", text))


@pytest.mark.parametrize("text", [
    "DISABLE TRIGGER trg ON dbo.t;\n",
    "disable trigger [dbo].[trg] on database;\n",
    "ALTER TABLE t NOCHECK CONSTRAINT ALL;\n",
])
def test_statements_only_sql_server_has_mark_tsql(tmp_path, text):
    assert "tsql" in dialect.classify_file(w(tmp_path, "s.sql", text))


@pytest.mark.parametrize("text", [
    "@x INT\n","@x AS NVARCHAR(10)\n", "@t TABLE (a INT)\n", "@when DATETIME2\n", "@s SYSNAME\n", "@b BIT\n",
])
def test_variable_followed_by_a_type_is_a_marker(tmp_path, text):
    assert "tsql" in dialect.classify_file(w(tmp_path, "v.sql", "SELECT 1;\n" + text))


def test_a_word_in_a_string_or_comment_never_marks_a_file(tmp_path):
    for n, text in enumerate([
        ORA.replace("NULL;", "v := 'EXEC sp_executesql @x';"),
        ORA.replace("NULL;", "v := 'SELECT HASHBYTES(1)';"),
        ORA.replace("NULL;", "v := 'DECLARE @x INT';"),
        ORA.replace("NULL;", "v := 'SET DB_CHAINING ON';"),
        ORA.replace("NULL;", "v := 'BULK INSERT';"),
        ORA.replace("NULL;", "v := 'x\n GO\n y';"),
        "-- DECLARE @x INT\n" + ORA,
        "/* BULK INSERT t */\n" + ORA,
    ]):
        assert dialect.classify_file(w(tmp_path, f"o{n}.sql", text)) == {"plsql"}, text


def test_oracle_matching_is_unchanged_by_the_string_blanking(tmp_path):
    # the Oracle markers still see string contents
    assert dialect.classify_file(w(tmp_path, "a.sql", "x := 'DBMS_OUTPUT.PUT_LINE(1)';\n")) == {"plsql"}
    assert dialect.classify_file(w(tmp_path, "b.sql", "SELECT 'EXECUTE IMMEDIATE' FROM dual;\n")) == {"plsql"}


# -- foreign dialects ---------------------------------------------------------------------------
@pytest.mark.parametrize("text", [
    "DELIMITER //\nCREATE PROCEDURE p() BEGIN END //\n",
    "  delimiter ;;\n",
    "CREATE DEFINER = root PROCEDURE p() BEGIN END;\n",
    "CREATE DEFINER=`root`@`localhost` PROCEDURE p() BEGIN END;\n",
    "CREATE TABLE t (id INT) ENGINE=InnoDB;\n",
    "CREATE TABLE t (id INT) ENGINE = InnoDB;\n",
    "CREATE TABLE t (id INT AUTO_INCREMENT PRIMARY KEY);\n",
    "INSERT INTO t VALUES (1) ON DUPLICATE KEY UPDATE a = 1;\n",
    "INSERT INTO t VALUES (1) on\n duplicate\n key update a = 1;\n",
    "SELECT `a` FROM t;\n",
    "SELECT a FROM `t`;\n",
    "CREATE USER 'a'@'h' IDENTIFIED BY 'x';\n",
    "GRANT ALL ON *.* TO 'root'@'%';\n",
    "GRANT ALL ON *.* TO 'root' @ 'localhost';\n",
])
def test_foreign_dialect_mysql(text):
    assert dialect.foreign_dialect(text) == "MySQL"


@pytest.mark.parametrize("text", [
    "CREATE FUNCTION f() RETURNS int AS 'select 1' LANGUAGE plpgsql;\n",
    "CREATE FUNCTION f() RETURNS int AS 'select 1' LANGUAGE 'plpgsql';\n",
    "CREATE FUNCTION f() RETURNS int AS 'select 1' language PLPGSQL;\n",
    "CREATE FUNCTION f() RETURNS int AS $$ SELECT 1 $$ LANGUAGE sql;\n",
    "CREATE FUNCTION f() RETURNS int AS $body$ SELECT 1 $body$ LANGUAGE sql;\n",
    "DO $do$ BEGIN NULL; END $do$;\n",
])
def test_foreign_dialect_plpgsql(text):
    assert dialect.foreign_dialect(text) == "PL/pgSQL"


@pytest.mark.parametrize("text", [
    "",
    "SELECT 1;\n",
    ORA,
    INJ,
    "SELECT * FROM v$session;\n",
    "BEGIN\n  IF $$PLSQL_UNIT = 'X' THEN NULL; END IF;\nEND;\n",
    "$IF $$DEBUG $THEN NULL; $END\n",
    "SELECT $PARTITION.pf(1), $IDENTITY FROM t;\n",
    "SELECT [a$b], x$ FROM t;\n",
    # a word of a foreign dialect in a string or in a comment is only a word
    "PRINT 'ENGINE = InnoDB';\n",
    "-- ENGINE = InnoDB\nSELECT 1;\n",
    "/* DEFINER = x */ SELECT 1;\n",
    "PRINT 'AUTO_INCREMENT';\n",
    "PRINT 'ON DUPLICATE KEY';\n",
    "PRINT 'a`b';\n",
    "-- a `quoted` name\nSELECT 1;\n",
    "PRINT '$$';\n",
    "PRINT 'LANGUAGE plpgsql';\n",
    "-- LANGUAGE plpgsql\nSELECT 1;\n",
    "PRINT 'DELIMITER //';\nSELECT 1;\n",
    "SELECT 'x'\n DELIMITER\n",
])
def test_foreign_dialect_none(text):
    assert dialect.foreign_dialect(text) is None


def test_a_backtick_after_a_string_is_still_seen():
    assert dialect.foreign_dialect("SELECT 'it''s', `a` FROM t;\n") == "MySQL"
    assert dialect.foreign_dialect("SELECT 'it''s', `\n") == "MySQL"


def test_a_quoted_name_holding_an_apostrophe_does_not_open_a_string():
    assert dialect.foreign_dialect("SELECT `it's` FROM t;\n") == "MySQL"


def test_mysql_wins_over_plpgsql():
    assert dialect.foreign_dialect("SELECT `a` AS $$ x $$;\n") == "MySQL"


# -- coverage finding ---------------------------------------------------------------------------
def _cov(tmp_path):
    dialect.classify_project.cache_clear()
    fs = [f for r in enumerate_target(tmp_path) for f in r.findings if f.check_id == "SQL-COV-001"]
    return fs[0] if fs else None


MYSQL_DUMP = "SET @x = 1;\nCREATE TABLE `t` (id INT) ENGINE=InnoDB;\n"


def test_mysql_dump_alone_is_listed_and_still_scanned_with_the_tsql_rules(tmp_path):
    m = w(tmp_path, "dump.sql", MYSQL_DUMP)
    c = dialect.classify_project(tmp_path)
    assert c.by_file[m] == frozenset({"tsql"}) and m in c.unknown and m in c.files_for("tsql")
    assert c.frameworks() == ["tsql", "unsupported"]
    f = _cov(tmp_path)
    assert "dump.sql (MySQL; also scanned with the T-SQL rules)" in f.description
    assert "(supported: Oracle PL/SQL, T-SQL, ORDS)" in f.description


def test_mysql_dump_in_a_tsql_repo_is_listed_and_the_tsql_file_is_not(tmp_path):
    w(tmp_path, "p.sql", INJ)
    w(tmp_path, "dump.sql", MYSQL_DUMP)
    f = _cov(tmp_path)
    assert "dump.sql (MySQL; also scanned with the T-SQL rules)" in f.description
    assert "Files: dump.sql" in f.description and "; p.sql" not in f.description and "1 SQL file was" in f.title


def test_plpgsql_function_without_markers_in_a_tsql_repo_is_listed(tmp_path):
    w(tmp_path, "p.sql", INJ)
    pg = w(tmp_path, "pg.sql", "CREATE FUNCTION f() RETURNS int AS $$ SELECT 1 $$ LANGUAGE plpgsql;\n")
    c = dialect.classify_project(tmp_path)
    assert pg in c.inferred and pg in c.files_for("tsql") and pg in c.unknown
    assert "pg.sql (PL/pgSQL; also scanned with the T-SQL rules)" in _cov(tmp_path).description


def test_create_user_with_a_host_account_is_listed_as_mysql(tmp_path):
    w(tmp_path, "u.sql", "CREATE USER 'a'@'h' IDENTIFIED BY 'x';\n")
    assert "u.sql (MySQL; also scanned with the Oracle PL/SQL rules)" in _cov(tmp_path).description


def test_a_foreign_file_with_both_markers_names_both_dialects(tmp_path):
    w(tmp_path, "b.sql", "SET @x = 1;\nCREATE USER 'a'@'h' IDENTIFIED BY 'x';\n")
    c = dialect.classify_project(tmp_path)
    assert c.by_file[tmp_path / "b.sql"] == frozenset({"plsql", "tsql"})
    assert "(MySQL; also scanned with the Oracle PL/SQL and T-SQL rules)" in _cov(tmp_path).description


def test_a_foreign_file_with_no_analyzed_dialect_keeps_the_plain_hint(tmp_path):
    w(tmp_path, "m.sql", "DELIMITER //\nCREATE TABLE t (id INT) ENGINE=InnoDB;\n")
    assert "m.sql (MySQL)" in _cov(tmp_path).description


def test_foreign_words_in_a_string_or_comment_do_not_list_a_tsql_file(tmp_path):
    w(tmp_path, "a.sql", INJ + "PRINT 'ENGINE = InnoDB';\n-- DEFINER = x `a`\nGO\n")
    c = dialect.classify_project(tmp_path)
    assert not c.unknown and c.frameworks() == ["tsql"]
    assert _cov(tmp_path) is None


def test_a_foreign_file_that_inherits_a_dialect_is_listed(tmp_path):
    w(tmp_path, "pkg.pkb", ORA)
    m = w(tmp_path, "m.sql", "CREATE TABLE `t` (id INT);\n")
    c = dialect.classify_project(tmp_path)
    assert m in c.inferred and m in c.files_for("plsql") and m in c.unknown
    assert "m.sql (MySQL; also scanned with the Oracle PL/SQL rules)" in _cov(tmp_path).description


def test_the_old_not_analyzed_yet_hints_are_gone(tmp_path):
    w(tmp_path, "pkg.pkb", ORA)
    w(tmp_path, "p.sql", INJ)
    w(tmp_path, "grants.sql", "GRANT SELECT ON t TO PUBLIC;\n")
    assert dialect.classify_project(tmp_path).unknown == frozenset()
    assert _cov(tmp_path) is None


def test_a_repo_with_both_dialects_leaves_unmarked_files_to_both(tmp_path):
    w(tmp_path, "pkg.pkb", ORA)
    t = w(tmp_path, "p.sql", INJ)
    g = w(tmp_path, "grants.sql", "GRANT SELECT ON t TO PUBLIC;\n")
    c = dialect.classify_project(tmp_path)
    assert c.by_file[g] == frozenset({"plsql", "tsql"}) and g in c.inferred and g in c.mixed
    assert c.by_file[t] == frozenset({"tsql"}) and t not in c.mixed
    assert c.frameworks() == ["plsql", "tsql"]


# -- .txt sniffing ------------------------------------------------------------------------------
ACCEPTED = [
    "EXEC sp_configure 'xp_cmdshell', 1;",
    "execute sp_configure 'show advanced options', 1",
    "ALTER SYSTEM SET audit_trail = NONE;",
    "CREATE LOGIN app WITH PASSWORD = 'x';",
    "alter login [app] disable;",
    "CREATE LOGIN [DOM\\app] FROM WINDOWS;",
    "CREATE SERVER AUDIT a TO FILE (FILEPATH = 'c:\\a');",
    "ALTER SERVER AUDIT a WITH (STATE = OFF);",
    "ALTER DATABASE appdb SET TRUSTWORTHY ON;",
    "ALTER DATABASE [appdb] SET RECOVERY SIMPLE;",
    "CREATE PROC dbo.p @a INT AS",
    "CREATE PROCEDURE dbo.p @a INT, @b INT",
    "CREATE OR ALTER PROCEDURE dbo.p (@a INT)",
    "CREATE OR ALTER PROC [dbo].[p] AS",
    "create procedure p",
    "BEGIN TRY",
    "  begin try  ",
    "GO",
    "  GO  ",
    "AUDIT SELECT ON hr.emp BY ACCESS;",
    "NOAUDIT SELECT ON hr.emp;",
    "AUDIT ALL;",
]
REJECTED = [
    "Audit the logs weekly.",
    "Audit the logs weekly; then report.",
    "AUDIT the logs weekly",
    "audit trail review",
    "Go",
    "go",
    "Go to the store.",
    "GO TO the store",
    "GOOD",
    "Create login pages for the app.",
    "Create login credentials",
    "Alter database design later",
    "Please exec sp_configure later",
    "Begin try again tomorrow",
    "Create procedure docs in the wiki.",
    "Create a proc for it",
    "Execute the plan.",
    "Alter system settings in the panel",
    "Create Server Audit trail",
    "Create login pages for the app; later",
    "AUDIT " + "x" * 400 + ";",
]


@pytest.mark.parametrize("line", ACCEPTED)
def test_txt_line_starts_are_accepted(tmp_path, line):
    p = w(tmp_path, "notes.txt", "Some notes\n" + line + "\nmore notes\n")
    assert files.looks_like_sql(p), line
    assert detector.detect_language(tmp_path)


@pytest.mark.parametrize("line", REJECTED)
def test_txt_prose_is_rejected(tmp_path, line):
    p = w(tmp_path, "notes.txt", "Some notes\n" + line + "\nmore notes\n")
    assert not files.looks_like_sql(p), line


def test_txt_sniff_only_sees_a_line_start(tmp_path):
    assert not files.looks_like_sql(w(tmp_path, "a.txt", "see: GO\nthe BEGIN TRY block\n"))
    assert files.looks_like_sql(w(tmp_path, "b.txt", "x\r\nGO\r\ny\r\n"))
    assert files.looks_like_sql(w(tmp_path, "c.txt", "x\r\nBEGIN TRY\r\ny\r\n"))


def test_txt_tsql_dialect_is_detected(tmp_path):
    w(tmp_path, "delivered.txt", INJ)
    assert detector.detect_frameworks(tmp_path) == ["tsql"]


# -- growth: classify_file and looks_like_sql ---------------------------------------------------
UNITS = {
    "blank": "\n",
    "blank-spaced": "   \t  \n",
    "at": "@ @a @@ @a @@b @ \n",
    "at-run": "@a" * 12 + "\n",
    "backtick": "` ` `a` `\n",
    "dollar": "$ $a $$ $a$ $$$ \n",
    "quote": "' '' ''' a'\n",
    "audit": "AUDIT \n",
    "audit-words": "AUDIT x y z\n",
    "noaudit": "NOAUDIT  \n",
    "begin": "BEGIN \n",
    "exec": "EXEC \n",
    "create": "CREATE PROCEDURE a\n",
    "login": "CREATE LOGIN a\n",
    "alter-db": "ALTER DATABASE a\n",
    "spaces": " " * 40 + "\n",
}


@pytest.mark.parametrize("unit", sorted(UNITS))
def test_classify_file_grows_linearly(tmp_path, unit):
    p = tmp_path / "g.sql"

    def scan(text):
        p.write_text(text, encoding="utf-8")
        dialect.classify_file(p)
        dialect.foreign_dialect(text)

    assert_growth(lambda n: UNITS[unit] * n, scan, small=4000, big=16000, slack=0.1, ceiling=10)


@pytest.mark.parametrize("unit", sorted(UNITS))
def test_looks_like_sql_grows_linearly(tmp_path, unit):
    p = tmp_path / "g.txt"

    def scan(text):
        p.write_text(text, encoding="utf-8")
        files.looks_like_sql(p)

    assert_growth(lambda n: UNITS[unit] * n, scan, small=4000, big=16000, slack=0.1, ceiling=10)


@pytest.mark.parametrize("unit", ["audit", "audit-words", "noaudit", "spaces"])
def test_looks_like_sql_grows_linearly_on_larger_inputs(tmp_path, unit):
    # 16,000 -> 64,000 lines: a scan that reads on from each AUDIT line (an unbounded span) takes
    # about 16 times as long and takes whole seconds here; the real one takes milliseconds
    p = tmp_path / "g.txt"

    def scan(text):
        p.write_text(text, encoding="utf-8")
        files.looks_like_sql(p)

    assert_growth(lambda n: UNITS[unit] * n, scan, small=16000, big=64000, slack=0.1, ceiling=10)


def test_long_single_lines_of_the_hard_shapes_stay_fast(tmp_path):
    import time
    for unit in ("'", "''", "`", "$", "@", "AUDIT ", "  ", "@a ", "'a", "-- ", "/* "):
        text = unit * 60000
        p = w(tmp_path, "l.sql", text)
        t = time.process_time()
        dialect.classify_file(p)
        dialect.foreign_dialect(text)
        t2 = w(tmp_path, "l.txt", text)
        files.looks_like_sql(t2)
        assert time.process_time() - t < 1.0, unit
