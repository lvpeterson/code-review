"""T-SQL access control and credential rules (TSQL-AUTHZ-001..005, TSQL-CRED-001..003) and the project facts
(build_facts): the brief's named tests, then one test per form that earlier tasks lost findings on. The
spec rows and cases are in tsql_cases.py; random tests are in test_tsql_access_random.py and growth tests
in test_tsql_growth_access.py."""
from __future__ import annotations

from pathlib import Path

import pytest

from checks.sqlcode import engine, tsql_rules
from checks.sqlcode.tsql_dialect import TSQL
from tsql_access_forms import FORMS
from tsql_cases import hits, ids, one, proc, rule_by_id

TEST = "IF SESSION_CONTEXT(N'role') = 'admin' SELECT 1;\nGO\n"


def _set(key, ro="@read_only = 1", name="sp_set_session_context"):
    return f"EXEC {name} @key = N'{key}', @value = N'v', {ro};\nGO\n"


def _has(tmp_path, text, rid, **others):
    return rid in ids(tmp_path, text, **others)


def _alone(tmp_path, rid, text, others):
    """x.sql scanned with the one rule `rid` (so its own confidence shows, not a folded one), with the
    project facts of x.sql and the other files."""
    paths = []
    for stem, t in {"x": text, **others}.items():
        p = tmp_path / f"{stem}.sql"
        p.write_text(t, encoding="utf-8")
        paths.append(p)
    out = engine.scan_files(paths, [rule_by_id(rid)], TSQL, tsql_rules.build_facts)
    return [h for h in out.hits if h.file.endswith("x.sql")]


# -- AUTHZ-004 and the project facts (the brief's named tests) ------------------------------------------
def test_session_context_key_set_read_only_by_name_suppresses(tmp_path):
    assert not _has(tmp_path, TEST, "TSQL-AUTHZ-004", other=_set("role"))


def test_session_context_key_set_read_only_by_position_suppresses(tmp_path):
    other = "EXEC sys.sp_set_session_context N'role', N'v', 1;\nGO\n"
    assert not _has(tmp_path, TEST, "TSQL-AUTHZ-004", other=other)


def test_other_call_without_read_only_keeps_the_hit(tmp_path):
    assert _has(tmp_path, TEST, "TSQL-AUTHZ-004", a=_set("role"), b="EXEC sp_set_session_context N'role', N'v';\nGO\n")


def test_key_only_in_a_comment_keeps_the_hit(tmp_path):
    assert _has(tmp_path, TEST, "TSQL-AUTHZ-004", other="-- " + _set("role").replace("\n", " ") + "\nGO\n")


def test_key_with_other_case_keeps_the_hit(tmp_path):
    assert _has(tmp_path, TEST, "TSQL-AUTHZ-004", other=_set("Role"))


def test_variable_key_in_another_call_keeps_the_hit(tmp_path):
    other = _set("role") + "EXEC sp_set_session_context @key = @k, @value = N'v', @read_only = 1;\nGO\n"
    assert _has(tmp_path, TEST, "TSQL-AUTHZ-004", other=other)


def test_unreadable_file_keeps_the_hit(tmp_path):
    (tmp_path / "bad.sql").mkdir()                   # a directory with a .sql name: it cannot be read
    p = tmp_path / "x.sql"
    p.write_text(TEST, encoding="utf-8")
    q = tmp_path / "other.sql"
    q.write_text(_set("role"), encoding="utf-8")
    facts = tsql_rules.build_facts([p, q, tmp_path / "bad.sql"])
    assert facts.values["incomplete"] == {"1"}
    out = tsql_rules.scan_paths([p, q, tmp_path / "bad.sql"])
    assert any(h.rule.id == "TSQL-AUTHZ-004" for h in out.hits)


def test_readable_project_has_no_incomplete_value(tmp_path):
    p = tmp_path / "x.sql"
    p.write_text(_set("role"), encoding="utf-8")
    facts = tsql_rules.build_facts([p])
    assert "incomplete" not in facts.values or not facts.values["incomplete"]
    assert facts.values["readonly_context_keys"] == {"role"}


# -- project facts: what readonly_context_keys holds ----------------------------------------------------
def _facts(tmp_path, **files):
    paths = []
    for stem, text in files.items():
        p = tmp_path / f"{stem}.sql"
        p.write_text(text, encoding="utf-8")
        paths.append(p)
    return tsql_rules.build_facts(paths)


@pytest.mark.parametrize("text,keys", [
    ("EXEC sys.sp_set_session_context @key = N'a', @value = 1, @read_only = 1;\n", {"a"}),
    ("EXEC sp_set_session_context @read_only = 1, @key = 'a', @value = 2;\n", {"a"}),
    ("EXEC [master].[sys].[sp_set_session_context] N'a', 1, 1;\n", {"a"}),
    ("EXEC @rc = sys.sp_set_session_context N'a', 1, 1;\n", {"a"}),
    ("sp_set_session_context N'a', 1, 1\n", {"a"}),
    ("EXEC srv.master.sys.sp_set_session_context N'a', 1, 1;\n", {"a"}),
    ("EXEC sp_set_session_context N'a''b', 1, 1;\n", {"a'b"}),
    ("EXEC sp_set_session_context N'a', 1, 1;\nEXEC sp_set_session_context N'b', 1, 1;\n", {"a", "b"}),
    ("EXEC sp_set_session_context N'a', 1, 1;\nEXEC sp_set_session_context N'b', 1;\n", {"a"}),
    ("EXEC sp_set_session_context N'a', 1, 0;\n", set()),
    ("EXEC sp_set_session_context N'a', 1;\n", set()),
    ("EXEC sp_set_session_context N'a', 1, @ro;\n", set()),
    ("EXEC sp_set_session_context @key = N'a', @value = 1, @read_only = @ro;\n", set()),
    ("EXEC sp_set_session_context N'a', 1, 1;\nEXEC sp_set_session_context @k, 1, 1;\n", set()),
    ("EXEC sp_set_session_context N'a', 1, 1;\nEXEC sp_set_session_context N'a', 2;\n", set()),
    ("EXEC sp_set_session_context N'a', 1, 1;\n-- EXEC sp_set_session_context N'a', 1;\n", {"a"}),
    ("EXEC sp_set_session_context N'a', 1, 1;\nPRINT 'sp_set_session_context';\n", {"a"}),
    ("EXEC sp_set_session_context N'a', 1, 1;\nGRANT EXECUTE ON sys.sp_set_session_context TO app;\n", {"a"}),
    ("EXEC sp_set_session_context N'a', 1, 1;\nEXEC(N'EXEC sp_set_session_context N''a'', 1, 1');\n", set()),
    ("EXEC sp_set_session_context N'a', 1, 1;\nEXEC(N'EXEC sp_set_session_context N''b'', 1, 1');\n", {"a"}),
    ("EXEC sp_set_session_context N'a', 1, 1;\nEXEC(N'EXEC sp_set_session_context @k, 1, 1');\n", set()),
    ("EXEC sp_set_session_context N'a', 1, 1;\nEXEC(N'EXEC sp_set_' + N'session_context N''a'', 1, 1');\n", set()),
    ("EXEC sp_set_session_context N'a', 1, 1;\nEXEC sp_executesql N'EXEC sp_set_session_context N''a'', 1, 1';\n", set()),
    ("EXEC sp_set_session_context N'a', 1, 1;\nDECLARE @p SYSNAME = N'sys.sp_set_session_context';\nEXEC @p N'a', 1, 1;\n", set()),
    ("EXEC sp_set_session_context N'a', 1, 1;\nDECLARE @p SYSNAME = N'dbo.other';\nEXEC @p 1;\n", {"a"}),
    ("EXEC sp_set_session_context N'a', 1, 1;\nCREATE PROC q @p SYSNAME AS EXEC @p 1;\n", set()),
    ("EXEC sp_set_session_context N'a', 1, 1;\nEXEC sp_help sp_set_session_context;\n", set()),
    # a name in a comment of the text that is run is not a call, unless an unknown operand can end the comment
    ("EXEC sp_set_session_context N'a', 1, 1;\nEXEC(N'SELECT 1 /* sp_set_session_context N''a'', 1 */');\n", {"a"}),
    ("EXEC sp_set_session_context N'a', 1, 1;\nEXEC(N'SELECT 1 /* sp_set_session_context ' + @x + N' */');\n", set()),
    ("EXEC sp_set_session_context N'a', 1, 1;\nSELECT 1 AS sp_set_session_context_count;\n", {"a"}),
])
def test_readonly_context_keys(tmp_path, text, keys):
    assert _facts(tmp_path, f=text).values["readonly_context_keys"] == keys


def test_name_built_with_char_is_read_and_removes_its_own_key(tmp_path):
    name = " + ".join(f"CHAR({ord(c)})" for c in "sp_set_session_context")
    text = ("EXEC sp_set_session_context N'a', 1, 1;\nEXEC sp_set_session_context N'b', 1, 1;\n"
            "EXEC('EXEC ' + " + name + " + ' N''b'', 1, 1');\n")
    assert _facts(tmp_path, f=text).values["readonly_context_keys"] == {"a"}


# -- fix round 1: executed text that is not fully known removes every key -----------------------------------
RO = "EXEC sp_set_session_context N'role', 1, 1;\n"
UNKNOWN_TEXT = [
    # the four reproductions
    "DECLARE @a nvarchar(100)=N'EXEC sp_set_', @b nvarchar(100)=N'session_context N''role'', 1'; EXEC(@a + @b);",
    "DECLARE @a nvarchar(100)=N'EXEC sp_set_'; SET @a += N'session_context N''role'', 1'; EXEC(@a);",
    "CREATE PROC p @q nvarchar(max) AS EXEC(@q);",
    "CREATE PROC p @q nvarchar(max) AS EXEC(N'EXEC sp_set_' + @q);",
    # a variable that can change
    "CREATE PROC p @q nvarchar(max) = N'SELECT 1' AS EXEC(@q);",
    "CREATE PROC p @q nvarchar(max) AS BEGIN SET @q = N'SELECT 1'; EXEC(@q); END",
    "CREATE FUNCTION f (@q nvarchar(max) = N'SELECT 1') RETURNS int AS BEGIN DECLARE @r int; SET @q = N'SELECT 2'; EXEC(@q); RETURN 1; END",
    "DECLARE @s nvarchar(100) = N'SELECT 1'; SET @s = N'SELECT 2'; EXEC(@s);",
    "DECLARE @s nvarchar(100) = N'SELECT 1'; SET @s += N' x'; EXEC(@s);",
    "DECLARE @s nvarchar(100) = N'SELECT 1'; SET @s = @s + N' x'; EXEC(@s);",
    "DECLARE @s nvarchar(100) = N'SELECT 1'; EXEC dbo.more @s OUTPUT; EXEC(@s);",
    "DECLARE @s nvarchar(100) = N'SELECT 1'; EXEC sp_executesql N'SET @o = 1', N'@o int OUTPUT', @o = @s OUTPUT; EXEC(@s);",
    "DECLARE @s nvarchar(100) = N'SELECT 1'; FETCH NEXT FROM c INTO @s; EXEC(@s);",
    "DECLARE @s nvarchar(100) = N'SELECT 1'; EXEC @s = dbo.p; EXEC(@s);",
    "DECLARE @s nvarchar(100) = N'SELECT 1'; UPDATE t SET @s = col; EXEC(@s);",
    "DECLARE @s nvarchar(100) = N'SELECT 1'; SELECT @s = col FROM t; EXEC(@s);",
    "DECLARE @s nvarchar(100); EXEC(@s);",
    "DECLARE @s nvarchar(100) = N'SELECT 1'\nGO\nEXEC(@s)\nGO\n",
    "DECLARE @s nvarchar(100) = @x; EXEC(@s);",
    "DECLARE @s nvarchar(100) = N'SELECT ' + @x; EXEC(@s);",
    "DECLARE @s nvarchar(100) = N'SELECT ' + QUOTENAME(@x); EXEC(@s);",
    # text that cannot be read in full
    "EXEC(N'SELECT 1",
    "EXEC(N'SELECT 1' /* never closed",
    "EXEC(N'SELECT 1' + @x);",
    "EXEC(CAST(@x AS nvarchar(100)));",
    "EXEC(N'SELECT ' + " + " + ".join(["N'" + "x" * 90 + "'"] * 50) + ");",
    "EXEC((((((((((((N'SELECT 1'))))))))))));EXEC(@x);",
    # every runner and EXEC ... AT
    "CREATE PROC p @q nvarchar(max) AS EXEC sp_executesql @q;",
    "CREATE PROC p @q nvarchar(max) AS EXEC sp_executesql @stmt = @q;",
    "EXEC sp_executesql @x;",
    "DECLARE @h int; EXEC sp_prepare @h OUTPUT, N'@a int', @q;",
    "DECLARE @h int; EXEC sp_prepexec @h OUTPUT, N'@a int', @q;",
    "EXEC sp_MSforeachdb @q;",
    "EXEC sp_MSforeachtable @command1 = @q;",
    "EXEC sp_MSforeachdb N'EXEC sp_set_session_context N''?'', 1, 1';",
    "EXEC sp_MSforeachtable N'SELECT 1', @precommand = @q;",
    "EXEC msdb.dbo.sp_add_jobstep @job_name = N'j', @command = @c;",
    "EXEC msdb.dbo.sp_add_jobstep N'j', 1, N's', N'TSQL', @c;",
    "EXEC msdb.dbo.sp_update_jobstep @job_name = N'j', @step_id = 1, @command = @c;",
    "EXEC (@q) AT srv;",
    "EXEC (N'SELECT ' + @q) AT srv;",
    # an EXEC the index did not read as a statement (it follows a comma): what it runs is not known
    "SELECT 1,\nEXEC(N'EXEC sp_set_session_context N''x'', 1, 1');",
    "SELECT 1 WITH EXEC (@q);",
    "EXEC @p;",
    "CREATE PROC p @p sysname AS EXEC @p 1;",
    "DECLARE @p sysname = N'dbo.a'; SET @p = @x; EXEC @p;",
    "WITH x AS (SELECT 1 AS a) SELECT * FROM x; EXEC(@q);",
] + [
    # fix round 2, 1: a runner (or sp_set_session_context) the index does not read as a call
    "CREATE PROC p @q NVARCHAR(MAX) AS sp_executesql @q;",
    "CREATE PROC p @q NVARCHAR(MAX) AS\nsp_executesql @q;",
    "CREATE PROC p @q NVARCHAR(MAX) AS sp_MSforeachdb @q;",
    "CREATE PROC p @q NVARCHAR(MAX) AS sys.sp_executesql @q;",
    "CREATE PROC p @q NVARCHAR(MAX) AS [sp_executesql] @q;",
    "CREATE PROC p @q NVARCHAR(MAX) AS [sys].[sp_executesql] @q;",
    "CREATE PROC p @q NVARCHAR(MAX) AS \"sp_executesql\" @q;",
    "CREATE PROC p AS sp_MSforeachtable N'SELECT 1';",
    "CREATE PROC p @h int AS sp_prepare @h OUTPUT, N'', N'SELECT 1';",
    "CREATE PROC p AS sp_add_jobstep N'j', 1, N's', N'TSQL', N'SELECT 1';",
    "CREATE PROC p AS sp_set_session_context N'role', 1, 1;",
    "IF 1 = 1 sp_executesql N'SELECT 1';",
    "IF 1 = 1 SELECT 1 ELSE sp_executesql @q;",
    "lbl: sp_executesql N'SELECT 1';",
    "BEGIN sp_executesql @q END",
    "SELECT CASE WHEN 1 = 1 THEN sp_executesql END;",
    "SELECT CASE WHEN 1 = 1 THEN 2 ELSE sp_executesql",
    "SELECT * FROM (SELECT sp_executesql",
    "SELECT 1 FROM sp_executesql;",
    "GRANT EXECUTE ON dbo.p TO sp_executesql;",
    "SELECT 1 WHERE (sp_prepexec @x",
    # 2: line ends in the text that is run
    "EXEC(N'-- x' + CHAR(13) + N'EXEC sp_set_session_context N''role'', 1, 0');",
    "EXEC(N'-- x' + NCHAR(13) + N'EXEC sp_set_session_context N''role'', 1, 0');",
    "EXEC(N'-- x' + CHAR(13));",
    "EXEC(N'SELECT 1' + CHAR(13) + N'SELECT 2');",
    "DECLARE @s nvarchar(200) = N'-- x' + CHAR(13) + N'SELECT 1'; EXEC(@s);",
    "EXEC(N'-- x' + CHAR(11) + N'SELECT 1');",
    "EXEC(N'-- x' + CHAR(12) + N'SELECT 1');",
    "EXEC(N'-- x' + CHAR(28) + N'SELECT 1');",
    "EXEC(N'-- x' + CHAR(29) + N'SELECT 1');",
    "EXEC(N'-- x' + CHAR(30) + N'SELECT 1');",
    "EXEC(N'-- x' + NCHAR(133) + N'SELECT 1');",
    "EXEC(N'-- x' + NCHAR(8232) + N'SELECT 1');",
    "EXEC(N'-- x' + NCHAR(8233) + N'SELECT 1');",
    # 3: a variable that is too short for its text, or not a type that can be shown to hold it
    "DECLARE @s NVARCHAR(10) = N'SELECT 1 FROM t'; EXEC(@s);",
    "DECLARE @s NVARCHAR(40) = N'EXEC sp_set_session_context N''role'', 1, 1'; EXEC(@s);",
    "DECLARE @s NVARCHAR(14) = N'SELECT 1 FROM t'; EXEC(@s);",
    "DECLARE @s NVARCHAR = N'SELECT 1'; EXEC(@s);",
    "DECLARE @s NCHAR(5) = N'SELECT 1'; EXEC(@s);",
    "DECLARE @s VARCHAR(5) = 'SELECT 1'; EXEC(@s);",
    "DECLARE @s VARCHAR(100) = N'SELECT ''" + chr(233) + "'''; EXEC(@s);",
    "DECLARE @s SYSNAME = N'" + "x" * 129 + "'; EXEC(@s);",
    "DECLARE @s NVARCHAR(10) = N'" + chr(0x1F600) * 6 + "'; EXEC(@s);",
    "DECLARE @s XML = N'SELECT 1'; EXEC(@s);",
    "DECLARE @s NTEXT = N'SELECT 1'; EXEC(@s);",
    "DECLARE @s dbo.mytype = N'SELECT 1'; EXEC(@s);",
    "DECLARE @s sql_variant = N'SELECT 1'; EXEC(@s);",
    "DECLARE @s NVARCHAR(abc) = N'SELECT 1'; EXEC(@s);",
    "DECLARE @s NVARCHAR(MAX) = N'SELECT 1'; DECLARE @s NVARCHAR(MAX); EXEC(@s);",
    "EXEC(N'" + "a" * 3000 + "' + N'" + "b" * 1500 + "');",
    "EXEC(N'" + "a" * 4000 + "' + N'b');",
    "DECLARE @s NVARCHAR(MAX) = N'" + "a" * 3000 + "' + N'" + "b" * 1500 + "'; EXEC(@s);",
    "EXEC(CONCAT(N'" + "a" * 3000 + "', N'" + "b" * 1500 + "'));",
    # 4: keys that are not one plain literal of at most 128 characters
    "EXEC sp_set_session_context N'ro' + N'le', 1, 1;",
    "EXEC sp_set_session_context CAST(N'other' AS nvarchar(10)), 1, 1;",
    "EXEC sp_set_session_context N'other' COLLATE Latin1_General_CI_AS, 1, 1;",
    "EXEC sp_set_session_context N'" + "k" * 129 + "', 1, 1;",
    "EXEC sp_set_session_context @key = (N'other'), @value = 1;",
    "EXEC sp_set_session_context CONCAT(N'ot', N'her'), 1, 1;",
    "EXEC sp_set_session_context CONVERT(nvarchar(10), N'other'), 1, 1;",
    "EXEC(N'EXEC sp_set_session_context N''ro'' + N''le'', 1, 1');",
    "EXEC(N'EXEC sp_set_session_context CAST(N''other'' AS nvarchar(10)), 1, 1');",
    "EXEC(N'EXEC sp_set_session_context N''" + "k" * 129 + "'', 1, 1');",
]
KNOWN_TEXT = [
    "EXEC(N'SELECT 1');",
    "EXEC('SELECT ' + '1');",
    "EXEC(CONCAT(N'SELECT ', N'1'));",
    "DECLARE @s nvarchar(100) = N'SELECT 1'; EXEC(@s);",
    "DECLARE @s nvarchar(100); SET @s = N'SELECT 1'; EXEC(@s);",
    "DECLARE @s nvarchar(100) = N'SELECT ' + N'1'; EXEC sp_executesql @s;",
    "DECLARE @s nvarchar(100) = N'SELECT 1'; EXEC sp_executesql @stmt = @s;",
    "DECLARE @h int; EXEC sp_prepare @h OUTPUT, N'@a int', N'SELECT @a';",
    "EXEC sp_MSforeachdb N'SELECT DB_NAME()';",
    "EXEC sp_MSforeachtable @command1 = N'PRINT 1';",
    "EXEC msdb.dbo.sp_add_jobstep @job_name = N'j', @subsystem = N'TSQL', @command = N'SELECT 1';",
    "EXEC (N'SELECT 1') AT srv;",
    "DECLARE @s nvarchar(100) = N'SELECT 1'; EXEC (@s) AT srv;",
    "DECLARE @p sysname = N'dbo.other'; EXEC @p;",
    "SELECT 1;",
    "DECLARE @s nvarchar(100) = N'SELECT 1'; EXEC(@s); EXEC(@s);",
    "GRANT EXECUTE ON dbo.p TO app; EXEC dbo.p @x = 1; CREATE PROC q WITH EXECUTE AS OWNER AS SELECT 1;",
    # fix round 2: a runner named as a permission, or in a string or comment, is not a call
    "GRANT EXECUTE ON sp_executesql TO app;",
    "GRANT EXECUTE ON OBJECT::sys.sp_executesql TO app;",
    "DENY EXECUTE ON [sys].[sp_prepare] TO app;",
    "REVOKE EXECUTE ON sp_MSforeachdb FROM app;",
    "GRANT EXECUTE ON sys.sp_set_session_context TO app;",
    "PRINT 'sp_executesql @q'; -- sp_executesql @q",
    "SELECT 'sp_set_session_context' AS n; /* sp_prepexec */ SELECT 1;",
    # line ends that are ordinary: CRLF (also when the CR ends one literal and the LF starts the next)
    "EXEC(N'-- x' + CHAR(13) + CHAR(10) + N'SELECT 1');",
    "EXEC(N'-- x' + CHAR(13) + N'' + CHAR(10) + N'SELECT 1');",
    "EXEC(N'-- x' + CHAR(10) + N'SELECT 1');",
    # a variable that can hold the whole text
    "DECLARE @s NVARCHAR(8) = N'SELECT 1'; EXEC(@s);",
    "DECLARE @s NVARCHAR(40) = N'SELECT 1'; EXEC(@s);",
    "DECLARE @s NVARCHAR(MAX) = N'SELECT 1'; EXEC(@s);",
    "DECLARE @s [nvarchar](20) = N'SELECT 1'; EXEC(@s);",
    "DECLARE @s NCHAR(8) = N'SELECT 1'; EXEC(@s);",
    "DECLARE @s SYSNAME = N'" + "x" * 128 + "'; EXEC(@s);",
    "DECLARE @s VARCHAR(8) = 'SELECT 1'; EXEC(@s);",
    "DECLARE @s VARCHAR(MAX) = 'SELECT 1'; EXEC(@s);",
    "DECLARE @s NVARCHAR(10) = N'" + chr(0x1F600) * 5 + "'; EXEC(@s);",
    "DECLARE @a INT, @s NVARCHAR(8) = N'SELECT 1', @b INT; EXEC(@s);",
    "EXEC(N'" + "a" * 5000 + "');",
    "EXEC(N'" + "a" * 3000 + "' + N'" + "b" * 900 + "');",
    # a bare runner that the index does read (a statement of its own after ELSE or BEGIN) and whose text is known
    "BEGIN sp_executesql N'SELECT 1' END",
    "IF 1 = 1 SELECT 1 ELSE sp_executesql N'SELECT 1';",
]


@pytest.mark.parametrize("text", UNKNOWN_TEXT)
def test_executed_text_that_is_not_known_removes_every_key(tmp_path, text):
    assert _facts(tmp_path, a=RO + text + "\n").values["readonly_context_keys"] == set()
    assert _has(tmp_path, TEST, "TSQL-AUTHZ-004", a=RO + text + "\n")


@pytest.mark.parametrize("text", KNOWN_TEXT)
def test_executed_text_that_is_known_keeps_the_keys(tmp_path, text):
    assert _facts(tmp_path, a=RO + text + "\n").values["readonly_context_keys"] == {"role"}
    assert not _has(tmp_path, TEST, "TSQL-AUTHZ-004", a=RO + text + "\n")


def test_a_unit_that_cannot_be_found_makes_its_text_not_known(tmp_path):
    """Without an END the unit of the module cannot be found (unit_span falls back to the whole file), so a variable
    that looks known there is not."""
    text = "CREATE PROC p AS\nBEGIN\nDECLARE @s nvarchar(100) = N'SELECT 1';\nEXEC(@s)\nGO\n"
    assert _facts(tmp_path, a=RO + "\nGO\n" + text).values["readonly_context_keys"] == set()
    ok = "CREATE PROC p AS\nBEGIN\nDECLARE @s nvarchar(100) = N'SELECT 1';\nEXEC(@s)\nEND\nGO\n"
    assert _facts(tmp_path, a=RO + "\nGO\n" + ok).values["readonly_context_keys"] == {"role"}


@pytest.mark.parametrize("sep", ["\r", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029"])
def test_a_line_end_in_the_source_ends_a_comment_for_the_scan(tmp_path, sep):
    """The scan splits the source at every character Python's splitlines does, so a call after a `--` comment and
    such a character is code to it (and is found): nothing hides there."""
    text = "-- c" + sep + "EXEC sp_set_session_context N'role', 1, 0;\n"
    assert _facts(tmp_path, a=RO, b=text).values["readonly_context_keys"] == set()


def test_key_of_128_characters_is_a_key_and_one_longer_is_not(tmp_path):
    ok = "EXEC sp_set_session_context N'" + "k" * 128 + "', 1, 1;\n"
    assert _facts(tmp_path, a=ok).values["readonly_context_keys"] == {"k" * 128}
    assert _facts(tmp_path, a=RO + ok.replace("k" * 128, "k" * 129)).values["readonly_context_keys"] == set()


def test_a_text_through_a_wide_enough_variable_keeps_the_check_off_and_a_short_one_does_not(tmp_path):
    """The text in the variable is cut at the declared length: a call at the end of it could lose `, 1` and set
    the key. A text that fits is fully known (no call: the key stays read-only); one character too short is not."""
    fits = "DECLARE @s NVARCHAR(15) = N'SELECT 1 FROM t'; EXEC(@s);\n"
    short = fits.replace("(15)", "(14)")
    assert not _has(tmp_path, TEST, "TSQL-AUTHZ-004", a=RO, b=fits)
    assert _has(tmp_path, TEST, "TSQL-AUTHZ-004", a=RO, b=short)


def test_the_text_that_the_short_variable_cuts_is_not_why_the_check_was_reported(tmp_path):
    """3a7fb77 reported NVARCHAR(40) because the text calls the procedure with the key (a call in text that is run
    removes its key whatever @read_only says), not because the variable is short; a text with no call shows it."""
    with_call = "DECLARE @s NVARCHAR(100) = N'EXEC sp_set_session_context N''role'', 1, 1'; EXEC(@s);\n"
    assert _has(tmp_path, TEST, "TSQL-AUTHZ-004", a=RO, b=with_call)
    assert _facts(tmp_path, a=RO, b=with_call).values["readonly_context_keys"] == set()
    other = with_call.replace("role", "other")
    assert _facts(tmp_path, a=RO, b=other).values["readonly_context_keys"] == {"role"}


def test_known_text_in_a_variable_does_not_count_in_another_unit(tmp_path):
    known = "DECLARE @s nvarchar(100) = N'SELECT 1'; EXEC(@s);\nGO\n"
    other = "EXEC(@s);\nGO\n"
    assert _facts(tmp_path, a=RO + known).values["readonly_context_keys"] == {"role"}
    assert _facts(tmp_path, a=RO + known + other).values["readonly_context_keys"] == set()


def test_known_text_removes_only_the_keys_its_calls_set(tmp_path):
    ro = RO + "EXEC sp_set_session_context N'other', 1, 1;\n"
    for text, keys in [
        ("EXEC(N'EXEC sp_set_session_context N''role'', 1, 1');", {"other"}),
        ("DECLARE @s nvarchar(200) = N'EXEC sp_set_session_context N''other'', 1';\nEXEC(@s);", {"role"}),
        ("EXEC sp_executesql N'EXEC sys.sp_set_session_context @key = N''ROLE '', @value = 1';", {"other"}),
        ("EXEC(N'EXEC sp_set_session_context @k, 1, 1');", set()),
        ("EXEC(N'EXEC(N''EXEC sp_set_session_context N''''role'''', 1, 1'')');", set()),
    ]:
        assert _facts(tmp_path, a=ro + text + "\n").values["readonly_context_keys"] == keys, text


# -- fix round 1: removal ignores case and the blanks around a key; the lookup stays exact -----------------
@pytest.mark.parametrize("writable", ["N'ROLE'", "N'Role'", "N'role '", "N' role'", "N'  ROLE  '", "'role\t'"])
def test_a_writable_key_that_differs_in_case_or_blanks_removes_the_key(tmp_path, writable):
    rw = f"EXEC sp_set_session_context {writable}, N'v';\n"
    assert _facts(tmp_path, a=RO, b=rw).values["readonly_context_keys"] == set()
    assert _has(tmp_path, TEST, "TSQL-AUTHZ-004", a=RO, b=rw)


def test_a_writable_key_in_a_string_and_a_read_only_key_with_other_blanks(tmp_path):
    text = "EXEC(N'EXEC sp_set_session_context N''Role '', N''v''');\n"
    assert _facts(tmp_path, a=RO, b=text).values["readonly_context_keys"] == set()
    ro2 = "EXEC sp_set_session_context N'ro 2', 1, 1;\nEXEC sp_set_session_context N'ro3', 1, 1;\n"
    rw2 = "EXEC sp_set_session_context N'RO 2', 1;\n"
    assert _facts(tmp_path, a=ro2, b=rw2).values["readonly_context_keys"] == {"ro3"}


def test_the_lookup_is_exact(tmp_path):
    ro = "EXEC sp_set_session_context N'Role', 1, 1;\n"
    for call in ["N'role'", "N'ROLE'", "N' Role'", "N'Role '"]:
        text = f"IF SESSION_CONTEXT({call}) = 1 SELECT 1;\nGO\n"
        assert _has(tmp_path, text, "TSQL-AUTHZ-004", a=ro)
    assert not _has(tmp_path, "IF SESSION_CONTEXT(N'Role') = 1 SELECT 1;\nGO\n", "TSQL-AUTHZ-004", a=ro)


# -- fix round 1: HASHED in executed text, and errors in the analysis of a file -----------------------------------
@pytest.mark.parametrize("text", [
    "EXEC(N'CREATE LOGIN a WITH PASSWORD = 0x0200ABCD HASHED');",
    "EXEC(N'CREATE LOGIN a WITH PASSWORD = ''abc'' HASHED');",
    "EXEC(N'ALTER LOGIN a WITH PASSWORD = N''abc'' HASHED');",
    "DECLARE @s nvarchar(200) = N'CREATE LOGIN a WITH PASSWORD = 0x0200ABCD HASHED'; EXEC(@s);",
    "DECLARE @s nvarchar(200) = N'CREATE LOGIN a WITH PASSWORD = ''abc'' HASHED'; EXEC(@s);",
    "DECLARE @s nvarchar(200) = N'CREATE LOGIN a WITH PASSWORD = 0x0200ABCD HASHED'; EXEC sp_executesql @s;",
])
def test_a_hash_in_executed_text_is_review(tmp_path, text):
    got = [h for h in _alone(tmp_path, "TSQL-CRED-001", text + "\nGO\n", {}) if h.rule.id == "TSQL-CRED-001"]
    assert len(got) == 1 and got[0].confidence == "REVIEW"
    assert tsql_access_note() in got[0].block_note


def tsql_access_note():
    from checks.sqlcode import tsql_access
    return tsql_access.HASHED_NOTE


def test_an_error_in_the_analysis_of_a_file_is_raised(tmp_path, monkeypatch):
    p = tmp_path / "x.sql"
    p.write_text("SELECT 1;\n", encoding="utf-8")

    def boom(view, acc, signed=None):
        raise RuntimeError("analysis failed")
    monkeypatch.setattr(tsql_rules, "_file_facts", boom)
    with pytest.raises(RuntimeError):
        tsql_rules.build_facts([p])
    with pytest.raises(RuntimeError):
        engine.scan_files([p], tsql_rules.RULES, TSQL, tsql_rules.build_facts)


@pytest.mark.parametrize("text", [
    "EXEC sp_set_session_context N'a', 1, 1;\nPRINT 'open",                 # a string that never closes
    "EXEC sp_set_session_context N'a', 1, 1;\n/* open",                    # a comment that never closes
    "EXEC sp_set_session_context N'a', 1, 1;\nSELECT 1 " + "x" * 21000 + "\n",   # a line the scan does not read
])
def test_open_or_long_file_is_incomplete(tmp_path, text):
    facts = _facts(tmp_path, f=text)
    assert facts.values["incomplete"] == {"1"}


def test_incomplete_blocks_suppression_in_every_file(tmp_path):
    ro = _set("role")
    assert not _has(tmp_path, TEST, "TSQL-AUTHZ-004", o=ro)
    assert _has(tmp_path, TEST, "TSQL-AUTHZ-004", o=ro, p="SELECT 1 /* never closed")
    assert _has(tmp_path, TEST, "TSQL-AUTHZ-004", o=ro, p="PRINT 'never closed")
    assert _has(tmp_path, TEST, "TSQL-AUTHZ-004", o=ro, p="SELECT 1 " + "x" * 21000)


def test_bad_bytes_are_incomplete(tmp_path):
    p = tmp_path / "f.sql"
    p.write_bytes(b"EXEC sp_set_session_context N'a', 1, 1;\n-- caf\xe9 \xff\n")
    assert tsql_rules.build_facts([p]).values["incomplete"] == {"1"}


def test_facts_see_the_same_text_as_the_scan(tmp_path):
    p = tmp_path / "f.sql"
    p.write_text(_set("a"), encoding="utf-16")             # SSMS default: the scan decodes it
    assert tsql_rules.build_facts([p]).values["readonly_context_keys"] == {"a"}


def test_empty_project_has_no_keys():
    facts = tsql_rules.build_facts([])
    assert facts.values["readonly_context_keys"] == set()
    assert not facts.values.get("incomplete")


def test_suppression_is_per_call(tmp_path):
    text = "IF SESSION_CONTEXT(N'ro') = 1 AND SESSION_CONTEXT(N'rw') = 1 SELECT 1;\nGO\n"
    assert _has(tmp_path, text, "TSQL-AUTHZ-004", o=_set("ro"))
    text2 = "IF SESSION_CONTEXT(N'ro') = 1 AND SESSION_CONTEXT(N'ro2') = 1 SELECT 1;\nGO\n"
    assert not _has(tmp_path, text2, "TSQL-AUTHZ-004", o=_set("ro") + _set("ro2"))


def test_scan_reuses_the_views_of_the_facts(tmp_path):
    p = tmp_path / "x.sql"
    p.write_text(TEST, encoding="utf-8")
    facts = tsql_rules.build_facts([p])
    assert str(p) in facts.views
    first = tsql_rules.scan_paths([p]).hits
    again = [h for h in engine.scan_files([p], tsql_rules.RULES, TSQL, tsql_rules.build_facts).hits]
    assert [(h.rule.id, h.line_no, h.confidence) for h in first] == [(h.rule.id, h.line_no, h.confidence) for h in again]


# -- the forms (tsql_access_forms.py): each rule scanned alone, with its confidence ----------------------
@pytest.mark.parametrize("rid,text,fires,conf,others", FORMS)
def test_form(tmp_path, rid, text, fires, conf, others):
    got = [h for h in _alone(tmp_path, rid, text, others or {}) if h.rule.id == rid]
    assert bool(got) is fires
    if fires and conf is not None:
        assert got[0].confidence == conf, got[0].block_note


def _new_ids():
    return [r.id for r in tsql_rules.RULES if r.id.startswith(("TSQL-AUTHZ", "TSQL-CRED"))]


def test_forms_cover_every_rule():
    assert sum(1 for f in FORMS if f[2]) >= 200 and sum(1 for f in FORMS if not f[2]) >= 100
    for rid in _new_ids():
        assert any(f[0] == rid and f[2] for f in FORMS) and any(f[0] == rid and not f[2] for f in FORMS), rid


def test_new_rules_are_api_surface():
    from core.owasp_web import RULES as OWASP
    for rid in _new_ids():
        assert OWASP[rid][3] == "api_surface"


# -- errors are not hidden: an unreadable file is skipped as before, any other error is raised -------------
def _broken_dialect():
    import dataclasses

    def boom(lines, mask_strings):
        raise RuntimeError("masking failed")
    return dataclasses.replace(TSQL, mask=boom)


def test_scan_file_raises_an_error_in_masking(tmp_path):
    p = tmp_path / "x.sql"
    p.write_text("SELECT 1;\n", encoding="utf-8")
    with pytest.raises(RuntimeError):
        engine.scan_file(p, tsql_rules.RULES, _broken_dialect(), engine.ProjectFacts())
    with pytest.raises(RuntimeError):
        engine.scan_files([p], tsql_rules.RULES, _broken_dialect())


def test_scan_file_skips_an_unreadable_file_as_before(tmp_path):
    d = tmp_path / "x.sql"
    d.mkdir()                                       # a directory: read_bytes fails
    assert engine.scan_file(d, tsql_rules.RULES, TSQL, engine.ProjectFacts()) == ([], False, False, False)


def test_build_facts_raises_an_error_in_masking(tmp_path, monkeypatch):
    p = tmp_path / "x.sql"
    p.write_text("SELECT 1;\n", encoding="utf-8")
    monkeypatch.setattr(tsql_rules, "TSQL", _broken_dialect())
    with pytest.raises(RuntimeError):
        tsql_rules.build_facts([p])


def test_build_facts_marks_an_unreadable_file_incomplete(tmp_path):
    d = tmp_path / "x.sql"
    d.mkdir()
    assert tsql_rules.build_facts([d]).values["incomplete"] == {"1"}


# -- the views that build_facts keeps for the scan ----------------------------------------------------------
def _random_files(tmp_path, n, seed):
    import random
    from tsql_cases import CASES
    rng = random.Random(seed)
    texts = [t for _r, t, _f in CASES] + [f[1] for f in FORMS]
    paths = []
    for i in range(n):
        parts = []
        for _ in range(rng.randint(1, 6)):
            t = rng.choice(texts)
            kind = rng.choice(["whole", "whole", "cut", "drop", "open"])
            ls = t.split("\n")
            if kind == "cut":
                t = "\n".join(ls[:rng.randint(1, len(ls))])
            elif kind == "drop" and len(ls) > 1:
                del ls[rng.randrange(len(ls))]
                t = "\n".join(ls)
            elif kind == "open":
                t += "\nPRINT 'never closed\n"
            parts.append(t)
        p = tmp_path / f"r{i:03d}.sql"
        p.write_text("\n".join(parts), encoding="utf-8")
        paths.append(p)
    return paths


def _dump(out):
    return ([(h.rule.id, Path(h.file).name, h.line_no, h.confidence, h.block_note, h.also_matched) for h in out.hits],
            sorted(out.degraded_files), sorted(out.unterminated_files), sorted(out.long_line_files))


def test_a_kept_view_scans_exactly_like_a_fresh_one(tmp_path, monkeypatch):
    paths = _random_files(tmp_path, 80, 31)
    paths.append(paths[0])                                   # listed twice: the second is loaded fresh
    monkeypatch.setattr(tsql_rules, "KEEP_VIEWS_CHARS", 10 ** 9)

    def fresh(ps):
        facts = tsql_rules.build_facts(ps)
        facts.views.clear()
        return facts
    kept = engine.scan_files(paths, tsql_rules.RULES, TSQL, tsql_rules.build_facts)
    loaded = engine.scan_files(paths, tsql_rules.RULES, TSQL, fresh)
    assert _dump(kept) == _dump(loaded) and kept.hits


def test_kept_views_are_bounded(tmp_path, monkeypatch):
    paths = _random_files(tmp_path, 30, 5)
    sizes = [len(p.read_text(encoding="utf-8")) for p in paths]
    monkeypatch.setattr(tsql_rules, "KEEP_VIEWS_CHARS", 3000)
    facts = tsql_rules.build_facts(paths)
    total = sum(len(v[0].joined_cm) for v in facts.views.values())
    first = len(next(iter(facts.views.values()))[0].joined_cm)
    assert 0 < len(facts.views) < len(paths)
    assert total <= max(3000, first)
    # the files past the bound are loaded again by the scan, and nothing changes
    monkeypatch.setattr(tsql_rules, "KEEP_VIEWS_CHARS", 10 ** 9)
    a = engine.scan_files(paths, tsql_rules.RULES, TSQL, tsql_rules.build_facts)
    monkeypatch.setattr(tsql_rules, "KEEP_VIEWS_CHARS", 3000)
    b = engine.scan_files(paths, tsql_rules.RULES, TSQL, tsql_rules.build_facts)
    assert _dump(a) == _dump(b) and sizes


def test_a_view_is_used_once(tmp_path):
    p = tmp_path / "x.sql"
    p.write_text(TEST, encoding="utf-8")
    facts = tsql_rules.build_facts([p])
    assert str(p) in facts.views
    first = engine.scan_file(p, tsql_rules.RULES, TSQL, facts)
    assert str(p) not in facts.views
    again = engine.scan_file(p, tsql_rules.RULES, TSQL, facts)       # loaded fresh
    key = lambda r: [(h.rule.id, h.line_no, h.confidence, h.block_note) for h in r[0]]
    assert key(first) == key(again) and first[1:] == again[1:]


def test_no_facts_means_no_views_and_the_old_scan(tmp_path):
    p = tmp_path / "x.sql"
    p.write_text(TEST, encoding="utf-8")
    assert engine.ProjectFacts().views == {}
    out = engine.scan_files([p], tsql_rules.RULES, TSQL)
    assert any(h.rule.id == "TSQL-AUTHZ-004" for h in out.hits)
