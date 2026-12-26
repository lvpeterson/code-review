"""Task 5 fix round 1: keywords split over operands, quoted data and nested dynamic SQL, the
sp_configure guard, EXEC @v, and @subsystem variables. Each rule that reads run text is
covered by every group."""
from __future__ import annotations

import pytest

from checks.sqlcode import tsql_rules
from tsql_cases import context_of, proc, scan_only

PARTIAL = "The rest of this statement is added separately; confirm what it does."
NESTED = tsql_rules.NESTED_NOTE
JS = "EXEC msdb.dbo.sp_add_jobstep @job_name = N'j', "


def own(text, rid):
    return scan_only(rid).__call__(text).hits


def conf(text, rid):
    return sorted({h.confidence for h in own(text, rid)})


def note(text, rid):
    return " ".join((h.block_note or "") for h in own(text, rid))


def test_the_partial_note_is_the_one_in_the_brief():
    assert tsql_rules.PARTIAL_NOTE == PARTIAL


# -- 1. split keywords --------------------------------------------------------------------
SPLIT = [
    # (label, text, rule, confidence list)
    ("assign-then-append", proc("  DECLARE @s NVARCHAR(MAX) = N'DROP ';\n  SET @s += N'TABLE ' + @p;\n  EXEC(@s);\n"), "TSQL-PRIV-002", ["REVIEW"]),
    ("two-variables", proc("  DECLARE @a NVARCHAR(20) = N'DROP ', @b NVARCHAR(20) = N'TABLE t';\n  EXEC(@a + @b);\n"), "TSQL-PRIV-002", ["REVIEW"]),
    ("concat", proc("  EXEC(CONCAT(N'DROP ', N'TABLE ', @p));\n"), "TSQL-PRIV-002", ["CONFIRM"]),
    ("concat-split-word", proc("  EXEC(CONCAT(N'DR', N'OP TABLE ', @p));\n"), "TSQL-PRIV-002", ["CONFIRM"]),
    ("concat-ws-literal-separator", proc("  EXEC(CONCAT_WS(N' ', N'DROP', N'TABLE', @p));\n"), "TSQL-PRIV-002", ["CONFIRM"]),
    ("concat-ws-empty-separator-split-word", proc("  EXEC(CONCAT_WS(N'', N'DR', N'OP TABLE'));\n"), "TSQL-PRIV-002", ["CONFIRM"]),
    ("concat-ws-unknown-separator", proc("  EXEC(CONCAT_WS(@sep, N'DROP', N'TABLE t'));\n"), "TSQL-PRIV-002", ["REVIEW"]),
    ("concat-then-unknown", proc("  EXEC(CONCAT(N'DROP ', @t));\n"), "TSQL-PRIV-002", ["REVIEW"]),
    ("unknown-operand-after", proc("  EXEC(N'DROP ' + @t);\n"), "TSQL-PRIV-002", ["REVIEW"]),
    ("comment-after", proc("  EXEC(N'DROP /* c */ ' + @t);\n"), "TSQL-PRIV-002", ["REVIEW"]),
    ("line-comment-after", proc("  EXEC(N'DROP -- c\n' + @t);\n"), "TSQL-PRIV-002", ["REVIEW"]),
    ("truncate-then-unknown", proc("  EXEC(N'TRUNCATE ' + @t);\n"), "TSQL-PRIV-002", ["REVIEW"]),
    ("known-other-keyword", proc("  EXEC(N'DROP ' + N'INDEX ix ON t');\n"), "TSQL-PRIV-002", ["CONFIRM"]),
    ("known-not-a-type", proc("  EXEC(N'DROP ' + N'FOO' + @p);\n"), "TSQL-PRIV-002", []),
    ("whole-literal-ends-the-statement", proc("  EXEC(N'DROP ');\n"), "TSQL-PRIV-002", []),
    ("dropped-is-not-drop", proc("  EXEC(N'SELECT DROPPED ' + @t);\n"), "TSQL-PRIV-002", []),
    ("dropped-at-the-end", proc("  EXEC(N'SELECT 1 AS DROPPED' + @t);\n"), "TSQL-PRIV-002", []),
    ("variable-drop-at-the-end", proc("  EXEC(N'SELECT @DROP ' + @t);\n"), "TSQL-PRIV-002", []),
    ("in-a-message", proc("  PRINT N'DROP ' + @t;\n"), "TSQL-PRIV-002", []),
    ("grant-split", proc("  EXEC(N'GR' + N'ANT CONTROL TO ' + @p);\n"), "TSQL-PRIV-001", ["CONFIRM"]),
    ("alter-role-appended", proc("  DECLARE @s NVARCHAR(MAX) = N'ALTER ';\n  SET @s += N'ROLE r ADD MEMBER ' + @p;\n  EXEC(@s);\n"), "TSQL-PRIV-001", ["REVIEW"]),
    ("alter-then-unknown", proc("  EXEC(N'ALTER ' + @t);\n"), "TSQL-PRIV-001", ["REVIEW"]),
    ("alter-then-known-table", proc("  EXEC(N'ALTER ' + N'TABLE t ADD c INT' + @p);\n"), "TSQL-PRIV-001", []),
    ("create-appended", proc("  DECLARE @s NVARCHAR(MAX) = N'CREATE ';\n  SET @s += N'PROC p AS ' + @p;\n  EXEC(@s);\n"), "TSQL-INT-004", ["REVIEW"]),
    ("create-or-alter-then-unknown", proc("  EXEC(N'CREATE OR ALTER ' + @t);\n"), "TSQL-INT-004", ["REVIEW"]),
    ("alter-then-unknown-int", proc("  EXEC(N'ALTER ' + @t);\n"), "TSQL-INT-004", ["REVIEW"]),
    ("create-then-unknown", proc("  EXEC(CONCAT(N'CREATE ', @t));\n"), "TSQL-INT-004", ["REVIEW"]),
    ("create-comment-then-unknown", proc("  EXEC(N'CREATE /* c */ ' + @t);\n"), "TSQL-INT-004", ["REVIEW"]),
    ("create-then-known-table", proc("  EXEC(N'CREATE ' + N'TABLE ' + @t);\n"), "TSQL-INT-004", []),
    ("created-is-not-create", proc("  EXEC(N'SELECT CREATED ' + @t);\n"), "TSQL-INT-004", []),
    ("create-split-by-concat", proc("  EXEC(CONCAT(N'CREA', N'TE PROC p AS ', @p));\n"), "TSQL-INT-004", ["CONFIRM"]),
    ("concat-ws-int", proc("  EXEC(CONCAT_WS(N' ', N'CREATE', N'PROC p AS', @p));\n"), "TSQL-INT-004", ["CONFIRM"]),
    ("cmd-split-by-concat", proc("  EXEC(CONCAT(N'EXEC xp_cmd', N'shell ''dir'''));\n"), "TSQL-CMD-001", ["CONFIRM"]),
    ("oa-split-by-concat", proc("  EXEC(CONCAT(N'EXEC sp_OA', N'Create ''x'', @o OUT'));\n"), "TSQL-CMD-002", ["REVIEW"]),
]


@pytest.mark.parametrize("label,text,rid,want", SPLIT, ids=[s[0] for s in SPLIT])
def test_split_keywords_over_operands(label, text, rid, want):
    assert conf(text, rid) == want, [(h.line_no, h.confidence, h.block_note) for h in own(text, rid)]


def test_a_partial_keyword_has_the_note():
    for text, rid in [(SPLIT[0][1], "TSQL-PRIV-002"), (SPLIT[20][1], "TSQL-PRIV-001"), (SPLIT[23][1], "TSQL-INT-004"),
                      (SPLIT[8][1], "TSQL-PRIV-002")]:
        assert PARTIAL in note(text, rid)


def test_a_partial_keyword_in_a_string_that_is_not_run_is_still_inert():
    assert conf(proc("  DECLARE @s NVARCHAR(MAX) = N'DROP ';\n  PRINT @s + @p;\n"), "TSQL-PRIV-002") == []


# -- 2. the sp_configure guard ------------------------------------------------------------
GUARD = [
    ("quoted-first-argument", proc("  EXEC('sp_configure ''xp_cmdshell'', 1');\n"), []),
    ("configname", proc("  EXEC('EXEC sp_configure @configname = ''xp_cmdshell'', @configvalue = 1');\n"), []),
    ("configname-n-prefix", proc("  EXEC('EXEC sp_configure @configname = N''xp_cmdshell'', 1');\n"), []),
    ("later-statement-without-semicolon", proc("  EXEC('EXEC sp_configure ''show advanced options'', 1\nEXEC xp_cmdshell ''dir''');\n"), ["CONFIRM"]),
    ("later-statement-after-reconfigure", proc("  EXEC('EXEC sp_configure ''x'', 1 RECONFIGURE EXEC xp_cmdshell ''dir''');\n"), ["CONFIRM"]),
    ("second-argument", proc("  EXEC('EXEC sp_configure ''show'', xp_cmdshell');\n"), ["REVIEW"]),
    ("code-bare-first-argument", proc("  EXEC sp_configure xp_cmdshell, 1;\n"), []),
    ("code-bare-configname", proc("  EXEC sp_configure @configname = xp_cmdshell, @configvalue = 1;\n"), []),
    ("code-bare-second-argument", proc("  EXEC sp_configure show, xp_cmdshell;\n"), ["REVIEW"]),
    ("code-later-statement", proc("  EXEC sp_configure 'show advanced options', 1\n  EXEC xp_cmdshell 'dir'\n"), ["CONFIRM"]),
    ("nested-guard-is-not-trusted", proc("  EXEC('SELECT ''EXEC sp_configure ''''xp_cmdshell'''', 1''');\n"), ["REVIEW"]),
]


@pytest.mark.parametrize("label,text,want", GUARD, ids=[g[0] for g in GUARD])
def test_sp_configure_only_excuses_its_own_option(label, text, want):
    assert conf(text, "TSQL-CMD-001") == want


# -- 3. EXEC @v ---------------------------------------------------------------------------
def test_exec_of_a_variable_passes_it():
    text = proc("  DECLARE @s NVARCHAR(100) = N'DROP TABLE t';\n  EXEC @s;\n")
    assert context_of(text, "DROP") == "maybe"
    assert conf(text, "TSQL-PRIV-002") == ["REVIEW"]
    text = proc("  DECLARE @s NVARCHAR(100) = N'DROP TABLE t';\n  EXEC @s 'dir';\n")
    assert context_of(text, "DROP") == "maybe"


def test_exec_rc_equals_a_proc_does_not_pass_the_return_variable():
    text = proc("  DECLARE @rc NVARCHAR(100) = N'DROP TABLE t';\n  EXEC @rc = dbo.other;\n")
    assert context_of(text, "DROP") == "inert" and conf(text, "TSQL-PRIV-002") == []
    text = proc("  DECLARE @rc NVARCHAR(100) = N'DROP TABLE t';\n  EXEC @rc = dbo.other N'x';\n")
    assert context_of(text, "DROP") == "inert"
    text = proc("  DECLARE @rc NVARCHAR(100) = N'DROP TABLE t', @s INT;\n  EXEC @rc = @s;\n")
    assert context_of(text, "DROP") == "inert"


# -- 4. keywords in quoted data and nested dynamic SQL --------------------------------------
NEST = [
    ("priv2-data", proc("  EXEC('SELECT ''a;DROP TABLE t'' AS c');\n"), "TSQL-PRIV-002", ["REVIEW"]),
    ("priv2-nested-exec", proc("  EXEC('EXEC(''DROP TABLE t'')');\n"), "TSQL-PRIV-002", ["REVIEW"]),
    ("priv2-after-the-literal-closes", proc("  EXEC('SELECT ''x'' AS c; DROP TABLE t');\n"), "TSQL-PRIV-002", ["CONFIRM"]),
    ("priv2-split-over-two-operands", proc("  EXEC('SELECT ''a;' + 'DROP TABLE t'' AS c');\n"), "TSQL-PRIV-002", ["REVIEW"]),
    ("priv2-split-and-closed-in-another", proc("  EXEC('SELECT ''a'' ' + ', ' + 'DROP TABLE t');\n"), "TSQL-PRIV-002", ["CONFIRM"]),
    ("priv2-four-quotes-in-a-row-open", proc("  EXEC('SELECT ''''''x; DROP TABLE t');\n"), "TSQL-PRIV-002", ["REVIEW"]),
    ("priv2-four-quotes-closed", proc("  EXEC('SELECT '''' ; DROP TABLE t');\n"), "TSQL-PRIV-002", ["CONFIRM"]),
    ("priv2-eight-quotes-closed", proc("  EXEC('SELECT '''''''' ; DROP TABLE t');\n"), "TSQL-PRIV-002", ["CONFIRM"]),
    ("priv2-escaped-inside-data", proc("  EXEC('SELECT ''it''''s; DROP TABLE t'' AS c');\n"), "TSQL-PRIV-002", ["REVIEW"]),
    ("priv2-in-a-variable", proc("  DECLARE @s NVARCHAR(MAX) = N'SELECT ''a;DROP TABLE t''';\n  EXEC(@s);\n"), "TSQL-PRIV-002", ["REVIEW"]),
    ("priv2-concat", proc("  EXEC(CONCAT('SELECT ''a;', 'DROP TABLE t'', 1'));\n"), "TSQL-PRIV-002", ["REVIEW"]),
    ("priv1-data", proc("  EXEC('SELECT ''GRANT CONTROL TO u'' AS c');\n"), "TSQL-PRIV-001", ["REVIEW"]),
    ("priv1-nested-exec", proc("  EXEC('EXEC(''GRANT CONTROL TO u'')');\n"), "TSQL-PRIV-001", ["REVIEW"]),
    ("priv1-after", proc("  EXEC('SELECT ''x'' AS c; GRANT CONTROL TO u');\n"), "TSQL-PRIV-001", ["CONFIRM"]),
    ("cmd-data", proc("  EXEC('SELECT ''EXEC xp_cmdshell 1'' AS c');\n"), "TSQL-CMD-001", ["REVIEW"]),
    ("cmd-nested-exec", proc("  EXEC('EXEC(''EXEC xp_cmdshell ''''dir'''''')');\n"), "TSQL-CMD-001", ["REVIEW"]),
    ("cmd-after", proc("  EXEC('SELECT ''x'' AS c; EXEC xp_cmdshell ''dir''');\n"), "TSQL-CMD-001", ["CONFIRM"]),
    ("oa-data", proc("  EXEC('SELECT ''EXEC sp_OACreate 1'' AS c');\n"), "TSQL-CMD-002", ["REVIEW"]),
    ("oa-nested-exec", proc("  EXEC('EXEC(''EXEC sp_OACreate 1'')');\n"), "TSQL-CMD-002", ["REVIEW"]),
    ("jobstep-in-nested-text", proc("  EXEC('EXEC(''EXEC msdb.dbo.sp_add_jobstep @subsystem = N''''TSQL'''''')');\n"), "TSQL-CMD-002", ["REVIEW"]),
    ("int-data", proc("  EXEC('SELECT ''CREATE PROC x AS'' AS c' + @p);\n"), "TSQL-INT-004", ["REVIEW"]),
    ("int-nested-exec", proc("  EXEC('EXEC(''CREATE PROC x AS '' + ' + @p + ')');\n"), "TSQL-INT-004", ["REVIEW"]),
    ("int-after", proc("  EXEC('SELECT ''x'' AS c; CREATE PROC x AS ' + @p);\n"), "TSQL-INT-004", ["CONFIRM"]),
    ("int-variable-data", proc("  DECLARE @s NVARCHAR(MAX) = N'SELECT ''CREATE PROC x AS '' + ' + @p;\n  EXEC(@s);\n"), "TSQL-INT-004", ["REVIEW"]),
]


@pytest.mark.parametrize("label,text,rid,want", NEST, ids=[s[0] for s in NEST])
def test_keywords_in_quoted_data_are_review_and_never_dropped(label, text, rid, want):
    assert conf(text, rid) == want, [(h.line_no, h.confidence, h.block_note) for h in own(text, rid)]


def test_quoted_data_has_its_note():
    assert NESTED in note(NEST[0][1], "TSQL-PRIV-002")


# -- 5. @subsystem in a variable ----------------------------------------------------------
SUB = [
    ("only-declaration-literal-and-job-step", proc("  DECLARE @sub NVARCHAR(40) = N'TSQL';\n  SET @sub = N'TSQL';\n  " + JS + "@subsystem = @sub, @command = N'x';\n"), []),
    ("fetch", proc("  DECLARE @sub NVARCHAR(40) = N'TSQL';\n  FETCH c INTO @sub;\n  " + JS + "@subsystem = @sub, @command = N'x';\n"), ["REVIEW"]),
    ("output-parameter", proc("  DECLARE @sub NVARCHAR(40) = N'TSQL';\n  EXEC dbo.get_sub @sub OUTPUT;\n  " + JS + "@subsystem = @sub, @command = N'x';\n"), ["REVIEW"]),
    ("copied-from-another-variable", proc("  DECLARE @sub NVARCHAR(40) = N'TSQL', @o NVARCHAR(40);\n  SET @o = @sub;\n  " + JS + "@subsystem = @sub, @command = N'x';\n"), ["REVIEW"]),
    ("select-assignment-from-a-table", proc("  DECLARE @sub NVARCHAR(40) = N'TSQL';\n  SELECT @sub = s FROM t;\n  " + JS + "@subsystem = @sub, @command = N'x';\n"), ["REVIEW"]),
    ("return-code-form", proc("  DECLARE @sub NVARCHAR(40) = N'TSQL';\n  EXEC @sub = dbo.p;\n  " + JS + "@subsystem = @sub, @command = N'x';\n"), ["REVIEW"]),
    ("passed-to-another-procedure", proc("  DECLARE @sub NVARCHAR(40) = N'TSQL';\n  EXEC dbo.use_it @sub;\n  " + JS + "@subsystem = @sub, @command = N'x';\n"), ["REVIEW"]),
    ("used-in-a-where", proc("  DECLARE @sub NVARCHAR(40) = N'TSQL';\n  SELECT 1 FROM t WHERE c = @sub;\n  " + JS + "@subsystem = @sub, @command = N'x';\n"), ["REVIEW"]),
    ("two-job-steps-share-it", proc("  DECLARE @sub NVARCHAR(40) = N'TSQL';\n  " + JS + "@subsystem = @sub, @command = N'x';\n  " + JS + "@step_id = 2, @subsystem = @sub, @command = N'y';\n"), []),
    ("use-in-another-module-does-not-count", proc("  DECLARE @sub NVARCHAR(40) = N'TSQL';\n  " + JS + "@subsystem = @sub, @command = N'x';\n")
     + proc("  DECLARE @sub NVARCHAR(40);\n  FETCH c INTO @sub;\n"), []),
]


@pytest.mark.parametrize("label,text,want", SUB, ids=[s[0] for s in SUB])
def test_subsystem_variable_is_safe_only_when_every_use_is_known(label, text, want):
    assert conf(text, "TSQL-CMD-002") == want


# -- 7. gaps ------------------------------------------------------------------------------
def test_a_longer_name_in_run_text_is_not_xp_cmdshell():
    for name in ("my_xp_cmdshell", "xp_cmdshell2", "@xp_cmdshell", "#xp_cmdshell", "xp_cmdshell_x"):
        assert conf(proc(f"  EXEC('EXEC {name} ''dir''');\n"), "TSQL-CMD-001") == [], name


def test_drop_without_an_object_type_does_not_fire():
    for text in ("  EXEC('DROP');\n", "  EXEC('DROP FOO t');\n", "  EXEC('DROP ' + 'FOO');\n", "  EXEC('SELECT 1; DROP');\n"):
        assert conf(proc(text), "TSQL-PRIV-002") == [], text


@pytest.mark.parametrize("head", ["WHILE", "IF"])
def test_strings_in_a_condition_are_inert_for_every_rule(head):
    text = proc(f"  {head} @p <> 'DROP TABLE t; GRANT x; xp_cmdshell; sp_OACreate; CREATE PROC'\n  PRINT 1;\n")
    assert context_of(text, "DROP") == "inert"
    for rid in ("TSQL-PRIV-001", "TSQL-PRIV-002", "TSQL-CMD-001", "TSQL-CMD-002"):
        assert conf(text, rid) == [], rid
