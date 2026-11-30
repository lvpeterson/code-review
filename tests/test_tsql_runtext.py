"""Task 5 fix round 2: one run text per chain, masked once with mask_tsql. Every rule asks the
same question (where does a source position sit in its run text: code, nested literal or
comment, and is an unknown operand beside it) and keyword pairs are matched on the masked
text. The cases are the confirmed problems of fix round 1 and the named cases of the brief."""
from __future__ import annotations

import pytest

from checks.sqlcode import tsql_rules
from tsql_cases import proc, scan_only, view_of

PARTIAL = tsql_rules.PARTIAL_NOTE
NESTED = tsql_rules.NESTED_NOTE


def hits_of(text, rid):
    return scan_only(rid)(text).hits


def conf(text, rid):
    return sorted({h.confidence for h in hits_of(text, rid)})


def note(text, rid):
    return " ".join((h.block_note or "") for h in hits_of(text, rid))


def ex(expr):
    return proc(f"  EXEC({expr});\n")


# -- the brief's lists --------------------------------------------------------------------
CONFIRM = [
    ("TSQL-PRIV-002", ex("N'SELECT ''a -- b''; DROP TABLE t'")),
    ("TSQL-PRIV-002", ex("N'SELECT 1 -- it''s' + CHAR(10) + N'DROP TABLE t'")),
    ("TSQL-PRIV-002", ex("N'SELECT 1 -- it''s' + NCHAR(10) + N'DROP TABLE t'")),
    ("TSQL-CMD-001", ex("'PRINT ''hi''; EXEC xp_cmdshell ''dir'''")),
    ("TSQL-PRIV-002", proc("  DECLARE @s NVARCHAR(100);\n  SET @s = N'DROP TABLE t';\n  EXEC(@s);\n")),
    ("TSQL-PRIV-001", ex("'GRANT CONTROL TO ' + @p")),
    # 1. a quote inside a comment of the run text
    ("TSQL-CMD-001", ex("N'/* it''s */ PRINT ''x''; EXEC xp_cmdshell ''dir''; /* it''s */ ' + @p")),
    ("TSQL-PRIV-002", ex("N'SELECT 1 /* it''s */; DROP TABLE t'")),
    ("TSQL-PRIV-002", ex("N'SELECT 1 -- it''s' + CHAR(13) + CHAR(10) + N'DROP TABLE t'")),
    # 2. `--` inside a nested literal
    ("TSQL-INT-004", ex("N'SELECT ''a -- b''; CREATE PROC q AS SELECT 1' + @p")),
    ("TSQL-PRIV-001", ex("N'SELECT ''a -- b''; GRANT CONTROL TO u'")),
    ("TSQL-CMD-001", ex("N'SELECT ''a -- b''; EXEC xp_cmdshell ''dir'''")),
    # a comment between the words of a pair counts as a space
    ("TSQL-PRIV-002", ex("N'DROP /* c */ TABLE t'")),
    ("TSQL-PRIV-002", ex("N'DROP -- c' + CHAR(10) + N'TABLE t'")),
    ("TSQL-PRIV-001", ex("N'ALTER /* c */ SERVER /* d */ ROLE r ADD MEMBER u'")),
    ("TSQL-INT-004", ex("N'CREATE /* c */ OR /* d */ ALTER PROC q AS SELECT 1' + @p")),
    # whole words only; known text after the first word
    ("TSQL-PRIV-001", ex("N'GRANT CONTROL TO ' + @p")),
    ("TSQL-PRIV-002", ex("N'DROP ' + N'TABLE ' + @p")),
]

REVIEW = [
    ("TSQL-INT-004", ex("N'CREATE ' + @p + N' PROC q AS SELECT 1'")),
    ("TSQL-INT-004", ex("N'CREATE OR ' + @p + N' PROC q AS SELECT 1'")),
    ("TSQL-INT-004", ex("N'CREATE OR ALTER ' + @p")),
    ("TSQL-PRIV-001", ex("N'GRANT' + @p")),
    ("TSQL-PRIV-001", ex("N'GRANT ' + @p")),
    ("TSQL-PRIV-002", ex("@p + N'DROP TABLE t'")),
    ("TSQL-PRIV-002", ex("'SELECT ''a;DROP TABLE t'' AS c'")),
    ("TSQL-PRIV-002", ex("'EXEC(''DROP TABLE t'')'")),
    ("TSQL-PRIV-002", ex("N'SELECT 1 -- DROP TABLE t'")),
    ("TSQL-PRIV-002", ex("N'SELECT 1 /* /* */ DROP TABLE t */ ' + @p")),
    ("TSQL-PRIV-002", ex("N'SELECT 1 /* DROP TABLE t */'")),
    # 1. a quote in a comment must not end the real literal: the keyword is in nested data
    ("TSQL-CMD-001", ex("N'/* it''s' + N' */ PRINT ''x''; ' + N'SELECT ''EXEC xp_cmdshell dir''; ' + @p")),
    # 2. a keyword in a nested literal after a `--` inside another one
    ("TSQL-INT-004", ex("CONCAT(N'SELECT ''a -- b''; SELECT ''CREATE PROC q AS SELECT 1''; ', @p)")),
    ("TSQL-PRIV-002", ex("N'SELECT ''a -- b''; SELECT ''DROP TABLE t''; ' + @p")),
    # a literal or a comment that never closes
    ("TSQL-PRIV-002", ex("N'SELECT ''x; DROP TABLE t'")),
    ("TSQL-PRIV-002", ex("N'SELECT 1 /* DROP TABLE t'")),
    ("TSQL-PRIV-002", ex("N'SELECT ''x; DROP ' + @p")),
    # an unknown operand beside the keyword
    ("TSQL-PRIV-002", ex("N'DROP TABLE' + @p")),
    ("TSQL-PRIV-002", ex("N'x ' + @p + N'DROP TABLE t'")),
    ("TSQL-PRIV-001", ex("N'x ' + @p + N'GRANT CONTROL TO u'")),
    ("TSQL-CMD-001", ex("@p + N'xp_cmdshell ''dir'''")),
    ("TSQL-CMD-001", ex("N'EXEC xp_cmdshell' + @p")),
    ("TSQL-CMD-002", ex("N'EXEC sp_OACreate' + @p")),
    # the pair is complete but the end is open
    ("TSQL-PRIV-002", proc("  DECLARE @s NVARCHAR(MAX) = N'DROP TABLE';\n  SET @s += @p;\n  EXEC(@s);\n")),
    # first word of a pair, then an unknown operand or an open end
    ("TSQL-PRIV-002", ex("N'DROP ' + @p")),
    ("TSQL-PRIV-002", ex("N'TRUNCATE ' + @p")),
    ("TSQL-PRIV-001", ex("N'ALTER ' + @p")),
    ("TSQL-PRIV-001", ex("N'ALTER SERVER ' + @p")),
    ("TSQL-INT-004", ex("N'ALTER ' + @p")),
]


@pytest.mark.parametrize("rid,text", CONFIRM, ids=[f"{r}-{i}" for i, (r, _t) in enumerate(CONFIRM)])
def test_confirm(rid, text):
    assert conf(text, rid) == ["CONFIRM"], [(h.line_no, h.confidence, h.block_note) for h in hits_of(text, rid)]


@pytest.mark.parametrize("rid,text", REVIEW, ids=[f"{r}-{i}" for i, (r, _t) in enumerate(REVIEW)])
def test_review(rid, text):
    assert conf(text, rid) == ["REVIEW"], [(h.line_no, h.confidence, h.block_note) for h in hits_of(text, rid)]


# -- must not fire -----------------------------------------------------------------------
NONE = [
    ("TSQL-PRIV-002", ex("N'SELECT 1 AS x' + N'DROP TABLE t'")),                   # xDROP
    ("TSQL-PRIV-002", proc("  EXEC dbo.run N'DROP', N'TABLE t';\n")),             # separate arguments
    ("TSQL-PRIV-002", proc("  EXEC dbo.run N'DROP ', N'TABLE t';\n")),
    ("TSQL-PRIV-002", proc("  DECLARE @a NVARCHAR(20) = N'DROP ';\n  EXEC(@a);\n  EXEC dbo.run N'DROP', N'TABLE t';\n")),
    ("TSQL-PRIV-002", proc("  DECLARE @a NVARCHAR(20) = N'DROP ';\n  EXEC(@a);\n")),    # assigned once, run alone
    ("TSQL-PRIV-002", proc("  DECLARE @a NVARCHAR(20);\n  SET @a = N'DROP ';\n  EXEC sp_executesql @a;\n")),
    ("TSQL-PRIV-002", ex("N'DROP ' + N'FOO' + @p")),
    ("TSQL-PRIV-002", ex("N'DROP'")),
    ("TSQL-PRIV-002", ex("N'SELECT 1 AS DROPPED' + @p")),
    ("TSQL-PRIV-001", ex("N'SELECT 1 AS GRANTED' + @p")),
    ("TSQL-CMD-001", ex("N'EXEC my_xp_cmdshell ''dir'''")),
    ("TSQL-INT-004", ex("N'SELECT CREATED ' + @p")),
    ("TSQL-INT-004", ex("N'CREATE ' + N'TABLE ' + @p")),
    ("TSQL-INT-004", ex("N'ALTER ' + N'TABLE t ADD c INT' + @p")),
    ("TSQL-INT-004", ex("N'CREATE PROC q AS SELECT 1'")),                          # nothing joined in
]


@pytest.mark.parametrize("rid,text", NONE, ids=[f"{r}-{i}" for i, (r, _t) in enumerate(NONE)])
def test_does_not_fire(rid, text):
    assert conf(text, rid) == [], [(h.line_no, h.confidence, h.block_note) for h in hits_of(text, rid)]


# -- notes ------------------------------------------------------------------------------
def test_notes():
    assert PARTIAL in note(ex("N'GRANT ' + @p"), "TSQL-PRIV-001")
    assert PARTIAL in note(ex("N'GRANT' + @p"), "TSQL-PRIV-001")
    assert PARTIAL in note(ex("N'CREATE ' + @p + N' PROC q AS SELECT 1'"), "TSQL-INT-004")
    assert NESTED in note(ex("'SELECT ''a;DROP TABLE t'' AS c'"), "TSQL-PRIV-002")
    assert NESTED in note(ex("N'SELECT 1 -- DROP TABLE t'"), "TSQL-PRIV-002") or \
        tsql_rules.COMMENT_NOTE in note(ex("N'SELECT 1 -- DROP TABLE t'"), "TSQL-PRIV-002")


def test_the_comment_note_says_the_operand_could_end_the_comment():
    assert "comment" in tsql_rules.COMMENT_NOTE


# -- an unknown operand is assumed not to open or close a literal or a comment ----------
def test_unknown_operand_does_not_change_the_state():
    assert conf(ex("N'SELECT ''a'' ' + @p + N'; DROP TABLE t'"), "TSQL-PRIV-002") == ["CONFIRM"]
    assert conf(ex("N'SELECT /* ' + @p + N' */ 1; DROP TABLE t'"), "TSQL-PRIV-002") == ["CONFIRM"]


# -- statement start is decided on the masked run text ---------------------------------
@pytest.mark.parametrize("sql,want", [
    ("SELECT 1; DROP TABLE t", "CONFIRM"),
    ("DROP TABLE t", "CONFIRM"),
    ("IF 1 = 1 DROP TABLE t", "CONFIRM"),
    ("BEGIN DROP TABLE t END", "CONFIRM"),
    ("SELECT 1 DROP TABLE t", "CONFIRM"),
    ("SELECT [DROP TABLE] FROM t", "REVIEW"),
    ("SELECT x AS DROP_TABLE_X, DROP TABLE t", "CONFIRM"),
    ("SELECT '1; DROP TABLE t'", "REVIEW"),
])
def test_statement_start(sql, want):
    text = ex("N'" + sql.replace("'", "''") + "'")
    assert conf(text, "TSQL-PRIV-002") == [want]


def test_not_start_note_for_a_keyword_that_cannot_start_a_statement():
    text = ex("N'SELECT [DROP TABLE] FROM t'")
    assert tsql_rules.NOT_START_NOTE in note(text, "TSQL-PRIV-002")


# -- the sp_configure guard works on the masked run text --------------------------------
@pytest.mark.parametrize("sql,want", [
    ("EXEC sp_configure ''xp_cmdshell'', 1", []),
    ("EXEC sp_configure @configname = ''xp_cmdshell'', @configvalue = 1", []),
    ("EXEC sp_configure @configname = N''xp_cmdshell'', 1", []),
    ("EXEC sp_configure xp_cmdshell, 1", []),
    ("EXEC sp_configure ''show advanced options'', 1; EXEC xp_cmdshell ''dir''", ["CONFIRM"]),
    ("EXEC sp_configure ''x'', ''xp_cmdshell''", ["REVIEW"]),
    ("EXEC sp_configure ''xp_cmdshell extra'', 1", ["REVIEW"]),
    ("EXEC sp_configure /* c */ ''xp_cmdshell'', 1", []),
    ("SELECT ''EXEC sp_configure ''''xp_cmdshell'''', 1''", ["REVIEW"]),
    ("GRANT EXECUTE ON xp_cmdshell TO u", []),
])
def test_sp_configure_in_run_text(sql, want):
    assert conf(ex("N'" + sql + "'"), "TSQL-CMD-001") == want


# -- CMD-002 -------------------------------------------------------------------------------
def test_oacreate_and_job_step_in_run_text():
    assert conf(ex("N'EXEC sp_OACreate ''x'', @o OUT'"), "TSQL-CMD-002") == ["REVIEW"]
    assert conf(ex("N'EXEC sp_OA' + N'Create ''x'', @o OUT'"), "TSQL-CMD-002") == ["REVIEW"]
    safe = ex("N'EXEC msdb.dbo.sp_add_jobstep @job_name = N''j'', @subsystem = N''TSQL'', @command = N''x'''")
    assert conf(safe, "TSQL-CMD-002") == []
    danger = ex("N'EXEC msdb.dbo.sp_add_jobstep @job_name = N''j'', @subsystem = N''PowerShell'', @command = N''x'''")
    assert conf(danger, "TSQL-CMD-002") == ["REVIEW"]
    # a later statement's @subsystem does not excuse this job step
    two = ex("N'EXEC msdb.dbo.sp_add_jobstep @job_name = N''j'', @command = N''x''; "
             "SELECT ''@subsystem = N''''TSQL'''''")
    assert conf(two, "TSQL-CMD-002") == ["REVIEW"]
    # a @subsystem inside a comment is no subsystem: the real one still decides
    hidden = ex("N'EXEC msdb.dbo.sp_add_jobstep /* @subsystem = N''TSQL'' */ @subsystem = N''PowerShell'', @command = N''x'''")
    assert conf(hidden, "TSQL-CMD-002") == ["REVIEW"]
    hidden = ex("N'EXEC msdb.dbo.sp_add_jobstep @job_name = N''j'' -- @subsystem = N''PowerShell''' + CHAR(10) + N', @subsystem = N''TSQL'''")
    assert conf(hidden, "TSQL-CMD-002") == []
    split = ex("N'EXEC msdb.dbo.sp_add_job' + N'step @job_name = N''j'', @subsystem = N''PowerShell'''")
    assert conf(split, "TSQL-CMD-002") == ["REVIEW"]


# -- a run text keeps its calls apart ---------------------------------------------------
def test_arguments_of_one_call_are_separate_texts():
    assert conf(proc("  EXEC dbo.run N'DROP', N'TABLE t';\n"), "TSQL-PRIV-002") == []
    assert conf(proc("  EXEC dbo.run @a = N'DROP ', @b = N'TABLE t';\n"), "TSQL-PRIV-002") == []
    assert conf(proc("  EXEC sp_executesql N'DROP ', N'TABLE t';\n"), "TSQL-PRIV-002") == []


# -- the trigger sees every split the run text joins ------------------------------------
SPLITS = [
    "'DR' + 'OP TABLE t'",
    "N'DR' + N'OP TABLE t'",
    "N'D' + N'R' + N'O' + N'P TABLE t'",
    "CONCAT(N'DR', N'OP TABLE t')",
    "CONCAT(N'DR', CONCAT(N'OP', N' TABLE t'))",
    "CONCAT_WS(N'', N'DR', N'OP TABLE t')",
    "N'DR' /* a comment between the pieces */ + N'OP TABLE t'",
    "N'DR'\n  +\n  N'OP TABLE t'",
    "N'DR' + CHAR(79) + N'P TABLE t'",
    "N'DR' + NCHAR(79) + N'P TABLE t'",
    "N'DR' + N'' + N'OP TABLE t'",
]


@pytest.mark.parametrize("expr", SPLITS)
def test_a_keyword_split_between_literals_is_found(expr):
    got = conf(ex(expr), "TSQL-PRIV-002")
    assert got in (["CONFIRM"], ["REVIEW"]), (expr, got)


@pytest.mark.parametrize("expr", SPLITS[:8])
def test_the_split_hit_is_on_the_line_of_the_string(expr):
    text = proc("  SET @p = N'x';\n  EXEC(\n    " + expr.replace("\n", "\n    ") + ");\n")
    hs = hits_of(text, "TSQL-PRIV-002")
    assert [h.confidence for h in hs] == ["CONFIRM"]
    first = text.splitlines().index("  EXEC(") + 2          # the line of the first piece
    assert hs[0].line_no == first, (hs[0].line_no, first)


def test_split_over_lines_reports_the_line_of_the_first_letter():
    text = proc("  EXEC(N'SELECT 1; ' +\n       N'DR' +\n       N'OP TABLE t');\n")
    (h,) = hits_of(text, "TSQL-PRIV-002")
    assert "N'DR'" in h.line


# -- the position map -------------------------------------------------------------------
def test_run_at_places_a_source_position_in_its_run_text():
    from checks.sqlcode.tsql_index import index
    text = ex("N'SELECT ''a'' -- c' + CHAR(10) + N'DROP TABLE ' + @p")
    view = view_of(text)
    idx = index(view)
    pos = view.joined_cm.index("DROP TABLE")
    place = idx.place(pos, len("DROP TABLE"), 0)
    assert place is not None
    assert place.kind == "code" and not place.beside
    assert place.run.text[place.off:place.off + 10] == "DROP TABLE"
    assert place.run.src[place.off] == pos
    q = view.joined_cm.index("''a''") + 2
    nested = idx.place(q, 1, 0)
    assert nested.kind == "nested"
    c = view.joined_cm.index("-- c") + 3
    assert idx.place(c, 1, 0).kind == "comment"


def test_place_reports_an_unknown_operand_beside_the_keyword():
    from checks.sqlcode.tsql_index import index
    for expr, beside in [("@p + N'DROP TABLE t'", True), ("N'DROP TABLE' + @p", True),
                         ("N'x ' + @p + N' DROP TABLE t'", False), ("N'DROP TABLE t'", False)]:
        view = view_of(ex(expr))
        pos = view.joined_cm.index("DROP TABLE")
        place = index(view).place(pos, len("DROP TABLE"), 0)
        assert place.beside is beside, expr


def test_place_returns_none_outside_a_string():
    from checks.sqlcode.tsql_index import index
    view = view_of(ex("N'x' + @p"))
    assert index(view).place(view.joined_cm.index("@p"), 2, 0) is None


# -- the end is open when the text can be extended, also through a copy -----------------
def test_a_variable_copied_into_an_extended_one_has_an_open_end():
    text = proc("  DECLARE @s NVARCHAR(MAX) = N'DROP ', @t NVARCHAR(MAX);\n  SET @t = @s;\n  SET @t += @p;\n  EXEC(@t);\n")
    assert conf(text, "TSQL-PRIV-002") == ["REVIEW"]
    closed = proc("  DECLARE @s NVARCHAR(MAX) = N'DROP ', @t NVARCHAR(MAX);\n  SET @t = @s;\n  EXEC(@t);\n")
    assert conf(closed, "TSQL-PRIV-002") == []


def test_the_position_map_points_at_the_same_characters():
    from checks.sqlcode.tsql_index import index
    for expr in [e for e in SPLITS if "CHAR" not in e] + ["N'it''s -- ''x'' ' + @p + N'DROP TABLE t'",
                                                          "CONCAT_WS(N'--', N'a''b', @p, N'''')"]:
        view = view_of(ex(expr))
        idx = index(view)
        pos = next(p for p in range(view.joined_cm.index("EXEC("), len(view.joined_cm)) if idx.in_string(p))
        run = idx.run_at(pos, 0)
        assert run is not None and len(run.src) == len(run.text), expr
        for s, t in zip(run.src, run.text):
            assert s < 0 or view.joined_cm[s] == t, (expr, s, t)
        assert all(run.by_src[s] == i for i, s in enumerate(run.src) if s >= 0 and run.src.index(s) == i)


def test_a_chain_over_4000_characters_is_review_wherever_the_keyword_is():
    long = " + N'x'" * 1500
    for expr in ("N'DROP TABLE t'" + long + " + @p", "N'x'" + long + " + N'DROP TABLE t' + @p"):
        assert conf(ex(expr), "TSQL-PRIV-002") == ["REVIEW"], expr[:30]
    var = proc("  DECLARE @s NVARCHAR(MAX) = N'DROP TABLE t'" + long + " + @p;\n  EXEC(@s);\n")
    assert conf(var, "TSQL-PRIV-002") == ["REVIEW"]
    assert conf(ex("N'DROP TABLE t' + @p"), "TSQL-PRIV-002") == ["CONFIRM"]


# -- fix round 3: test gaps ---------------------------------------------------------------
def test_the_trigger_join_allows_three_literal_boundaries():
    text = proc("  DECLARE @x NVARCHAR(100) = N'D' + N'' + N'' + N'ROP TABLE t';\n  EXEC dbo.run @x;\n")
    assert conf(text, "TSQL-PRIV-002") == ["REVIEW"]
    ok = proc("  DECLARE @x NVARCHAR(100) = N'D' + N'' + N'' + N'ROP TABLE t';\n  EXEC(@x);\n")
    assert conf(ok, "TSQL-PRIV-002") == ["CONFIRM"]
    two = proc("  DECLARE @x NVARCHAR(100) = N'D' + N'' + N'ROP TABLE t';\n  EXEC dbo.run @x;\n")
    assert conf(two, "TSQL-PRIV-002") == ["REVIEW"]


COMMENTED = [
    ("TSQL-PRIV-001", "N'SELECT 1 /* GRANT CONTROL TO u */'"),
    ("TSQL-PRIV-001", "N'SELECT 1 -- ALTER ROLE r ADD MEMBER u'"),
    ("TSQL-PRIV-001", "N'SELECT 1 /* ALTER /* x */ SERVER ROLE r ADD MEMBER u */'"),
    ("TSQL-PRIV-002", "N'SELECT 1 /* DROP TABLE t */'"),
    ("TSQL-PRIV-002", "N'SELECT 1 -- TRUNCATE TABLE t'"),
    ("TSQL-PRIV-002", "N'/* /* */ DROP /* a */ VIEW v */ ' + @p"),
    ("TSQL-INT-004", "N'/* CREATE PROC p AS SELECT 1 */ ' + @p"),
    ("TSQL-INT-004", "N'SELECT 1 -- CREATE OR ALTER FUNCTION f() RETURNS INT AS RETURN 1' + CHAR(10) + @p"),
    ("TSQL-INT-004", "N'/* ALTER TRIGGER tr ON t AS SELECT 1 */' + @p"),
]


@pytest.mark.parametrize("rid,expr", COMMENTED, ids=[f"{r}-{i}" for i, (r, _e) in enumerate(COMMENTED)])
def test_a_keyword_pair_inside_a_comment_is_review(rid, expr):
    assert conf(ex(expr), rid) == ["REVIEW"]
    assert tsql_rules.COMMENT_NOTE in note(ex(expr), rid)
