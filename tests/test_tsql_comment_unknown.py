"""Task 5 fix round 4: a comment in the gap after a keyword (or after the first part of a pair)
that holds an unknown operand is unknown text. The comment-masked text shows such a comment as
blanks, so the keyword looked finished; but the operand can end the comment and supply the rest
of the statement. So `N'DROP -- c' + @p`, `N'DROP /* c' + @p`, `N'GRANT -- c' + @p` and
`N'DROP ' + (N'-- c' + @p)` are REVIEW, for every rule that reads what follows a keyword: the
first parts of PRIV-001, PRIV-002 and INT-004, the whole pair across such a comment, the
sp_configure guard and the GRANT/DENY/REVOKE excuse of CMD-001, and the @subsystem of a job step.
The expected result of every case comes from how the text is written."""
from __future__ import annotations

import pytest

from tsql_cases import proc, scan_only


def ex(expr):
    return proc(f"  EXEC({expr});\n")


def var(expr):
    return proc(f"  DECLARE @s NVARCHAR(MAX) = {expr};\n  EXEC(@s);\n")


def spexec(expr):
    return proc(f"  DECLARE @s NVARCHAR(MAX) = {expr};\n  EXEC sp_executesql @s;\n")


FORMS = {"direct": ex, "var": var, "spexec": spexec}


def conf(text, rid):
    return sorted({h.confidence for h in scan_only(rid)(text).hits})


# the first part of a pair (or GRANT) of each rule
FIRSTS = [
    ("TSQL-PRIV-002", "DROP"), ("TSQL-PRIV-002", "TRUNCATE"),
    ("TSQL-PRIV-001", "ALTER"), ("TSQL-PRIV-001", "ALTER SERVER"), ("TSQL-PRIV-001", "GRANT"),
    ("TSQL-INT-004", "CREATE"), ("TSQL-INT-004", "CREATE OR"), ("TSQL-INT-004", "CREATE OR ALTER"),
    ("TSQL-INT-004", "ALTER"),
]

# the text after the keyword `{k}`: a comment with an unknown operand (`@p`) in it, written in many
# shapes. Every one is REVIEW: the operand can end the comment and supply the rest.
GAPS = [
    "N'{k} -- c' + @p",                                      # line comment, open at the operand
    "N'{k} /* c' + @p",                                      # block comment, open at the operand
    "N'{k} /* c ' + @p + N' */'",                            # closed after the operand, nothing follows
    "N'{k} /* c ' + @p + N' */ foo'",                        # closed after the operand, known text follows
    "N'{k} /* c' + @p + N' */ foo'",                         # starts in one piece, ends in another
    "N'{k} /* a */ -- b' + @p",                              # the second of two comments
    "N'{k} /* a */ /* b' + @p",
    "N'{k} -- a' + CHAR(10) + N'/* b' + @p",                 # a line comment, a line break, a block comment
    "N'{k} -- a' + CHAR(10) + N'-- b' + @p",
    "N'{k} /* /* c */ ' + @p",                               # nested: the operand is in the outer comment
    "N'{k} /* /* ' + @p + N' */ */ foo'",                    # nested: the operand is in the inner one
    "N'{k} /* a /* b */ ' + @p + N' */ foo'",
    "N'{k} ' + (N'-- c' + @p)",                              # the comment comes from a parenthesis
    "N'{k} ' + (N'/* c' + @p + N' */')",
    "CONCAT(N'{k} -- c', @p)",
    "CONCAT_WS(N' ', N'{k}', N'-- c', @p)",
    "N'{k}' + N' ' + N'/*' + @p",
]


@pytest.mark.parametrize("form", sorted(FORMS))
@pytest.mark.parametrize("gap", range(len(GAPS)))
@pytest.mark.parametrize("rid,kw", FIRSTS, ids=[f"{r[5:]}-{k.replace(' ', '_')}" for r, k in FIRSTS])
def test_a_comment_with_an_unknown_operand_after_a_first_part_is_review(rid, kw, gap, form):
    text = FORMS[form](GAPS[gap].format(k=kw))
    assert conf(text, rid) == ["REVIEW"], (rid, kw, GAPS[gap], form)


# the brief's examples, as the controller's re-review ran them
BRIEF = [
    ("TSQL-PRIV-002", "N'DROP ' + (N'-- c' + @p)", ["REVIEW"]),
    ("TSQL-INT-004", "N'CREATE ' + (N'-- c' + @p)", ["REVIEW"]),
    ("TSQL-PRIV-002", "N'DROP -- c' + @p", ["REVIEW"]),
    ("TSQL-INT-004", "N'CREATE -- c' + @p", ["REVIEW"]),
    ("TSQL-PRIV-001", "N'GRANT -- c' + @p", ["REVIEW"]),
    ("TSQL-PRIV-001", "N'GRANT /* c' + @p", ["REVIEW"]),
    ("TSQL-PRIV-002", "N'DROP /* c' + @p", ["REVIEW"]),
]


@pytest.mark.parametrize("rid,expr,want", BRIEF, ids=range(len(BRIEF)))
def test_brief_examples(rid, expr, want):
    assert conf(ex(expr), rid) == want


# -- a whole pair across a comment with an unknown operand --------------------------------------
# DROP /* @p */ TABLE t: the pair matches (the masked text shows the comment as a blank) and it is
# in code. But the operand can end the comment early and put anything between the words, so the
# text is not known to be DROP TABLE; the same pair split by a code operand (`DROP @p TABLE`) is
# not a pair at all. It is kept as REVIEW (partial) and never dropped: DROP is a keyword either
# way, and a CONFIRM must be right.
PAIRS_ACROSS = [
    ("TSQL-PRIV-002", "N'DROP /* ' + @p + N' */ TABLE t'"),
    ("TSQL-PRIV-002", "N'DROP -- ' + @p + CHAR(10) + N'TABLE t'"),
    ("TSQL-PRIV-002", "N'TRUNCATE /* /* ' + @p + N' */ */ TABLE t'"),
    ("TSQL-PRIV-002", "N'DROP /* a */ /* ' + @p + N' */ VIEW v'"),
    ("TSQL-PRIV-001", "N'ALTER /* ' + @p + N' */ ROLE r ADD MEMBER u'"),
    ("TSQL-PRIV-001", "N'ALTER SERVER /* ' + @p + N' */ ROLE r ADD MEMBER u'"),
    ("TSQL-PRIV-001", "N'ALTER /* ' + @p + N' */ SERVER ROLE r ADD MEMBER u'"),
    ("TSQL-INT-004", "N'CREATE /* ' + @p + N' */ PROC q AS SELECT 1'"),
    ("TSQL-INT-004", "N'CREATE OR /* ' + @p + N' */ ALTER FUNCTION f'"),
    ("TSQL-INT-004", "N'CREATE /* ' + @p + N' */ OR ALTER PROC q AS SELECT 1'"),
    ("TSQL-INT-004", "N'CREATE OR ALTER -- ' + @p + CHAR(10) + N'TRIGGER tr ON t AS SELECT 1'"),
    ("TSQL-INT-004", "N'ALTER /* ' + @p + N' */ ASSEMBLY a'"),
    # the same without a whole pair behind it: the first part is followed by unknown text
    ("TSQL-INT-004", "N'CREATE /* ' + @p + N' */ OR ALTER'"),
    ("TSQL-INT-004", "N'CREATE OR /* ' + @p + N' */ ALTER'"),
    ("TSQL-PRIV-001", "N'ALTER /* ' + @p + N' */ SERVER'"),
]


@pytest.mark.parametrize("form", sorted(FORMS))
@pytest.mark.parametrize("rid,expr", PAIRS_ACROSS, ids=range(len(PAIRS_ACROSS)))
def test_a_pair_across_a_comment_with_an_unknown_operand_is_review(rid, expr, form):
    assert conf(FORMS[form](expr), rid) == ["REVIEW"], (rid, expr, form)


# -- what stays as it was ---------------------------------------------------------------------
CONFIRM = [
    ("TSQL-PRIV-002", "N'DROP -- c' + CHAR(10) + N'TABLE t'"),               # all known text
    ("TSQL-PRIV-002", "N'DROP /* c */ TABLE t'"),
    ("TSQL-PRIV-002", "N'DROP /* a */ -- b' + CHAR(10) + N'TABLE t'"),
    ("TSQL-PRIV-002", "N'DROP TABLE ' + @p"),
    ("TSQL-PRIV-002", "N'DROP TABLE t /* ' + @p"),                           # after the pair
    ("TSQL-PRIV-002", "N'DROP TABLE t -- ' + @p"),
    ("TSQL-PRIV-002", "N'/* ' + @p + N' */ DROP TABLE t'"),                   # before the keyword
    ("TSQL-PRIV-002", "N'SELECT 1 /* ' + @p + N' */; DROP TABLE t'"),
    ("TSQL-PRIV-002", "N'-- ' + @p + CHAR(10) + N'DROP TABLE t'"),
    ("TSQL-PRIV-001", "N'GRANT /* c */ CONTROL TO u'"),
    ("TSQL-PRIV-001", "N'GRANT CONTROL TO u /* ' + @p"),
    ("TSQL-PRIV-001", "N'ALTER /* c */ SERVER /* d */ ROLE r ADD MEMBER u'"),
    ("TSQL-INT-004", "N'CREATE /* c */ PROC q AS ' + @p"),
    ("TSQL-INT-004", "N'CREATE PROC q AS ' + @p + N' /* ' + @p"),
    ("TSQL-INT-004", "N'/* ' + @p + N' */ CREATE PROC q AS SELECT 1'"),
    ("TSQL-CMD-001", "N'/* ' + @p + N' */ EXEC xp_cmdshell ''dir'''"),
    ("TSQL-CMD-001", "N'EXEC sp_configure /* ' + @p + N' */ ''show advanced options'', 1; EXEC xp_cmdshell ''dir'''"),
]


@pytest.mark.parametrize("form", ["direct", "var"])
@pytest.mark.parametrize("rid,expr", CONFIRM, ids=range(len(CONFIRM)))
def test_known_text_and_comments_outside_the_gap_stay_confirm(rid, expr, form):
    assert conf(FORMS[form](expr), rid) == ["CONFIRM"], (rid, expr, form)


NONE = [
    ("TSQL-PRIV-002", "N'DROP -- c'"),                                       # closed end: nothing can follow
    ("TSQL-PRIV-002", "N'DROP /* c'"),
    ("TSQL-PRIV-002", "N'DROP /* c */'"),
    ("TSQL-PRIV-002", "N'DROP -- c' + CHAR(10)"),
    ("TSQL-PRIV-002", "N'DROP /* c */ foo' + @p"),                           # known text after the first part
    ("TSQL-PRIV-002", "N'DROP -- c' + CHAR(10) + N'foo' + @p"),
    ("TSQL-PRIV-002", "N'DROP /* a */ /* b */ foo' + @p"),
    ("TSQL-PRIV-001", "N'ALTER /* c */ TABLE t ADD c INT' + @p"),
    ("TSQL-INT-004", "N'CREATE -- c' + CHAR(10) + N'TABLE t' + @p"),
    ("TSQL-INT-004", "N'CREATE /* c */ TABLE ' + @p"),
    ("TSQL-INT-004", "N'CREATE -- c'"),
    ("TSQL-INT-004", "N'ALTER /* c' "),
    ("TSQL-CMD-001", "N'EXEC sp_configure /* c */ ''xp_cmdshell'', 0'"),     # the guard still applies
    ("TSQL-CMD-001", "N'EXEC sp_configure /* c */ xp_cmdshell, 1'"),
    ("TSQL-CMD-001", "N'EXEC sp_configure -- c' + CHAR(10) + N'xp_cmdshell, 1'"),
    ("TSQL-CMD-001", "N'EXEC sp_configure @configname = /* c */ N''xp_cmdshell'', @configvalue = 0'"),
    ("TSQL-CMD-001", "N'GRANT /* c */ EXECUTE ON xp_cmdshell TO u'"),         # the excuse still applies
    ("TSQL-CMD-001", "N'REVOKE -- c' + CHAR(10) + N'EXECUTE ON xp_cmdshell FROM u'"),
    ("TSQL-CMD-001", "N'DENY /* a */ /* b */ EXECUTE ON xp_cmdshell TO u'"),
    ("TSQL-CMD-002", "N'EXEC msdb.dbo.sp_add_jobstep @subsystem = /* c */ N''TSQL''' "),
    ("TSQL-CMD-002", "N'EXEC msdb.dbo.sp_add_jobstep @subsystem /* c */ = N''TSQL''' "),
    ("TSQL-CMD-002", "N'EXEC msdb.dbo.sp_add_jobstep @subsystem = N''TSQL''' + @p"),
]


@pytest.mark.parametrize("form", ["direct", "var"])
@pytest.mark.parametrize("rid,expr", NONE, ids=range(len(NONE)))
def test_no_hit_stays_no_hit(rid, expr, form):
    assert conf(FORMS[form](expr), rid) == [], (rid, expr, form)


# -- the open end -------------------------------------------------------------------------------
def test_an_open_end_inside_a_comment_is_unknown_text():
    for first, rid in (("DROP", "TSQL-PRIV-002"), ("ALTER", "TSQL-PRIV-001"), ("CREATE", "TSQL-INT-004")):
        for comment in ("-- c", "/* c", "/* /* c */", "/* a */ -- c"):
            text = proc(f"  DECLARE @s NVARCHAR(MAX) = N'{first} {comment}';\n  SET @s += @p;\n  EXEC(@s);\n")
            assert conf(text, rid) == ["REVIEW"], (first, comment)
            # a closed end: nothing can follow
            text = proc(f"  DECLARE @s NVARCHAR(MAX) = N'{first} {comment}';\n  EXEC(@s);\n")
            assert conf(text, rid) == [], (first, comment)
    # `+=` after the comment, an unknown operand inside it
    text = proc("  DECLARE @s NVARCHAR(MAX) = N'DROP /* ' + @p + N' */';\n  EXEC(@s);\n")
    assert conf(text, "TSQL-PRIV-002") == ["REVIEW"]
    text = proc("  DECLARE @a NVARCHAR(MAX) = N'DROP -- c', @b NVARCHAR(MAX) = N'TABLE t';\n  EXEC(@a + @b);\n")
    assert conf(text, "TSQL-PRIV-002") == ["REVIEW"]


def test_int_004_first_part_ends_one_assignment_and_the_rest_is_added_by_another():
    for first in ("CREATE", "CREATE OR", "CREATE OR ALTER", "ALTER"):
        for tail in ("-- c", "/* c", "/* ' + QUOTENAME(@x) + N'", "-- ' + QUOTENAME(@x) + N'"):
            text = proc(f"  DECLARE @s NVARCHAR(MAX) = N'{first} {tail}';\n"
                        "  SET @s += N' PROC p AS ' + @p;\n  EXEC(@s);\n")
            assert conf(text, "TSQL-INT-004") == ["REVIEW"], (first, tail)


def test_int_004_first_part_then_an_unknown_operand_that_is_no_taint_on_its_own():
    # `CREATE ` + QUOTENAME(@x) ends the first assignment in an unknown operand; the second
    # assignment is the tainted one. The first part is followed by unknown text either way.
    for first in ("CREATE", "CREATE OR", "CREATE OR ALTER", "ALTER"):
        text = proc(f"  DECLARE @s NVARCHAR(MAX) = N'{first} ' + QUOTENAME(@x);\n"
                    "  SET @s += N'PROC p AS ' + @p;\n  EXEC(@s);\n")
        assert conf(text, "TSQL-INT-004") == ["REVIEW"], first
        # nothing tainted is added: no hit
        text = proc(f"  DECLARE @s NVARCHAR(MAX) = N'{first} ' + QUOTENAME(@x);\n  EXEC(@s);\n")
        assert conf(text, "TSQL-INT-004") == [], first
    # a whole pair followed by known text in another assignment is not partial
    text = proc("  DECLARE @s NVARCHAR(MAX) = N'CREATE TABLE ' + QUOTENAME(@x);\n"
                "  SET @s += N' (c INT)' + @p;\n  EXEC(@s);\n")
    assert conf(text, "TSQL-INT-004") == []


# -- the sp_configure guard and the GRANT/DENY/REVOKE excuse -------------------------------------
GUARD = [
    "N'EXEC sp_configure /* ' + @p + N' */ xp_cmdshell, 1'",
    "N'EXEC sp_configure /* ' + @p + N' */ ''xp_cmdshell'', 1'",
    "N'EXEC sp_configure -- ' + @p + CHAR(10) + N'xp_cmdshell, 1'",
    "N'EXEC sp_configure -- ' + @p + CHAR(10) + N'''xp_cmdshell'', 1'",
    "N'EXEC sp_configure @configname = /* ' + @p + N' */ xp_cmdshell, @configvalue = 1'",
    "N'EXEC sp_configure @configname = /* ' + @p + N' */ N''xp_cmdshell'', @configvalue = 1'",
    "N'EXEC sp_configure /* a */ /* ' + @p + N' */ xp_cmdshell, 1'",
    "N'EXEC sp_configure /* /* ' + @p + N' */ */ xp_cmdshell, 1'",
    "N'EXEC sp_configure /* c' + @p + N' */ xp_cmdshell, 1'",
    "N'EXEC sp_configure ' + (N'/* c' + @p + N' */') + N' xp_cmdshell, 1'",
    # GRANT, DENY and REVOKE
    "N'GRANT /* ' + @p + N' */ EXECUTE ON xp_cmdshell TO u'",
    "N'DENY /* ' + @p + N' */ EXECUTE ON xp_cmdshell TO u'",
    "N'REVOKE /* ' + @p + N' */ EXECUTE ON xp_cmdshell FROM u'",
    "N'REVOKE -- ' + @p + CHAR(10) + N'EXECUTE ON xp_cmdshell FROM u'",
    "N'GRANT EXECUTE /* ' + @p + N' */ ON xp_cmdshell TO u'",
    "N'GRANT EXECUTE ON /* a */ -- b' + @p + CHAR(10) + N'xp_cmdshell TO u'",
    "N'GRANT EXECUTE ON /* /* ' + @p + N' */ */ xp_cmdshell TO u'",
]


@pytest.mark.parametrize("form", ["direct", "var"])
@pytest.mark.parametrize("expr", GUARD, ids=range(len(GUARD)))
def test_a_comment_with_an_unknown_operand_never_makes_an_excuse_apply(expr, form):
    assert conf(FORMS[form](expr), "TSQL-CMD-001") == ["REVIEW"], (expr, form)


def test_the_guard_is_not_applied_to_a_real_call_after_an_unknown_comment():
    # `EXEC sp_configure /* @p */ xp_cmdshell`: @p can be `*/ 'x' EXEC /*`, which is a call
    for expr in GUARD[:9]:
        assert conf(ex(expr), "TSQL-CMD-001") != [], expr


# -- the job step -----------------------------------------------------------------------------
JOBSTEP = [
    "N'EXEC msdb.dbo.sp_add_jobstep @subsystem = /* ' + @p + N' */ N''TSQL'''",
    "N'EXEC msdb.dbo.sp_add_jobstep @subsystem /* ' + @p + N' */ = N''TSQL'''",
    "N'EXEC msdb.dbo.sp_add_jobstep @subsystem = -- ' + @p + CHAR(10) + N'N''TSQL'''",
    "N'EXEC msdb.dbo.sp_update_jobstep @subsystem = /* a */ /* ' + @p + N' */ N''SSIS'''",
    "N'EXEC msdb.dbo.sp_add_jobstep @subsystem = /* /* ' + @p + N' */ */ N''TSQL'''",
    # the value itself is cut short by an unknown operand: `Cmd` + `Exec`
    "N'EXEC msdb.dbo.sp_add_jobstep @subsystem = N''Cmd' + @p + N''''",
    "N'EXEC msdb.dbo.sp_add_jobstep @subsystem = N''Power' + @p",
    "N'EXEC msdb.dbo.sp_add_jobstep @subsystem = N''T' + @p + N''''",
]


@pytest.mark.parametrize("form", ["direct", "var"])
@pytest.mark.parametrize("expr", JOBSTEP, ids=range(len(JOBSTEP)))
def test_a_job_step_subsystem_cut_by_an_unknown_comment_or_operand_is_kept(expr, form):
    assert conf(FORMS[form](expr), "TSQL-CMD-002") == ["REVIEW"], (expr, form)


# -- INT-004: comments between the words of the pair (a gap the random tests did not cover) ----
INT_FIRSTS = ["CREATE", "CREATE OR ALTER", "ALTER"]
INT_TYPES = ["PROC", "PROCEDURE", "FUNCTION", "TRIGGER", "ASSEMBLY"]
INT_SEPS = ["/* c */", "/**/", "/* a */ /* b */", "/* /* n */ */", "/* c */ /* d */ /* e */"]


@pytest.mark.parametrize("form", ["direct", "var", "spexec"])
@pytest.mark.parametrize("sep", range(len(INT_SEPS)))
@pytest.mark.parametrize("typ", INT_TYPES)
@pytest.mark.parametrize("first", INT_FIRSTS)
def test_int_004_comments_between_the_words_of_the_pair(first, typ, sep, form):
    words = first.split() + [typ]
    glue = f" {INT_SEPS[sep]} "
    expr = "N'" + glue.join(words) + " x AS ' + @p"
    assert conf(FORMS[form](expr), "TSQL-INT-004") == ["CONFIRM"], (expr, form)
    # an unknown operand in one of the comments: REVIEW
    gap = f" /* ' + @p + N' */ "
    expr = "N'" + gap.join(words) + " x AS SELECT 1'"
    assert conf(FORMS[form](expr), "TSQL-INT-004") == ["REVIEW"], (expr, form)


@pytest.mark.parametrize("first", INT_FIRSTS)
@pytest.mark.parametrize("typ", ["PROC", "FUNCTION"])
def test_int_004_line_comments_between_the_words_of_the_pair(first, typ):
    words = first.split() + [typ]
    glue = " -- c' + CHAR(10) + N'"
    expr = "N'" + glue.join(words) + " x AS ' + @p"
    for form in FORMS.values():
        assert conf(form(expr), "TSQL-INT-004") == ["CONFIRM"], expr
    glue = " -- ' + @p + CHAR(10) + N'"
    expr = "N'" + glue.join(words) + " x AS SELECT 1'"
    for form in FORMS.values():
        assert conf(form(expr), "TSQL-INT-004") == ["REVIEW"], expr


# -- test gaps of round 3: parentheses -----------------------------------------------------
def test_a_plus_inside_a_parenthesised_subquery_stays_one_unknown_operand():
    # `(SELECT N'a' + N'; CREATE PROC ...')` is a subquery: its literals are data, not run text
    t = ex("N'x' + (SELECT N'a' + N'; CREATE PROC q AS SELECT 1') + @p")
    assert conf(t, "TSQL-INT-004") == []
    t = ex("N'x' + (SELECT TOP 1 N'a' + N'; CREATE PROC q AS SELECT 1') + @p")
    assert conf(t, "TSQL-INT-004") == []
    t = var("N'x' + (SELECT N'a' + N'; CREATE PROC q AS SELECT 1') + @p")
    assert conf(t, "TSQL-INT-004") == []
    # taint is still there
    assert conf(ex("N'x' + (SELECT N'a' + N'b')"), "TSQL-INJ-001") == ["CONFIRM"]


def test_a_literal_without_the_n_prefix_in_parentheses_is_unpacked():
    for expr in ("'DR' + ('OP TABLE t')", "('DR') + ('OP TABLE t')", "'DROP ' + ('TABLE t')",
                 "'DR' + ('OP' + ' TABLE t')", "('DR' + ('OP TABLE t'))", "CONCAT('DR', ('OP TABLE t'))",
                 "'x; ' + (('DROP TABLE t'))"):
        assert conf(ex(expr), "TSQL-PRIV-002") == ["CONFIRM"], expr
        assert conf(ex(expr), "TSQL-INJ-001") == [], expr
    assert conf(var("'DR' + ('OP TABLE t')"), "TSQL-PRIV-002") == ["CONFIRM"]
    assert conf(var("'DR' + ('OP TABLE t')"), "TSQL-INJ-003") == []
    assert conf(ex("'DROP ' + ('TABLE ' + @p)"), "TSQL-INJ-001") == ["CONFIRM"]


# -- fix round 5: the excuses, the gap length and where the GRANT gap starts


def conf5(body, rid):
    return conf(proc(body), rid)


# -- a REVOKE, GRANT, DENY or sp_configure that a comment with an unknown operand cannot be told to excuse
@pytest.mark.parametrize("lead", ["REVOKE", "GRANT", "DENY"])
def test_an_excuse_stopped_by_a_comment_with_an_unknown_operand_is_review_even_after_exec(lead):
    body = f"  EXEC(N'{lead} EXEC /* ' + @p + N' */ xp_cmdshell TO u');\n"
    assert conf5(body, "TSQL-CMD-001") == ["REVIEW"]
    (h,) = scan_only("TSQL-CMD-001")(proc(body)).hits
    assert "confirm" in (h.block_note or "").lower()


def test_a_call_with_a_comment_that_holds_an_unknown_operand_and_no_excuse_stays_confirm():
    assert conf5("  EXEC(N'EXEC /* ' + @p + N' */ xp_cmdshell ''dir''');\n", "TSQL-CMD-001") == ["CONFIRM"]
    assert conf5("  EXEC /* @p */ xp_cmdshell 'dir';\n", "TSQL-CMD-001") == ["CONFIRM"]


LONG = "x" * 70                                     # a comment longer than 40 characters


@pytest.mark.parametrize("expr,want", [
    (f"N'EXEC sp_configure /* {LONG} ' + @p + N' */ xp_cmdshell, 1'", ["REVIEW"]),
    (f"N'EXEC sp_configure /* {LONG} */ xp_cmdshell, 1'", []),
    (f"N'GRANT /* {LONG} ' + @p + N' */ EXECUTE ON xp_cmdshell TO u'", ["REVIEW"]),
    (f"N'GRANT /* {LONG} */ EXECUTE ON xp_cmdshell TO u'", []),
    (f"N'REVOKE EXECUTE ON /* {LONG} ' + @p + N' */ xp_cmdshell FROM u'", ["REVIEW"]),
    (f"N'DENY EXECUTE /* {LONG} */ ON xp_cmdshell TO u'", []),
    (f"N'REVOKE EXEC /* {LONG} ' + @p + N' */ xp_cmdshell TO u'", ["REVIEW"]),
    (f"N'/* {LONG} ' + @p + N' */ GRANT EXECUTE ON xp_cmdshell TO u'", []),           # before the GRANT word
    (f"N'/* {LONG} ' + @p + N' */ DENY EXECUTE ON xp_cmdshell TO u'", []),
    (f"N'/* ' + @p + N' */ REVOKE EXECUTE ON xp_cmdshell FROM u'", []),
    (f"N'SELECT 1; /* ' + @p + N' */ GRANT EXECUTE ON xp_cmdshell TO u'", []),
])
def test_comment_gap_longer_than_forty_characters_and_the_grant_gap_starts_after_the_word(expr, want):
    assert conf5(f"  EXEC({expr});\n", "TSQL-CMD-001") == want, expr
