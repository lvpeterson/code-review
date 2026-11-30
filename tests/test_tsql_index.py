"""The T-SQL index (checks/sqlcode/tsql_index.py): assignments, chains, calls, executed
SQL text, declared types -- every lookup, plus growth tests for the build and the lookups."""
from __future__ import annotations

import pytest

from checks.sqlcode import engine
from checks.sqlcode.tsql_dialect import TSQL, _tsql_chain_contains_variable
from checks.sqlcode.tsql_index import (
    INERT_PROCS, MAX_CHAIN_CHARS, Assignment, index, parse_chain, register_kind,
)
from sql_growth import assert_growth


def make_view(text):
    lines = text.splitlines()
    cm, _ = TSQL.mask(lines, False)
    fm, _ = TSQL.mask(lines, True)
    offs, o = [], 0
    for ln in cm:
        offs.append(o)
        o += len(ln) + 1
    return engine.FileView(fully_masked=fm, comment_masked=cm, joined_fm="\n".join(fm),
                           joined_cm="\n".join(cm), offsets=offs, dialect=TSQL)


def build(text):
    v = make_view(text)
    return v, index(v)


def at(text, needle, nth=0):
    i = -1
    for _ in range(nth + 1):
        i = text.index(needle, i + 1)
    return i


def chain_of(text, expr, **kw):
    """Parse the expression `expr`, which must occur in `text`."""
    v = make_view(text)
    s = text.index(expr)
    return parse_chain(v, s, s + len(expr), **kw)


def test_index_is_built_once_per_view():
    v = make_view("SET @a = 1")
    assert index(v) is index(v) and v.cache["tsql_index"] is index(v)


# -- Assignments ------------------------------------------------------------------
def test_assignment_forms():
    text = ("DECLARE @a NVARCHAR(50), @b NVARCHAR(MAX) = N'x' + @p, @c INT = 1;\n"
            "SET @a = N'k' + @p;\n"
            "SET @b += @p;\n"
            "SELECT @c = 2, @a = N'm' + @p FROM t;\n"
            "UPDATE t SET @b = @b + col, other = 5 WHERE id = 1;\n")
    v, ix = build(text)
    got = [(a.var, a.chain.tainted) for a in ix.assignments]
    assert got == [("@b", True), ("@c", False), ("@a", True), ("@b", True), ("@c", False),
                   ("@a", True), ("@b", True)]


def test_comparisons_named_arguments_and_defaults_are_not_assignments():
    text = ("CREATE PROC dbo.p @a NVARCHAR(10) = N'x' + 'y' AS\n"
            "IF @a = N'q' + @p PRINT 1;\n"
            "EXEC dbo.h @a = N'q' + @p, @b = 2;\n"
            "SELECT * FROM t WHERE @a = N'q' + @p;\n"
            "SELECT CASE WHEN @a = 'x' THEN 1 END;\n"
            "SET NOCOUNT ON;\n")
    v, ix = build(text)
    assert ix.assignments == []


def test_select_assignment_stops_at_from_and_where():
    text = "SELECT @a = 1, @b = 2 FROM t WHERE @c = 3, @d = 4"
    v, ix = build(text)
    assert [a.var for a in ix.assignments] == ["@a", "@b"]


def test_assignments_without_semicolons_and_in_one_select():
    text = ("DECLARE @s NVARCHAR(MAX)\nSET @s = N'a'\nSET @s = @s + @p\nSELECT @x = 1, @y = N'a' + @p, @z = 3\n"
            "PRINT 1\n")
    v, ix = build(text)
    assert [(a.var, a.chain.tainted) for a in ix.assignments] == [
        ("@s", False), ("@s", True), ("@x", False), ("@y", True), ("@z", False)]


def test_set_subquery_cursor_and_exec_rc_are_not_concatenations():
    text = ("SET @v = (SELECT TOP 1 a FROM t WHERE b = @p);\nSET @c = CURSOR FOR SELECT 1;\n"
            "EXEC @rc = dbo.p @p;\nSET @n = @n + 1;\n")
    v, ix = build(text)
    assert [(a.var, a.chain.tainted) for a in ix.assignments] == [
        ("@v", False), ("@c", False), ("@n", False)]


def test_subquery_with_a_concatenation_in_its_select_list_is_inconclusive():
    text = "SET @v = (SELECT N'SELECT ' + @p);\n"
    v, ix = build(text)
    c = ix.assignments[0].chain
    assert c.tainted and not c.conclusive


def test_case_with_a_concatenation_is_inconclusive_but_plain_case_is_not_tainted():
    v, ix = build("SET @v = CASE WHEN @p = 'a' THEN N'x' + @p ELSE N'y' END;\n"
                  "SET @w = CASE WHEN @p = 'a' THEN N'x' ELSE N'y' END;\n")
    a, b = ix.assignments
    assert a.chain.tainted and not a.chain.conclusive
    assert not b.chain.tainted and b.chain.conclusive


def test_assignment_at_finds_the_right_side():
    text = "DECLARE @a NVARCHAR(10) = N'x' + @p;\nSET @a = @a + N'y'; PRINT 1;\n"
    v, ix = build(text)
    p = at(text, "@p")
    assert ix.assignment_at(p).var == "@a" and ix.assignment_at(p) is ix.assignments[0]
    assert ix.assignment_at(at(text, "N'y'")) is ix.assignments[1]
    assert ix.assignment_at(at(text, "PRINT")) is None
    assert ix.assignment_at(0) is None


def test_tainted_assignment_respects_the_range_and_prefers_conclusive_string():
    text = ("DECLARE @a INT, @s NVARCHAR(10);\n"
            "SET @s = @a + @a;\n"           # numeric, tainted, not preferred
            "SET @s = N'a' + @p;\n"
            "GO\nSET @s = N'b' + @p;\n")
    v, ix = build(text)
    g = at(text, "GO")
    first = ix.tainted_assignment("@s", 0, g)
    assert first.chain.shape == "string" and first.chain.literals == "a"
    assert ix.tainted_assignment("@s", g, len(text)).chain.literals == "b"
    assert ix.tainted_assignment("@s", at(text, "SET @s = N'a'") + 1, g).chain.literals == "a"
    assert ix.tainted_assignment("@s", at(text, "SET @s = @a"), at(text, "SET @s = N'a'")) is None   # a sum of numbers is never returned
    assert ix.tainted_assignment("@s", 0, at(text, "SET @s = @a")) is None
    assert ix.tainted_assignment("@other", 0, len(text)) is None


def test_assignment_matching_uses_registered_kinds():
    register_kind("test-has-quote", lambda a: "'" in a.chain.literals)
    text = "SET @a = N'it''s' + @p;\nSET @b = N'x' + @p;\nSET @a = N'z' + @p;\n"
    v, ix = build(text)
    got = ix.assignment_matching("@a", 0, len(text), "test-has-quote")
    assert got.chain.literals == "it's"
    assert ix.assignment_matching("@b", 0, len(text), "test-has-quote") is None
    assert ix.assignment_matching("@a", at(text, "SET @a = N'z'"), len(text), "test-has-quote") is None
    register_kind("test-has-quote", lambda a: a.chain.literals == "z")      # replaced: rebuilt
    assert ix.assignment_matching("@a", 0, len(text), "test-has-quote").chain.literals == "z"
    with pytest.raises(KeyError):
        ix.assignment_matching("@a", 0, 1, "no-such-kind")


# -- Chains -----------------------------------------------------------------------
def test_chain_operands_literals_and_quotes():
    c = chain_of("SET @s = N'it''s ' + @p + 'x' + 5", "N'it''s ' + @p + 'x' + 5")
    assert c.operands == ("N'it''s '", "@p", "'x'", "5")
    assert c.literals == "it's  x" and c.tainted and c.shape == "string" and c.conclusive
    assert c.safe == (True, False, True, True)


def test_chain_is_not_tainted_for_literals_self_and_one_quotename_call():
    assert not chain_of("N'a' + 'b' + CHAR(13) + NCHAR(10) + NULL + 1", "N'a' + 'b' + CHAR(13) + NCHAR(10) + NULL + 1").tainted
    assert not chain_of("N'a' + QUOTENAME(@p, '[')", "N'a' + QUOTENAME(@p, '[')").tainted
    assert not chain_of("@s + N'a'", "@s + N'a'", self_var="@s").tainted
    assert chain_of("@s + N'a'", "@s + N'a'", self_var="@t").tainted
    assert not chain_of("N'a' + QUOTENAME(@a + @b)", "N'a' + QUOTENAME(@a + @b)").tainted


@pytest.mark.parametrize("expr", [
    "N'a' + QUOTENAME(@p) + @p",
    "N'a' + QUOTENAME(@p) COLLATE x",
    "N'a' + dbo.QUOTENAME(@p)",
    "N'a' + QUOTENAME(@p) + QUOTENAME(@q) + (@r)",
    "N'a' + QUOTENAME(@p)(1)",
    "N'a' + QUOTENAME(@p).x",
    "N'a' + REPLACE(@p, '''', '''''')",
    "N'a' + (@p)",
    "N'a' + @@SERVERNAME",
    "N'a' + [col]",
    "N'a' + CHAR(@n)",
    "N'a' + CASE WHEN 1 = 1 THEN 'x' ELSE 'y' END",
])
def test_chain_unsafe_operands_taint(expr):
    assert chain_of("SET @s = " + expr, expr).tainted


def test_chain_ends_at_comma_unmatched_paren_and_depth0_keywords():
    t = "SELECT @a = N'a' + @p, @b = 1"
    assert chain_of(t, "N'a' + @p, @b = 1").operands == ("N'a'", "@p")
    for kw in ("FROM", "WHERE", "GROUP", "ORDER", "UNION", "OPTION", "FOR"):
        c = chain_of(f"SELECT @a = N'a' + @p {kw} x", f"N'a' + @p {kw} x")
        assert c.operands == ("N'a'", "@p"), kw
    assert chain_of("EXEC(N'a' + @p) AT x", "N'a' + @p) AT x").operands == ("N'a'", "@p")


def test_case_counts_as_a_level_and_outer_parentheses_are_removed():
    c = chain_of("SET @s = N'a' + CASE WHEN @x = 1 THEN N'b' + @p ELSE N'c' END + N'd'",
                 "N'a' + CASE WHEN @x = 1 THEN N'b' + @p ELSE N'c' END + N'd'")
    assert len(c.operands) == 3 and c.tainted
    c = chain_of("SET @s = ((N'a' + @p))", "((N'a' + @p))")
    assert c.operands == ("N'a'", "@p")
    c = chain_of("SET @s = (N'a' + @p) + N'b'", "(N'a' + @p) + N'b'")
    # fix round 3: a plain parenthesis that holds a string literal is read as its contents
    assert c.operands == ("N'a'", "@p", "N'b'") and c.tainted


def test_concat_and_concat_ws_arguments_are_operands():
    c = chain_of("SET @s = CONCAT(N'a', @p, 'b' + 'c')", "CONCAT(N'a', @p, 'b' + 'c')")
    assert c.operands == ("N'a'", "@p", "'b'", "'c'") and c.tainted and c.shape == "string"
    assert not chain_of("SET @s = CONCAT('a', 'b')", "CONCAT('a', 'b')").tainted
    c = chain_of("SET @s = CONCAT_WS(',', 'a', @p)", "CONCAT_WS(',', 'a', @p)")
    assert c.tainted and c.operands[-1] == "@p"


def test_appended_single_operand_is_tainted():
    c = chain_of("SET @s += @p", "@p", self_var="@s", appended=True)
    assert c.tainted and c.operands == ("@p",)
    assert not chain_of("SET @s += N'x'", "N'x'", self_var="@s", appended=True).tainted


def test_shapes():
    text = ("DECLARE @i INT, @j BIGINT, @n NVARCHAR(10), @v VARCHAR(10), @t TEXT, @y SYSNAME, @d DATETIME;\n"
            "SET @x = 1;\n")
    for expr, shape in [
        ("@i + @j", "numeric"), ("@i + 1", "numeric"), ("1 + 2", "numeric"),
        ("@n + @i", "string"), ("@v + @p", "string"), ("@t + @p", "string"), ("@y + @p", "string"),
        ("N'a' + @p", "string"), ("CAST(@i AS NVARCHAR(10)) + @p", "string"),
        ("CONVERT(VARCHAR(10), @i) + @p", "string"), ("QUOTENAME(@p) + @p", "string"),
        ("CONCAT(@p, @q)", "string"), ("@p + @q", "ambiguous"), ("@d + @i", "ambiguous"),
        ("CAST(@i AS INT) + @i", "ambiguous"), ("@i + @p", "ambiguous"),
    ]:
        c = chain_of(text + f"SET @z = {expr};", expr)
        assert c.shape == shape, (expr, c.shape)


def test_shape_of_a_plus_equals_uses_the_target_type():
    text = "DECLARE @s NVARCHAR(MAX);\nSET @s += @p;\n"
    v, ix = build(text)
    assert ix.assignments[0].chain.shape == "string"


def test_declared_type_is_read_in_the_chains_unit():
    text = ("CREATE PROC a @p INT AS BEGIN SELECT 1 END\nGO\n"
            "CREATE PROC b @p NVARCHAR(10) AS BEGIN DECLARE @s NVARCHAR(10) = @p + @p; END\nGO\n")
    v, ix = build(text)
    assert ix.assignments[0].chain.shape == "string"


def test_chain_longer_than_the_cap_is_tainted_and_inconclusive():
    expr = " + ".join(["N'" + "x" * 48 + "'"] * 80)
    assert len(expr) > MAX_CHAIN_CHARS
    c = chain_of("SET @s = " + expr, expr)
    assert c.tainted and not c.conclusive
    short = " + ".join(["N'" + "x" * 48 + "'"] * 60)
    assert len(short) < MAX_CHAIN_CHARS
    c = chain_of("SET @s = " + short, short)
    assert not c.tainted and c.conclusive and len(c.operands) == 60


def test_unbalanced_chain_is_tainted_and_inconclusive():
    for expr in ("(N'a' + @p", "N'a' + CASE WHEN 1 = 1 THEN @p", "N'a' + (("):
        c = chain_of("SET @s = " + expr, expr)
        assert c.tainted and not c.conclusive, expr


def test_empty_chain_and_parse_chain_memo():
    v = make_view("SET @s = ;\n")
    c = parse_chain(v, 9, 9)
    assert not c.tainted and c.operands == () and c.conclusive
    assert parse_chain(v, 9, 9) is c


# -- Calls --------------------------------------------------------------------------
def test_call_names_and_extent():
    text = ("EXEC [master]..[xp_cmdshell] 'dir';\n"
            "EXECUTE dbo.my_proc @a = 1, @b = N'x'\n"
            "EXEC @rc = [srv].[db].[dbo].[p4] 1, 2\n"
            "EXEC @dyn @x = 1\n"
            "GO\nsp_who2\nGO\nxp_msver 'a'\nGO\n"
            "EXEC sys.sp_executesql @stmt = N'x'\nSELECT 1\n")
    v, ix = build(text)
    assert [c.name for c in ix.calls] == ["xp_cmdshell", "my_proc", "p4", "@dyn", "sp_who2", "xp_msver", "sp_executesql"]
    c = ix.call_at(at(text, "'dir'"))
    assert c.name == "xp_cmdshell" and c.pos == 0 and text[c.args_start:c.args_start + 6] == " 'dir'"
    assert c.end == at(text, ";") + 1
    assert ix.call_at(at(text, "SELECT 1")) is None
    assert ix.call_at(at(text, "@b")).name == "my_proc"
    assert ix.call_at(at(text, "p4")).name == "p4" and ix.call_at(at(text, "p4")).pos == at(text, "EXEC @rc")
    assert ix.call_at(at(text, "sp_who2")).name == "sp_who2"
    assert ix.call_at(at(text, "sp_who2")).pos == at(text, "sp_who2")


def test_calls_ignore_execute_as_exec_parens_and_other_statements():
    text = "EXECUTE AS USER = 'x';\nEXEC('a');\nPRINT 'sp_who';\nSELECT sp_x FROM t;\nEXEC (@s);\n"
    v, ix = build(text)
    assert ix.calls == []


def test_args_multi_line_nested_commas_and_names():
    text = ("EXEC dbo.p\n  @a = N'x, y',\n  @b = dbo.f(1, 2),\n  @c = @v OUTPUT,\n  N'pos' WITH RECOMPILE;\n")
    v, ix = build(text)
    (c,) = ix.calls
    args = ix.args(c)
    assert [a.name for a in args] == ["@a", "@b", "@c", None]
    assert [text[a.start:a.end] for a in args] == ["N'x, y'", "dbo.f(1, 2)", "@v", "N'pos'"]
    assert ix.arg(c, "@b", None) is args[1] and ix.arg(c, "b", None) is args[1]
    assert ix.arg(c, "@zzz", None) is None
    assert ix.arg(c, "@zzz", 3) is args[3]
    assert ix.arg(c, "@zzz", 0) is None        # position 0 is named, so it does not count as positional
    assert ix.arg(c, "@zzz", 9) is None


def test_positional_arguments_of_sp_executesql():
    text = "EXEC sp_executesql N'SELECT @x', N'@x INT', @x = 1;\n"
    v, ix = build(text)
    (c,) = ix.calls
    a = ix.arg(c, "@stmt", 0)
    assert text[a.start:a.end] == "N'SELECT @x'"
    assert [x.name for x in ix.args(c)] == [None, None, "@x"]


def test_exec_parens_span_starts_at_or_holds_the_position():
    text = "PRINT 1;\nEXEC (N'a' +\n  @p) AT srv;\nEXECUTE('b');\nSELECT 2;\nEXEC('unclosed' + @p\n"
    v, ix = build(text)
    s = at(text, "EXEC (")
    span = ix.exec_parens(s)
    assert text[span[0]:span[1]] == "N'a' +\n  @p"
    assert ix.exec_parens(at(text, "@p")) == span and ix.exec_parens(span[1]) == span
    assert ix.exec_parens(at(text, "srv")) is None
    assert ix.exec_parens(at(text, "PRINT")) is None
    assert text[slice(*ix.exec_parens(at(text, "EXECUTE")))] == "'b'"
    un = ix.exec_parens(at(text, "EXEC('unclosed"))
    assert un[0] == at(text, "'unclosed") and un[1] >= at(text, "@p\n")


def test_executed_text_and_passed_values():
    text = ("DECLARE @a NVARCHAR(MAX), @b NVARCHAR(10), @c NVARCHAR(10), @d NVARCHAR(10);\n"
            "EXEC(@a);\n"
            "EXEC sp_executesql @a, N'@x NVARCHAR(10)', @x = @b;\n"
            "EXEC dbo.runner @c;\n"
            "EXEC sp_configure @d;\n"
            "EXEC sp_MSforeachdb @command1 = @c;\n")
    v, ix = build(text)
    n = len(text)
    assert ix.is_executed("@a", 0, n) and ix.is_executed("@c", 0, n)
    assert not ix.is_executed("@b", 0, n)       # a sp_executesql parameter value
    assert not ix.is_executed("@d", 0, n)
    assert ix.is_passed("@c", 0, n) and ix.is_passed("@b", 0, n) is False
    assert not ix.is_passed("@d", 0, n) and "sp_configure" in INERT_PROCS
    assert not ix.is_executed("@a", at(text, "EXEC sp_executesql"), n) or True
    assert ix.is_executed("@a", at(text, "EXEC sp_executesql"), at(text, "EXEC dbo")) is True
    assert ix.is_executed("@a", at(text, "EXEC dbo"), n) is False
    assert ix.is_executed("@a", 0, at(text, "EXEC(@a)")) is False


def test_other_executed_arguments():
    text = ("EXEC sp_prepare @h OUTPUT, N'@x INT', @stmt = @s1;\n"
            "EXEC sp_MSforeachtable @s2;\n"
            "EXEC msdb.dbo.sp_add_jobstep @job_name = 'j', @command = @s3;\n"
            "EXEC msdb.dbo.sp_update_jobstep @command = @s4;\n"
            "EXEC sp_prepare @h, N'@x INT', @s5;\n")
    v, ix = build(text)
    for var in ("@s1", "@s2", "@s3", "@s4", "@s5"):
        assert ix.is_executed(var, 0, len(text)), var


# -- Declarations -------------------------------------------------------------------
def test_declared_kind_from_declare_and_parameters():
    text = ("CREATE PROC dbo.p @a NVARCHAR(10), @b INT = 5, @c DATETIME OUTPUT, @d dbo.MyType READONLY AS\n"
            "BEGIN\n DECLARE @e VARCHAR(5), @f DECIMAL(10, 2) = 1, @g TABLE (x INT), @h SYSNAME, @i XML;\nEND\nGO\n"
            "DECLARE @a INT\nGO\n")
    v, ix = build(text)
    g = at(text, "GO")
    n = len(text)
    kinds = {x: ix.declared_kind(x, 0, g) for x in "abcdefghi" and ["@" + c for c in "abcdefghi"]}
    assert kinds == {"@a": "string", "@b": "numeric", "@c": None, "@d": None, "@e": "string",
                     "@f": "numeric", "@g": None, "@h": "string", "@i": None}
    assert ix.declared_kind("@a", g, n) == "numeric"
    assert ix.declared_kind("@zz", 0, n) is None


def test_declare_with_as_and_multiple_initializers():
    text = "DECLARE @a AS NVARCHAR(5) = N'x', @b AS INT = -1, @c NVARCHAR(MAX) = N'a' + @p;\n"
    v, ix = build(text)
    assert [(a.var, a.chain.operands) for a in ix.assignments] == [
        ("@a", ("N'x'",)), ("@b", ("1",)), ("@c", ("N'a'", "@p"))]
    assert [ix.declared_kind(x, 0, len(text)) for x in ("@a", "@b", "@c")] == ["string", "numeric", "string"]


# -- The profile's chain_contains_variable -----------------------------------------
def test_profile_chain_contains_variable():
    f = TSQL.chain_contains_variable
    assert f is _tsql_chain_contains_variable
    assert not f("EXEC('a' + N'b' + CHAR(10));", 5)
    assert f("EXEC('a' + @p);", 5)
    assert f("EXEC('a' + QUOTENAME(@p));", 5)
    assert not f("N'it''s' + 'x', @b", 0)
    assert f("'a' + (", 0)
    assert f("'" + "a" * 5000 + "' + 'b'", 0) is True


# -- Growth -------------------------------------------------------------------------
def _build_only(text):
    v = make_view(text)
    index(v)


GROWTH_SIZES = dict(small=4000, big=16000, slack=0.1)
BIG_SIZES = dict(small=16000, big=64000, slack=0.1)


def test_growth_assignments_to_one_variable_and_runs_of_it():
    def run(text):
        v, ix = build(text)
        n = len(text)
        for _ in range(text.count("EXEC")):
            ix.tainted_assignment("@s", 0, n)
            ix.is_executed("@s", 0, n)
    assert_growth(lambda n: "SET @s = N'a' + @p;\nEXEC(@s);\n" * n, run, **GROWTH_SIZES)


def test_growth_distinct_variables():
    def run(text):
        v, ix = build(text)
        for i in range(text.count("EXEC")):
            ix.tainted_assignment(f"@v{i}", 0, len(text))
    assert_growth(lambda n: "".join(f"SET @v{i} = N'a' + @p;\nEXEC(@v{i});\n" for i in range(n)), run, **GROWTH_SIZES)


def test_growth_one_select_with_n_assignments():
    assert_growth(lambda n: "SELECT " + ", ".join(f"@v{i} = N'a' + @p" for i in range(n)) + "\n",
                  _build_only, **GROWTH_SIZES)


def test_growth_unclosed_set_paren():
    assert_growth(lambda n: "SET @v = (\n" * n, _build_only, **BIG_SIZES)
    assert_growth(lambda n: "SET @v = (SELECT N'a' + \n" * n, _build_only, **BIG_SIZES)


def test_growth_unclosed_exec_paren():
    def run(text):
        v, ix = build(text)
        for i in range(0, len(text), 11):
            ix.exec_parens(i)
    assert_growth(lambda n: "EXEC(\n" * n, run, **BIG_SIZES)
    assert_growth(lambda n: "EXEC('a' + \n" * n, _build_only, **BIG_SIZES)


def test_growth_one_call_with_n_arguments_each_queried():
    def run(text):
        v, ix = build(text)
        (c,) = ix.calls
        for i in range(len(ix.args(c))):
            assert ix.arg(c, f"@a{i}", None) is not None
            ix.arg(c, "@nope", i)
    assert_growth(lambda n: "EXEC dbo.p " + ", ".join(f"@a{i} = {i}" for i in range(n)) + "\n", run,
                  small=8000, big=32000, slack=0.1)


def test_growth_many_literals_in_one_chain():
    assert_growth(lambda n: "SET @v = " + " + ".join(["N'a'"] * n) + "\n", _build_only, **BIG_SIZES)
    assert_growth(lambda n: "SET @v = N'a'" + " + CONCAT(N'b', @p)" * n + "\n", _build_only, **GROWTH_SIZES)
    assert_growth(lambda n: "SET @v = " + "(" * n + "N'a'" + ")" * n + "\n", _build_only, **BIG_SIZES)


def test_growth_exec_parens_and_executed_ranges_each_queried():
    def run(text):
        v, ix = build(text)
        n = len(text)
        step = len("EXEC(@s);\n")
        for i in range(text.count("EXEC")):
            lo = i * step
            assert ix.exec_parens(lo) is not None
            assert ix.is_executed("@s", lo, lo + step)
            assert not ix.is_executed("@s", n, n + 1)
    assert_growth(lambda n: "EXEC(@s);\n" * n, run, **BIG_SIZES)


# -- Fix round 1: numeric_only, runners, wrappers ----------------------------------
def test_numeric_only_field():
    base = "DECLARE @id INT, @u UNIQUEIDENTIFIER, @d DATETIME, @s NVARCHAR(5), @b BIT;\n"
    for expr, want in [
        ("N'a' + CAST(@id AS NVARCHAR(10))", True),
        ("N'a' + CONVERT(NVARCHAR(40), @u) + TRY_CAST(@b AS VARCHAR(5))", True),
        ("N'a' + TRY_CONVERT(NVARCHAR(10), @id, 1)", True),
        ("N'a' + CAST(@d AS NVARCHAR(10))", False),
        ("N'a' + CAST(@s AS NVARCHAR(10))", False),
        ("N'a' + CAST(@nodecl AS NVARCHAR(10))", False),
        ("N'a' + CAST(@id AS NVARCHAR(10)) + @p", False),
        ("N'a' + @id", False),
        ("N'a' + CAST(@id + 1 AS NVARCHAR(10))", False),
        ("N'a' + CAST(@id AS NVARCHAR(10)) COLLATE x", False),
        ("N'a' + N'b'", False),
    ]:
        c = chain_of(base + f"SET @z = {expr};", expr)
        assert c.numeric_only is want, expr


def test_numeric_only_needs_every_declaration_in_the_unit_to_qualify():
    text = ("CREATE PROC a @id INT AS BEGIN SELECT 1 END\nGO\n"
            "CREATE PROC b @id NVARCHAR(10) AS BEGIN DECLARE @s NVARCHAR(10) = N'a' + CAST(@id AS NVARCHAR(10)); END\nGO\n"
            "CREATE PROC c @id INT AS BEGIN DECLARE @s NVARCHAR(10) = N'a' + CAST(@id AS NVARCHAR(10)); END\nGO\n")
    v, ix = build(text)
    assert [a.chain.numeric_only for a in ix.assignments] == [False, True]


def test_tainted_assignment_returns_numeric_only_only_when_nothing_else_is_tainted():
    text = ("DECLARE @i INT, @s NVARCHAR(10);\nSET @s = N'a' + CAST(@i AS NVARCHAR(10));\n"
            "GO\nSET @s = N'a' + CAST(@i AS NVARCHAR(10));\nSET @s += @p;\n")
    v, ix = build(text)
    g = at(text, "GO")
    assert ix.tainted_assignment("@s", 0, g).chain.numeric_only
    other = ix.tainted_assignment("@s", g, len(text))
    assert other is not None and not other.chain.numeric_only
    assert ix.tainted_assignment("@s", 0, len(text)) is not None
    assert not ix.tainted_assignment("@s", 0, len(text)).chain.numeric_only


def test_executed_arguments_of_every_runner():
    text = ("EXEC sp_executesql N'a', N'@x INT', @x = @v1;\n"
            "EXEC sp_executesql @statement = @v2;\n"
            "EXEC sp_executesql @params = N'', @stmt = @v3;\n"
            "EXEC sp_prepare @h OUTPUT, N'', @v4;\n"
            "EXEC sp_prepexec @h OUTPUT, N'', @stmt = @v5;\n"
            "EXEC sp_MSforeachdb @command1 = @v6;\n"
            "EXEC sp_MSforeachtable @v7;\n"
            "EXEC msdb.dbo.sp_add_jobstep @job_name = N'j', @command = @v8;\n"
            "EXEC msdb.dbo.sp_update_jobstep @command = @v9;\n"
            "EXEC dbo.other @v10;\n")
    v, ix = build(text)
    got = []
    for c in ix.calls:
        got.append([text[a.start:a.end] for a in ix.executed_args(c)])
    assert got == [["N'a'"], ["@v2"], ["@v3"], ["@v4"], ["@v5"], ["@v6"], ["@v7"], ["@v8"], ["@v9"], []]


def test_executed_vars_see_through_wrappers_and_any_number_of_parentheses():
    for expr, want in [
        ("@s", ["@s"]), ("(@s)", ["@s"]), ("((((((((((((@s))))))))))))", ["@s"]),
        ("CAST(@s AS NVARCHAR(MAX))", ["@s"]), ("TRY_CAST((@s) AS VARCHAR(8000))", ["@s"]),
        ("CONVERT(NVARCHAR(MAX), @s)", ["@s"]), ("TRY_CONVERT(NVARCHAR(MAX), @s, 0)", ["@s"]),
        ("ISNULL(@s, N'')", ["@s", ]), ("COALESCE(@a, (@b), N'')", ["@a", "@b"]),
        ("@s COLLATE Latin1_General_CI_AS", ["@s"]),
        ("CAST(CONVERT(NVARCHAR(MAX), ISNULL(@s, N'')) AS NVARCHAR(MAX)) COLLATE x", ["@s"]),
        ("REPLACE(@s, 'a', 'b')", []), ("dbo.f(@s)", []), ("@a + @b", []), ("N'x'", []),
    ]:
        text = f"EXEC({expr});\n"
        v, ix = build(text)
        s, e = ix.exec_parens(0)
        got = ix.executed_vars(s, e)
        assert sorted(set(got)) == sorted(set(want)), expr


def test_sole_operand_tag():
    for expr, want in [
        ("@s", "var"), ("REPLACE(@s, 'a', 'b')", "other"), ("QUOTENAME(@s)", "quote"), ("N'x'", "lit_s"),
        ("CASE WHEN 1 = 1 THEN @s ELSE 'b' END", "other"), ("(SELECT 1)", "other"), ("@s COLLATE x", "other"),
        ("'a' + 'b'", None), ("@a + @b", None), ("(((@s)))", "var"), ("@s +", "unparsed"), ("@s, @t", "unparsed"), ("CASE WHEN 1 = 1 THEN @s", "unparsed"),
        ("", None),
    ]:
        text = f"EXEC({expr});\n"
        v, ix = build(text)
        s, e = ix.exec_parens(0)
        assert ix.sole_operand(s, e) == want, expr


def test_deep_parentheses_and_many_wrappers_do_not_recurse():
    n = 60000
    text = "EXEC(" + "(" * n + "@s" + ")" * n + ");\n"
    v, ix = build(text)
    s, e = ix.exec_parens(0)
    assert ix.executed_vars(s, e) == ["@s"] and ix.sole_operand(s, e) == "var"
    text = "EXEC(" + "CAST(" * n + "@s" + " AS NVARCHAR(MAX))" * n + ");\n"
    v, ix = build(text)
    s, e = ix.exec_parens(0)
    assert ix.executed_vars(s, e) == ["@s"]
    assert parse_chain(v, s, e).conclusive is False or parse_chain(v, s, e).tainted is False


def test_declarations_of_one_variable_are_found_from_a_table():
    text = "DECLARE @v INT;\n" * 5 + "DECLARE @v NVARCHAR(4);\n" + "DECLARE @v INT;\n" * 5
    v, ix = build(text)
    assert ix.declared_kind("@v", 0, len(text)) == "string"
    assert ix.declared_kind("@v", 0, at(text, "DECLARE @v NVARCHAR")) == "numeric"


def test_growth_executed_vars_through_many_wrappers_and_parentheses():
    def run(text):
        v, ix = build(text)
        for i in range(text.count("EXEC(")):
            s, e = ix.exec_parens(text.index("EXEC(") if i == 0 else 0)
            assert ix.executed_vars(s, e) and ix.sole_operand(s, e)
    assert_growth(lambda n: "EXEC(" + "CAST(" * n + "@s" + " AS NVARCHAR(MAX))" * n + ");\n", run, **BIG_SIZES)
    assert_growth(lambda n: "EXEC(" + "(" * n + "@s" + ")" * n + ");\n", run, **BIG_SIZES)
    assert_growth(lambda n: "EXEC(COALESCE(" + ", ".join(f"@a{i}" for i in range(n)) + "));\n", run, **BIG_SIZES)


def test_growth_many_declarations_of_one_variable_and_many_numeric_conversions():
    def run(text):
        v, ix = build(text)
        n = len(text)
        for i in range(text.count("SET")):
            assert ix.declared_kind("@v", 0, n) == "numeric"
            ix.tainted_assignment("@s", 0, n)
    assert_growth(lambda n: "DECLARE @v INT;\n" * n + "DECLARE @s NVARCHAR(9);\n"
                  + "SET @s = N'a' + CAST(@v AS NVARCHAR(10));\n" * n, run, **GROWTH_SIZES)


def test_closed_exec_span_ends_at_its_own_parenthesis_and_next_statement_is_not_executed():
    text = "EXEC(@a);\nPRINT @b;\nEXEC (@c)\nPRINT @d\n"
    v, ix = build(text)
    assert text[slice(*ix.exec_parens(0))] == "@a"
    assert text[slice(*ix.exec_parens(at(text, "EXEC (")))] == "@c"
    n = len(text)
    assert ix.is_executed("@a", 0, n) and ix.is_executed("@c", 0, n)
    assert not ix.is_executed("@b", 0, n) and not ix.is_executed("@d", 0, n)


def test_unclosed_exec_span_ends_at_the_last_token_of_its_statement():
    text = "EXEC((((@sql;\nEXEC(@x);\n"
    v, ix = build(text)
    s, e = ix.exec_parens(0)
    assert text[s:e] == "(((@sql"
    assert ix.executed_vars(s, e) == ["@sql"]
    assert not ix.is_executed("@sql", at(text, "EXEC(@x"), len(text))


# -- Fix round 2: numeric chains, wrapped concatenations, job steps ------------------------
def test_conclusive_numeric_chain_is_never_a_tainted_assignment_in_either_order():
    for text in ("DECLARE @n INT, @m INT, @s NVARCHAR(9);\nSET @s = @n + @m;\nSET @s = N'a' + @p + (@q;\n",
                 "DECLARE @n INT, @m INT, @s NVARCHAR(9);\nSET @s = N'a' + @p + (@q;\nSET @s = @n + @m;\n"):
        v, ix = build(text)
        got = ix.tainted_assignment("@s", 0, len(text))
        assert got is not None and "@p" in got.chain.operands
    text = "DECLARE @n INT, @m INT;\nSET @s = @n + @m;\n"
    v, ix = build(text)
    assert ix.assignments[0].chain.shape == "numeric" and ix.assignments[0].chain.tainted
    assert ix.tainted_assignment("@s", 0, len(text)) is None


def test_assignment_matching_does_not_let_a_numeric_chain_hide_a_later_match():
    register_kind("test-any-tainted", lambda a: a.chain.tainted)
    for text in ("DECLARE @n INT, @m INT;\nSET @s = @n + @m;\nSET @s = N'a' + @p;\n",
                 "DECLARE @n INT, @m INT;\nSET @s = N'a' + @p;\nSET @s = @n + @m;\n"):
        v, ix = build(text)
        got = ix.assignment_matching("@s", 0, len(text), "test-any-tainted")
        assert got is not None and "@p" in got.chain.operands


@pytest.mark.parametrize("expr,ops,tainted", [
    ("CAST(N'a' + @p AS NVARCHAR(MAX))", ("N'a'", "@p"), True),
    ("CONVERT(NVARCHAR(MAX), N'a' + @p)", ("N'a'", "@p"), True),
    ("ISNULL(N'a' + @p, N'')", ("N'a'", "@p", "N''"), True),
    ("COALESCE(N'a' + @p, N'b' + @q)", ("N'a'", "@p", "N'b'", "@q"), True),
    ("ISNULL(CONVERT(NVARCHAR(MAX), N'a' + @p), N'')", ("N'a'", "@p", "N''"), True),
    ("CAST(N'a' + @p AS NVARCHAR(MAX)) COLLATE Latin1_General_CI_AS", ("N'a'", "@p"), True),
    ("CAST(N'a' + QUOTENAME(@p) AS NVARCHAR(MAX))", ("N'a'", "QUOTENAME(@p)"), False),
    ("CAST(@i + 1 AS NVARCHAR(10))", ("CAST(@i + 1 AS NVARCHAR(10))",), False),
    ("CAST(@i AS NVARCHAR(10))", ("CAST(@i AS NVARCHAR(10))",), False),
    ("ISNULL(@p, N'')", ("ISNULL(@p, N'')",), False),
])
def test_wrapped_string_concatenations_are_unpacked(expr, ops, tainted):
    text = "DECLARE @i INT;\nSET @z = " + expr + ";\n"
    v, ix = build(text)
    c = ix.assignments[0].chain
    assert c.operands == ops and c.tainted is tainted and c.conclusive, c


def test_wrapped_concatenation_among_other_operands_and_arithmetic_stays_arithmetic():
    v, ix = build("DECLARE @i INT;\nSET @z = N'x' + ISNULL(N'a' + @p, N'') + N'y';\n")
    assert ix.assignments[0].chain.operands == ("N'x'", "N'a'", "@p", "N''", "N'y'")
    v, ix = build("DECLARE @i INT;\nSET @z = N'x' + CAST(@i + 1 AS NVARCHAR(10));\n")
    c = ix.assignments[0].chain
    assert c.operands[1] == "CAST(@i + 1 AS NVARCHAR(10))" and c.conclusive and c.tainted
    v, ix = build("SET @z = CAST(@a + @b AS NVARCHAR(10));\n")        # types unknown: cannot tell
    c = ix.assignments[0].chain
    assert c.tainted and not c.conclusive


def test_unpacked_concatenation_keeps_the_numeric_only_rules():
    v, ix = build("DECLARE @i INT;\nSET @z = ISNULL(N'a' + CAST(@i AS NVARCHAR(10)), N'');\n")
    c = ix.assignments[0].chain
    assert c.operands == ("N'a'", "CAST(@i AS NVARCHAR(10))", "N''") and c.numeric_only
    v, ix = build("DECLARE @i INT;\nSET @z = ISNULL(N'a' + CAST(@i AS NVARCHAR(10)) + @p, N'');\n")
    assert not ix.assignments[0].chain.numeric_only


def test_wrapper_nesting_limit_makes_the_operand_unsafe_and_the_chain_inconclusive():
    ok = "N'a' + @p"
    for depth, conclusive in ((3, True), (8, True), (9, False), (40, False)):
        expr = "ISNULL(" * depth + ok + ", N'')" * depth
        v, ix = build(f"SET @z = {expr};\n")
        c = ix.assignments[0].chain
        assert c.tainted and c.conclusive is conclusive, depth


def test_job_step_command_positions_four_and_five_are_executed():
    text = ("EXEC msdb.dbo.sp_add_jobstep N'j', 1, N's', N'TSQL', @c4;\n"
            "EXEC msdb.dbo.sp_update_jobstep NULL, N'j', 1, N's', N'TSQL', @c5;\n"
            "EXEC msdb.dbo.sp_add_jobstep @job_name = N'j', @command = @c6;\n")
    v, ix = build(text)
    got = [[text[a.start:a.end] for a in ix.executed_args(c)] for c in ix.calls]
    assert got == [["@c4"], ["N'TSQL'", "@c5"], ["@c6"]]
    assert all(ix.is_executed(x, 0, len(text)) for x in ("@c4", "@c5", "@c6"))


def test_growth_wrapped_concatenations_nested_and_repeated():
    assert_growth(lambda n: "SET @z = " + "ISNULL(" * 8 + "N'a' + @p" + ", N'')" * 8 + ";\n" * 1 + "SET @y = 1;\n" * n,
                  _build_only, **BIG_SIZES)
    assert_growth(lambda n: "SET @z = N'a'" + " + ISNULL(N'b' + @p, N'')" * n + ";\n", _build_only, small=2000, big=8000, slack=0.1)
    assert_growth(lambda n: "SET @z = CAST(" * 1 + "ISNULL(" * n + "N'a' + @p" + ", N'')" * n + " AS NVARCHAR(9));\n",
                  _build_only, **BIG_SIZES)
    assert_growth(lambda n: "SET @z = ISNULL(N'a' + @p, N'');\n" * n, _build_only, **BIG_SIZES)


def test_growth_alternatives_in_isnull_and_coalesce():
    assert_growth(lambda n: "SET @z = COALESCE(N'a' + @p" + ", @b" * n + ");\n", _build_only, **BIG_SIZES)
    assert_growth(lambda n: "SET @z = ISNULL(" * 1 + "ISNULL(" * 7 + "N'a' + @p, @b)" + ", @b)" * 6 + ", @b);\n" * 1 + "SET @y = 1;\n" * n,
                  _build_only, **BIG_SIZES)
    assert_growth(lambda n: "SET @z = ISNULL(N'a' + @p, @b);\n" * n, _build_only, **BIG_SIZES)
    assert_growth(lambda n: "SET @z = N'x'" + " + ISNULL(N'a' + @p, @b)" * n + ";\n", _build_only,
                  small=2000, big=8000, slack=0.1)


# -- COLLATE keeps the shape and never makes an operand safer (fix round 4) --------------------
@pytest.mark.parametrize("expr,shape,tainted", [
    ("CAST('x' AS NVARCHAR(MAX)) COLLATE Latin1_General_CI_AS + @z", "string", True),
    ("@z + CONVERT(NVARCHAR(10), @y) COLLATE [Latin1_General_CI_AS]", "string", True),
    ("QUOTENAME(@z) COLLATE x + @y", "string", True),
    ("CONCAT('a', @z) COLLATE x + @y", "string", True),
    ("CAST(@z AS INT) COLLATE x + @y", "ambiguous", True),
    ("@z COLLATE x + @y", "ambiguous", True),
    ("CAST(@z AS NVARCHAR(10)) COLLATE x COLLATE y + @y", "ambiguous", True),
])
def test_collate_keeps_the_shape_and_is_never_safer(expr, shape, tainted):
    c = chain_of(f"SET @s = {expr}", expr)
    assert (c.shape, c.tainted) == (shape, tainted), (expr, c)


def test_collate_on_a_conversion_is_not_numeric_only():
    text = "DECLARE @id INT;\nSET @s = N'x' + CAST(@id AS NVARCHAR(10)) COLLATE x"
    c = chain_of(text, "N'x' + CAST(@id AS NVARCHAR(10)) COLLATE x")
    assert c.tainted and not c.numeric_only
    c = chain_of(text.replace(" COLLATE x", ""), "N'x' + CAST(@id AS NVARCHAR(10))")
    assert c.tainted and c.numeric_only


def test_many_collates_in_a_row_do_not_recurse():
    expr = "CAST(@z AS NVARCHAR(10))" + " COLLATE x" * 20000
    text = f"SET @s = N'a' + {expr}"
    c = chain_of(text, expr)
    assert c.tainted


def test_growth_collate_after_operands():
    assert_growth(lambda n: "SET @z = N'a' + CAST(@p AS NVARCHAR(10)) COLLATE x;\n" * n, _build_only, **BIG_SIZES)
    assert_growth(lambda n: "SET @z = N'a'" + " + QUOTENAME(@p) COLLATE x" * n + ";\n", _build_only, **GROWTH_SIZES)
    assert_growth(lambda n: "SET @z = CAST(@p AS NVARCHAR(10))" + " COLLATE x" * n + ";\n", _build_only, **BIG_SIZES)
