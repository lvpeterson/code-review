"""Fix round 3: an operand in plain parentheses is read as its contents when they are a `+` chain
with a string literal, for the run text and for taint. Arithmetic, subqueries, CASE, calls and
wrappers stay as they were."""
from __future__ import annotations

import pytest

from tsql_cases import proc, scan_only


def conf(body, rid):
    return sorted({h.confidence for h in scan_only(rid)(proc(body)).hits})


def ex(expr):
    return f"  EXEC({expr});\n"


def var(expr, run="EXEC(@s);", op="="):
    pre = "" if op == "=" else "  DECLARE @s NVARCHAR(MAX) = N'';\n"
    decl = f"  DECLARE @s NVARCHAR(MAX) = {expr};\n" if op == "=" else f"  SET @s += {expr};\n"
    return pre + decl + f"  {run}\n"


P2 = "TSQL-PRIV-002"
LITERAL_ONLY = [       # all text is literal: the keyword is found, there is no taint
    ex("N'DR' + (N'OP TABLE t')"),
    ex("(N'DR') + ((N'OP') + N' TABLE t')"),
    ex("(N'DROP ') + N'TABLE t'"),
    ex("N'DROP ' + (N'TABLE ' + N't')"),
    ex("CONCAT(N'DR', (N'OP' + N' TABLE t'))"),
    ex("CONCAT_WS(N'', (N'DR'), (N'OP TABLE t'))"),
    ex("N'x; ' + ((((N'DROP TABLE t'))))"),
    var("N'DR' + (N'OP TABLE t')"),
    var("(N'DR' + (N'OP')) + N' TABLE t'"),
    var("(N'DROP TABLE t')", op="+="),
    var("N'DR' + (N'OP TABLE t')", run="EXEC sp_executesql @s;"),
    ex("N'DR' /* c */ + ( /* d */ N'OP TABLE t')"),
    ex("N'DR'\n  + (N'OP TABLE t')"),
]


@pytest.mark.parametrize("body", LITERAL_ONLY, ids=range(len(LITERAL_ONLY)))
def test_literal_text_in_parentheses_is_text(body):
    assert conf(body, P2) == ["CONFIRM"], body
    for rid in ("TSQL-INJ-001", "TSQL-INJ-002", "TSQL-INJ-003"):
        assert conf(body, rid) == [], (rid, body)


TAINTED = [
    ex("N'x' + (@p + N'y')"),
    ex("N'a' + (N'x' + @p)"),
    ex("N'a' + ((N'x') + (@p))"),
    ex("CONCAT(N'a', (N'x' + @p))"),
    var("N'a' + (N'x' + @p)"),
    var("(N'x' + @p)", op="+="),
    var("N'a' + (N'x' + @p)", run="EXEC sp_executesql @s;"),
    ex("N'DROP ' + (N'TABLE ' + @p)"),
]


@pytest.mark.parametrize("body", TAINTED, ids=range(len(TAINTED)))
def test_a_variable_inside_the_parentheses_still_taints(body):
    rids = ("TSQL-INJ-001",) if body.lstrip().startswith("EXEC(") else ("TSQL-INJ-003",)
    for rid in rids:
        assert conf(body, rid) == ["CONFIRM"], (rid, body)


def test_the_keyword_pair_with_a_variable_inside_the_parentheses():
    assert conf(ex("N'DROP ' + (N'TABLE ' + @p)"), P2) == ["CONFIRM"]
    assert conf(ex("N'DROP ' + (@p + N' TABLE t')"), P2) == ["REVIEW"]      # unknown first: partial
    assert conf(ex("N'DROP' + (@p + N' TABLE t')"), P2) == ["REVIEW"]
    assert conf(ex("N'CREATE ' + (N'PROC q AS ' + @p)"), "TSQL-INT-004") == ["CONFIRM"]
    assert conf(ex("N'CREATE PROC q AS ' + (N'SELECT 1')"), "TSQL-INT-004") == []
    assert conf(ex("N'GRANT ' + (N'CONTROL TO u')"), "TSQL-PRIV-001") == ["CONFIRM"]
    assert conf(ex("N'xp_cmd' + (N'shell ''dir''')"), "TSQL-CMD-001") == ["CONFIRM"]


# what stays as it was: arithmetic, subqueries, CASE, calls, wrappers, COLLATE
UNCHANGED = [
    ex("N'x' + (1 + 2)"),
    ex("N'x' + (@a + @b)"),
    ex("N'x' + (SELECT TOP 1 N'y')"),
    ex("N'x' + (CASE WHEN @p = 1 THEN N'a' ELSE N'b' END)"),
    ex("N'x' + (REPLACE(@p, N'a', N'b'))"),
    ex("N'DR' + (N'OP TABLE t') COLLATE Latin1_General_CI_AS"),
    ex("N'x' + CAST((@p + N'y') AS NVARCHAR(10))"),
    ex("N'a ' + (N'x') COLLATE Latin1_General_CI_AS"),
    ex("N'DR' + (N'OP' + N' TABLE t') COLLATE Latin1_General_CI_AS"),
    ex("N'a ' + (N'x' + N'y') COLLATE Latin1_General_CI_AS"),
]


@pytest.mark.parametrize("body", UNCHANGED, ids=range(len(UNCHANGED)))
def test_other_parentheses_stay_unknown_operands(body):
    assert conf(body, "TSQL-INJ-001") == ["CONFIRM"], body
    assert conf(body, P2) == [], body


def test_depth_limit_keeps_the_chain_inconclusive():
    deep = "N'x ' + " + "(" * 14 + "N'DROP TABLE t'" + ")" * 14
    assert conf(ex(deep), "TSQL-INJ-001") == ["REVIEW"]
    assert conf(ex(deep), P2) == ["REVIEW"]
    ok = "N'x ' + " + "(" * 6 + "N'DROP TABLE t'" + ")" * 6
    assert conf(ex(ok), P2) == ["CONFIRM"] and conf(ex(ok), "TSQL-INJ-001") == []


def test_the_hit_is_on_the_line_of_the_first_letter():
    text = proc("  SET @p = N'x';\n  EXEC(\n    (N'DR') +\n    (N'OP TABLE t'));\n")
    (h,) = scan_only(P2)(text).hits
    assert h.line_no == text.splitlines().index("    (N'DR') +") + 1 and h.confidence == "CONFIRM"
    text = proc("  EXEC(N'a ' +\n    (N'DR' +\n  N'OP TABLE t'));\n")
    (h,) = scan_only(P2)(text).hits
    assert "N'DR'" in h.line


def test_the_position_map_through_parentheses():
    from tsql_cases import view_of
    from checks.sqlcode.tsql_index import index
    view = view_of(proc(ex("N'a''b' + (N'it''s ' + ((N'x')))")))
    idx = index(view)
    pos = view.joined_cm.index("a''b") + 1
    run = idx.run_at(pos, 0)
    assert run.text == "a'bit's x"
    assert all(s < 0 or view.joined_cm[s] == t for s, t in zip(run.src, run.text))
