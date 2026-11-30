"""T-SQL masking (checks/sqlcode/tsql_dialect.py) and statement splitting."""
import random
import re

import pytest

from checks.sqlcode.tsql_dialect import (GO_LINE_RE, mask_tsql, tsql_statement_spans,
                                         tsql_tokens)
from sql_growth import assert_growth


def masked(text, mask_strings=True):
    out, unterminated = mask_tsql(text.split("\n"), mask_strings)
    return "\n".join(out), unterminated


def stmts(text):
    fm, _ = masked(text)
    return [re.sub(r"\s+", " ", fm[a:b]).strip() for a, b in tsql_statement_spans(fm)
            if fm[a:b].strip()]


@pytest.mark.parametrize("text,heads", [
    ("SET @s = N'a' + @p\nEXEC(@s)\n", ["SET", "EXEC"]),
    ("INSERT INTO t (a)\nSELECT 1\nSELECT 2\n", ["INSERT", "SELECT"]),
    ("INSERT INTO t VALUES (1)\nSELECT 2\n", ["INSERT", "SELECT"]),
    ("WITH c AS (SELECT 1 AS x)\nINSERT INTO t\nSELECT x FROM c\nPRINT 'x'\n", ["WITH", "PRINT"]),
    ("UPDATE t\nSET a = 1\nWHERE b = 2\nSET @x = 1\n", ["UPDATE", "SET"]),
    ("ALTER DATABASE d\n  SET TRUSTWORTHY ON\nPRINT 'x'\n", ["ALTER", "PRINT"]),
    ("ALTER TABLE t\n  ALTER COLUMN a INT\nALTER TABLE u DROP COLUMN b\n", ["ALTER", "ALTER"]),
    ("MERGE t USING s ON t.a = s.a WHEN MATCHED THEN UPDATE SET a = 1 WHEN NOT MATCHED THEN INSERT (a) VALUES (1);\nPRINT 1\n", ["MERGE", "PRINT"]),
    ("GRANT SELECT, INSERT, EXECUTE ON x TO y\nDENY ALTER ON x TO y\n", ["GRANT", "DENY"]),
    ("IF @a = 1 EXEC(@s) ELSE PRINT 'n'\n", ["IF", "EXEC", "ELSE", "PRINT"]),
    ("DROP TABLE IF EXISTS #a\nDROP TABLE #b\n", ["DROP", "DROP"]),
    ("SELECT CASE WHEN 1 = 1 THEN 2 ELSE 3 END AS x\nPRINT 'x'\n", ["SELECT", "PRINT"]),
    ("EXECUTE AS USER = 'x' WITH NO REVERT\nREVERT\n", ["EXECUTE", "REVERT"]),
    ("BEGIN TRY\n  SELECT 1\nEND TRY\nBEGIN CATCH\n  SELECT 2\nEND CATCH\n", ["BEGIN", "SELECT", "END", "BEGIN", "SELECT", "END"]),
    ("CREATE PROC p @a INT WITH EXECUTE AS OWNER AS\nSELECT 1\nGO 5\nPRINT 'x'\n", ["CREATE", "SELECT", "PRINT"]),
    ("SELECT a FROM t UNION ALL\nSELECT b FROM u\n", ["SELECT"]),
    ("DECLARE c CURSOR FOR\nSELECT a FROM t\nOPEN c\n", ["DECLARE", "OPEN"]),
])
def test_statement_heads(text, heads):
    assert [s.split()[0].split("(")[0] for s in stmts(text)] == heads


def test_bracketed_name_is_never_a_keyword():
    assert [s.split()[0] for s in stmts("SELECT 1 [SELECT] \"EXEC\" FROM t\n")] == ["SELECT"]
    assert len(stmts("SELECT [PRINT] FROM [DROP] TABLE\n")) == 1


def test_semicolon_belongs_to_the_statement_and_go_to_none():
    assert stmts("SELECT 1; SELECT 2;\nGO\nPRINT 1") == ["SELECT 1;", "SELECT 2;", "PRINT 1"]
    fm, _ = masked("SELECT 1\nGO\nPRINT 1")
    spans = tsql_statement_spans(fm)
    assert all("GO" not in fm[a:b] for a, b in spans)


def test_alter_proc_as_set_starts_a_statement():
    assert [s.split()[0] for s in stmts("ALTER PROC p AS SET NOCOUNT ON\nSELECT 1\n")] == ["ALTER", "SET", "SELECT"]


@pytest.mark.parametrize("line,is_go", [
    ("GO", True), ("go", True), ("  Go  ", True), ("GO 5", True), ("GO;", True),
    ("GO 5;", True), ("GO -- note", True), ("GOTO x", False), ("GO x", False),
    ("SELECT 1 GO", False), ("'GO'", False), ("/* GO */", False),
])
def test_go_line(line, is_go):
    fm, _ = masked(line)
    assert bool(GO_LINE_RE.search(fm)) is is_go


def test_go_in_string_or_comment_does_not_count():
    assert len(stmts("SELECT 'a\nGO\nb'\nPRINT 1")) == 2
    assert [s.split()[0] for s in stmts("SELECT 1\n/*\nGO\n*/\nPRINT 1")] == ["SELECT", "PRINT"]
    fm, _ = masked("SELECT 1\n/*\nGO\n*/\nPRINT 1")
    assert not GO_LINE_RE.search(fm)


def test_go_with_comment_counts():
    fm, _ = masked("SELECT 1\nGO -- note\nSELECT 2")
    kinds = [k for k, *_ in tsql_tokens(fm)]
    assert kinds.count("go") == 1
    assert stmts("SELECT 1\nGO -- note\nSELECT 2") == ["SELECT 1", "SELECT 2"]


def test_nested_block_comment():
    fm, unterminated = masked("/* a /* b */ EXEC(@x) */ SELECT 1")
    assert fm.strip() == "SELECT 1" and not unterminated


def test_unclosed_nested_comment_is_unterminated():
    assert masked("/* /* */")[1] is True
    assert masked("/* /* */ */")[1] is False


def test_identifiers_stay_visible_but_cannot_open_strings_or_comments():
    fm, unterminated = masked("SELECT [it's], \"o'k\" FROM [a--b]; PRINT 'x'")
    assert not unterminated
    assert fm == "SELECT [it_s], \"o_k\" FROM [a__b]; PRINT ' '"
    cm, _ = masked("SELECT [a(b)+c,d/e;f-g]", mask_strings=False)
    assert cm == "SELECT [a_b__c_d_e_f_g]"


def test_bracket_escape_is_one_identifier():
    fm, _ = masked("SELECT [a]]b] FROM t")
    assert fm == "SELECT [a]]b] FROM t"
    toks = [t for t in tsql_tokens(fm) if t[0] == "ident"]
    assert [t[1] for t in toks] == ["[A]]B]"]
    dq, _ = masked('SELECT "a""b" FROM t')
    assert [t[1] for t in tsql_tokens(dq) if t[0] == "ident"] == ['"A""B"']


def test_n_string_with_escaped_quote_is_one_string():
    fm, un = masked("SELECT N'it''s' + 'x'")
    assert fm == "SELECT N'     ' + ' '" and not un
    assert [t[0] for t in tsql_tokens(fm) if t[0] == "str"] == ["str", "str"]
    cm, _ = masked("SELECT N'it''s'", mask_strings=False)
    assert cm == "SELECT N'it''s'"


def test_unclosed_bracket_does_not_hide_next_line():
    fm, un = masked("SELECT [a\nEXEC(@x)")
    assert fm.split("\n")[1] == "EXEC(@x)" and not un
    assert [s.split()[0].split("(")[0] for s in stmts("PRINT 1 [x\nEXEC(@x)\n")] == ["PRINT", "EXEC"]
    assert masked("SELECT \"a\nEXEC(@x)")[0].split("\n")[1] == "EXEC(@x)"


def test_unterminated_string_reports():
    assert masked("SELECT 'abc")[1] is True
    assert masked("SELECT 'abc'")[1] is False


def test_comments_blanked_in_both_views():
    for ms in (True, False):
        fm, _ = masked("a -- EXEC(@x)\nb /* DROP */ c", mask_strings=ms)
        assert "EXEC" not in fm and "DROP" not in fm


def test_string_contents_masked_only_in_full_view():
    assert masked("SELECT 'EXEC'")[0] == "SELECT '    '"
    assert masked("SELECT 'EXEC'", mask_strings=False)[0] == "SELECT 'EXEC'"


_ALPHABET = ["SELECT", "EXEC", "GO", "BEGIN", "END", "CASE", "(", ")", ";", ",", "'", "''",
             "[", "]", "\"", "/*", "*/", "--", "\n", "\n", " ", "@x", "#t", "IF", "ELSE",
             "GRANT", "WITH", "UPDATE", "SET", "DROP", "TABLE", "CREATE", "PROC", "AS", "x"]


def test_masking_keeps_lengths_and_spans_partition_the_text():
    rng = random.Random(1234)
    for _ in range(200):
        text = "".join(rng.choice(_ALPHABET) + rng.choice(["", " ", "\n"])
                       for _ in range(rng.randint(1, 60)))
        lines = text.split("\n")
        for ms in (True, False):
            out, _ = mask_tsql(lines, ms)
            assert [len(x) for x in out] == [len(x) for x in lines]
        fm = "\n".join(mask_tsql(lines, True)[0])
        spans = tsql_statement_spans(fm)
        assert all(a < b for a, b in spans)
        assert all(spans[i][1] <= spans[i + 1][0] for i in range(len(spans) - 1))
        covered = [False] * len(fm)
        for a, b in spans:
            for k in range(a, b):
                covered[k] = True
        go_chars = set()
        for m in GO_LINE_RE.finditer(fm):
            go_chars.update(range(m.start(), m.end()))
            assert not any(a < m.end() and b > m.start() for a, b in spans)
        for k, c in enumerate(covered):
            assert c or k in go_chars, (text, k)


def test_growth_masker():
    for unit in ("/*", "[", '"', "'", "[\n"):
        assert_growth(lambda n, u=unit: u * n,
                      lambda t: mask_tsql(t.split("\n"), True), small=4000, big=16000)


def test_growth_splitter():
    for unit in ("SELECT 1\n", "(", "CASE ", "GRANT ", "WITH a AS (", "[", "'", "\"", "[\n",
                 "GO  \n", "a", "1", "BEGIN ", "UPDATE "):
        assert_growth(lambda n, u=unit: u * n, tsql_statement_spans, small=4000, big=16000)
    assert_growth(lambda n: "GO" + " " * n + "x", tsql_statement_spans, small=4000, big=16000)
