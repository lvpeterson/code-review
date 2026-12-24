"""T-SQL masking (checks/sqlcode/tsql_dialect.py) and statement splitting."""
import random
import re

import pytest

from checks.sqlcode import tsql_dialect
from types import SimpleNamespace

from checks.sqlcode import engine
from checks.sqlcode.tsql_dialect import (GO_LINE_RE, HANDLER_MAX_CHARS, TSQL, catch_spans,
                                         mask_tsql,
                                         tsql_block_bounds, tsql_handler_block,
                                         tsql_statement_spans, tsql_tokens)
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
    ("SET NOCOUNT ON\nINSERT INTO t VALUES (1)\nSET IDENTITY_INSERT t ON\nDELETE FROM t\n", ["SET", "INSERT", "SET", "DELETE"]),
    ("ALTER TABLE t ADD CONSTRAINT fk FOREIGN KEY (a) REFERENCES u (a) ON DELETE SET NULL ON UPDATE CASCADE\nPRINT 1\n", ["ALTER", "PRINT"]),
    ("USE master\nIF EXISTS (SELECT 1) PRINT 1\n", ["USE", "IF", "PRINT"]),
    ("ALTER TABLE t DROP COLUMN IF EXISTS c\nSET @x = 1\n", ["ALTER", "SET"]),
    ("ALTER TABLE t ADD c INT\nSET @sql = N'x'\n", ["ALTER", "SET"]),
    ("ALTER DATABASE d\nSET ANSI_NULLS ON\nSET NOCOUNT ON\n", ["ALTER", "SET"]),
    ("PRINT 1\nCREATE QUEUE q\nALTER AUTHORIZATION ON x TO y\nCREATE COLUMNSTORE INDEX i ON t (a)\n", ["PRINT", "CREATE", "ALTER", "CREATE"]),
    ("BEGIN DISTRIBUTED TRANSACTION\nUPDATE t SET a = 1\n", ["BEGIN", "UPDATE"]),
    ("PRINT 1\nCREATE OR ALTER PROCEDURE p WITH ENCRYPTION AS SELECT 1\n", ["PRINT", "CREATE", "SELECT"]),
    ("CREATE OR ALTER TRIGGER tr ON t AFTER INSERT, UPDATE AS PRINT 1\n", ["CREATE", "PRINT"]),
    ("PRINT 1\nCREATE COLUMN MASTER KEY k WITH (KEY_PATH = N'x')\nCREATE BROKER PRIORITY p FOR CONVERSATION SET (PRIORITY_LEVEL = 1)\n", ["PRINT", "CREATE", "CREATE"]),
])
def test_statement_heads(text, heads):
    assert [s.split()[0].split("(")[0] for s in stmts(text)] == heads


@pytest.mark.parametrize("text,heads", [
    ("CREATE PROCEDURE dbo.p @a INT, @b NVARCHAR(10) = N'x'\nAS\nBEGIN\n SET NOCOUNT ON\n DECLARE @s NVARCHAR(MAX)\n SET @s = N'SELECT ' + @b\n EXEC sp_executesql @s\n SELECT @a\nEND\nGO", ['CREATE', 'BEGIN', 'SET', 'DECLARE', 'SET', 'EXEC', 'SELECT', 'END']),
    ('DECLARE cur CURSOR LOCAL FAST_FORWARD FOR SELECT id FROM t\nOPEN cur\nFETCH NEXT FROM cur INTO @id\nWHILE @@FETCH_STATUS = 0\nBEGIN\n EXEC p @id\n FETCH NEXT FROM cur INTO @id\nEND\nCLOSE cur\nDEALLOCATE cur', ['DECLARE', 'OPEN', 'FETCH', 'WHILE', 'BEGIN', 'EXEC', 'FETCH', 'END', 'CLOSE', 'DEALLOCATE']),
    ('MERGE dbo.t AS tgt\nUSING dbo.s AS src ON tgt.id = src.id\nWHEN MATCHED THEN UPDATE SET tgt.a = src.a\nWHEN NOT MATCHED BY TARGET THEN INSERT (id, a) VALUES (src.id, src.a)\nWHEN NOT MATCHED BY SOURCE THEN DELETE\nOUTPUT $action, inserted.id;\nSELECT 1', ['MERGE', 'SELECT']),
    ('BEGIN TRY\n BEGIN TRANSACTION\n UPDATE t SET a = 1\n COMMIT TRANSACTION\nEND TRY\nBEGIN CATCH\n IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION\n THROW\nEND CATCH', ['BEGIN', 'BEGIN', 'UPDATE', 'COMMIT', 'END', 'BEGIN', 'IF', 'ROLLBACK', 'THROW', 'END']),
    ('CREATE TABLE #t (id INT, name VARCHAR(10))\nINSERT INTO #t SELECT id, name FROM u\nSELECT * FROM #t\nDROP TABLE #t', ['CREATE', 'INSERT', 'SELECT', 'DROP']),
    ('SELECT id, name INTO #x FROM t WHERE a = 1\nSELECT * FROM #x', ['SELECT', 'SELECT']),
    ('GRANT SELECT ON dbo.t TO r WITH GRANT OPTION\nREVOKE SELECT ON dbo.t FROM r\nDENY UPDATE ON dbo.t TO r CASCADE\nGRANT EXECUTE ON OBJECT::dbo.p TO u', ['GRANT', 'REVOKE', 'DENY', 'GRANT']),
    ('GRANT CREATE TABLE, CREATE VIEW TO u\nREVOKE GRANT OPTION FOR SELECT ON t FROM u CASCADE', ['GRANT', 'REVOKE']),
    ("BACKUP DATABASE d TO DISK = 'x.bak' WITH INIT\nRESTORE DATABASE d FROM DISK = 'x.bak' WITH REPLACE\nDBCC CHECKDB (d)", ['BACKUP', 'RESTORE', 'DBCC']),
    ('WITH cte AS (SELECT id FROM t)\nSELECT * FROM cte;\nWITH c2 AS (SELECT 1 AS x)\nDELETE FROM u WHERE id IN (SELECT x FROM c2)', ['WITH', 'WITH']),
    ('WITH cte AS (SELECT id FROM t)\nUPDATE cte SET a = 1\nPRINT 1', ['WITH', 'PRINT']),
    ('INSERT INTO t (a) OUTPUT inserted.a INTO @log\nVALUES (1)\nSELECT * FROM @log', ['INSERT', 'SELECT']),
    ('DELETE FROM t OUTPUT deleted.id\nWHERE a = 1\nUPDATE t SET a = 2 OUTPUT inserted.a WHERE b = 3', ['DELETE', 'UPDATE']),
    ("WAITFOR DELAY '00:00:05'\nWAITFOR TIME '10:00'\nSELECT 1", ['WAITFOR', 'WAITFOR', 'SELECT']),
    ("DECLARE @sql NVARCHAR(MAX) = N'SELECT 1'\nEXEC (@sql)\nEXEC sp_executesql @sql, N'@a INT', @a = 1", ['DECLARE', 'EXEC', 'EXEC']),
    ("IF @a = 1\n PRINT 'a'\nELSE IF @a = 2\n PRINT 'b'\nELSE\n PRINT 'c'", ['IF', 'PRINT', 'ELSE', 'IF', 'PRINT', 'ELSE', 'PRINT']),
    ("IF @a = 1\nBEGIN\n PRINT 'a'\nEND\nELSE\nBEGIN\n PRINT 'b'\nEND", ['IF', 'BEGIN', 'PRINT', 'END', 'ELSE', 'BEGIN', 'PRINT', 'END']),
    ("SELECT CASE WHEN a = 1 THEN CASE WHEN b = 2 THEN 'x' ELSE 'y' END ELSE 'z' END AS c FROM t\nPRINT 1", ['SELECT', 'PRINT']),
    ('UPDATE t SET a = CASE WHEN b = 1 THEN 2 ELSE 3 END, c = 4\nWHERE d = 5\nSELECT 1', ['UPDATE', 'SELECT']),
    ('SELECT a FROM t ORDER BY a OFFSET 10 ROWS FETCH NEXT 5 ROWS ONLY\nSELECT 2', ['SELECT', 'SELECT']),
    ('SELECT a FROM t WITH (NOLOCK) WHERE b = 1\nUNION\nSELECT a FROM u\nEXCEPT\nSELECT a FROM v', ['SELECT']),
    ("SELECT * FROM t FOR XML PATH('')\nSELECT 1", ['SELECT', 'SELECT']),
    ('DECLARE c CURSOR FOR SELECT a FROM t FOR UPDATE\nOPEN c', ['DECLARE', 'OPEN']),
    ('CREATE TRIGGER tr ON t AFTER INSERT, UPDATE, DELETE\nAS\nBEGIN\n SET NOCOUNT ON\n IF UPDATE(a) PRINT 1\nEND', ['CREATE', 'BEGIN', 'SET', 'IF', 'PRINT', 'END']),
    ('CREATE FUNCTION f (@a INT) RETURNS INT AS BEGIN RETURN @a + 1 END', ['CREATE', 'BEGIN', 'RETURN', 'END']),
    ('CREATE VIEW v AS SELECT a FROM t\nGO\nCREATE INDEX i ON t (a)\nCREATE UNIQUE NONCLUSTERED INDEX j ON t (b)', ['CREATE', 'SELECT', 'CREATE', 'CREATE']),
    ('ALTER TABLE t ADD CONSTRAINT pk PRIMARY KEY (id)\nALTER TABLE t WITH CHECK ADD CONSTRAINT fk FOREIGN KEY (a) REFERENCES u (a) ON DELETE CASCADE\nALTER TABLE t NOCHECK CONSTRAINT ALL', ['ALTER', 'ALTER', 'ALTER']),
    ('ALTER INDEX i ON t REBUILD\nALTER INDEX ALL ON t DISABLE\nUPDATE STATISTICS t', ['ALTER', 'ALTER', 'UPDATE']),
    ("EXEC sp_configure 'show advanced options', 1\nRECONFIGURE\nEXEC sp_configure 'xp_cmdshell', 1\nRECONFIGURE WITH OVERRIDE", ['EXEC', 'RECONFIGURE', 'EXEC', 'RECONFIGURE']),
    ("EXEC('SELECT 1') AT linked\nEXEC @r = dbo.p @a = 1, @b = 2", ['EXEC', 'EXEC']),
    ("EXECUTE AS LOGIN = 'x'\nSELECT 1\nREVERT", ['EXECUTE', 'SELECT', 'REVERT']),
    ('CREATE PROC p WITH EXECUTE AS OWNER AS SELECT 1', ['CREATE', 'SELECT']),
    ("CREATE LOGIN l WITH PASSWORD = 'x'\nCREATE USER u FOR LOGIN l\nALTER ROLE db_owner ADD MEMBER u\nALTER SERVER ROLE sysadmin ADD MEMBER l", ['CREATE', 'CREATE', 'ALTER', 'ALTER']),
    ('USE d\nGO\nSELECT 1\nGO 3', ['USE', 'SELECT']),
    ('TRUNCATE TABLE t\nDROP TABLE IF EXISTS t\nDROP PROCEDURE IF EXISTS p\nDROP INDEX IF EXISTS i ON t', ['TRUNCATE', 'DROP', 'DROP', 'DROP']),
    ('INSERT t SELECT 1 UNION ALL SELECT 2\nINSERT t VALUES (1), (2)\nINSERT t DEFAULT VALUES', ['INSERT', 'INSERT', 'INSERT']),
    ('INSERT INTO t EXEC p\nSELECT 1', ['INSERT', 'EXEC', 'SELECT']),
    ('SELECT @a = 1, @b = 2\nSELECT @c = COUNT(*) FROM t', ['SELECT', 'SELECT']),
    ('SET @a = (SELECT TOP 1 id FROM t)\nSET @b = 2', ['SET', 'SET']),
    ('SET TRANSACTION ISOLATION LEVEL READ COMMITTED\nBEGIN TRAN\nSELECT 1\nCOMMIT', ['SET', 'BEGIN', 'SELECT', 'COMMIT']),
    ('SET ANSI_NULLS ON\nSET QUOTED_IDENTIFIER ON\nGO\nCREATE PROC p AS SELECT 1', ['SET', 'SET', 'CREATE', 'SELECT']),
    ("BULK INSERT t FROM 'f.csv' WITH (FIELDTERMINATOR = ',')\nSELECT 1", ['BULK', 'SELECT']),
    ("RAISERROR('x', 16, 1)\nRETURN\nSELECT 1", ['RAISERROR', 'RETURN', 'SELECT']),
    ('WHILE 1 = 1\nBEGIN\n IF @a > 1 BREAK\n ELSE CONTINUE\nEND', ['WHILE', 'BEGIN', 'IF', 'BREAK', 'ELSE', 'CONTINUE', 'END']),
    ("SELECT * FROM OPENQUERY(srv, 'SELECT 1')\nSELECT * FROM OPENROWSET('SQLNCLI', 'x', 'SELECT 1')", ['SELECT', 'SELECT']),
    ('CREATE SYNONYM s FOR dbo.t\nCREATE SEQUENCE sq START WITH 1\nCREATE SCHEMA s2\nCREATE TYPE ty FROM INT', ['CREATE', 'CREATE', 'CREATE', 'CREATE']),
    ('SELECT a FROM t WHERE EXISTS (SELECT 1 FROM u WHERE u.a = t.a)\nIF EXISTS (SELECT 1 FROM t) DROP TABLE t', ['SELECT', 'IF', 'DROP']),
    ('DECLARE @t TABLE (id INT)\nINSERT @t SELECT 1\nUPDATE @t SET id = 2\nDELETE @t', ['DECLARE', 'INSERT', 'UPDATE', 'DELETE']),
    ('CREATE TABLE t (id INT, c AS (id + 1), d INT DEFAULT 0)\nPRINT 1', ['CREATE', 'PRINT']),
    ('ALTER DATABASE d SET RECOVERY SIMPLE WITH NO_WAIT\nALTER DATABASE d SET SINGLE_USER\nUSE d', ['ALTER', 'ALTER', 'USE']),
])
def test_common_tsql_snippets(text, heads):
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
                      lambda t: mask_tsql(t.split("\n"), True), small=50000, big=200000, slack=0.1)


def _naive_tokens(fm):
    """Reference tokeniser: every opener scans its own line for a closer, no memo."""
    n = len(fm)
    pos = 0
    out = []
    while True:
        m = tsql_dialect._TOKEN_RE.search(fm, pos)
        if m is None:
            return out
        kind = m.lastgroup
        s, e = m.span()
        if kind != "open":
            out.append((kind, m.group().upper(), s, e))
            pos = e
            continue
        ch = fm[s]
        if ch == "'":
            j = fm.find("'", s + 1)
            end = n if j < 0 else j + 1
            out.append(("str", fm[s:end].upper(), s, end))
            pos = end
            continue
        eol = fm.find("\n", s)
        eol = n if eol < 0 else eol
        j = tsql_dialect._close(fm, s, "]" if ch == "[" else '"', eol)
        if j < 0:
            pos = e
        else:
            out.append(("ident", fm[s:j + 1].upper(), s, j + 1))
            pos = j + 1


def _naive_mask_line(line):
    """Reference masker for lines made only of [ ] " letters and spaces."""
    out = []
    i = 0
    while i < len(line):
        ch = line[i]
        if ch in '["':
            j = tsql_dialect._close(line, i, "]" if ch == "[" else '"', len(line))
            if j >= 0:
                out.append(line[i:j + 1])
                i = j + 1
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def test_identifier_scan_matches_the_naive_scan():
    rng = random.Random(777)
    for _ in range(800):
        line = "".join(rng.choice('[]"""[]ab  ') for _ in range(rng.randint(1, 40)))
        text = line + ("\n" + line[::-1] if rng.random() < 0.3 else "")
        assert list(tsql_tokens(text)) == _naive_tokens(text), text
        assert mask_tsql(text.split("\n"), True)[0] == [_naive_mask_line(x) for x in text.split("\n")]


def test_triple_quote_opens_an_empty_name_after_the_first_fails():
    assert [t[1] for t in tsql_tokens('"""')] == ['""']
    assert [t[1] for t in tsql_tokens('"" "')] == ['""']


_LONG_LINE_UNITS = ("/*", "'", "[", '"', "[a ", "[]]", '"""')


def test_growth_masker_one_long_line():
    for unit in _LONG_LINE_UNITS:
        assert_growth(lambda n, u=unit: u * n, lambda t: mask_tsql([t], True),
                      small=50000, big=200000, slack=0.1)


def test_growth_splitter_one_long_line():
    for unit in _LONG_LINE_UNITS:
        assert_growth(lambda n, u=unit: u * n, tsql_statement_spans,
                      small=50000, big=200000, slack=0.1)


def test_growth_splitter():
    for unit in ("SELECT 1\n", "(", "CASE ", "GRANT ", "WITH a AS (", "[", "'", "\"", "[\n",
                 "GO  \n", "a", "1", "BEGIN ", "UPDATE "):
        assert_growth(lambda n, u=unit: u * n, tsql_statement_spans, small=16000, big=64000, slack=0.1)
    assert_growth(lambda n: "GO" + " " * n + "x", tsql_statement_spans, small=50000, big=200000, slack=0.1)


# -- Units, batches and CATCH blocks ----------------------------------------------
def fm_lines(text):
    return mask_tsql(text.split("\n"), True)[0]


def bounds_of(text):
    lines = fm_lines(text)
    return [tsql_block_bounds(lines, i) for i in range(len(lines))]


def check_partition(bs):
    """Every line is inside its own bounds, and any two lines have the same bounds or
    bounds that do not overlap (a unit and the code around it never overlap)."""
    for i, (a, b, _ok) in enumerate(bs):
        assert a <= i <= b, (i, bs)
    distinct = sorted({(a, b) for a, b, _ in bs})
    for p, q in zip(distinct, distinct[1:]):
        assert p[1] < q[0], bs


def spans_of(text):
    lines = fm_lines(text)
    fm = "\n".join(lines)
    view = SimpleNamespace(fully_masked=lines, joined_fm=fm)
    raw = list(catch_spans(view))
    return [(fm[a:b], ok) for a, b, ok in raw], raw


def test_profile_fields():
    assert TSQL.name == "tsql" and TSQL.concat_op == "+"
    assert TSQL.mask is mask_tsql and TSQL.statement_spans is tsql_statement_spans
    assert TSQL.block_bounds is tsql_block_bounds and TSQL.handler_block is tsql_handler_block
    assert TSQL.chain_contains_variable("x", 0) is True


def test_begin_unit_runs_to_go_and_is_ok():
    text = ("CREATE PROC p AS\nBEGIN\n  BEGIN TRAN\n  SELECT CASE WHEN 1 = 1 THEN 2 END\n"
            "  IF 1 = 1\n  BEGIN\n    PRINT 1\n  END\n  COMMIT\nEND\nSELECT 9\nGO")
    bs = bounds_of(text)
    assert bs[:11] == [(0, 10, True)] * 11     # SELECT 9 after the final END is in the unit
    assert bs[11] == (11, 11, True)
    check_partition(bs)


def test_begin_try_body_runs_to_the_limit():
    text = ("CREATE PROC p\nAS\nBEGIN TRY\n  SELECT 1\nEND TRY\nBEGIN CATCH\n  SELECT 2\n"
            "END CATCH\nSELECT 9\nGO")
    bs = bounds_of(text)
    assert bs[:9] == [(0, 8, True)] * 9
    check_partition(bs)


def test_body_without_begin_runs_to_go_through_create_table():
    text = "CREATE PROC p AS\nCREATE TABLE #t (a INT)\nINSERT #t VALUES (1)\nSELECT * FROM #t\nGO\nSELECT 5"
    bs = bounds_of(text)
    assert bs[:4] == [(0, 3, True)] * 4 and bs[5] == (5, 5, True)


def test_two_modules_without_go_are_separate_units():
    text = "CREATE PROC a AS\nSELECT 1\nCREATE PROC b AS\nBEGIN\n SELECT 2\nEND"
    bs = bounds_of(text)
    assert bs[:2] == [(0, 1, True)] * 2
    assert bs[2:] == [(2, 5, True)] * 4
    check_partition(bs)


@pytest.mark.parametrize("text", [
    "GRANT CREATE PROCEDURE TO x\nSELECT 1\nGO",
    "GRANT CREATE TABLE,\n  CREATE PROCEDURE TO x\nSELECT 1\nGO",
    "DENY CREATE FUNCTION, CREATE VIEW TO x\nSELECT 1\nGO",
    "REVOKE CREATE PROC FROM x\nSELECT 1\nGO",
    "GRANT ALTER ON SCHEMA::s TO x\nSELECT 1\nGO",
])
def test_grant_is_not_a_header(text):
    bs = bounds_of(text)
    assert bs[-1] == (len(bs) - 1, len(bs) - 1, True)
    assert all(b == (0, len(bs) - 2, True) for b in bs[:-1])


def test_function_runs_past_its_end_to_go():
    text = "CREATE FUNCTION f() RETURNS INT\nBEGIN\n  RETURN 1\nEND\nSELECT dbo.f()\nGO"
    bs = bounds_of(text)
    assert bs[:5] == [(0, 4, True)] * 5


def test_function_with_params_using_as():
    text = "CREATE FUNCTION f(@a AS INT, @b AS VARCHAR(5))\nRETURNS INT AS BEGIN\n RETURN @a\nEND\nSELECT 1"
    bs = bounds_of(text)
    assert bs[:5] == [(0, 4, True)] * 5


def test_inline_table_function_has_no_begin_and_is_ok():
    text = "CREATE FUNCTION f(@a INT) RETURNS TABLE AS RETURN (SELECT @a AS x)\nGO\nSELECT 1"
    bs = bounds_of(text)
    assert bs[0] == (0, 0, True) and bs[2] == (2, 2, True)


def test_truncated_function_is_not_ok():
    text = "CREATE FUNCTION f() RETURNS INT AS\nBEGIN\n RETURN 1\nGO"
    bs = bounds_of(text)
    assert bs[:3] == [(0, 2, False)] * 3


def test_execute_as_owner_then_as_begin():
    text = "CREATE PROC p @a INT\nWITH EXECUTE AS OWNER\nAS\nBEGIN\n SELECT 1\nEND\nSELECT 2"
    bs = bounds_of(text)
    assert bs[:7] == [(0, 6, True)] * 7
    text = "CREATE PROC p WITH EXECUTE AS OWNER AS BEGIN\n SELECT 1\nEND\nSELECT 2"
    bs = bounds_of(text)
    assert bs[:4] == [(0, 3, True)] * 4
    text = "CREATE PROC p WITH EXECUTE AS 'dbo' AS BEGIN\n SELECT 1\nEND\nSELECT 2"
    assert bounds_of(text)[3] == (0, 3, True)


def test_proc_param_as_type_does_not_end_the_header():
    text = "CREATE PROC p @a AS INT, @b AS INT\nAS\nBEGIN\n SELECT 1\nEND\nSELECT 2"
    bs = bounds_of(text)
    assert bs[:6] == [(0, 5, True)] * 6


def test_truncated_unit_is_not_ok():
    bs = bounds_of("CREATE PROC p AS\nBEGIN\n SELECT 1\n IF 1 = 1\n BEGIN\n  SELECT 2\n END\nGO")
    assert bs[:7] == [(0, 6, False)] * 7


def test_extra_end_is_not_ok():
    bs = bounds_of("CREATE PROC p AS\nBEGIN\n SELECT 1\nEND\nEND\nSELECT 2\nGO")
    assert bs[:6] == [(0, 5, False)] * 6


def test_balanced_blocks_after_the_final_end_stay_in_the_unit_and_are_ok():
    bs = bounds_of("CREATE PROC p AS\nBEGIN\n SELECT 1\nEND\nIF 1 = 1\nBEGIN\n SELECT 2\nEND\nGO")
    assert bs[:8] == [(0, 7, True)] * 8


def test_code_after_the_final_end_belongs_to_the_unit():
    bs = bounds_of("CREATE PROC p AS\nBEGIN\n SELECT 1\nEND;\nSELECT 2")
    assert bs[:5] == [(0, 4, True)] * 5


def test_loose_script_lines_get_their_own_batch():
    bs = bounds_of("SELECT 1\nPRINT 2\nGO\nSELECT 3\nGO\n\nSELECT 4")
    assert bs[:2] == [(0, 1, True)] * 2 and bs[2] == (2, 2, True)
    assert bs[3] == (3, 3, True) and bs[4] == (4, 4, True)
    assert bs[5] == bs[6] == (5, 6, True)


def test_go_inside_a_string_or_comment_does_not_split():
    bs = bounds_of("SELECT '\nGO\n'\n/*\nGO\n*/\nSELECT 2")
    assert all(b == (0, 6, True) for b in bs)


def test_header_split_over_lines_and_create_or_alter():
    text = "CREATE\nOR\nALTER\nPROC p AS\nBEGIN\n SELECT 1\nEND\nSELECT 2"
    bs = bounds_of(text)
    assert bs[:8] == [(0, 7, True)] * 8
    text = "PRINT 1\nCREATE OR\nALTER PROC p AS\nSELECT 1\nGO"
    bs = bounds_of(text)
    assert bs[0] == (0, 0, True) and bs[1:4] == [(1, 3, True)] * 3


def test_alter_counts_as_a_header_but_alter_table_does_not():
    bs = bounds_of("ALTER TABLE t ADD c INT\nALTER PROCEDURE p AS\nSELECT 1\nGO")
    assert bs[0] == (0, 0, True) and bs[1:3] == [(1, 2, True)] * 2


def test_case_end_and_end_conversation_do_not_confuse_depth():
    text = ("CREATE PROC p AS\nBEGIN\n SELECT CASE WHEN 1 = 1 THEN CASE WHEN 2 = 2 THEN 1 END END\n"
            " BEGIN DIALOG CONVERSATION @h FROM SERVICE a TO SERVICE b ON CONTRACT c\n"
            " END CONVERSATION @h\n BEGIN TRANSACTION\n COMMIT\nEND\nSELECT 2")
    bs = bounds_of(text)
    assert bs[:9] == [(0, 8, True)] * 9


def test_begin_atomic_opens_a_block():
    text = ("CREATE PROC p AS\nBEGIN ATOMIC WITH (TRANSACTION ISOLATION LEVEL = SNAPSHOT, LANGUAGE = N'x')\n"
            " SELECT 1\nEND\nSELECT 2")
    bs = bounds_of(text)
    assert bs[:5] == [(0, 4, True)] * 5


def test_unit_end_and_next_header_on_one_line_the_earlier_owns_it_and_is_not_ok():
    # Line 0 holds the end of `a` and the start of `b`. The earlier unit keeps the line
    # (so ranges never overlap), but a hit on it is never ok, so nothing is suppressed there.
    text = "CREATE PROC a AS BEGIN SELECT 1 END CREATE PROC b AS\nSELECT 2\nGO"
    bs = bounds_of(text)
    assert bs[0] == (0, 0, False)
    assert bs[1] == (1, 1, False)       # both modules are not ok
    check_partition(bs)


def test_loose_code_and_header_on_one_line():
    bs = bounds_of("PRINT 1 CREATE PROC p AS SELECT 1\nSELECT 2\nGO")
    assert bs[0][2] is False
    check_partition(bs)


def test_two_headers_on_one_line_keep_a_valid_partition():
    bs = bounds_of("CREATE PROC a AS SELECT 1 CREATE PROC b AS SELECT 2\nGO")
    assert bs[0][2] is False
    check_partition(bs)


def test_bounds_follow_the_list_they_were_built_from():
    a = fm_lines("CREATE PROC p AS\nSELECT 1\nSELECT 2\nGO")
    b = fm_lines("SELECT 1\nSELECT 2\nGO\nSELECT 4")
    assert tsql_block_bounds(a, 1) == (0, 2, True)
    assert tsql_block_bounds(b, 1) == (0, 1, True)
    assert tsql_block_bounds(a, 1) == (0, 2, True)
    c = list(a)
    assert tsql_block_bounds(c, 1) == (0, 2, True)


def test_catch_spans_basic_and_nested():
    text = "BEGIN TRY\n SELECT 1\nEND TRY\nBEGIN CATCH\n SELECT 2\n BEGIN CATCH\n  SELECT 3\n END CATCH\nEND CATCH\nGO"
    texts, raw = spans_of(text)
    assert len(texts) == 2
    assert [re.sub(r"\s+", " ", t).strip() for t, _ in texts] == [
        "SELECT 2 BEGIN CATCH SELECT 3 END CATCH", "SELECT 3"]
    assert all(ok for _, ok in texts)
    assert raw == sorted(raw)


def test_catch_inside_string_or_comment_is_ignored():
    text = "SELECT 'BEGIN CATCH x END CATCH'\n-- BEGIN CATCH\n/* BEGIN CATCH */\nSELECT 1"
    assert spans_of(text)[1] == []


def test_unclosed_catch_runs_to_the_batch_end_and_is_not_ok():
    text = "BEGIN CATCH\n SELECT 1\nGO\nSELECT 2\nEND"
    texts, raw = spans_of(text)
    assert len(raw) == 1 and raw[0][2] is False
    fm = "\n".join(fm_lines(text))
    assert fm[raw[0][1]:].startswith("GO")


def test_catch_spans_do_not_leak_between_units_without_go():
    text = "CREATE PROC a AS\nBEGIN\n BEGIN CATCH\n  SELECT 1\nGO\nCREATE PROC b AS\nBEGIN\n SELECT 1\nEND\nSELECT 2"
    _, raw = spans_of(text)
    assert len(raw) == 1 and raw[0][2] is False
    # the END of the next unit must not close the unclosed catch of the previous one
    text = "CREATE PROC a AS\nBEGIN CATCH\n SELECT 1\nCREATE PROC b AS\nBEGIN\n SELECT 1\nEND\nSELECT 2"
    _, raw = spans_of(text)
    assert len(raw) == 1 and raw[0][2] is False


def test_catch_with_case_and_end_conversation_inside():
    text = ("BEGIN CATCH\n SELECT CASE WHEN 1 = 1 THEN 1 END\n END CONVERSATION @h\n"
            " BEGIN TRAN\n COMMIT\nEND CATCH\nSELECT 2")
    texts, _ = spans_of(text)
    assert len(texts) == 1 and texts[0][1] is True
    assert "COMMIT" in texts[0][0] and "SELECT 2" not in texts[0][0]


def test_catch_spans_never_return_another_files_answer():
    one = fm_lines("BEGIN CATCH\n SELECT 1\nEND CATCH")
    two = fm_lines("SELECT 1")
    three = fm_lines("BEGIN CATCH\n SELECT 1\nEND CATCH")
    v1 = SimpleNamespace(fully_masked=one, joined_fm="\n".join(one))
    v2 = SimpleNamespace(fully_masked=two, joined_fm="\n".join(two))
    v3 = SimpleNamespace(fully_masked=three, joined_fm="\n".join(three))
    assert len(catch_spans(v1)) == 1
    assert catch_spans(v2) == []
    assert len(catch_spans(v3)) == 1
    assert tsql_block_bounds(two, 0) == (0, 0, True)
    assert len(catch_spans(v1)) == 1


def test_handler_block_returns_the_catch_body_starting_on_the_line():
    text = "BEGIN TRY\n SELECT 1\nEND TRY\nBEGIN CATCH\n SELECT 'x' -- c\n THROW\nEND CATCH\nSELECT 9\nGO"
    lines = text.split("\n")
    fm = mask_tsql(lines, True)[0]
    cm = mask_tsql(lines, False)[0]
    body, ok = tsql_handler_block(fm, cm, 3)
    assert ok and "THROW" in body and "'x'" in body and "SELECT 9" not in body and "-- c" not in body
    body, ok = tsql_handler_block(fm, cm, 1)
    assert (body, ok) == ("", False)
    assert tsql_handler_block(fm, cm, 0) == ("", False)
    assert tsql_handler_block(fm, cm, 99) == ("", False)


def test_handler_block_is_cut_at_the_cap_and_not_ok():
    assert HANDLER_MAX_CHARS == 20_000
    lines = ["BEGIN CATCH"] + ["  PRINT 1 -- " + "x" * 80] * 400 + ["END CATCH"]
    fm = mask_tsql(lines, True)[0]
    cm = mask_tsql(lines, False)[0]
    body, ok = tsql_handler_block(fm, cm, 0)
    assert ok is False and len(body) == HANDLER_MAX_CHARS
    lines = ["BEGIN CATCH"] + ["  PRINT 1"] * 100 + ["END CATCH"]
    fm = mask_tsql(lines, True)[0]
    body, ok = tsql_handler_block(fm, fm, 0)
    assert ok is True and len(body) < HANDLER_MAX_CHARS


def test_handler_block_of_nested_catches_is_bounded():
    lines = ["BEGIN CATCH", "  PRINT 1"] * 3000 + ["END CATCH"] * 3000
    fm = mask_tsql(lines, True)[0]
    for i in range(0, len(lines), 2):
        body, ok = tsql_handler_block(fm, fm, i)
        assert len(body) <= HANDLER_MAX_CHARS
        if len(body) == HANDLER_MAX_CHARS:
            assert ok is False


def test_handler_block_first_catch_when_two_start_on_a_line():
    lines = ["BEGIN CATCH BEGIN CATCH PRINT 1 END CATCH END CATCH"]
    fm = mask_tsql(lines, True)[0]
    body, ok = tsql_handler_block(fm, fm, 0)
    assert ok and body.strip().startswith("BEGIN CATCH PRINT 1")


REALISTIC = [
    # (name, text, {line: (first, last, ok)})
    ("proc with try/catch and transaction", (
        "SET ANSI_NULLS ON\nGO\nCREATE OR ALTER PROCEDURE dbo.usp_a @id INT, @n NVARCHAR(50) OUTPUT\nAS\nBEGIN\n"
        "  SET NOCOUNT ON;\n  BEGIN TRY\n    BEGIN TRAN;\n    UPDATE t SET x = 1 WHERE id = @id;\n    COMMIT;\n"
        "  END TRY\n  BEGIN CATCH\n    IF @@TRANCOUNT > 0 ROLLBACK;\n    THROW;\n  END CATCH\nEND;\nGO\n"
        "GRANT EXECUTE ON dbo.usp_a TO app\nGO"),
     {0: (0, 0, True), 4: (2, 15, True), 13: (2, 15, True), 15: (2, 15, True), 17: (17, 17, True)}),
    ("proc without begin, dynamic sql", (
        "CREATE PROCEDURE dbo.usp_b @t sysname AS\nDECLARE @s NVARCHAR(MAX) = N'SELECT * FROM ' + QUOTENAME(@t);\n"
        "EXEC sp_executesql @s;\nGO"),
     {1: (0, 2, True), 2: (0, 2, True)}),
    ("inline tvf then scalar function", (
        "CREATE FUNCTION dbo.f1(@a INT) RETURNS TABLE AS RETURN SELECT @a AS x;\nGO\n"
        "CREATE FUNCTION dbo.f2(@a INT) RETURNS INT AS BEGIN RETURN @a + 1; END\nGO"),
     {0: (0, 0, True), 2: (2, 2, True)}),
    ("multi statement tvf", (
        "CREATE FUNCTION dbo.f3(@a INT)\nRETURNS @r TABLE (id INT)\nAS\nBEGIN\n  INSERT @r SELECT id FROM t;\n  RETURN;\nEND\nGO"),
     {4: (0, 6, True), 6: (0, 6, True)}),
    ("trigger with if update", (
        "CREATE TRIGGER trg ON dbo.t AFTER UPDATE AS\nBEGIN\n  IF UPDATE(a)\n  BEGIN\n    PRINT 1;\n  END\nEND\nGO"),
     {4: (0, 6, True)}),
    ("view with schemabinding", (
        "CREATE VIEW dbo.v WITH SCHEMABINDING AS\nSELECT a FROM dbo.t;\nGO\nSELECT 1\nGO"),
     {1: (0, 1, True), 3: (3, 3, True)}),
    ("deployment script with if exists drop", (
        "IF OBJECT_ID('dbo.p') IS NOT NULL DROP PROCEDURE dbo.p;\nGO\nCREATE PROCEDURE dbo.p AS\nBEGIN\n  SELECT 1;\nEND;\nGO\n"
        "EXEC sp_addextendedproperty @name = N'x', @value = N'CREATE PROC y'\nGO"),
     {0: (0, 0, True), 4: (2, 5, True), 7: (7, 7, True)}),
    ("drop then create in one batch", (
        "DROP PROCEDURE IF EXISTS dbo.p;\nCREATE PROCEDURE dbo.p AS SELECT 1\nGO"),
     {0: (0, 0, True), 1: (1, 1, True)}),
    ("proc with if else begin end", (
        "CREATE PROC p @a INT AS\nBEGIN\n  IF @a = 1\n  BEGIN\n    SELECT 1\n  END\n  ELSE\n  BEGIN\n    SELECT 2\n  END\nEND\nGO"),
     {8: (0, 10, True)}),
    ("proc made of try/catch only", (
        "CREATE PROC p AS\nBEGIN TRY\n  SELECT 1\nEND TRY\nBEGIN CATCH\n  PRINT 2\nEND CATCH\nGO\nSELECT 3"),
     {2: (0, 6, True), 8: (8, 8, True)}),
    ("proc with while and cursor", (
        "CREATE PROC p AS\nBEGIN\n  DECLARE c CURSOR FOR SELECT 1\n  OPEN c\n  WHILE @@FETCH_STATUS = 0\n  BEGIN\n"
        "    FETCH NEXT FROM c\n  END\n  CLOSE c\n  DEALLOCATE c\nEND\nGO"),
     {6: (0, 10, True)}),
    ("server permissions block", (
        "GRANT CREATE PROCEDURE TO u;\nGRANT CREATE VIEW, CREATE FUNCTION TO u;\nGO\nCREATE PROC p AS SELECT 1\nGO"),
     {0: (0, 1, True), 1: (0, 1, True), 3: (3, 3, True)}),
    ("proc with merge and case", (
        "CREATE PROC p AS\nBEGIN\n  MERGE t USING s ON t.a = s.a\n  WHEN MATCHED THEN UPDATE SET x = CASE WHEN s.a > 1 THEN 1 ELSE 2 END;\nEND\nGO"),
     {3: (0, 4, True)}),
    ("proc with exec as caller then begin", (
        "CREATE PROC p WITH RECOMPILE, EXECUTE AS CALLER AS\nBEGIN\n  SELECT 1\nEND\nGO"),
     {2: (0, 3, True)}),
    ("proc with native compilation", (
        "CREATE PROC p WITH NATIVE_COMPILATION, SCHEMABINDING, EXECUTE AS OWNER AS\nBEGIN ATOMIC WITH (TRANSACTION ISOLATION LEVEL = SNAPSHOT, LANGUAGE = N'us_english')\n  SELECT 1\nEND\nGO"),
     {2: (0, 3, True)}),
    ("proc ending with comment lines and a go count", (
        "CREATE PROC p AS\nBEGIN\n  SELECT 1\nEND\n-- done\nGO 2\nSELECT 2"),
     {2: (0, 4, True), 6: (6, 6, True)}),
    ("alter proc script from a tool", (
        "USE [db]\nGO\nSET ANSI_NULLS ON\nGO\nALTER PROCEDURE [dbo].[p]\n  @a [int]\nAS\nBEGIN\n  SELECT [a] FROM [t]\nEND\nGO"),
     {8: (4, 9, True), 0: (0, 0, True)}),
    ("proc with nested case in begin", (
        "CREATE PROC p AS\nBEGIN\n  SELECT CASE WHEN a = 1 THEN\n    CASE WHEN b = 2 THEN 1 ELSE 2 END\n  ELSE 3 END\n  FROM t\nEND\nGO"),
     {5: (0, 6, True)}),
    ("proc with create index in body", (
        "CREATE PROC p AS\nBEGIN\n  CREATE TABLE #t (a INT)\n  CREATE INDEX i ON #t (a)\n  SELECT 1\nEND\nGO"),
     {4: (0, 5, True)}),
    ("keyword in a bracketed name", (
        "CREATE PROC [dbo].[BEGIN] AS\nBEGIN\n SELECT 1\nEND\nSELECT 2\nGO"),
     {2: (0, 4, True), 4: (0, 4, True)}),
    ("table function with inline begin end", (
        "CREATE FUNCTION f() RETURNS @t TABLE (a INT) AS\nBEGIN\n  IF 1 = 1 BEGIN INSERT @t VALUES (1) END\n  RETURN\nEND\nGO"),
     {2: (0, 4, True)}),
    ("ddl trigger", (
        "CREATE TRIGGER trg ON DATABASE FOR CREATE_TABLE, ALTER_TABLE AS\nBEGIN\n  PRINT 'x'\nEND\nGO"),
     {2: (0, 3, True)}),
    ("two procs in one batch, first truncated", (
        "CREATE PROC a AS\nBEGIN\n  SELECT 1\nCREATE PROC b AS\nBEGIN\n  SELECT 2\nEND\nGO"),
     {2: (0, 2, False), 5: (3, 6, True)}),
    ("proc followed by loose exec lines", (
        "CREATE PROC p AS\nBEGIN\n  SELECT 1\nEND\nEXEC p\nEXEC p\nGO"),
     {2: (0, 5, True), 4: (0, 5, True), 5: (0, 5, True)}),
    ("proc body begins with set then begin", (
        "CREATE PROC p AS\nSET NOCOUNT ON\nBEGIN\n SELECT 1\nEND\nSELECT 2\nGO"),
     {3: (0, 5, True), 5: (0, 5, True)}),
    ("go inside a block comment", (
        "CREATE PROC p AS\nBEGIN\n/*\nGO\n*/\n SELECT 1\nEND\nGO"),
     {5: (0, 6, True)}),
]


@pytest.mark.parametrize("name,text,expect", REALISTIC, ids=[r[0] for r in REALISTIC])
def test_realistic_scripts(name, text, expect):
    bs = bounds_of(text)
    for line, want in expect.items():
        assert bs[line] == want, (name, line, bs)
    check_partition(bs)


def test_partition_holds_on_random_scripts():
    rng = random.Random(4242)
    pieces = ["CREATE PROC p AS", "CREATE OR ALTER FUNCTION f() RETURNS INT AS", "BEGIN", "END", "BEGIN TRY",
              "END TRY", "BEGIN CATCH", "END CATCH", "SELECT 1", "GO", "CASE", "BEGIN TRAN", "COMMIT",
              "GRANT CREATE PROC TO x", "ALTER TABLE t ADD a INT", "END;", "EXEC p", "END CONVERSATION @h",
              "CREATE TRIGGER t ON v AFTER INSERT AS BEGIN SELECT 1 END", "'x", "/*", "*/"]
    for _ in range(600):
        lines = [" ".join(rng.choice(pieces) for _ in range(rng.randint(0, 4))) for _ in range(rng.randint(1, 14))]
        text = "\n".join(lines)
        bs = bounds_of(text)
        check_partition(bs)
        fm = fm_lines(text)
        joined = "\n".join(fm)
        raw = catch_spans(SimpleNamespace(fully_masked=fm, joined_fm=joined))
        assert raw == sorted(raw)
        assert all(0 <= a <= b <= len(joined) for a, b, _ in raw)


# -- Growth ---------------------------------------------------------------------
def _all_bounds(text):
    lines = fm_lines(text)
    for i in range(len(lines)):
        tsql_block_bounds(lines, i)


def test_growth_unit_bounds():
    for unit in ("CREATE PROC p AS\nBEGIN\n", "CREATE PROC p AS BEGIN SELECT 1 END\n", "BEGIN CATCH\n",
                 "CREATE FUNCTION f() RETURNS INT AS\nBEGIN\n", "BEGIN\nEND\nEND\n", "CASE\n",
                 "CREATE PROC p AS\nSELECT 1\n", "SELECT 1 CREATE PROC p AS BEGIN END\n"):
        assert_growth(lambda n, u=unit: u * n, _all_bounds, small=8000, big=32000, slack=0.1)


def test_growth_catch_spans_and_handler_block():
    def run(text):
        lines = fm_lines(text)
        view = SimpleNamespace(fully_masked=lines, joined_fm="\n".join(lines))
        catch_spans(view)
        for i in range(len(lines)):
            tsql_handler_block(lines, lines, i)
    assert_growth(lambda n: "BEGIN CATCH\n  PRINT 1\nEND CATCH\n" * n, run, small=4000, big=16000, slack=0.1)

    def spans(text):
        lines = fm_lines(text)
        catch_spans(SimpleNamespace(fully_masked=lines, joined_fm=""))
    assert_growth(lambda n: "BEGIN CATCH\n" * n, spans, small=16000, big=64000, slack=0.1)


def _temp_rule(scope="unit"):
    return engine.Rule(id="TSQL-TMP-001", category="t", severity="LOW", description="tmp",
                       pattern=r"\bSELECT\b", block_suppress=r"\bNEVERMATCHES\b",
                       block_scope=scope)


def _scan_text(text, scope="unit"):
    import tempfile
    from pathlib import Path
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "x.sql"
        p.write_text(text, encoding="utf-8")
        return engine.scan_files([p], [_temp_rule(scope)], TSQL)


_ENGINE_SHAPES = {
    "loose batch": lambda n: "SELECT 1\n" * n,
    "one-line procs": lambda n: "CREATE PROC p AS SELECT 1\n" * n,
    "closed procs": lambda n: "CREATE PROC p AS\nBEGIN\n SELECT 1\nEND\n" * n,
    "unclosed procs": lambda n: "CREATE PROC p AS\nBEGIN\n SELECT 1\n" * n,
    "repeated try/catch": lambda n: "BEGIN TRY\n SELECT 1\nEND TRY\nBEGIN CATCH\n SELECT 2\nEND CATCH\n" * n,
    "nested catch": lambda n: "BEGIN CATCH\n SELECT 1\n" * n + "END CATCH\n" * n,
    "unclosed catch": lambda n: "BEGIN CATCH\n SELECT 1\n" * n,
}


@pytest.mark.parametrize("scope", ["unit", "handler"])
@pytest.mark.parametrize("shape", sorted(_ENGINE_SHAPES))
def test_growth_scan_files_with_block_suppress(shape, scope):
    assert_growth(_ENGINE_SHAPES[shape], lambda t: _scan_text(t, scope),
                  small=3000, big=12000, slack=0.1)


def test_not_ok_handler_hit_is_kept_as_review_even_if_the_pattern_would_match():
    import dataclasses
    rule = dataclasses.replace(_temp_rule("handler"), block_suppress=r"\bSELECT\b")
    import tempfile
    from pathlib import Path
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "x.sql"
        p.write_text("BEGIN CATCH\n SELECT 1\n", encoding="utf-8")
        out = engine.scan_files([p], [rule], TSQL)
    assert [h.confidence for h in out.hits] == ["REVIEW"]


def test_scan_files_with_tsql_profile_reports_hits():
    out = _scan_text("CREATE PROC p AS\nBEGIN\n SELECT 1\nEND\nGO\nSELECT 2\n")
    assert sorted(h.line_no for h in out.hits) == [3, 6]


def test_unit_runs_to_go_past_its_final_end_and_stays_ok():
    text = ("CREATE PROC p @s NVARCHAR(10) AS\nBEGIN\n SET @s = N'x'\nEND\nEXEC(@s)\nGO\nSELECT 1")
    bs = bounds_of(text)
    assert bs[:5] == [(0, 4, True)] * 5 and bs[5] == (5, 5, True) and bs[6] == (6, 6, True)


def test_function_without_its_end_is_not_ok_and_inline_function_is_ok():
    assert bounds_of("CREATE FUNCTION f() RETURNS INT\nBEGIN\n RETURN 1\nGO")[:3] == [(0, 2, False)] * 3
    assert bounds_of("CREATE FUNCTION f() RETURNS TABLE AS RETURN SELECT 1 AS a\nSELECT 2\nGO")[:2] == [(0, 1, True)] * 2
    assert bounds_of("CREATE FUNCTION f() RETURNS INT\nBEGIN\n RETURN 1\nEND\nSELECT 2\nGO")[:5] == [(0, 4, True)] * 5


def test_execute_as_owner_without_its_end_is_not_ok():
    bs = bounds_of("CREATE PROC p WITH EXECUTE AS OWNER AS BEGIN\n SELECT 1\nGO")
    assert bs[:2] == [(0, 1, False)] * 2


def test_two_modules_sharing_a_line_are_both_not_ok():
    bs = bounds_of("CREATE PROC a AS SELECT 1 CREATE PROC b AS\nSELECT 2\nGO")
    assert bs[0] == (0, 0, False) and bs[1] == (1, 1, False)
    bs = bounds_of("CREATE PROC a AS\nSELECT 1\nCREATE PROC b AS SELECT 2\nGO")
    assert bs[:2] == [(0, 1, True)] * 2 and bs[2] == (2, 2, True)
    bs = bounds_of("CREATE PROC a AS\nBEGIN\nSELECT 1\nEND CREATE PROC b AS\nSELECT 2\nGO")
    assert bs[:4] == [(0, 3, False)] * 4 and bs[4] == (4, 4, False)


def test_loose_code_before_the_first_header_keeps_its_own_piece():
    bs = bounds_of("PRINT 1\nSET @s = 2\nCREATE PROC p AS SELECT 1\nGO")
    assert bs[:2] == [(0, 1, True)] * 2 and bs[2] == (2, 2, True)


def test_plain_begin_after_the_final_end_that_never_closes_is_not_ok():
    bs = bounds_of("CREATE PROC p AS\nBEGIN\n SELECT 1\nEND\nBEGIN\n SELECT 2\nGO")
    assert bs[:6] == [(0, 5, False)] * 6
    bs = bounds_of("CREATE PROC p AS\nBEGIN\n SELECT 1\nEND\nBEGIN\n SELECT 2\nEND\nGO")
    assert bs[:7] == [(0, 6, True)] * 7
    bs = bounds_of("CREATE PROC p AS\nBEGIN\n SELECT 1\nEND\nSELECT CASE WHEN 1 = 1 THEN 2\nGO")
    assert bs[:5] == [(0, 4, False)] * 5


# -- Unmatched parentheses (fix round 2) -------------------------------------------------
def heads_of(text):
    return [s.split(" ")[0] for s in stmts(text)]


@pytest.mark.parametrize("text,want", [
    ("EXEC((((N'x'\nEXEC('b' + @p)\n", ["EXEC((((N'x'", "EXEC('b' + @p)"]),
    ("EXEC((((N'x'\nEXEC('b' + @p);\n", ["EXEC((((N'x'", "EXEC('b' + @p);"]),
    ("EXEC('a'\nSET @a = 1\nEXEC sp_executesql @a\n", ["EXEC('a'", "SET @a = 1", "EXEC sp_executesql @a"]),
    ("EXEC(\nSELECT 1\nPRINT 2\n", ["EXEC(", "SELECT 1", "PRINT 2"]),
    ("SELECT ((1\nEXEC('x')\n", ["SELECT ((1", "EXEC('x')"]),
    ("EXEC('a'\nGO\nEXEC('b')\n", ["EXEC('a'", "EXEC('b')"]),
    ("EXEC('a'; EXEC('b')\n", ["EXEC('a';", "EXEC('b')"]),
    # an extra ')' is ignored
    ("EXEC('a'))\nEXEC('b')\n", ["EXEC('a'))", "EXEC('b')"]),
    ("PRINT 1)\nSELECT 2\n", ["PRINT 1)", "SELECT 2"]),
    # nested pairs, one unmatched inside
    ("EXEC(((1)\nEXEC('b')\n", ["EXEC(((1)", "EXEC('b')"]),
])
def test_unmatched_open_parenthesis_ends_with_its_statement(text, want):
    assert stmts(text) == [re.sub(r"\s+", " ", masked(w)[0]).strip() for w in want]


@pytest.mark.parametrize("text,count", [
    ("SELECT a FROM (SELECT b FROM t WHERE x = 1 AND y IN (SELECT 1)) s", 1),
    ("SET @a = (SELECT TOP 1 b FROM t\nWHERE c = 1\nORDER BY d)\nSELECT 2", 2),
    ("INSERT INTO t (a,\n  b,\n  c)\nSELECT 1,\n 2,\n 3\n", 1),
    ("INSERT INTO t (a, b)\nVALUES (1, (SELECT 2 WHERE 1 = 1))\nEXEC('x')", 2),
    ("EXEC('a' + (SELECT TOP 1 x FROM t WHERE y = 1))\nEXEC('b')", 2),
    ("SELECT CASE WHEN (SELECT 1) = 1 THEN (SELECT 2 FROM t UNION SELECT 3) END", 1),
    ("WITH c AS (SELECT 1 AS a UNION ALL SELECT 2)\nSELECT a FROM c\nPRINT 1", 2),
    ("CREATE TABLE t (\n a INT,\n b INT DEFAULT (SELECT 1)\n)\nSELECT 1", 2),
])
def test_matched_parentheses_keep_their_keywords_inside(text, count):
    assert len(stmts(text)) == count


def _balanced_piece(rng, depth=0):
    simple = ["SELECT a FROM t", "SET @a = 1", "EXEC('x' + @p)", "PRINT 'x'", "UPDATE t SET a = 1",
              "DECLARE @v INT = 1", "DELETE FROM t WHERE a = 1", "EXEC sp_executesql @s", "RETURN",
              "INSERT INTO t (a, b) VALUES (1, 2)", "IF 1 = 1 SELECT 2", "SELECT CASE WHEN 1 = 1 THEN 2 END",
              "GRANT SELECT ON t TO u", "WITH c AS (SELECT 1) SELECT * FROM c", "BEGIN", "END", "GO", ";"]
    if depth < 3 and rng.random() < 0.3:
        inner = " ".join(_balanced_piece(rng, depth + 1) for _ in range(rng.randint(1, 3)))
        inner = inner.replace("GO", "x").replace(";", ",")
        return rng.choice(["(", "EXEC(", "SET @a = (", "SELECT ("]) + inner + ")"
    return rng.choice(simple)


def test_spans_are_unchanged_when_every_parenthesis_is_matched():
    rng = random.Random(20261130)
    for i in range(1500):
        parts = [_balanced_piece(rng) for _ in range(rng.randint(1, 9))]
        sep = rng.choice([" ", "\n", " ; ", "\n\n"])
        text = sep.join(parts).replace(" GO", "\nGO\n") if rng.random() < 0.5 else sep.join(parts)
        fm, _ = masked(text)
        assert tsql_dialect._statement_spans(fm, pair_parens=False) == tsql_statement_spans(fm), text


def test_unmatched_parentheses_are_paired_in_one_pass_so_spans_cover_everything():
    rng = random.Random(5)
    for _ in range(400):
        text = "".join(rng.choice(["(", ")", "EXEC", " ", "\n", "SELECT", "x", ";", "'a'", "GO\n"])
                       for _ in range(rng.randint(1, 30)))
        fm, _ = masked(text)
        spans = tsql_statement_spans(fm)
        assert all(a < b for a, b in spans) and spans == sorted(spans)
        assert all(spans[i][1] <= spans[i + 1][0] for i in range(len(spans) - 1))


def test_growth_splitter_unmatched_parentheses():
    for unit in ("(", "(\n", "EXEC(\n", "EXEC(", "SELECT (\n", "(1 (2\n", "EXEC('a'\n"):
        assert_growth(lambda n, u=unit: u * n, tsql_statement_spans, small=16000, big=64000, slack=0.1)
    assert_growth(lambda n: "(" * n + ")" * n, tsql_statement_spans, small=16000, big=64000, slack=0.1)
    assert_growth(lambda n: "(\n" * n + ")\n" * n, tsql_statement_spans, small=16000, big=64000, slack=0.1)
    assert_growth(lambda n: "((" * n + ")" * n, tsql_statement_spans, small=16000, big=64000, slack=0.1)
    assert_growth(lambda n: "EXEC(\nGO\n" * n, tsql_statement_spans, small=16000, big=64000, slack=0.1)


# -- An unclosed CASE ends at a keyword that cannot be part of an expression (fix round 4) -----
@pytest.mark.parametrize("text,want", [
    ("SELECT CASE WHEN 1 = 1 THEN 'x'\nEXEC sp_executesql N'SELECT ' + @p\n", ["SELECT", "EXEC"]),
    ("DECLARE @s NVARCHAR(MAX) = N'SELECT ' + @p;\nEXECUTE (CASE WHEN\nEXEC(@s)\n", ["DECLARE", "EXECUTE", "EXEC"]),
    ("SELECT CASE WHEN a = 1 THEN CASE WHEN b = 1 THEN 2\nEXEC('x')\n", ["SELECT", "EXEC"]),
    ("SELECT CASE WHEN a = 1 THEN CASE WHEN b = 1 THEN 2 END\nEXEC('x')\n", ["SELECT", "EXEC"]),
    ("SELECT CASE WHEN a = 1 THEN CASE WHEN b = 1 THEN 2 END END\nEXEC('x')\n", ["SELECT", "EXEC"]),
    # CASE inside parentheses: never closed, parenthesis unmatched
    ("SELECT (CASE WHEN a = 1 THEN 2\nEXEC('x')\n", ["SELECT", "EXEC"]),
    # CASE inside parentheses: the parenthesis closes, the CASE does not
    ("SELECT (CASE WHEN a = 1 THEN 2)\nEXEC('x')\n", ["SELECT", "EXEC"]),
    # CASE inside parentheses, everything closed
    ("SELECT (CASE WHEN a = 1 THEN 2 END)\nEXEC('x')\n", ["SELECT", "EXEC"]),
    ("SELECT a FROM t ORDER BY CASE WHEN a = 1 THEN 1\nEXEC('x')\n", ["SELECT", "EXEC"]),
    ("SELECT a FROM t ORDER BY CASE WHEN a = 1 THEN 1 ELSE 2 END\nEXEC('x')\n", ["SELECT", "EXEC"]),
    ("SET @x = CASE WHEN 1 = 1 THEN 'x'\nSET @y = 2\nEXEC('x')\n", ["SET", "SET", "EXEC"]),
    ("SET @x = CASE WHEN 1 = 1 THEN 'x'\nSET NOCOUNT ON\nEXEC('x')\n", ["SET", "SET", "EXEC"]),
    ("SET @x = CASE WHEN 1 = 1 THEN 'x' END\nSET @y = 2\n", ["SET", "SET"]),
    ("UPDATE t SET a = CASE WHEN 1 = 1 THEN 'x' ELSE 'y' END\nWHERE b = 1\n", ["UPDATE"]),
    ("UPDATE t SET a = CASE WHEN 1 = 1 THEN 'x'\nWHERE b = 1\nEXEC('x')\n", ["UPDATE", "EXEC"]),
    ("SELECT CASE WHEN 1 = 1 THEN 'x'\nIF 1 = 1 EXEC('x')\n", ["SELECT", "IF", "EXEC"]),
    ("SELECT CASE WHEN 1 = 1 THEN 'x'\nIF 1 = 1\nEXEC('x')\n", ["SELECT", "IF", "EXEC"]),
    ("SELECT CASE WHEN 1 = 1 THEN 'x'\nBEGIN\nEXEC('x')\nEND\n", ["SELECT", "BEGIN", "EXEC", "END"]),
    ("SELECT CASE WHEN 1 = 1 THEN 'x'\nGRANT EXECUTE ON sp_executesql TO u1;\nPRINT 1\n",
     ["SELECT", "GRANT", "PRINT"]),
    ("SELECT CASE WHEN 1 = 1 THEN 'x'\nDENY EXECUTE ON p TO u1\nREVOKE EXECUTE ON p FROM u1\n",
     ["SELECT", "DENY", "REVOKE"]),
    ("SELECT CASE WHEN 1 = 1 THEN 'x'\nTHROW 50000, 'x', 1\nPRINT 1\n", ["SELECT", "THROW", "PRINT"]),
    ("SELECT CASE WHEN 1 = 1 THEN 'x'\nDECLARE @a INT\nSELECT 1\n", ["SELECT", "DECLARE", "SELECT"]),
    ("SELECT CASE WHEN 1 = 1 THEN 'x'\nCREATE TABLE t (a INT)\n", ["SELECT", "CREATE"]),
    # names are never keywords
    ("SELECT CASE WHEN [exec] = 1 THEN @print WHEN \"delete\" = 2 THEN [insert] END\nPRINT 1\n", ["SELECT", "PRINT"]),
    ("SELECT CASE WHEN [exec] = 1 THEN @print\nPRINT 1\n", ["SELECT", "PRINT"]),
    ("SELECT CASE WHEN a = 1 THEN @if ELSE @set END, @begin = 1\n", ["SELECT"]),
    ("SELECT CASE WHEN t.throw = 1 THEN 2 ELSE 3 END\nPRINT 1\n", ["SELECT", "PRINT"]),
    ("SELECT CASE WHEN throw = 1 THEN declare ELSE deallocate END\nPRINT 1\n", ["SELECT", "PRINT"]),
    ("SELECT CASE WHEN a = 1 THEN 2 END AS state, b AS message, c AS status FROM t\n", ["SELECT"]),
    # UPDATE( and a column named like a non-reserved word do not end a CASE
    ("SELECT CASE WHEN UPDATE(a) THEN 1 ELSE 0 END\nPRINT 1\n", ["SELECT", "PRINT"]),
    ("SELECT CASE WHEN COLUMNS_UPDATED() > 0 THEN 1 END, state\nPRINT 1\n", ["SELECT", "PRINT"]),
    # SET ends it only before @var or a session option
    ("SELECT CASE WHEN 1 = 1 THEN 'x'\nSET @n = 1\n", ["SELECT", "SET"]),
    ("UPDATE t SET a = CASE WHEN b = 1 THEN 2 END, c = 3\n", ["UPDATE"]),
])
def test_an_unclosed_case_ends_at_a_keyword_that_cannot_be_in_an_expression(text, want):
    assert [re.match(r"\w+", w).group().upper() for w in stmts(text)] == want


def _valid_case(rng, d=0):
    """Valid T-SQL: every CASE has its END and every parenthesis is matched."""
    atoms = ["a", "@p", "1", "'x'", "N'y'", "t.c", "[exec]", "\"print\"", "@declare", "UPDATE(a)", "throw"]

    def value():
        r = rng.random()
        if d < 3 and r < 0.3:
            return _valid_case(rng, d + 1)
        if d < 3 and r < 0.45:
            return "(" + _valid_case(rng, d + 1) + ")"
        if r < 0.6:
            return f"({rng.choice(atoms)} + {rng.choice(atoms)})"
        return rng.choice(atoms)

    branches = " ".join(f"WHEN {rng.choice(atoms)} = {rng.choice(atoms)} THEN {value()}"
                        for _ in range(rng.randint(1, 3)))
    els = f" ELSE {value()}" if rng.random() < 0.6 else ""
    return f"CASE {branches}{els} END"


_VALID_FORMS = [
    "SELECT {c}", "SELECT {c} AS v, 1 FROM t", "SELECT a FROM t ORDER BY {c}", "SET @x = {c}",
    "UPDATE t SET a = {c}, b = {c} WHERE x = 1", "SELECT @v = {c} FROM t", "PRINT {c}",
    "DECLARE @v NVARCHAR(10) = {c}", "EXEC('a' + {c})", "IF {c} = 1 SELECT 1", "RETURN {c}",
    "INSERT INTO t (a) SELECT {c}", "SELECT * FROM t WHERE a = {c}", "WHILE {c} = 1 BREAK",
    "SELECT {c}, (SELECT {c} FROM u) FROM t", "MERGE t USING s ON t.a = {c} WHEN MATCHED THEN DELETE;",
    "WITH c AS (SELECT {c} AS v) SELECT v FROM c", "SELECT COUNT({c}) FROM t GROUP BY {c}",
    "SET @a = ISNULL({c}, 1)", "RAISERROR({c}, 16, 1)", "SELECT 1", "EXEC sp_executesql @s",
    "GRANT SELECT ON t TO u", "BEGIN", "END", ";", "THROW", "DEALLOCATE c", "USE d", "TRUNCATE TABLE t",
    "SET NOCOUNT ON", "DENY ALTER ON t TO u", "REVOKE SELECT ON t FROM u", "BEGIN TRY", "END CATCH",
    "SELECT {c} UNION ALL SELECT {c}", "SELECT {c} FOR XML PATH('')", "CREATE TABLE t (a AS ({c}))",
]


def test_valid_texts_split_exactly_as_before_the_case_rule():
    rng = random.Random(4242)
    changed = []
    for _ in range(2400):
        pieces = []
        for _ in range(rng.randint(1, 8)):
            piece = rng.choice(_VALID_FORMS)
            while "{c}" in piece:
                piece = piece.replace("{c}", _valid_case(rng), 1)
            pieces.append(piece)
        sep = rng.choice([" ", "\n", " ; ", "\n\n"])
        text = sep.join(pieces)
        if rng.random() < 0.3:
            text = text.replace(" ; ", "\nGO\n")
        fm, _ = masked(text)
        if tsql_dialect._statement_spans(fm, True, end_case=False) != tsql_statement_spans(fm):
            changed.append(text)
    assert not changed, (len(changed), changed[:3])


def test_growth_splitter_many_unclosed_cases():
    unit = "SELECT CASE WHEN a = 1 THEN 'x'\n"
    for tail in ("", "EXEC('x')\n", "IF 1 = 1 PRINT 1\n", "SET @n = 1\n", "GRANT SELECT ON t TO u\n"):
        assert_growth(lambda n, t=tail: (unit + t) * n, tsql_statement_spans, small=8000, big=32000, slack=0.1)
    assert_growth(lambda n: "CASE WHEN a THEN " * n + "\nEXEC('x')\n", tsql_statement_spans,
                  small=16000, big=64000, slack=0.1)
    assert_growth(lambda n: "CASE WHEN a THEN " * n, tsql_statement_spans, small=16000, big=64000, slack=0.1)
    assert_growth(lambda n: "SELECT (CASE WHEN a THEN\nEXEC('x'\n" * n, tsql_statement_spans,
                  small=8000, big=32000, slack=0.1)
