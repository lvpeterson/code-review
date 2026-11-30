"""T-SQL masking (checks/sqlcode/tsql_dialect.py) and statement splitting."""
import random
import re

import pytest

from checks.sqlcode import tsql_dialect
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
                      lambda t: mask_tsql(t.split("\n"), True), small=4000, big=16000)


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
                      small=50000, big=200000)


def test_growth_splitter_one_long_line():
    for unit in _LONG_LINE_UNITS:
        assert_growth(lambda n, u=unit: u * n, tsql_statement_spans,
                      small=50000, big=200000)


def test_growth_splitter():
    for unit in ("SELECT 1\n", "(", "CASE ", "GRANT ", "WITH a AS (", "[", "'", "\"", "[\n",
                 "GO  \n", "a", "1", "BEGIN ", "UPDATE "):
        assert_growth(lambda n, u=unit: u * n, tsql_statement_spans, small=4000, big=16000)
    assert_growth(lambda n: "GO" + " " * n + "x", tsql_statement_spans, small=4000, big=16000)
