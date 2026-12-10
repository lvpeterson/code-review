"""Task 6: seeded random tests for the error-handling and secrets rules. Each file is built
from fragments whose effect is known from how they are written, and each line is compared with
what its fragments say; nothing is taken from the scanner. CATCH blocks are built from
statements that re-raise or log (SAFE), statements that do not (UNSAFE), statements that are
nothing (EMPTY), comments that hold safe words (DECOYS), RETURNs and nested TRY/CATCH blocks.
Output statements are built from templates that say where the operand sits (the select list, a
WHERE clause, a variable, an OUT parameter, a string). The tests fail when the rules are
broken: a check that is too loose or too tight changes the outcome of some template."""
from __future__ import annotations

import random

import pytest

from tsql_cases import proc, scan_only

T, F = True, False


def lines_of(rid, text):
    return set(h.line_no for h in scan_only(rid)(text).hits)


def confidences(rid, text):
    """{line: confidence} of the hits of one rule (the first statement of a line that passes is the one reported)"""
    return {h.line_no: h.confidence for h in scan_only(rid)(text).hits}


def expected_confidence(row):
    """From the statements of a line, in order: the confidence of the first one that is a hit, or None.
    A row item is (text, hit, weak): weak says the hit is for review (a function, derived table or CTE in between)."""
    for _t, hit, weak in row:
        if hit:
            return "REVIEW" if weak else "CONFIRM"
    return None


# -- CATCH blocks --------------------------------------------------------------------------
SAFE = [
    "THROW;", "THROW 50000, 'x', 1;", "RAISERROR('x', 16, 1);", "RAISERROR(@m, ERROR_SEVERITY(), ERROR_STATE());",
    "RAISERROR('x', 10, 1) WITH LOG;", "EXEC dbo.usp_LogError;", "EXEC @rc = [dbo].[usp_Log_Error] @a = 1;",
    "EXEC xp_logevent 60000, 'x', 'ERROR';", "INSERT INTO dbo.error_log (m) VALUES (1);",
    "INSERT INTO audit_trail SELECT 1;", "EXEC dbo.sp_ErrorLog;", "RAISERROR('x', @sev, 1);",
    "EXEC srv.db.dbo.usp_TraceIt;", "RAISERROR('x %s', 11, 1, @a);", "THROW",
    "RAISERROR('x', CAST(16 AS INT), 1);", "RAISERROR('x', ((16)), 1);", "RAISERROR('x', - -16, 1);",
    "RAISERROR('x', 10, 1) WITH NOWAIT, LOG;", "INSERT INTO dbo.ErrorLog (m) VALUES (1);",
    "INSERT INTO [dbo].[AuditTrail] SELECT 1;", "EXEC dbo.[Log Error];", "EXEC dbo.LOGError;",
    "EXEC dbo.usp_HandleError;", "IF @x = 1 THROW;",
    ";WITH c AS (SELECT 1 AS a) INSERT INTO dbo.error_log (m) SELECT 1 FROM c;",
]
UNSAFE = [
    "ROLLBACK;", "PRINT 'THROW;';", "RAISERROR('x', 10, 1);", "EXEC dbo.catalog_sync;", "SET @a = 1;",
    "UPDATE t SET a = 1;", "SELECT 1;", "EXEC dbo.backlog;", "EXEC dbo.errorhandler;",
    "INSERT INTO user_logins VALUES (1);", "RAISERROR('x', 0, 1) WITH NOWAIT;", "PRINT 'EXEC dbo.usp_LogError';",
    "RAISERROR('x', (5), 1);", "IF @@TRANCOUNT > 0 ROLLBACK;", "DECLARE @z INT = 1;", "EXEC dbo.LOGERROR;",
    "EXEC sp_executesql N'x';", "SELECT 'RAISERROR(''x'', 16, 1)';", "SELECT 1 AS throw;",
    "INSERT INTO t SELECT ERROR_MESSAGE();", "EXEC dbo.login;", "SELECT NULL AS x;", "RETURN @rc;",
    "RAISERROR('x', -16, 1);", "RAISERROR('x', CAST(10 AS INT), 1);", "RAISERROR('x', ((0)), 1);",
    "RAISERROR('x', 10, 1) WITH SETERROR;", "EXEC audit.DoIt;", "EXEC dbo.usp_Log2;", "EXEC dbo.usp_logerror;",
    "INSERT INTO dbo.UserLogins VALUES (1);", "INSERT INTO dbo.Catalog VALUES (1);", "INSERT INTO #log VALUES (1);",
    ";WITH c AS (SELECT 1 AS a) INSERT INTO orders (m) SELECT 1 FROM c;", "INSERT INTO @log VALUES (1);",
    "SELECT throw FROM t;", "EXEC dbo.syslog;", "EXEC dbo.Logistics;", "EXEC @p;", "EXEC('INSERT INTO error_log VALUES (1)');",
]
# a nested TRY inside the body: what it holds and what that does to the block around it (a THROW or a
# RAISERROR there is caught by the nested CATCH; logging there is still logging)
TRY_BODIES = [("SELECT 1;", None), ("THROW;", "raise"), ("RAISERROR('x', 16, 1);", "raise"),
              ("EXEC dbo.usp_LogError;", "log"), ("INSERT INTO dbo.error_log VALUES (1);", "log")]
# (text, contains a RETURN that always runs)
EMPTY = [("", F), (";", F), ("SELECT NULL;", F), ("SELECT NULL", F), ("RETURN;", T), ("RETURN 0;", T),
         ("RETURN (-1);", T), ("RETURN", T), ("SELECT NULL; RETURN 1;", T), ("RETURN -1", T)]
DECOYS = ["-- THROW;", "/* RAISERROR('x', 16, 1); */", "-- EXEC dbo.usp_LogError;", "/* WITH LOG */"]


class Block:
    """One CATCH block; `parts` are (kind, ...): S statement (text, safe), E empty (text, dead), R a RETURN
    (conditional?), K a nested TRY/CATCH block, C a comment."""

    def __init__(self, rng, depth):
        self.parts = []
        for _ in range(rng.choice([0, 1, 1, 2, 3, 4])):
            r = rng.random()
            if r < 0.25:
                self.parts.append(("S", rng.choice(SAFE), True))
            elif r < 0.55:
                self.parts.append(("S", rng.choice(UNSAFE), False))
            elif r < 0.68:
                text, dead = rng.choice(EMPTY)
                self.parts.append(("E", text, dead))
            elif r < 0.78:
                self.parts.append(("R", rng.random() < 0.5))
            elif r < 0.88 and depth < 3:
                self.parts.append(("K", Block(rng, depth + 1), rng.choice(TRY_BODIES)))
            elif r < 0.94:
                self.parts.append(("C", rng.choice(DECOYS)))
            else:
                self.parts.append(("S", "IF @x = 1 " + rng.choice([s for s in SAFE if s != "THROW" and not s.startswith(";")]), True))

    def expected(self):
        """(EXC-001, EXC-002). Empty: every part is nothing. No re-raise or logging: no safe statement
        that can run. A RETURN that always runs hides every later statement of this block; a block
        nested in a TRY is not in this block's tokens."""
        empty = True
        safe = False
        dead = False
        for p in self.parts:
            kind = p[0]
            if kind == "S":
                empty = False
                safe = safe or (p[2] and not dead)
                dead = dead or p[1].startswith("RETURN")      # RETURN @rc; always runs too
            elif kind == "E":
                dead = dead or p[2]
            elif kind == "R":
                if p[1]:
                    empty = False
                else:
                    dead = True
            elif kind == "K":
                empty = False
                safe = safe or (p[2][1] == "log" and not dead)
        return empty, not safe


def render(rng, block, lines, level, found):
    pad = "  " * level
    lines.append(pad + "BEGIN CATCH")
    entry = [len(lines), block, None]
    found.append(entry)
    for p in block.parts:
        kind = p[0]
        if kind in ("S", "E"):
            text = p[1]
            if text.endswith(";") and rng.random() < 0.3 and not text.startswith("IF"):
                text = text[:-1]
            lines.append(pad + "  " + text)
        elif kind == "C":
            lines.append(pad + "  " + p[1])
        elif kind == "R":
            lines.append(pad + ("  IF @x = 1 RETURN;" if p[1] else "  RETURN;"))
        else:
            lines.append(pad + "  BEGIN TRY")
            lines.append(pad + "    " + p[2][0])
            lines.append(pad + "  END TRY")
            render(rng, p[1], lines, level + 1, found)
    lines.append(pad + "END CATCH")
    entry[2] = len(lines)


def build(seed):
    rng = random.Random(seed * 7919 + 13)
    lines = ["CREATE PROCEDURE dbo.p AS", "BEGIN", "  SET XACT_ABORT ON;"]
    found = []
    for _ in range(rng.randint(1, 3)):
        lines += ["  BEGIN TRY", "    SELECT 1;", "  END TRY"]
        render(rng, Block(rng, 0), lines, 1, found)
    lines += ["END", "GO", ""]
    if rng.random() < 0.3:
        # cut the file at a line: a block whose END CATCH is gone cannot be read
        lines = lines[:rng.randint(4, len(lines) - 1)]
    cut = len(lines)
    return "\n".join(lines), [(ln, block, end is None or end > cut) for ln, block, end in found if ln <= cut]


@pytest.mark.parametrize("seed", range(80))
def test_random_catch_blocks(seed):
    text, found = build(seed)
    got = {rid: lines_of(rid, text) for rid in ("TSQL-EXC-001", "TSQL-EXC-002")}
    for ln, block, unclosed in found:
        want1, want2 = (True, True) if unclosed else block.expected()      # an unclosed block is kept
        assert (ln in got["TSQL-EXC-001"]) is want1, (seed, ln, text)
        assert (ln in got["TSQL-EXC-002"]) is want2, (seed, ln, text)
    allowed = {ln for ln, _b, _u in found}
    assert got["TSQL-EXC-001"] <= allowed and got["TSQL-EXC-002"] <= allowed


def test_random_catch_blocks_reach_every_outcome():
    seen = {}
    nested = 0
    cut = 0
    for seed in range(80):
        _text, found = build(seed)
        for _ln, block, unclosed in found:
            seen[block.expected()] = seen.get(block.expected(), 0) + 1
            nested += any(p[0] == "K" for p in block.parts)
            cut += unclosed
    assert set(seen) == {(T, T), (F, T), (F, F)} and min(seen.values()) >= 20 and nested >= 20 and cut >= 10, (seen, nested, cut)


# -- error text ------------------------------------------------------------------------------
CALLS = ["ERROR_MESSAGE()", "ERROR_PROCEDURE()", "ERROR_LINE()"]
OTHER = ["ERROR_NUMBER()", "ERROR_SEVERITY()", "ERROR_STATE()"]
# (statement, is it returned to the caller) with {c} the call; the module has `@e ... OUTPUT`
OUT_TEMPLATES = [
    ("SELECT {c} AS c;", T), ("SELECT 1 AS a, {c} AS c;", T), ("SELECT CONCAT('a', {c});", T),
    ("SELECT 'a' + CAST({c} AS NVARCHAR(100));", T), ("SELECT ISNULL({c}, '');", T),
    ("SELECT CASE WHEN @x = 1 THEN {c} ELSE 'n' END;", T), ("SELECT ({c});", T), ("SELECT (SELECT {c});", T),
    ("SELECT {c} UNION ALL SELECT 'x';", T), ("SELECT TOP 1 {c};", T), ("PRINT {c};", T),
    ("PRINT 'a' + CAST({c} AS VARCHAR(10));", T), ("PRINT CONCAT('a', {c});", T), ("SET @e = {c};", T),
    ("SET @e = 'a' + CAST({c} AS NVARCHAR(100));", T), ("SELECT @e = {c};", T), ("SET @e += {c};", T),
    ("SELECT @e = CONCAT(@e, {c});", T), ("SELECT {c} AS c FROM t WHERE x = 1;", T),
    ("SELECT @m = {c};", F), ("SET @m = {c};", F), ("DECLARE @n NVARCHAR(100) = {c};", F),
    ("INSERT INTO t SELECT {c};", F), ("INSERT INTO t (a) VALUES ({c});", F), ("SELECT {c} AS c INTO #t;", F),
    ("SELECT 1 WHERE {c} IS NULL;", F), ("SELECT x FROM t WHERE y = {c};", F),
    ("SELECT CASE WHEN {c} IS NULL THEN 1 END;", F), ("IF {c} IS NULL PRINT 'x';", F),
    ("SELECT LEN({c});", F), ("SELECT x FROM t JOIN u ON u.a = {c};", F),
    ("SELECT 'x {c}';", F), ("PRINT 'x {c}';", F), ("-- SELECT {c};", F), ("RAISERROR({c}, 16, 1);", F),
    ("SELECT x FROM t WHERE y IN (SELECT {c});", F), ("SELECT @m = {c}, @n = 1;", F),
    ("UPDATE t SET a = {c};", F), ("SELECT x FROM t ORDER BY {c};", F),
    ("SELECT CASE WHEN CASE WHEN 1 = 1 THEN 1 END = 1 THEN {c} END;", T),
    ("SELECT CASE WHEN 1 = 1 THEN CASE WHEN 2 = 2 THEN {c} END END;", T),
    ("SELECT CASE WHEN 1 = 1 THEN CASE WHEN {c} IS NULL THEN 1 END END;", F),
    ("SELECT CASE WHEN 1 = 1 THEN 'a' END + {c};", T), ("SELECT LEFT({c}, 10) AS m;", T), ("SELECT UPPER(REPLACE({c}, 'a', 'b'));", T),
    ("SELECT CHARINDEX('a', {c});", F), ("SELECT DATALENGTH({c});", F), ("UPDATE t SET @e = {c};", T),
    ("SELECT @e = {c} FROM t;", T),
    (";WITH c AS (SELECT 1 AS a) SELECT {c} AS m FROM c;", T), (";WITH c AS (SELECT 1 AS a) INSERT INTO t (m) SELECT {c} FROM c;", F),
    (";WITH c AS (SELECT 1 AS a) SELECT @m = {c} FROM c;", F), (";WITH c AS (SELECT 1 AS a) SELECT @e = {c} FROM c;", T), ("SELECT @e = CONVERT(NVARCHAR(100), {c}), @m = 1;", T),
    ("SELECT x FROM t WHERE EXISTS (SELECT 1 WHERE {c} IS NOT NULL);", F), ("SELECT * FROM t JOIN u ON u.a = {c};", F),
    ("DECLARE c CURSOR FOR SELECT {c};", F), ("SELECT (SELECT TOP 1 {c}) AS m;", T), ("PRINT ({c});", T),
]
# the value may reach the caller or may not: a function the scanner does not know, a derived table, a CTE
MAYBE_TEMPLATES = ["SELECT SOUNDEX({c});", "SELECT dbo.fn_mask({c});", "SELECT m FROM (SELECT {c} AS m) d;",
                   "SELECT * FROM t CROSS APPLY (SELECT {c} AS m) a;", "PRINT dbo.fn_mask({c});", "SELECT IIF(1 = 1, {c}, 'x');",
                   ";WITH q AS (SELECT {c} AS m) SELECT m FROM q;", "SELECT @e = m FROM (SELECT {c} AS m) d;"]


@pytest.mark.parametrize("seed", range(60))
def test_random_error_text_statements(seed):
    rng = random.Random(seed * 104729 + 7)
    rows = []
    for _ in range(rng.randint(3, 10)):
        row = []
        for _ in range(rng.choice([1, 1, 1, 2])):
            tpl, returned = rng.choice(OUT_TEMPLATES)
            weak = False
            if rng.random() < 0.15:
                tpl, returned, weak = rng.choice(MAYBE_TEMPLATES), T, True      # kept, as REVIEW
            if rng.random() < 0.2:
                c, returned = rng.choice(OTHER), False       # not one of the three calls
            else:
                c = rng.choice(CALLS)
            row.append((tpl.replace("{c}", c), returned, weak))
            if tpl.startswith("--"):
                break                                        # a comment ends the line
        rows.append(row)
    text = proc("".join("    " + " ".join(t for t, _h, _w in row) + "\n" for row in rows), params="@e NVARCHAR(4000) OUTPUT")
    got = confidences("TSQL-EXC-003", text)
    for i, row in enumerate(rows):
        assert got.get(6 + i) == expected_confidence(row), (seed, 6 + i, row, text)
    assert set(got) <= {6 + i for i in range(len(rows))}


def test_random_error_text_templates_reach_both_outcomes():
    assert {r for _t, r in OUT_TEMPLATES} == {T, F} and sum(r for _t, r in OUT_TEMPLATES) >= 15


# -- secrets -----------------------------------------------------------------------------------
SECRET_TEMPLATES = [
    ("PRINT {s};", T), ("PRINT 'a' + {s};", T), ("PRINT CONCAT('a', {s});", T), ("PRINT CAST({s} AS VARCHAR(100));", T),
    ("RAISERROR('a %s', 16, 1, {s});", T), ("RAISERROR({s}, 16, 1);", T), ("THROW 50000, {s}, 1;", T),
    ("INSERT INTO app_log (m) VALUES ({s});", T), ("INSERT INTO app_log (m) SELECT {s};", T),
    ("INSERT INTO dbo.audit_trail VALUES (1, {s});", T), ("INSERT INTO t_log (m) VALUES (1), ({s});", T),
    ("INSERT INTO app_log (m) SELECT ISNULL({s}, '');", T), ("INSERT INTO trace_log (m) SELECT {s} FROM t;", T),
    ("INSERT INTO app_log (m) SELECT x FROM t WHERE y = {s};", F), ("INSERT INTO app_log (m) SELECT 'a' WHERE {s} IS NULL;", F),
    ("INSERT INTO app_log (m) SELECT CASE WHEN {s} IS NULL THEN 'a' END;", F), ("INSERT INTO users (m) VALUES ({s});", F),
    ("INSERT INTO user_logins (m) VALUES ({s});", F), ("INSERT INTO app_log (password) VALUES (1);", F),
    ("PRINT LEN({s});", F), ("SELECT {s};", F), ("SET @a = {s};", F), ("PRINT 'a {s}';", F), ("-- PRINT {s};", F),
    ("INSERT INTO app_log (m) SELECT 1 FROM t JOIN u ON u.a = {s};", F), ("EXEC dbo.usp_Do {s};", F),
    ("INSERT INTO #log (m) VALUES ({s});", T), ("INSERT INTO app_log (m) SELECT COUNT(*) FROM t WHERE y = {s};", F),
    (";WITH c AS (SELECT 1 AS a) INSERT INTO app_log (m) SELECT {s} FROM c;", T),
    (";WITH c AS (SELECT 1 AS a), d AS (SELECT 2 AS b) INSERT INTO audit_log (m) SELECT {s} FROM c, d;", T),
    (";WITH c AS (SELECT 1 AS a) INSERT INTO app_log (m) SELECT x FROM c WHERE y = {s};", F),
    (";WITH c AS (SELECT 1 AS a) INSERT INTO users (m) SELECT {s} FROM c;", F),
    (";WITH c AS (SELECT 1 AS a) INSERT INTO app_log (m) VALUES ({s});", T),
    ("INSERT INTO #audit_log (m) VALUES ({s});", T), ("INSERT INTO @log (m) VALUES ({s});", T),
    ("INSERT INTO tempdb..#log SELECT {s};", T), ("INSERT INTO #results (m) VALUES ({s});", F),
    ("INSERT TOP (5) INTO app_log (m) SELECT {s};", T), ("INSERT app_log SELECT {s};", T),
    ("INSERT INTO dbo.AuditLog (m) VALUES ({s});", T), ("INSERT INTO [dbo].[ErrorLog] SELECT {s};", T),
    ("INSERT INTO dbo.TraceEvents (m) VALUES (1), ({s});", T), ("INSERT INTO dbo.UserLogins (m) VALUES ({s});", F),
    ("INSERT INTO dbo.Catalog VALUES ({s});", F), ("INSERT INTO app_log (m) SELECT 'x' AS token, {s};", T),
    ("INSERT INTO app_log (m) SELECT 'x' AS token;", F), ("INSERT INTO audit_log (m) SELECT t.m FROM tokens t;", F),
    ("PRINT HASHBYTES('SHA2_256', {s});", F), ("PRINT CASE WHEN {s} IS NULL THEN 'n' ELSE 'y' END;", F),
    ("PRINT CASE WHEN 1 = 1 THEN {s} END;", T), ("RAISERROR('a %s %s', 16, 1, @a, {s});", T),
    ("INSERT INTO app_log (m) VALUES (CASE WHEN {s} IS NULL THEN 1 END);", F),
    ("INSERT INTO app_log (m) SELECT CASE WHEN 1 = 1 THEN {s} END;", T),
]
MAYBE_SECRET = ["PRINT SOUNDEX({s});", "PRINT dbo.fn_mask({s});", "INSERT INTO app_log (m) SELECT dbo.fn_clean({s});",
                "INSERT INTO app_log (m) SELECT m FROM (SELECT {s} AS m) d;", "RAISERROR('x %s', 16, 1, dbo.fn_mask({s}));"]
SECRETS = ["@password", "@user_token", "@api_key", "@secret", "@pwd", "@passwd", "@db_apikey"]
PLAIN = ["@password_hash", "@token_len", "@pwd_mask", "@masked_token", "@x", "@name", "@secret_hashed"]


@pytest.mark.parametrize("seed", range(60))
def test_random_secret_statements(seed):
    rng = random.Random(seed * 15485863 + 3)
    rows = []
    for _ in range(rng.randint(3, 10)):
        row = []
        for _ in range(rng.choice([1, 1, 1, 2])):
            tpl, leaks = rng.choice(SECRET_TEMPLATES)
            weak = False
            if rng.random() < 0.1:
                tpl, leaks, weak = rng.choice(MAYBE_SECRET), T, True            # kept, as REVIEW
            if rng.random() < 0.25:
                s, leaks = rng.choice(PLAIN), False          # a name that is not a secret
            else:
                s = rng.choice(SECRETS)
            row.append((tpl.replace("{s}", s), leaks, weak))
            if tpl.startswith("--"):
                break                                        # a comment ends the line
        rows.append(row)
    text = proc("".join("  " + " ".join(t for t, _h, _w in row) + "\n" for row in rows))
    got = confidences("TSQL-LOG-003", text)
    for i, row in enumerate(rows):
        assert got.get(6 + i) == expected_confidence(row), (seed, 6 + i, row, text)
    assert set(got) <= {6 + i for i in range(len(rows))}


def test_random_secret_templates_reach_both_outcomes():
    assert {r for _t, r in SECRET_TEMPLATES} == {T, F} and sum(r for _t, r in SECRET_TEMPLATES) >= 12


# -- BEGIN TRAN ----------------------------------------------------------------------------------
# a module is built from parts; each BEGIN TRAN is on its own line. It is safe when the module has a
# BEGIN TRY (anywhere) or the last SET XACT_ABORT before it in the module is ON; words in strings and
# comments, other options, other modules and a setting after the BEGIN TRAN do not count.
TRAN_FORMS = ["BEGIN TRAN;", "BEGIN TRANSACTION;", "BEGIN TRAN t1;", "BEGIN TRAN t1 WITH MARK 'x';",
              "BEGIN DISTRIBUTED TRAN;", "BEGIN DISTRIBUTED TRANSACTION;", "begin tran", "BEGIN TRANSACTION @n;"]
SET_FORMS = [("SET XACT_ABORT ON;", T), ("SET XACT_ABORT OFF;", F), ("SET NOCOUNT, XACT_ABORT ON;", T),
             ("SET XACT_ABORT, NOCOUNT ON;", T), ("SET NOCOUNT, XACT_ABORT OFF;", F), ("set xact_abort on", T),
             ("SET XACT_ABORT\n    ON;", T)]
NOISE = ["SET NOCOUNT ON;", "PRINT 'SET XACT_ABORT ON';", "-- SET XACT_ABORT ON", "/* BEGIN TRY */", "DECLARE @xact_abort INT;",
         "SET @x = 1;", "SET XACT_ABORT_X ON;", "COMMIT TRAN;", "ROLLBACK TRANSACTION;", "SAVE TRAN s;", "PRINT 'BEGIN TRY';",
         "SELECT 1 AS tran;", "UPDATE t SET a = 1;", "PRINT 'BEGIN TRAN';"]
TRY_TEXT = "BEGIN TRY SELECT 1 END TRY BEGIN CATCH THROW; END CATCH"


def build_tran(seed):
    rng = random.Random(seed * 2750159 + 5)
    lines = []
    expect = {}
    for m in range(rng.randint(1, 3)):
        lines += [f"CREATE PROC p{m} AS", "BEGIN"]
        n = rng.randint(2, 9)
        parts = []
        for _ in range(n):
            r = rng.random()
            if r < 0.3:
                parts.append(("tran", rng.choice(TRAN_FORMS)))
            elif r < 0.5:
                parts.append(("set",) + rng.choice(SET_FORMS))
            elif r < 0.55:
                parts.append(("try", TRY_TEXT))
            else:
                parts.append(("noise", rng.choice(NOISE)))
        has_try = any(p[0] == "try" for p in parts)
        on = False
        for p in parts:
            if p[0] == "set":
                on = p[2]
                lines += ["  " + t for t in p[1].split("\n")]
            elif p[0] == "tran":
                lines.append("  " + p[1])
                expect[len(lines)] = not (has_try or on)       # True: the rule reports it
            else:
                lines.append("  " + p[1])
        lines += ["END", "GO"]
    return "\n".join(lines) + "\n", expect


@pytest.mark.parametrize("seed", range(80))
def test_random_begin_tran(seed):
    text, expect = build_tran(seed)
    got = lines_of("TSQL-EXC-004", text)
    for ln, want in expect.items():
        assert (ln in got) is want, (seed, ln, text)
    assert got <= set(expect), (seed, text)


def test_random_begin_tran_reaches_both_outcomes():
    seen = {T: 0, F: 0}
    for seed in range(80):
        for want in build_tran(seed)[1].values():
            seen[want] += 1
    assert min(seen.values()) >= 40, seen
