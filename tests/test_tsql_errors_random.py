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


# -- CATCH blocks --------------------------------------------------------------------------
SAFE = [
    "THROW;", "THROW 50000, 'x', 1;", "RAISERROR('x', 16, 1);", "RAISERROR(@m, ERROR_SEVERITY(), ERROR_STATE());",
    "RAISERROR('x', 10, 1) WITH LOG;", "EXEC dbo.usp_LogError;", "EXEC @rc = [dbo].[usp_Log_Error] @a = 1;",
    "EXEC xp_logevent 60000, 'x', 'ERROR';", "INSERT INTO dbo.error_log (m) VALUES (1);",
    "INSERT INTO audit_trail SELECT 1;", "EXEC dbo.sp_ErrorLog;", "RAISERROR('x', @sev, 1);",
    "EXEC srv.db.dbo.usp_TraceIt;", "RAISERROR('x %s', 11, 1, @a);", "THROW",
]
UNSAFE = [
    "ROLLBACK;", "PRINT 'THROW;';", "RAISERROR('x', 10, 1);", "EXEC dbo.catalog_sync;", "SET @a = 1;",
    "UPDATE t SET a = 1;", "SELECT 1;", "EXEC dbo.backlog;", "EXEC dbo.errorhandler;",
    "INSERT INTO user_logins VALUES (1);", "RAISERROR('x', 0, 1) WITH NOWAIT;", "PRINT 'EXEC dbo.usp_LogError';",
    "RAISERROR('x', (5), 1);", "IF @@TRANCOUNT > 0 ROLLBACK;", "DECLARE @z INT = 1;", "EXEC dbo.LOGERROR;",
    "EXEC sp_executesql N'x';", "SELECT 'RAISERROR(''x'', 16, 1)';", "SELECT 1 AS throw;",
    "INSERT INTO t SELECT ERROR_MESSAGE();", "EXEC dbo.login;", "SELECT NULL AS x;", "RETURN @rc;",
]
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
                self.parts.append(("K", Block(rng, depth + 1)))
            elif r < 0.94:
                self.parts.append(("C", rng.choice(DECOYS)))
            else:
                self.parts.append(("S", "IF @x = 1 " + rng.choice([s for s in SAFE if s != "THROW"]), True))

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
        return empty, not safe


def render(rng, block, lines, level, found):
    pad = "  " * level
    lines.append(pad + "BEGIN CATCH")
    found.append((len(lines), block))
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
            lines.append(pad + "    SELECT 1;")
            lines.append(pad + "  END TRY")
            render(rng, p[1], lines, level + 1, found)
    lines.append(pad + "END CATCH")


def build(seed):
    rng = random.Random(seed * 7919 + 13)
    lines = ["CREATE PROCEDURE dbo.p AS", "BEGIN", "  SET XACT_ABORT ON;"]
    found = []
    for _ in range(rng.randint(1, 3)):
        lines += ["  BEGIN TRY", "    SELECT 1;", "  END TRY"]
        render(rng, Block(rng, 0), lines, 1, found)
    lines += ["END", "GO", ""]
    return "\n".join(lines), found


@pytest.mark.parametrize("seed", range(80))
def test_random_catch_blocks(seed):
    text, found = build(seed)
    got = {rid: lines_of(rid, text) for rid in ("TSQL-EXC-001", "TSQL-EXC-002")}
    for ln, block in found:
        want1, want2 = block.expected()
        assert (ln in got["TSQL-EXC-001"]) is want1, (seed, ln, text)
        assert (ln in got["TSQL-EXC-002"]) is want2, (seed, ln, text)
    allowed = {ln for ln, _ in found}
    assert got["TSQL-EXC-001"] <= allowed and got["TSQL-EXC-002"] <= allowed


def test_random_catch_blocks_reach_every_outcome():
    seen = {}
    nested = 0
    for seed in range(80):
        _text, found = build(seed)
        for _ln, block in found:
            seen[block.expected()] = seen.get(block.expected(), 0) + 1
            nested += any(p[0] == "K" for p in block.parts)
    assert set(seen) == {(T, T), (F, T), (F, F)} and min(seen.values()) >= 20 and nested >= 20, (seen, nested)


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
]


@pytest.mark.parametrize("seed", range(60))
def test_random_error_text_statements(seed):
    rng = random.Random(seed * 104729 + 7)
    rows = []
    for _ in range(rng.randint(3, 10)):
        row = []
        for _ in range(rng.choice([1, 1, 1, 2])):
            tpl, returned = rng.choice(OUT_TEMPLATES)
            if rng.random() < 0.2:
                c, returned = rng.choice(OTHER), False       # not one of the three calls
            else:
                c = rng.choice(CALLS)
            row.append((tpl.replace("{c}", c), returned))
            if tpl.startswith("--"):
                break                                        # a comment ends the line
        rows.append(row)
    text = proc("".join("    " + " ".join(t for t, _ in row) + "\n" for row in rows), params="@e NVARCHAR(4000) OUTPUT")
    got = lines_of("TSQL-EXC-003", text)
    for i, row in enumerate(rows):
        assert (6 + i in got) is any(r for _t, r in row), (seed, 6 + i, row, text)
    assert got <= {6 + i for i in range(len(rows))}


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
    ("INSERT INTO #log (m) VALUES ({s});", F), ("INSERT INTO app_log (m) SELECT COUNT(*) FROM t WHERE y = {s};", F),
]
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
            if rng.random() < 0.25:
                s, leaks = rng.choice(PLAIN), False          # a name that is not a secret
            else:
                s = rng.choice(SECRETS)
            row.append((tpl.replace("{s}", s), leaks))
            if tpl.startswith("--"):
                break                                        # a comment ends the line
        rows.append(row)
    text = proc("".join("  " + " ".join(t for t, _ in row) + "\n" for row in rows))
    got = lines_of("TSQL-LOG-003", text)
    for i, row in enumerate(rows):
        assert (6 + i in got) is any(r for _t, r in row), (seed, 6 + i, row, text)
    assert got <= {6 + i for i in range(len(rows))}


def test_random_secret_templates_reach_both_outcomes():
    assert {r for _t, r in SECRET_TEMPLATES} == {T, F} and sum(r for _t, r in SECRET_TEMPLATES) >= 12
