"""Seeded random tests for string_context and the rules built on it. The files are built
from fragments whose fate is known from how they are written: SQL that really runs (E),
that may run (M), that never runs (I), a list value that a cursor or table could feed to a
variable that is run (L), and truncated code at the end of the file (T). The expected result
is taken from the fragment, never from the scanner. The test fails when a string that runs
is reported as inert, and when anything else is reported differently."""
from __future__ import annotations

import random
from collections import Counter

from checks.sqlcode.common import unit_span
from checks.sqlcode.tsql_index import index
from tsql_cases import scan_only, view_of

T, F = True, False

# (kind, a variable is run or passed by it, text with {L} the literal, {v} {w} {u} variables,
#  and ~ an optional semicolon)
FRAGMENTS = [
    ("E", F, "EXEC({L})~"), ("E", F, "EXECUTE ({L})~"), ("E", F, "EXEC (({L}))~"),
    ("E", F, "EXEC(CAST({L} AS NVARCHAR(MAX)))~"), ("E", F, "EXEC(ISNULL({L}, N''))~"),
    ("E", F, "EXEC(COALESCE(NULL, {L}))~"), ("E", T, "EXEC('SELECT 1; ' + {L} + @p)~"),
    ("E", F, "EXEC(CONCAT({L}, N' '))~"), ("E", F, "EXEC({L} + CHAR(10) + N'x')~"),
    ("E", F, "EXEC({L}) AT srv~"), ("E", F, "INSERT INTO t EXEC({L})~"), ("E", F, "IF 1 = 1 EXEC({L})~"),
    ("E", F, "EXEC sp_executesql {L}~"), ("E", F, "EXEC sp_executesql @stmt = {L}~"),
    ("E", F, "EXEC sp_executesql {L}, N'@x INT', @x = 1~"), ("E", F, "EXEC [sys].[sp_executesql] {L}~"),
    ("E", F, "EXEC @rc = sp_executesql {L}~"), ("E", T, "EXEC sp_prepare @h OUTPUT, N'', {L}~"),
    ("E", T, "EXEC sp_prepexec @h OUTPUT, N'@x INT', {L}, @x = 1~"), ("E", F, "EXEC sp_MSforeachdb {L}~"),
    ("E", F, "EXEC sp_MSforeachtable @command1 = {L}~"),
    ("E", F, "EXEC msdb.dbo.sp_add_jobstep @job_name = N'j', @command = {L}~"),
    ("E", F, "EXEC msdb.dbo.sp_add_jobstep N'j', 1, N's', N'TSQL', {L}~"),      # by position: REVIEW
    ("E", F, "EXEC srv.db.dbo.sp_executesql {L}~"),
    ("E", T, "DECLARE {v} NVARCHAR(MAX) = {L}~\nEXEC({v})~"),
    ("E", T, "DECLARE {v} NVARCHAR(MAX)~\nSET {v} = {L}~\nEXEC sp_executesql {v}~"),
    ("E", T, "DECLARE {v} NVARCHAR(MAX)~\nSELECT {v} = {L}~\nEXEC(CAST({v} AS NVARCHAR(MAX)))~"),
    ("E", T, "DECLARE {v} NVARCHAR(MAX) = N''~\nSET {v} += {L}~\nEXEC(({v}))~"),
    ("E", T, "DECLARE {v} NVARCHAR(MAX) = N'a' + {L}~\nEXEC(ISNULL({v}, N''))~"),
    ("E", T, "DECLARE {v} NVARCHAR(MAX) = {L}~\nEXEC(N'x' + {v} + @p)~"),
    ("E", T, "DECLARE {v} NVARCHAR(MAX) = {L}~\nEXEC sp_executesql @stmt = {v}~"),
    ("E", T, "DECLARE {v} NVARCHAR(MAX) = {L}~\nEXEC msdb.dbo.sp_add_jobstep @job_name = N'j', @command = {v}~"),
    ("E", T, "DECLARE {v} NVARCHAR(MAX), {w} INT~\nSET {v} = N'x'~\nSET {v} = {L}~\nIF {w} = 1 EXEC({v})~"),
    ("M", F, "EXEC(REPLACE({L}, N'a', N'b'))~"), ("M", F, "EXEC(dbo.f({L}))~"),
    ("M", F, "EXEC(CASE WHEN 1 = 1 THEN {L} ELSE N'x' END)~"), ("M", F, "EXEC((SELECT {L}))~"),
    ("M", F, "EXEC dbo.runner {L}~"), ("M", F, "EXEC dbo.runner @a = {L}~"), ("M", F, "EXEC @rc = dbo.runner {L}~"),
    ("M", F, "EXEC srv.db.dbo.runner {L}~"), ("M", F, "EXEC srv.db.dbo.sp_configure {L}, 1~"),
    ("M", F, "EXEC xp_cmdshell {L}~"), ("M", F, "EXEC sp_foo {L}~"),
    ("M", F, "EXEC sp_MSforeachtable N'SELECT 1', N'?', {L}~"),
    ("M", F, "EXEC msdb.dbo.sp_add_jobstep N'j', 1, {L}, N'TSQL', N'x'~"),
    ("M", T, "DECLARE {v} NVARCHAR(MAX) = {L}~\nEXEC dbo.runner {v}~"),
    ("M", T, "DECLARE {v} NVARCHAR(MAX) = {L}~\nEXEC dbo.runner @a = {v}~"),
    ("M", T, "DECLARE {v} NVARCHAR(MAX) = REPLACE({L}, N'a', N'b')~\nEXEC({v})~"),
    ("M", T, "DECLARE {v} NVARCHAR(MAX) = dbo.f({L})~\nEXEC sp_executesql {v}~"),
    ("M", T, "DECLARE {v} NVARCHAR(MAX) = {L}, {w} NVARCHAR(MAX)~\nSET {w} = {v}~\nEXEC({w})~"),
    ("M", T, "DECLARE {v} NVARCHAR(MAX) = {L}, {w} NVARCHAR(MAX), {u} NVARCHAR(MAX)~\nSET {w} = N'a' + {v}~\n"
             "SET {u} = {w}~\nEXEC sp_executesql {u}~"),
    ("I", F, "PRINT {L}~"), ("I", F, "RAISERROR({L}, 16, 1)~"), ("I", F, "THROW 50000, {L}, 1~"),
    ("I", F, "IF @p = {L} PRINT N'x'~"), ("I", F, "SELECT * FROM t WHERE c = {L}~"),
    ("I", F, "SELECT * FROM t WHERE c LIKE {L} + N'%'~"), ("I", F, "DELETE FROM t WHERE c = {L}~"),
    ("I", F, "UPDATE t SET c = 1 WHERE d = {L}~"), ("I", F, "EXEC sp_configure {L}, 1~"),
    ("I", F, "EXEC sp_configure @configname = {L}, @configvalue = 1~"),
    ("I", F, "EXEC msdb.dbo.sp_send_dbmail @body = {L}~"),
    ("I", F, "EXEC sp_executesql N'SELECT @x', N'@x NVARCHAR(MAX)', @x = {L}~"),
    ("I", F, "EXEC sp_executesql N'SELECT @x', N'@x NVARCHAR(MAX)', {L}~"),
    ("I", F, "EXEC sp_executesql N'SELECT @x', {L}, @x = 1~"),
    ("I", T, "EXEC sp_prepare @h OUTPUT, {L}, N'SELECT 1'~"),
    ("I", F, "EXEC msdb.dbo.sp_add_jobstep @job_name = N'j', @step_name = {L}, @command = N'SELECT 1'~"),
    ("I", F, "EXEC msdb.dbo.sp_add_jobstep @job_name = N'j', @subsystem = {L}, @command = N'SELECT 1'~"),
    ("I", F, "DECLARE {v} NVARCHAR(MAX) = {L}~\nPRINT {v}~"),
    ("I", F, "DECLARE {v} NVARCHAR(MAX)~\nSET {v} = {L}~\nSELECT {v}~"),
    ("I", F, "DECLARE {v} NVARCHAR(MAX) = N'a' + {L}~\nEXEC sp_configure {v}, 1~"),
    ("I", F, "DECLARE {v} NVARCHAR(MAX) = {L}~\nEXEC sp_executesql N'SELECT @x', N'@x NVARCHAR(MAX)', @x = {v}~"),
    ("I", F, "DECLARE {v} NVARCHAR(MAX) = {L}~\nEXEC sp_executesql N'SELECT @x', N'@x NVARCHAR(MAX)', {v}~"),
    ("L", F, "SELECT {L} AS c~"), ("L", F, "SELECT {L} + name FROM sys.tables~"),
    ("L", F, "INSERT INTO t(c) VALUES ({L})~"), ("L", F, "UPDATE t SET c = {L}~"),
    ("L", F, "DECLARE k{k} CURSOR FOR SELECT {L} + name FROM sys.tables~"),
    ("L", F, "SELECT CASE WHEN a = 1 THEN {L} ELSE N'x' END FROM t~"),
]
# a call with no EXEC is only valid as the first statement of a batch
BARE = [
    ("M", F, "dbo.bare{k} {L}~"), ("M", F, "[dbo].[bare{k}] {L}~"), ("M", F, "sp_bare{k} {L}, 1~"),
    ("M", F, "srv.db.dbo.sp_configure {L}~"), ("I", F, "sp_configure {L}, 1~"),
    ("I", F, "xp_logevent 50001, {L}, 'warning'~"),
]
# truncated code at the end of the file; `end` is the text that cannot be closed
TAILS = [
    ("T", "EXEC((((N'DROP TABLE {m}'"),
    ("T", "SELECT CASE WHEN 1 = 1 THEN N'DROP TABLE {m}'"),
    ("T", "PRINT ('x' + N'DROP TABLE {m}'"),
    ("T", "EXEC(CAST(N'DROP TABLE {m}' AS"),
    ("T", "SELECT * FROM t WHERE (a = 1 AND b = N'DROP TABLE {m}'"),
]
UNTERMINATED = [("T", "PRINT N'DROP TABLE {m}"), ("T", "EXEC sp_executesql N'DROP TABLE {m}")]

# (text of the literal, the keyword starts a statement inside it, spans lines)
LITERALS = [
    ("N'DROP TABLE {m}'", T, F), ("'DROP TABLE {m}'", T, F), ("N'DROP\n    TABLE {m}'", T, T),
    ("N'SELECT 1; DROP TABLE {m}'", T, F), ("N'DR' + N'OP TABLE {m}'", T, F),
    ("N'it''s DROP TABLE {m}'", F, F),
]


def build(rng, rule_level=False, tails=True):
    """(text, markers) with markers = [(marker, kind, unit event, keyword starts a statement,
    by position, template)] for one random file."""
    marks = []
    out = []
    k = 0
    for u in range(rng.randint(1, 3)):
        frs = []
        wrapped = rng.random() < 0.6
        for i in range(rng.randint(2, 6)):
            k += 1
            kind, event, tpl = rng.choice(BARE if (i == 0 and not wrapped and rng.random() < 0.5) else FRAGMENTS)
            lits = [lt for lt in LITERALS if not (rule_level and lt[2])]
            lit, start_ok, _span = rng.choice(lits)
            m = f"QZK{k}"
            body = tpl.format(L=lit.format(m=m), v=f"@v{k}", w=f"@w{k}", u=f"@u{k}", k=k)
            body = "".join(rng.choice([";", ""]) if ch == "~" else ch for ch in body)
            frs.append((m, kind, event, start_ok, "N'TSQL', {L}" in tpl, body, tpl))
        unit_event = any(f[2] for f in frs)
        for m, kind, _e, start_ok, positional, _b, tpl in frs:
            marks.append((m, kind, unit_event, start_ok, positional, tpl))
        body = "\n".join(f[5] for f in frs)
        if wrapped:
            out.append(f"CREATE OR ALTER PROCEDURE dbo.p{u} @p NVARCHAR(200)\nAS\nBEGIN\n  SET NOCOUNT ON;\n{body}\nEND\nGO\n")
        else:
            out.append(body + "\nGO\n")
    if tails and rng.random() < 0.5:
        k += 1
        kind, tpl = rng.choice(TAILS if rule_level else TAILS + UNTERMINATED)
        marks.append((f"QZK{k}", kind, False, True, False, tpl))
        out.append(tpl.format(m=f"QZK{k}") + "\n")
    return "".join(out), marks


EXPECT = {"E": "executed", "M": "maybe", "I": "inert", "T": "maybe"}


def test_string_context_never_calls_a_string_that_runs_inert_and_matches_the_construction():
    rng = random.Random(20261130)
    seen = Counter()
    used = set()
    for n in range(300):
        text, marks = build(rng)
        view = view_of(text)
        idx = index(view)
        for m, kind, unit_event, _s, _p, tpl in marks:
            used.add(tpl)
            pos = view.joined_cm.index(m)
            line = view.joined_cm.count("\n", 0, pos)
            lo, hi = unit_span(view, line)
            got = idx.string_context(pos, lo, hi)
            want = (("maybe" if unit_event else "inert") if kind == "L" else EXPECT[kind])
            assert got == want, (kind, m, got, want, text)
            if kind in ("E", "M", "T"):
                assert got in ("executed", "maybe"), (m, text)
            seen[kind, want] += 1
        # every other position of the file is code or answered without a failure
        for pos in range(0, len(view.joined_cm), 7):
            assert idx.string_context(pos, 0, len(view.joined_cm)) in ("code", "executed", "maybe", "inert")
    assert all(seen[k] >= 15 for k in [("E", "executed"), ("M", "maybe"), ("I", "inert"), ("T", "maybe"),
                                       ("L", "maybe"), ("L", "inert")]), seen
    assert used == {f[2] for f in FRAGMENTS} | {f[2] for f in BARE} | {t[1] for t in TAILS} | {t[1] for t in UNTERMINATED},         "every template is built at least once"


def test_priv_002_follows_the_construction_on_random_files():
    rng = random.Random(77)
    seen = Counter()
    for n in range(120):
        text, marks = build(rng, rule_level=True)
        outcome = scan_only("TSQL-PRIV-002")(text)
        for m, kind, unit_event, start_ok, positional, _tpl in marks:
            line = next(i for i, ln in enumerate(text.split("\n")) if m in ln) + 1
            got = sorted(h.confidence for h in outcome.hits if h.line_no == line)
            if kind == "E":
                want = ["CONFIRM"] if (start_ok and not positional) else ["REVIEW"]
            elif kind in ("M", "T"):
                want = ["REVIEW"]
            elif kind == "I":
                want = []
            else:
                want = ["REVIEW"] if unit_event else []
            assert got == want, (kind, m, got, want, text)
            seen[kind, tuple(want)] += 1
    assert seen["E", ("CONFIRM",)] >= 40 and seen["I", ()] >= 40 and seen["M", ("REVIEW",)] >= 30, seen
