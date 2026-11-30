"""Seeded random tests for string_context and the rules built on it. The files are built
from fragments whose fate is known from how they are written: SQL that really runs (E),
that may run (M), that never runs (I), a list value that a cursor or table could feed to a
variable that is run (L), keywords inside a quoted literal of the run text (N: data or nested
dynamic SQL), and truncated code at the end of the file (T). The payload is the text of a
rule (DROP TABLE, GRANT, EXEC xp_cmdshell, EXEC sp_OACreate, CREATE PROC), also split over
two literals, over CONCAT arguments and over CONCAT_WS arguments. The expected result is
taken from the fragment, never from the scanner. The tests fail when a string that runs is
reported as inert, and when anything else is reported differently."""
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
    ("E", T, "DECLARE {v} NVARCHAR(MAX) = N'a; ' + {L}~\nEXEC(ISNULL({v}, N''))~"),
    ("E", T, "DECLARE {v} NVARCHAR(MAX) = {L}~\nEXEC(N'x; ' + {v} + @p)~"),
    ("E", T, "DECLARE {v} NVARCHAR(MAX) = {L}~\nEXEC sp_executesql @stmt = {v}~"),
    ("E", T, "DECLARE {v} NVARCHAR(MAX) = {L}~\nEXEC msdb.dbo.sp_add_jobstep @job_name = N'j', @command = {v}~"),
    ("E", T, "DECLARE {v} NVARCHAR(MAX), {w} INT~\nSET {v} = N'x'~\nSET {v} = {L}~\nIF {w} = 1 EXEC({v})~"),
    ("N", F, "EXEC(N'SELECT ''' + {L} + N''' AS c')~"), ("N", F, "EXEC(N'EXEC(''' + {L} + N''')')~"),
    ("N", F, "EXEC(CONCAT(N'SELECT ''', {L}, N''''))~"),
    ("N", T, "DECLARE {v} NVARCHAR(MAX) = N'SELECT ''' + {L} + N''''~\nEXEC({v})~"),
    ("M", F, "EXEC(REPLACE({L}, N'a', N'b'))~"), ("M", F, "EXEC(dbo.f({L}))~"),
    ("M", F, "EXEC(CASE WHEN 1 = 1 THEN {L} ELSE N'x' END)~"), ("M", F, "EXEC((SELECT {L}))~"),
    ("M", F, "EXEC dbo.runner {L}~"), ("M", F, "EXEC dbo.runner @a = {L}~"), ("M", F, "EXEC @rc = dbo.runner {L}~"),
    ("M", F, "EXEC srv.db.dbo.runner {L}~"), ("M", F, "EXEC srv.db.dbo.sp_configure {L}, 1~"),
    ("M", F, "EXEC xp_cmdshell {L}~"), ("M", F, "EXEC sp_foo {L}~"),
    ("M", F, "EXEC sp_MSforeachtable N'SELECT 1', N'?', {L}~"),
    ("M", F, "EXEC msdb.dbo.sp_add_jobstep N'j', 1, {L}, N'TSQL', N'x'~"),
    ("M", T, "DECLARE {v} NVARCHAR(MAX) = {L}~\nEXEC dbo.runner {v}~"),
    ("M", T, "DECLARE {v} NVARCHAR(MAX) = {L}~\nEXEC dbo.runner @a = {v}~"),
    ("M", T, "DECLARE {v} NVARCHAR(MAX) = {L}~\nEXEC {v}~"),
    ("M", T, "DECLARE {v} NVARCHAR(MAX) = {L}~\nEXEC {v} N'dir'~"),
    ("M", T, "DECLARE {v} NVARCHAR(MAX) = REPLACE({L}, N'a', N'b')~\nEXEC({v})~"),
    ("M", T, "DECLARE {v} NVARCHAR(MAX) = dbo.f({L})~\nEXEC sp_executesql {v}~"),
    ("M", T, "DECLARE {v} NVARCHAR(MAX) = {L}, {w} NVARCHAR(MAX)~\nSET {w} = {v}~\nEXEC({w})~"),
    ("M", T, "DECLARE {v} NVARCHAR(MAX) = {L}, {w} NVARCHAR(MAX), {u} NVARCHAR(MAX)~\nSET {w} = N'a' + {v}~\n"
             "SET {u} = {w}~\nEXEC sp_executesql {u}~"),
    ("I", F, "PRINT {L}~"), ("I", F, "RAISERROR({L}, 16, 1)~"), ("I", F, "THROW 50000, {L}, 1~"),
    ("I", F, "IF @p = {L} PRINT N'x'~"), ("I", F, "WHILE @p <> {L} PRINT N'x'~"),
    ("I", F, "SELECT * FROM t WHERE c = {L}~"),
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
    ("I", F, "DECLARE {v} NVARCHAR(MAX) = N'a; ' + {L}~\nEXEC sp_configure {v}, 1~"),
    ("I", F, "DECLARE {v} NVARCHAR(MAX) = {L}~\nEXEC sp_executesql N'SELECT @x', N'@x NVARCHAR(MAX)', @x = {v}~"),
    ("I", F, "DECLARE {v} NVARCHAR(MAX) = {L}~\nEXEC sp_executesql N'SELECT @x', N'@x NVARCHAR(MAX)', {v}~"),
    ("I", F, "DECLARE {v} NVARCHAR(MAX) = {L}~\nEXEC @rc = dbo.other~"),
    ("I", F, "DECLARE {v} NVARCHAR(MAX) = {L}~\nEXEC @rc = dbo.other N'x'~"),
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
# truncated code at the end of the file
TAILS = [
    ("T", "EXEC((((N'{p}'"), ("T", "SELECT CASE WHEN 1 = 1 THEN N'{p}'"), ("T", "PRINT ('x' + N'{p}'"),
    ("T", "EXEC(CAST(N'{p}' AS"), ("T", "SELECT * FROM t WHERE (a = 1 AND b = N'{p}'"),
]
UNTERMINATED = [("T", "PRINT N'{p}"), ("T", "EXEC sp_executesql N'{p}")]

# the payload of each rule, and where its first word is cut in the split forms
PAYLOADS = {
    "TSQL-PRIV-002": ("DROP TABLE {m}", 2), "TSQL-PRIV-001": ("GRANT CONTROL TO {m}", 2),
    "TSQL-CMD-001": ("EXEC xp_cmdshell {m}", 9), "TSQL-CMD-002": ("EXEC sp_OACreate {m}", 9),
}
# (form of the literal, the keyword starts a statement inside it, has quotes, spans lines)
FORMS = ["plain", "plain_q", "lines", "after_semi", "split", "quote_inside", "concat", "concat_ws"]


def literal(form, payload, cut, m):
    p = payload.format(m=m)
    if form == "plain":
        return f"N'{p}'", T, F
    if form == "plain_q":
        return f"'{p}'", T, F
    if form == "lines":
        return "N'" + p.replace(" ", "\n    ", 1) + "'", T, F
    if form == "after_semi":
        return f"N'SELECT 1; {p}'", T, F
    if form == "split":
        return f"N'{p[:cut]}' + N'{p[cut:]}'", T, F
    if form == "quote_inside":
        return f"N'it''s {p}'", F, T
    if form == "concat":
        return f"CONCAT(N'{p[:cut]}', N'{p[cut:]}')", T, F
    return f"CONCAT_WS(N'', N'{p[:cut]}', N'{p[cut:]}')", T, F


def build(rng, rule="TSQL-PRIV-002", rule_level=False, tails=True):
    """(text, markers) with markers = [(marker, kind, unit event, keyword starts a statement,
    by position, template, calls the name)] for one random file."""
    payload, cut = PAYLOADS[rule]
    marks = []
    out = []
    k = 0
    for u in range(rng.randint(1, 3)):
        frs = []
        wrapped = rng.random() < 0.6
        for i in range(rng.randint(2, 6)):
            k += 1
            kind, event, tpl = rng.choice(BARE if (i == 0 and not wrapped and rng.random() < 0.5) else FRAGMENTS)
            forms = [f for f in FORMS if not (rule_level and f == "lines") and not (kind == "N" and f == "quote_inside")]
            lit, start_ok, _q = literal(rng.choice(forms), payload, cut, f"QZK{k}")
            m = f"QZK{k}"
            body = tpl.format(L=lit, v=f"@v{k}", w=f"@w{k}", u=f"@u{k}", k=k)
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
        out.append(tpl.format(p=payload.format(m=f"QZK{k}")) + "\n")
    return "".join(out), marks


EXPECT = {"E": "executed", "N": "executed", "M": "maybe", "I": "inert", "T": "maybe"}


def test_string_context_never_calls_a_string_that_runs_inert_and_matches_the_construction():
    rng = random.Random(20261130)
    seen = Counter()
    used = set()
    rules = sorted(PAYLOADS)
    for n in range(400):
        text, marks = build(rng, rules[n % len(rules)])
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
            if kind in ("E", "N", "M", "T"):
                assert got in ("executed", "maybe"), (m, text)
            seen[kind, want] += 1
        for pos in range(0, len(view.joined_cm), 7):
            assert idx.string_context(pos, 0, len(view.joined_cm)) in ("code", "executed", "maybe", "inert")
    assert all(seen[k] >= 15 for k in [("E", "executed"), ("M", "maybe"), ("I", "inert"), ("T", "maybe"),
                                       ("N", "executed"), ("L", "maybe"), ("L", "inert")]), seen
    tails = {t[1].format(p="x") for t in TAILS} | {t[1].format(p="x") for t in UNTERMINATED}
    assert {t for t in used if t not in tails and "{p}" not in t} == (
        {f[2] for f in FRAGMENTS} | {f[2] for f in BARE}), "every template is built at least once"


def expected_confidences(rule, kind, unit_event, start_ok, positional, tpl):
    """The confidences of the rule's hits on the line of the marker, from the construction."""
    review_only = rule == "TSQL-CMD-002"
    if kind == "E":
        # a literal with a quote in front of the keyword (`it''s DROP`) is inside a quoted literal
        review = review_only or positional or not start_ok
        return ["REVIEW"] if review else ["CONFIRM"]
    if kind in ("M", "T", "N"):
        return ["REVIEW"]
    if kind == "I":
        return []
    return ["REVIEW"] if unit_event else []


def test_every_rule_that_reads_run_text_follows_the_construction_on_random_files():
    seen = Counter()
    for r_i, rule in enumerate(sorted(PAYLOADS)):
        rng = random.Random(77 + r_i)
        for n in range(90):
            text, marks = build(rng, rule, rule_level=True)
            outcome = scan_only(rule)(text)
            lines = text.split("\n")
            for m, kind, unit_event, start_ok, positional, tpl in marks:
                if rule == "TSQL-CMD-001" and "xp_cmdshell {L}" in tpl:
                    continue                 # the template calls xp_cmdshell itself
                if rule == "TSQL-CMD-002" and "@subsystem = {L}" in tpl:
                    continue                 # a computed @subsystem is kept by design
                line = next(i for i, ln in enumerate(lines) if m in ln) + 1
                got = sorted(h.confidence for h in outcome.hits if h.line_no == line)
                want = expected_confidences(rule, kind, unit_event, start_ok, positional, tpl)
                assert got == want, (rule, kind, m, got, want, text)
                seen[rule, kind, tuple(want)] += 1
    for rule in PAYLOADS:
        assert seen[rule, "E", ("CONFIRM",)] + seen[rule, "E", ("REVIEW",)] >= 30, (rule, seen)
        assert seen[rule, "I", ()] >= 20 and seen[rule, "N", ("REVIEW",)] >= 5 and seen[rule, "M", ("REVIEW",)] >= 20, (rule, seen)


# -- TSQL-INT-004: the hit is on the line that runs the text ---------------------------------
# (kind, template); `-- QXE{k}` marks the line that runs it, {L} is the literal with CREATE PROC
INT_FRAGMENTS = [
    ("E", "EXEC({L} + @p)~ -- QXE{k}"), ("E", "EXEC(CONCAT({L}, @p))~ -- QXE{k}"),
    ("E", "EXEC sp_executesql {L} + @p~ -- QXE{k}"), ("E", "EXEC({L} + @p) AT srv~ -- QXE{k}"),
    ("E", "EXEC msdb.dbo.sp_add_jobstep @job_name = N'j', @command = {L} + @p~ -- QXE{k}"),
    ("E", "DECLARE {v} NVARCHAR(MAX) = {L} + @p~\nEXEC({v})~ -- QXE{k}"),
    ("E", "DECLARE {v} NVARCHAR(MAX) = {L}~\nSET {v} += @p~\nEXEC sp_executesql {v}~ -- QXE{k}"),
    ("E", "DECLARE {v} NVARCHAR(MAX) = {L}~\nDECLARE {w} NVARCHAR(MAX) = @p~\nEXEC({v} + {w})~ -- QXE{k}"),
    ("P", "EXEC(N'CREATE ' + @p)~ -- QXE{k}"), ("P", "EXEC(CONCAT(N'CREATE OR ALTER ', @p))~ -- QXE{k}"),
    ("P", "EXEC(N'ALTER ' + @p)~ -- QXE{k}"),
    ("P", "DECLARE {v} NVARCHAR(MAX) = N'CREATE '~\nSET {v} += N'PROC x AS ' + @p~\nEXEC({v})~ -- QXE{k}"),
    ("N", "EXEC(N'SELECT ''' + {L} + @p)~ -- QXE{k}"), ("N", "EXEC(N'EXEC(''' + {L} + @p + N''')')~ -- QXE{k}"),
    ("I", "EXEC({L})~ -- QXE{k}"), ("I", "PRINT {L} + @p~ -- QXE{k}"),
    ("I", "DECLARE {v} NVARCHAR(MAX) = {L} + @p~\nPRINT {v}~ -- QXE{k}"),
    ("I", "EXEC(N'CREATE ' + N'TABLE ' + @p)~ -- QXE{k}"), ("I", "EXEC(N'CREATE ' + N'PROC' + N'x' + QUOTENAME(@p))~ -- QXE{k}"),
    ("I", "EXEC(N'CREATE TABLE ' + @p)~ -- QXE{k}"),
]
INT_FORMS = [
    "N'CREATE PROC x AS '", "N'CREATE OR ALTER FUNCTION f() RETURNS INT AS '", "N'ALTER TRIGGER tr ON t AS '",
    "N'CREATE /* c */ PROC x AS '", "N'CREATE  PROC x AS '", "N'CRE' + N'ATE PROC x AS '",
    "CONCAT(N'CREATE ', N'PROCEDURE x AS ')", "CONCAT_WS(N' ', N'CREATE', N'PROC x AS')",
]


def test_int_004_follows_the_construction_on_random_files():
    rng = random.Random(4242)
    seen = Counter()
    for n in range(150):
        frs, lines_of = [], []
        for k in range(1, rng.randint(3, 7)):
            kind, tpl = rng.choice(INT_FRAGMENTS)
            lit = rng.choice(INT_FORMS)
            body = tpl.format(L=lit, v=f"@v{k}", w=f"@w{k}", k=k)
            body = "".join(rng.choice([";", ""]) if ch == "~" else ch for ch in body)
            frs.append((f"QXE{k}", kind, body, tpl, lit))
        body = "\n".join(f[2] for f in frs)
        text = f"CREATE OR ALTER PROCEDURE dbo.p @p NVARCHAR(200)\nAS\nBEGIN\n  SET NOCOUNT ON;\n{body}\nEND\nGO\n"
        outcome = scan_only("TSQL-INT-004")(text)
        lines = text.split("\n")
        for tag, kind, _b, tpl, lit in frs:
            line = next(i for i, ln in enumerate(lines) if tag in ln) + 1
            got = sorted(h.confidence for h in outcome.hits if h.line_no == line)
            if kind == "E":
                want = ["CONFIRM"]
            elif kind in ("P", "N"):
                want = ["REVIEW"]
            else:
                want = []
            if kind == "E" and "QUOTENAME" in tpl:
                want = []
            assert got == want, (kind, tag, tpl, lit, got, want, text)
            seen[kind, tuple(want)] += 1
    assert seen["E", ("CONFIRM",)] >= 100 and seen["P", ("REVIEW",)] >= 30 and seen["N", ("REVIEW",)] >= 20 and seen["I", ()] >= 60, seen
