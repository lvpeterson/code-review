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
from tsql_cases import LIMIT, is_cut, scan_only, view_of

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
    # fix round 4: the first part ends in an unknown operand that is no taint on its own, or in a
    # comment with one; the tainted assignment is another one
    ("P", "DECLARE {v} NVARCHAR(MAX) = N'CREATE ' + QUOTENAME(@x)~\nSET {v} += N'PROC x AS ' + @p~\nEXEC({v})~ -- QXE{k}"),
    ("P", "DECLARE {v} NVARCHAR(MAX) = N'CREATE OR ALTER /* ' + QUOTENAME(@x)~\nSET {v} += N'*/ x ' + @p~\nEXEC({v})~ -- QXE{k}"),
    ("P", "EXEC(N'CREATE -- c' + @p)~ -- QXE{k}"), ("P", "EXEC(N'ALTER /* c' + @p + N' */ x')~ -- QXE{k}"),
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


# -- fix round 2: the run text is built from pieces of a known kind ------------------------
# A file is a list of statements. Each builds the text of one run (R) from pieces whose kind
# the builder knows: code, a literal of the run text (nested), a comment, an unknown operand
# (written as "\x00" in R) and the keyword that the rule looks for, as a whole pair, as its first
# part or as a bare name, with something known or unknown before and after it. R is cut at random
# points into literals (a single character is sometimes CHAR(n) or NCHAR(n), a line break always)
# and joined by `+`, CONCAT or CONCAT_WS: in one EXEC( ), in one variable that is run, in a variable
# that is extended with `+=` and run, or passed to a procedure that may run it, or printed. The
# expected confidence comes from the kind of each piece (the table in `oracle`), never from the
# scanner or from mask_tsql: a keyword in code is CONFIRM unless an unknown operand is directly
# beside it, the text ends (an open end) right after it or it is the first part of a pair followed
# by an unknown operand; a keyword in a nested literal or in a comment is REVIEW; a keyword with a
# word character before or after it is no keyword; text that is passed on is REVIEW; text that
# never runs is silent. Fillers hold quotes and `--` in comments and in nested literals, and the
# keywords of the other rules, which must never be reported.
U = "\x00"
R2_RULES = ["TSQL-PRIV-002", "TSQL-PRIV-001", "TSQL-CMD-001", "TSQL-CMD-002", "TSQL-INT-004"]
DECOYS = {
    "TSQL-PRIV-002": ["GRANT CONTROL TO u", "xp_cmdshell", "CREATE PROC p AS SELECT 1", "sp_OACreate"],
    "TSQL-PRIV-001": ["DROP TABLE t", "xp_cmdshell", "CREATE PROC p AS SELECT 1", "sp_OACreate"],
    "TSQL-CMD-001": ["DROP TABLE t", "GRANT CONTROL TO u", "CREATE PROC p AS SELECT 1", "sp_OACreate"],
    "TSQL-CMD-002": ["DROP TABLE t", "GRANT CONTROL TO u", "xp_cmdshell", "CREATE PROC p AS SELECT 1"],
    "TSQL-INT-004": ["DROP TABLE t", "GRANT CONTROL TO u", "xp_cmdshell", "sp_OACreate"],
}
# (kind, text of the keyword). pair: a whole keyword, a pair or a name; more: GRANT, which needs
# what follows it; first: the first part of a pair; fixed_*: a whole text with its known result
BODIES = {
    "TSQL-PRIV-002": [("pair", "DROP TABLE"), ("pair", "TRUNCATE TABLE"), ("pair", "DROP VIEW"),
                      ("first", "DROP"), ("first", "TRUNCATE")],
    "TSQL-PRIV-001": [("more", "GRANT"), ("pair", "ALTER ROLE"), ("pair", "ALTER SERVER ROLE"),
                      ("first", "ALTER"), ("first", "ALTER SERVER")],
    "TSQL-CMD-001": [("pair", "EXEC xp_cmdshell"), ("pair", "EXEC master..xp_cmdshell"),
                     ("fixed_none", "EXEC sp_configure 'xp_cmdshell', 1"),
                     ("fixed_none", "EXEC sp_configure @configname = N'xp_cmdshell', @configvalue = 1"),
                     ("fixed_none", "EXEC sp_configure xp_cmdshell, 1"),
                     ("fixed_none", "GRANT EXECUTE ON xp_cmdshell TO u"),
                     ("fixed_confirm", "EXEC sp_configure 'show advanced options', 1; EXEC xp_cmdshell 'dir'"),
                     ("fixed_confirm", "EXEC sp_configure 'show advanced options', 1\nEXEC xp_cmdshell 'dir'"),
                     ("fixed_review", "EXEC sp_configure 'x', 'xp_cmdshell'"),
                     ("fixed_review", "EXEC sp_configure 'xp_cmdshell extra', 1"),
                     # fix round 4: a gap that holds an unknown operand ({G}) never lets an excuse apply;
                     # a gap with no unknown operand (a space) does
                     ("fixed_gap", "EXEC sp_configure{G}'xp_cmdshell', 1"),
                     ("fixed_gap", "EXEC sp_configure{G}xp_cmdshell, 1"),
                     ("fixed_gap", "EXEC sp_configure @configname ={G}N'xp_cmdshell', @configvalue = 1"),
                     ("fixed_gap", "GRANT{G}EXECUTE ON xp_cmdshell TO u"),
                     ("fixed_gap", "REVOKE EXECUTE ON{G}xp_cmdshell FROM u"),
                     ("fixed_gap", "DENY{G}EXECUTE ON xp_cmdshell TO u"),
                     ("fixed_gapc", "EXEC sp_configure{G}'xp_cmdshell', 1"),
                     ("fixed_gapc", "EXEC sp_configure{G}xp_cmdshell, 1"),
                     ("fixed_gapc", "EXEC sp_configure @configname ={G}N'xp_cmdshell', @configvalue = 1"),
                     ("fixed_gapc", "GRANT{G}EXECUTE ON xp_cmdshell TO u"),
                     ("fixed_gapc", "REVOKE EXECUTE ON{G}xp_cmdshell FROM u"),
                     ("fixed_gapc", "DENY{G}EXECUTE ON xp_cmdshell TO u")],
    "TSQL-CMD-002": [("pair", "EXEC sp_OACreate"), ("pair", "EXEC msdb.dbo.sp_add_jobstep"),
                     ("pair", "EXEC msdb.dbo.sp_update_jobstep")],
    "TSQL-INT-004": [("pair", "CREATE PROC"), ("pair", "CREATE OR ALTER FUNCTION"), ("pair", "ALTER TRIGGER"),
                     ("pair", "CREATE PROCEDURE"), ("first", "CREATE"), ("first", "CREATE OR"),
                     ("first", "CREATE OR ALTER"), ("first", "ALTER")],
}
KNOWN = {"TSQL-PRIV-002": " QZK{k}", "TSQL-PRIV-001": " QZK{k} TO u", "TSQL-CMD-001": " 'dir QZK{k}'",
         "TSQL-CMD-002": " @o OUT", "TSQL-INT-004": " QZK{k} AS SELECT 1"}
# what follows the keyword in code: the end of the text, known text, an unknown operand right after
# it, a space and then an unknown operand, a word character, a semicolon and more statements
# fix round 4: a comment after the keyword. gapU: closed, holds an unknown operand, then more text
# or `;`; endU: never closes and holds one; endC: never closes, holds none (the end of the text)
TAILS2 = ["end", "known", "U", "sU", "x", "semi", "gapU", "gapU", "endU", "endC"]
# comments (written with U for an unknown operand), each starting with a blank
GAP_U = [" /* U */ ", " /*U*/ ", " -- U\n", " /* a */ /* U */ ", " /* a */ -- U\n", " -- a\n/* U */ ",
         " /* /* U */ */ ", " /* a /* b */ U */ ", " -- a\n-- b U\n", " /* a U b */ "]
GAP_U = [g.replace("U", U) for g in GAP_U]          # U stands for an unknown operand
GAP_C = [" /* c */ ", " /**/ ", " -- c\n", " /* a */ /* b */ ", " /* a */ -- c\n", " /* /* c */ */ ", " /* a /* b */ c */ "]
END_U = [" /* a U", " -- a U", " /* /* a */ U", " /* a /* b U", " -- a\n-- U", " /* a */ /* U", " -- a\n/* U"]
END_C = [" /* c", " -- c", " /* a */ -- c", " /* /* c */", " /* a", " -- a\n-- b", " /* a */ /* b"]
END_U = [g.replace("U", U) for g in END_U]
GAP_AFTER = ["", "foo ", "t AS SELECT 1 "]
LEFTS = ["", "", "U", "x"]            # a statement boundary, an unknown operand, a word character
CODE_FILL = ["SELECT 1; ", "SELECT 'it''s' AS a; ", "PRINT 'x -- y'; ", "SELECT 'a /* b' + 'c'; ",
             "IF 1 = 1 PRINT 'q'; ", "SELECT " + U + "; ", "SELECT 1 + " + U + "; ", "SELECT '--', 1; "]
COMMENT_FILL = ["-- it's a comment\n", "-- it''s ' -- x\n", "/* it's */ ", "/* it's -- ' */ ",
                "/* a /* nested */ it's */ ", "/* " + U + " */ ", "-- " + U + "\n"]
SUBSYSTEMS2 = [("N'PowerShell'", True), ("N'CmdExec'", True), ("N'TSQL'", False),
               ("N'ActiveScripting'", True), ("N'SSIS'", False),
               # a value cut by an unknown operand (`Cmd` + `Exec`) is kept
               ("N'Cmd" + "\x00" + "'", True), ("N'T" + "\x00" + "'", True)]


def r2_filler(rng, rule, n, unknown_ok):
    out = []
    for _ in range(n):
        c = rng.random()
        d = rng.choice(DECOYS[rule])
        if c < 0.25:
            out.append(rng.choice(CODE_FILL))
        elif c < 0.5:
            out.append(rng.choice(COMMENT_FILL))
        elif c < 0.65:
            out.append(rng.choice(["SELECT '%s'; ", "SELECT 'a;%s'; ", "PRINT 'it''s %s -- x'; "]) % d.replace("'", "''"))
        elif c < 0.8:
            out.append(rng.choice(["/* %s */ ", "-- %s\n", "/* it's %s */ "]) % d)
        else:
            out.append(d + "; ")
    return [f for f in out if unknown_ok or U not in f]


def cut(rng, text):
    """`text` cut into pieces at random points."""
    n = rng.choice([0, 0, 1, 2, 3])
    pts = sorted(rng.randrange(len(text) + 1) for _ in range(n))
    out, last = [], 0
    for p in pts + [len(text)]:
        out.append(text[last:p])
        last = p
    return out


def r2_operands(rng, rule, text, direct, kw):
    """The source operands of the run text `text`: each text piece is a literal (a single
    character is sometimes CHAR(n) or NCHAR(n), inside the keyword `kw` (a range) only when the
    text runs directly, where the EXEC( finds a keyword that its own trigger cannot see; a line
    break always is), each U one unknown operand."""
    unk = ["@p", "@p2"] if rule == "TSQL-INT-004" else ["@p", "@p2", "QUOTENAME(@p)", "CAST(@n AS NVARCHAR(10))"]
    ops, pos = [], 0
    for si, seg in enumerate(text.split(U)):
        if si:
            ops.append(rng.choice(unk))
            pos += 1
        for line_no, line in enumerate(seg.split("\n")):
            if line_no:
                ops.append(f"{rng.choice(['CHAR', 'NCHAR'])}(10)")
                pos += 1
            for piece in cut(rng, line):
                inside = kw[0] <= pos < kw[1]
                if len(piece) == 1 and rng.random() < 0.25 and (direct or not inside):
                    ops.append(f"{rng.choice(['CHAR', 'NCHAR'])}({ord(piece)})")
                else:
                    ops.append("N'" + piece.replace("'", "''") + "'")
                pos += len(piece)
    return ops


def r2_paren(rng, ops):
    """Fix round 3: some runs of operands are wrapped in plain parentheses (`(a + b)`, `((a))`,
    `(N'x')`); only groups that hold a string literal or CHAR(n), which read as their contents, so the
    run text and the expected result do not change."""
    out, i = [], 0
    while i < len(ops):
        n = rng.randint(1, 3)
        grp = ops[i:i + n]
        if rng.random() < 0.3 and any(o.startswith(("N'", "CHAR(", "NCHAR(")) for o in grp):
            inner = " + ".join(grp)
            if rng.random() < 0.3:
                inner = "(" + inner + ")"
            out.append("(" + inner + ")")
            i += n
        else:
            out.append(ops[i])
            i += 1
    return out


def r2_join(rng, ops, paren=True):
    style = rng.choice(["plus", "plus", "concat", "concat_ws"])
    ops = r2_paren(rng, ops or ["N''"]) if paren else (ops or ["N''"])
    if style == "plus" or len(ops) == 1:
        return " + ".join(ops)
    if style == "concat":
        return "CONCAT(" + ", ".join(ops) + ")"
    return "CONCAT_WS(N'', " + ", ".join(ops) + ")"


def oracle(rule, kind, left, tail, open_end, tainted, sub_danger, inner_u=False):
    """None, "CONFIRM" or "REVIEW" for a keyword in code, from the kind of its pieces.
    Fix round 4: a comment that holds an unknown operand after the keyword (or between the
    words of a pair, `inner_u`) is unknown text, so a first part or GRANT is REVIEW whatever
    follows, and a pair with one between its words is REVIEW; a comment with none is a space."""
    if kind.startswith("fixed"):
        return {"fixed_none": None, "fixed_confirm": "CONFIRM", "fixed_review": "REVIEW",
                "fixed_gap": "REVIEW", "fixed_gapc": None}[kind]
    if left == "x":
        return None                                           # not a whole word
    # every word before a gap with an unknown operand is a first part (DROP, CREATE OR, ALTER SERVER),
    # followed by unknown text whatever comes after the gap (even `VIEWx`)
    if tail == "x" and not (inner_u and kind in ("pair", "first")):
        return None
    end_open = tail == "end" and open_end                     # the pair ends the text, nothing between
    cend_open = tail in ("end", "endC") and open_end          # blanks or an unclosed comment, then the end
    unknown_after = tail in ("U", "sU", "gapU", "endU")
    if inner_u and kind in ("pair", "first"):
        got = "REVIEW"                                        # unknown text between the words
    elif kind == "pair":
        got = "REVIEW" if (left == "U" or tail == "U" or end_open) else "CONFIRM"
    elif kind == "more":                                      # GRANT alone needs what follows it
        got = "REVIEW" if (left == "U" or unknown_after or cend_open) else "CONFIRM"
    else:                                                     # the first part of a pair
        if not (unknown_after or cend_open):
            return None
        got = "REVIEW"
    if rule == "TSQL-INT-004" and not tainted:
        return None
    if rule == "TSQL-CMD-002":
        if sub_danger is False and got == "CONFIRM":
            return None                                       # a job step with a safe @subsystem
        got = "REVIEW"                                        # the rule itself is REVIEW
    return got


def r2_case(rng, rule, k, long=False):
    """(statement lines, the marker of the line the hit is on, expected confidence or None, form,
    region, kind, left, tail, the chain of the keyword is cut at the limit) for one random statement.
    Fix round 5, `long`: a run of blanks of random length (3,880 to 4,080 characters) comes before the
    keyword, so the limit falls before, inside or after it; whether the chain is cut is worked out by
    `tsql_cases.is_cut` from the text as it was built. No CHAR(n) letters inside the keyword (a keyword
    spelled with them after the cut is not read: README, limits), and parentheses only before the blanks."""
    region = rng.choice(["code"] * 6 + ["nested", "nested", "comment_block", "comment_line"])
    kinds = BODIES[rule] if region == "code" else [b for b in BODIES[rule] if b[0] in ("pair", "fixed_review", "fixed_none")]
    kind, kw = rng.choice(kinds)
    kw0 = kw
    if "{G}" in kw:
        kw = kw.replace("{G}", rng.choice(GAP_U if kind == "fixed_gap" else GAP_C))
    form = rng.choice(["exec", "exec", "var", "var", "append", "maybe", "inert"] if rule != "TSQL-INT-004"
                      else ["exec", "var"])
    # INT-004 needs an unknown operand in the run text; some statements have none
    unknown_ok = rule != "TSQL-INT-004" or rng.random() < 0.7
    left = rng.choice(LEFTS) if rule in ("TSQL-PRIV-002", "TSQL-PRIV-001", "TSQL-INT-004") and region == "code" else ""
    if (left == "U" and not unknown_ok) or (left == "x" and kw0.startswith("CREATE OR ALTER")):
        left = ""                     # `xCREATE OR ALTER FUNCTION` still holds the whole word ALTER FUNCTION
    tail = rng.choice(TAILS2) if region == "code" and not kind.startswith("fixed") else "known"
    if tail in ("U", "sU", "gapU", "endU") and not unknown_ok:
        tail = "known"
    if kind.startswith("fixed"):
        tail = "semi"
    if "jobstep" in kw and region == "code" and rng.random() < 0.6:
        tail = "known"                # the job step is only built with known text after it
    # the words of a pair (or of the first part of one) apart over comments, some of which hold an
    # unknown operand
    inner_u = False
    if (rule in ("TSQL-PRIV-002", "TSQL-PRIV-001", "TSQL-INT-004") and kind in ("pair", "first", "more")
            and " " in kw and region == "code" and rng.random() < 0.35):
        words = kw.split(" ")
        gaps = [rng.choice(GAP_U if (unknown_ok and rng.random() < 0.6) else GAP_C) for _ in words[1:]]
        inner_u = any(U in g for g in gaps)
        kw = words[0] + "".join(g + w for g, w in zip(gaps, words[1:]))
    sub_danger = True
    if tail == "known":
        rest = " QZK{k}" if kind == "first" else KNOWN[rule]
        if "jobstep" in kw:
            sub, sub_danger = rng.choice(SUBSYSTEMS2)
            # a comment between `@subsystem`, `=` and the value: an unknown operand in it keeps the hit
            glue = rng.choice([" ", " ", GAP_C[0], GAP_C[2], GAP_U[0], GAP_U[2], GAP_U[6]])
            if U in glue:
                sub_danger = True
            before = rng.choice(["", glue]) if rng.random() < 0.3 else ""
            if before and U in before:
                sub_danger = True
            if (U in glue or U in before) and rng.random() < 0.8:
                # most of these use a safe subsystem, so that the unknown comment is what keeps the hit
                sub, sub_danger = rng.choice([c for c in SUBSYSTEMS2 if not c[1]])[0], True
            rest = " @job_name = N'j', @subsystem" + before + "=" + glue + sub + ", @command = N'x'"
        body = kw + rest.format(k=k)
    else:
        extra = {"end": "", "U": U, "sU": " " + U, "x": "x", "semi": "; ",
                 "gapU": rng.choice(GAP_U) + rng.choice(GAP_AFTER) + ";", "endU": rng.choice(END_U),
                 "endC": rng.choice(END_C)}[tail]
        body = kw + extra
    if region == "nested":
        unit = "SELECT '" + body.replace("'", "''") + "'; "
    elif region == "comment_block":
        unit = "/* " + body + " */ "
    elif region == "comment_line":
        unit = "-- " + body + "\n"
    else:
        unit = {"": "", "U": U, "x": "x"}[left] + body
        if tail in ("known", "U", "sU", "x", "gapU"):
            unit += "; "
    prefix = r2_filler(rng, rule, rng.randint(0, 3), unknown_ok)
    end_of_text = tail in ("end", "endU", "endC") and region == "code"
    suffix = [] if end_of_text else r2_filler(rng, rule, rng.randint(0, 2), unknown_ok)
    units = prefix + ([" " * rng.randint(LIMIT - 120, LIMIT + 80)] if long else []) + [unit] + suffix
    if rule == "TSQL-INT-004" and unknown_ok and not any(U in u for u in units):
        units.insert(0 if end_of_text else len(units), "SELECT " + U + "; ")
    kw_i = [i for i, u in enumerate(units) if u is unit][0]
    # `append`: the run text is cut between units into assignments that extend one variable; a text
    # that ends in the keyword ends its assignment (the open end is what follows it)
    groups = [units]
    if form == "append":
        if len(units) == kw_i + 1:
            units = units + ["SELECT 1; "]
        points = {rng.randint(1, len(units) - 1) for _ in range(rng.randint(1, 2))}
        if end_of_text:
            points.add(kw_i + 1)
        groups, last = [], 0
        for c in sorted(points) + [len(units)]:
            groups.append(units[last:c])
            last = c
    texts = ["".join(g) for g in groups]
    # which assignment holds the keyword unit, and where it is in that text (for CHAR(n))
    seen = 0
    for gi, g in enumerate(groups):
        if seen <= kw_i < seen + len(g):
            break
        seen += len(g)
    unit_start = len("".join(groups[gi][:kw_i - seen]))
    span = (unit_start, unit_start + len(unit))
    marker = f"QZK{k}"
    direct = form == "exec" and not long
    lines, hit_marker = [], marker
    chain_cut = False
    for j, t in enumerate(texts):
        ops = r2_operands(rng, rule, t, direct, span if j == gi else (-1, -1))
        if long:
            # no parentheses after the blanks: the text after the cut is read as groups of literals that
            # only `+` or a comma separates (README, limits)
            chain = r2_join(rng, ops, paren=False)
        else:
            chain = r2_join(rng, ops)
        if j == gi:
            chain_cut = is_cut(chain if form == "exec" else " " + chain + ";")
        if form == "exec":
            lines.append(f"  EXEC({chain}); -- {marker}")
        elif form in ("var", "maybe", "inert"):
            lines.append(f"  DECLARE @s{k} NVARCHAR(MAX) = {chain}; -- {marker}a")
            hit_marker = f"{marker}a"
        else:
            op = f"DECLARE @s{k} NVARCHAR(MAX) =" if j == 0 else f"SET @s{k} +="
            lines.append(f"  {op} {chain}; -- {marker}_{j}")
            if j == gi:
                hit_marker = f"{marker}_{j}"
    run_line = {"var": f"  EXEC(@s{k}); -- {marker}b", "append": f"  EXEC sp_executesql @s{k}; -- {marker}b",
                "maybe": f"  EXEC dbo.runner @s{k}; -- {marker}b", "inert": f"  PRINT @s{k}; -- {marker}b"}.get(form)
    if run_line:
        lines.append(run_line)
        if form == "var" and rule == "TSQL-INT-004":
            hit_marker = f"{marker}b"          # TSQL-INT-004 reports on the line that runs the text
    tainted = any(U in t for t in texts)
    if region != "code":
        want = "REVIEW" if (rule != "TSQL-INT-004" or tainted) else None
    else:
        want = oracle(rule, kind, left, tail, form == "append", tainted, sub_danger, inner_u)
    if form == "maybe" and want is not None:
        want = "REVIEW"
    if form == "inert":
        want = None
    # the kind carries a mark when the words of the pair are apart over a comment with an unknown operand
    return lines, hit_marker, want, form, region, kind + ("/innerU" if inner_u else ""), left, tail, chain_cut


def r2_file(rng, rule, n, long=False):
    out, cases = [], []
    for k in range(1, n + 1):
        lines, marker, want, form, region, kind, left, tail, chain_cut = r2_case(rng, rule, k, long)
        out.extend(lines)
        cases.append((marker, want, form, region, kind, left, tail, "\n".join(lines), chain_cut))
    body = "\n".join(out) + "\n"
    return ("CREATE OR ALTER PROCEDURE dbo.p @p NVARCHAR(200), @p2 NVARCHAR(50), @n INT\nAS\nBEGIN\n"
            "  SET NOCOUNT ON;\n" + body + "END\nGO\n"), cases


def test_run_text_built_from_pieces_of_known_kind_on_random_files():
    seen = Counter()
    for r_i, rule in enumerate(R2_RULES):
        rng = random.Random(9100 + r_i)
        for n in range(60):
            text, cases = r2_file(rng, rule, 8)
            outcome = scan_only(rule)(text)
            lines = text.split("\n")
            for marker, want, form, region, kind, left, tail, src, _cut in cases:
                line = next(i for i, ln in enumerate(lines) if ln.endswith(f"-- {marker}")) + 1
                got = sorted(h.confidence for h in outcome.hits if h.line_no == line)
                assert got == ([want] if want else []), (rule, marker, form, region, kind, got, want, src)
                seen[rule, want, region != "code"] += 1
        for want in (("REVIEW", None) if rule == "TSQL-CMD-002" else ("CONFIRM", "REVIEW", None)):
            assert seen[rule, want, False] + seen[rule, want, True] >= 25, (rule, want, seen)
    # every region and form is built, for every rule
    for rule in R2_RULES:
        assert seen[rule, "REVIEW", True] >= 20, (rule, seen)


# -- fix round 5: long texts that cross the limit ------------------------------------------------
def test_long_run_text_that_crosses_the_limit_follows_the_construction_on_random_files():
    """A run of blanks before the keyword puts the 4,000-character limit before, inside or after it.
    If the chain of the keyword is cut (worked out from the text as built), the hit must be REVIEW
    whenever the full text has one (its confidence cannot be known: the text goes on); if it is not
    cut, the confidence is the construction's; a text with no hit may be silent or REVIEW when cut,
    and is silent when not."""
    seen = Counter()
    for r_i, rule in enumerate(R2_RULES):
        rng = random.Random(5500 + r_i)
        for n in range(60):
            text, cases = r2_file(rng, rule, 8, long=True)
            outcome = scan_only(rule)(text)
            lines = text.split("\n")
            for marker, want, form, region, kind, left, tail, src, cut in cases:
                line = next(i for i, ln in enumerate(lines) if ln.endswith(f"-- {marker}")) + 1
                got = sorted(h.confidence for h in outcome.hits if h.line_no == line)
                if cut and want:
                    ok = got == ["REVIEW"]
                elif cut:
                    ok = got in ([], ["REVIEW"])
                else:
                    ok = got == ([want] if want else [])
                assert ok, (rule, marker, form, region, kind, cut, got, want, src[:60] + "..." + src[-80:])
                seen[rule, "cut" if cut else "inside", want is not None, tuple(got)] += 1
    for rule in R2_RULES:
        cut_hits = sum(v for k, v in seen.items() if k[0] == rule and k[1] == "cut" and k[2])
        inside = sum(v for k, v in seen.items() if k[0] == rule and k[1] == "inside")
        assert cut_hits >= 40 and inside >= 40, (rule, cut_hits, inside)
