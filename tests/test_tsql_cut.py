"""Task 5 fix round 5: a chain cut at the 4,000-character limit (MAX_CHAIN_CHARS) has an unknown end.

The text that runs does not stop at the cut. A keyword or a pair that crosses the cut, a word
cut in two, and a first part whose second word comes after the cut must each give a hit (REVIEW),
whatever sits where the cut falls: one literal or several, directly in EXEC( ), through a
variable, with `+=`, in sp_executesql @s, in CONCAT and in parentheses. Text that is wholly inside
the limit keeps its confidence.

The expected result of every case comes from how the text is built: the test knows where each
literal starts, so it knows whether any token of the chain begins after the limit (the chain is
cut: REVIEW) or not (the rule's own confidence), and a hit is always expected because the SQL
text really contains the keyword. Nothing here asks the scanner where the cut is."""
from __future__ import annotations

import re
import tempfile
from pathlib import Path

import pytest

from checks.sqlcode import engine, tsql_rules
from checks.sqlcode.tsql_dialect import TSQL
from tsql_cases import LIMIT, is_cut, proc, rule_by_id, scan_only

BASE = {"TSQL-CMD-002": "REVIEW"}          # every other rule is CONFIRM on plain text


def lit(s):
    return "N'" + s.replace("'", "''") + "'"


# the SQL text of each keyword case: (rule, text, start of the keyword, end of the keyword). The
# test cuts the text at every character from just before the keyword to just after it.
KEYWORDS = [
    ("TSQL-PRIV-002", "DROP TABLE t", 0, 10),
    ("TSQL-PRIV-002", "TRUNCATE TABLE t", 0, 14),
    ("TSQL-PRIV-002", "DROP SCHEMA s", 0, 11),
    ("TSQL-PRIV-001", "GRANT CONTROL TO u", 0, 5),
    ("TSQL-PRIV-001", "ALTER ROLE r ADD MEMBER u", 0, 10),
    ("TSQL-PRIV-001", "ALTER SERVER ROLE sysadmin ADD MEMBER u", 0, 17),
    ("TSQL-CMD-001", "EXEC xp_cmdshell 'dir'", 0, 16),
    ("TSQL-CMD-002", "EXEC sp_OACreate 'WScript.Shell', @o OUT", 0, 16),
    ("TSQL-CMD-002", "EXEC msdb.dbo.sp_add_jobstep @job_name = 'j', @subsystem = 'CmdExec', @command = 'x'", 10, 63),
    ("TSQL-INT-004", "CREATE PROC p AS SELECT 1", 0, 11),
    ("TSQL-INT-004", "CREATE OR ALTER FUNCTION f() RETURNS INT AS BEGIN RETURN 1 END", 0, 24),
    ("TSQL-INT-004", "ALTER PROCEDURE p AS SELECT 1", 0, 15),
    ("TSQL-INT-004", "CREATE TRIGGER tr ON t AFTER INSERT AS SELECT 1", 0, 14),
]

def build(form, items):
    """(prefix, expression, suffix, offsets of the items in the expression). The expression is the
    text from the start of the chain: right after `EXEC(`, or right after the `=` of an assignment."""
    parts = [(lit(t) if k == "lit" else t) for k, t in items]
    if form in ("direct", "sp"):
        pre, suf, sep, wrap = "  EXEC(", ");\n", " + ", ("", "")
    elif form == "concat":
        pre, suf, sep, wrap = "  EXEC(", ");\n", ", ", ("CONCAT(", ")")
    elif form == "paren":
        pre, suf, sep, wrap = "  EXEC(", ");\n", " + ", None
    else:
        runner = "EXEC sp_executesql @s;" if form == "spexec" else "EXEC(@s);"
        head = "  DECLARE @s NVARCHAR(MAX) = N'';\n  SET @s +=" if form == "pluseq" else "  DECLARE @s NVARCHAR(MAX) ="
        pre, suf, sep, wrap = head, f"\n  {runner}\n", " + ", ("", ";")
    if wrap is None:                     # `(a + b) + (c + d)`
        h = max(1, len(parts) // 2)
        expr, offs, pos = "(", [], 1
        for j, p in enumerate(parts):
            if j == h:
                expr += ") + ("
                pos += 5
            elif j:
                expr += sep
                pos += len(sep)
            offs.append(pos)
            expr += p
            pos += len(p)
        return pre, expr + ")", suf, offs
    lead = " " if form in ("var", "pluseq", "spexec") else ""
    expr, offs, pos = lead + wrap[0], [], len(lead) + len(wrap[0])
    for j, p in enumerate(parts):
        if j:
            expr += sep
            pos += len(sep)
        offs.append(pos)
        expr += p
        pos += len(p)
    return pre, expr + wrap[1], suf, offs


def layouts(text, k0, k1, rid):
    """(label, builder, index of the item the cut is aimed at). A builder takes the length of
    the filler (spaces) and returns the items."""
    tail = [("var", "@p")] if rid == "TSQL-INT-004" else []
    out = []
    out.append(("one", lambda f: [("lit", " " * f), ("lit", text)] + tail, 1))
    for i in range(max(1, k0 - 1), min(len(text), k1 + 2)):
        out.append((f"two{i}", lambda f, i=i: [("lit", " " * f + text[:i]), ("lit", text[i:])] + tail, 1))
    a = text.find(" ")
    if a > 0:
        out.append(("between", lambda f: [("lit", text[:a]), ("lit", " " * f), ("lit", text[a:])] + tail, 2))
    w = a if a > 0 else k1
    for n, (i, j, k) in enumerate({(1, 2, 3), (w - 1, w, w + 1), (w - 2, w - 1, w), (2, w, w + 2),
                                   (1, w // 2 + 1, w - 1)}):
        if 0 < i < j < k < len(text):
            for d in (1, 2, 3):              # the cut falls before the second, third or fourth literal
                out.append((f"four{n}_{d}", lambda f, i=i, j=j, k=k: [("lit", " " * f + text[:i]), ("lit", text[i:j]),
                                                                       ("lit", text[j:k]), ("lit", text[k:])] + tail,
                            d))
    return out


DELTAS = (-1, 0)


def cases(form, text, k0, k1, rid):
    """(label, body, expect cut) for every alignment of the cut with the keyword."""
    for label, mk, d in layouts(text, k0, k1, rid):
        if label == "one":                  # wholly inside the limit: no cut, the rule's own confidence
            for f in (0, 1000):
                pre, expr, suf, _ = build(form, mk(f))
                yield f"inside{f}", pre + expr + suf, is_cut(expr)
        _, expr0, _, offs0 = build(form, mk(0))
        for delta in DELTAS + ((-30, 30) if label == "one" else ()):
            f = LIMIT + delta - offs0[d]
            if f < 0:
                continue
            pre, expr, suf, _ = build(form, mk(f))
            yield f"{label}/{delta}", pre + expr + suf, is_cut(expr)


def scan_modules(rid, bodies):
    """One file of modules (each its own unit); the hits of each module's lines."""
    texts, ranges, line = [], [], 1
    for b in bodies:
        t = proc(b)
        n = t.count("\n")
        ranges.append((line, line + n - 1))
        line += n
        texts.append(t)
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "x.sql"
        p.write_text("".join(texts), encoding="utf-8")
        out = engine.scan_files([p], [rule_by_id(rid)], TSQL, tsql_rules.build_facts)
    return [sorted({h.confidence for h in out.hits if lo <= h.line_no <= hi}) for lo, hi in ranges]


FORMS = ["direct", "var", "pluseq", "spexec", "concat", "paren"]


@pytest.mark.parametrize("form", FORMS)
@pytest.mark.parametrize("rid,text,k0,k1", KEYWORDS, ids=[f"{k[0][5:]}-{k[1][:18].replace(' ', '_')}" for k in KEYWORDS])
def test_a_keyword_at_every_alignment_with_the_cut_gives_a_hit(rid, text, k0, k1, form):
    cs = list(cases(form, text, k0, k1, rid))
    assert any(c for _, _, c in cs) and any(not c for _, _, c in cs)
    got = scan_modules(rid, [b for _, b, _ in cs])
    bad = []
    for (label, _body, cut), confs in zip(cs, got):
        want = ["REVIEW"] if cut else [BASE.get(rid, "CONFIRM")]
        if confs != want:
            bad.append((label, "cut" if cut else "inside", confs))
    assert not bad, bad[:12]


# -- the cases the controller found ------------------------------------------------------------
def conf(body, rid):
    return sorted({h.confidence for h in scan_only(rid)(proc(body)).hits})


SP = " "


@pytest.mark.parametrize("n", [3950, 3980, 3985, 3989, 3990, 3991, 3995, 4000, 4010])
def test_drop_then_blanks_then_table_is_a_hit_whatever_the_cut(n):
    body = f"  EXEC(N'DROP' + N'{SP * n}' + N'TABLE t');\n"
    assert conf(body, "TSQL-PRIV-002") != [], n
    var = f"  DECLARE @s NVARCHAR(MAX) = N'DROP' + N'{SP * n}' + N'TABLE t';\n  EXEC(@s);\n"
    assert conf(var, "TSQL-PRIV-002") != [], n


@pytest.mark.parametrize("n", range(3985, 4010))
def test_a_word_cut_in_two_by_the_limit_is_a_hit(n):
    body = f"  EXEC(N'{SP * n}DR' + N'OP TABLE t');\n"
    assert conf(body, "TSQL-PRIV-002") != [], n


@pytest.mark.parametrize("n", [3985, 3990, 3995, 4000, 4005])
def test_create_then_blanks_then_proc_loses_nothing(n):
    body = f"  EXEC(N'CREATE' + N'{SP * n}' + N'PROC p AS SELECT 1' + @p);\n"
    assert conf(body, "TSQL-INT-004") != [], n
    body = f"  DECLARE @s NVARCHAR(MAX) = N'CREATE' + N'{SP * n}' + N'PROC p AS SELECT 1' + @p;\n  EXEC(@s);\n"
    assert conf(body, "TSQL-INT-004") != [], n


def test_the_first_rule_examples_with_plain_confidence_inside_the_limit():
    assert conf("  EXEC(N'DROP' + N'" + SP * 3000 + "' + N'TABLE t');\n", "TSQL-PRIV-002") == ["CONFIRM"]
    assert conf("  EXEC(N'DR' + N'OP TABLE t');\n", "TSQL-PRIV-002") == ["CONFIRM"]


def test_a_cut_chain_is_review_even_when_the_keyword_is_before_the_cut():
    body = f"  EXEC(N'DROP TABLE t' + N'{SP * 4100}' + N'x');\n"
    assert conf(body, "TSQL-PRIV-002") == ["REVIEW"]


# -- INT-004: CREATE or ALTER in a string after the cut ---------------------------------------
@pytest.mark.parametrize("kw", ["CREATE PROC p AS SELECT 1", "ALTER PROCEDURE p AS SELECT 1", "CREATE", "ALTER "])
@pytest.mark.parametrize("form", ["direct", "var", "pluseq", "spexec"])
def test_int_004_create_or_alter_after_the_cut_is_kept_as_review(kw, form):
    items = [("lit", SP * 4100), ("var", "@p"), ("lit", kw)]
    pre, expr, suf, _ = build(form, items)
    assert conf(pre + expr + suf, "TSQL-INT-004") == ["REVIEW"], (kw, form)


@pytest.mark.parametrize("kw", ["SELECT 'created' AS c", "ALTERNATE", "recreate", "SELECT 1"])
def test_int_004_other_words_after_the_cut_are_no_hit(kw):
    body = f"  EXEC(N'{SP * 4100}' + @p + N'{kw}');\n"
    assert conf(body, "TSQL-INT-004") == []


def test_int_004_split_keyword_after_the_cut_is_not_found_but_the_injection_rule_reports_it():
    body = f"  EXEC(N'{SP * 4100}' + @p + N'CRE' + N'ATE PROC p AS SELECT 1');\n"
    assert conf(body, "TSQL-INJ-001") != []


# -- neighbour groups: literals in no chain (inside a CASE) are joined up to the limit -------------
def case_body(items):
    return "  EXEC(N'x' + CASE WHEN @p = 1 THEN " + " + ".join(lit(t) for t in items) + " ELSE N'' END);\n"


@pytest.mark.parametrize("n", range(3980, 4012))
def test_a_word_cut_in_two_by_the_group_limit_is_a_hit(n):
    for rid, items in (("TSQL-PRIV-002", [SP * n + "DR", "OP TABLE t"]),
                       ("TSQL-PRIV-002", [SP * n + "DROP", " TABLE t"]),
                       ("TSQL-PRIV-002", ["DROP", SP * n, "TABLE t"]),
                       ("TSQL-CMD-001", [SP * n + "EXEC xp_cmd", "shell 'dir'"]),
                       ("TSQL-PRIV-001", [SP * n + "ALTER ", "ROLE r ADD MEMBER u"])):
        assert conf(case_body(items), rid) != [], (n, rid, items[:1][0][-6:])


# -- an excuse never applies to text that the cut could change ------------------------------------
def crossing(n, pieces):
    """(body, the first piece is read and the second is not): `N'<n blanks>' + p0 + p1` as EXEC( )."""
    expr = f"N'{SP * n}' + {lit(pieces[0])} + {lit(pieces[1])}"
    q0, q1 = expr.index(lit(pieces[0])), expr.index(lit(pieces[1]))
    return f"  EXEC({expr});\n", q0 < LIMIT <= q1


NAMES = (["EXEC sp_configure 'xp_cmd", "shell', 0"], ["EXEC sp_configure 'xp_", "cmdshell', 0"],
         ["EXEC sp_configure xp_cmdsh", "ell, 0"], ["GRANT EXECUTE ON xp_cmd", "shell TO u"],
         ["REVOKE EXECUTE ON xp_cmdshel", "l FROM u"], ["EXEC sp_configure N'xp_cmdshell", "', 0"],
         ["EXEC sp_configure xp_cmdshell", ", 0"], ["GRANT EXECUTE ON xp_cmdshell", " TO u"])


def test_sp_configure_and_grant_names_cut_by_the_limit_are_never_excused():
    # the name is cut in two, or ends right at the cut: what follows could change it
    n_cut = 0
    for n in range(3980, 4020):
        for pieces in NAMES:
            body, cross = crossing(n, pieces)
            if cross:
                n_cut += 1
                assert conf(body, "TSQL-CMD-001") == ["REVIEW"], (n, pieces)
    assert n_cut >= 100


def test_an_excuse_in_text_after_the_cut_is_not_applied_what_comes_before_it_was_not_read():
    # the text before the literals after the cut could open a quote or a comment, so a GRANT or an
    # sp_configure there excuses nothing: REVIEW with a note (a text wholly inside the limit is excused)
    body, _ = crossing(4100, NAMES[0])
    assert conf(body, "TSQL-CMD-001") == ["REVIEW"]
    body = f"  EXEC(N'{SP * 4100}' + N'GRANT EXECUTE ON xp_cmdshell TO u');\n"
    assert conf(body, "TSQL-CMD-001") == ["REVIEW"]
    (h,) = scan_only("TSQL-CMD-001")(proc(body)).hits
    assert "not read" in (h.block_note or "")
    for text in ("GRANT EXECUTE ON xp_cmdshell TO u", "EXEC sp_configure ''xp_cmdshell'', 0"):
        assert conf(f"  EXEC(N'{SP * 3000}' + N'{text}');\n", "TSQL-CMD-001") == []


JOB_STEPS = (["EXEC msdb.dbo.sp_add_jobstep @subsystem = N'Cmd", "Exec'"],
             ["EXEC msdb.dbo.sp_add_jobstep @subsystem = N'", "CmdExec'"],
             ["EXEC msdb.dbo.sp_add_jobstep @subsystem =", " N'CmdExec'"],
             ["EXEC msdb.dbo.sp_add_jobstep @subsystem = N'TS", "QL'"],
             ["EXEC msdb.dbo.sp_add_jobstep @subsystem = N'TSQL", "'"],
             ["EXEC msdb.dbo.sp_add_jobstep @subsystem = N'TSQL'", ", @command = N'x'"])


def test_a_job_step_value_cut_by_the_limit_is_a_hit():
    n_cut = 0
    for n in range(3970, 4020):
        for k, pieces in enumerate(JOB_STEPS):
            body, cross = crossing(n, pieces)
            if cross and k < 5:                 # the value is cut, or ends right at the cut
                n_cut += 1
                assert conf(body, "TSQL-CMD-002") == ["REVIEW"], (n, pieces)
    assert n_cut >= 100


def test_a_job_step_with_a_safe_value_in_text_after_the_cut_is_kept():
    # a dangerous value is a hit anywhere; a safe one after the cut is kept as REVIEW (what is before it is
    # not known), and inside the limit it is not reported
    for n, pieces, want in ((4100, JOB_STEPS[0], ["REVIEW"]), (4100, JOB_STEPS[3], ["REVIEW"]),
                            (3000, JOB_STEPS[3], [])):
        body = f"  EXEC(N'{SP * n}' + {lit(pieces[0])} + {lit(pieces[1])});\n"
        assert conf(body, "TSQL-CMD-002") == want, (n, pieces)


# -- everything else that shortens the text that is read ---------------------------------------
def deep_concat(n, inner):
    return "CONCAT(" * n + inner + ")" * n


@pytest.mark.parametrize("depth", [8, 9, 10, 11, 12, 15])
@pytest.mark.parametrize("rid,text", [("TSQL-PRIV-002", "DROP TABLE t"), ("TSQL-PRIV-001", "GRANT CONTROL TO u"),
                                      ("TSQL-CMD-001", "EXEC xp_cmdshell 'dir'")])
def test_text_unread_because_of_the_nesting_limit_is_never_a_closed_end(depth, rid, text):
    for expr in (f"N'x ' + {deep_concat(depth, lit(text))}",
                 f"{deep_concat(depth, lit(text))} + N' y'",
                 f"N'{text[:3]}' + {deep_concat(depth, lit(text[3:]))}",
                 f"{'(' * depth}{lit(text)}{')' * depth} + @p",
                 f"N'{text[:3]}' + {'(' * depth}{lit(text[3:])}{')' * depth}"):
        assert conf(f"  EXEC({expr});\n", rid) != [], (depth, rid, expr)


@pytest.mark.parametrize("rid,text", [("TSQL-PRIV-002", "DROP TABLE t"), ("TSQL-PRIV-001", "GRANT CONTROL TO u"),
                                      ("TSQL-CMD-001", "EXEC xp_cmdshell 'dir'")])
def test_an_unbalanced_end_is_never_a_closed_end(rid, text):
    for expr in (f"N'x ' + ({lit(text)}", f"({lit(text[:3])} + {lit(text[3:])}", f"N'x' + CONCAT({lit(text)}",
                 f"CONCAT({lit(text[:2])}, {lit(text[2:])}"):
        assert conf(f"  EXEC({expr};\n", rid) != [], (rid, expr)


@pytest.mark.parametrize("expr", [
    "N'EXEC msdb.dbo.sp_add_jobstep @subsystem = N''' + @p",          # the value is only an unknown operand
    "N'EXEC msdb.dbo.sp_add_jobstep @subsystem = N' + @p",
    "N'EXEC msdb.dbo.sp_add_jobstep @subsystem = ''' + @p",
    "N'EXEC msdb.dbo.sp_update_jobstep @subsystem = N''' + @p + N''''",
    "N'EXEC msdb.dbo.sp_add_jobstep @subsystem = N' + CHAR(39) + @p",
])
def test_a_job_step_value_that_is_only_an_unknown_operand_after_the_quote_is_kept(expr):
    assert conf(f"  EXEC({expr});\n", "TSQL-CMD-002") == ["REVIEW"], expr


# -- a keyword spelled with CHAR(n): only the run site sees it, and the cut can fall anywhere in it ---
def chars(word):
    return [("raw", f"CHAR({ord(c)})") for c in word]


CHAR_CASES = [
    ("TSQL-PRIV-002", "DROP", " TABLE t"),
    ("TSQL-PRIV-001", "GRANT", " CONTROL TO u"),
    ("TSQL-CMD-001", "xp_cmdshell", " 'dir'"),
    ("TSQL-CMD-001", "EXEC xp_cmdshell", " 'dir'"),
    ("TSQL-INT-004", "CREATE", " PROC p AS SELECT 1"),
]


@pytest.mark.parametrize("form", ["direct", "concat", "paren"])
@pytest.mark.parametrize("rid,word,rest", CHAR_CASES, ids=[c[1].replace(" ", "_") for c in CHAR_CASES])
def test_a_keyword_spelled_with_char_is_a_hit_whatever_token_the_cut_falls_on(rid, word, rest, form):
    tail = [("var", "@p")] if rid == "TSQL-INT-004" else []
    mk = lambda f: [("lit", " " * f)] + chars(word) + [("lit", rest)] + tail
    bodies, cuts, seen = [], [], []                         # seen: the first letter is read (see the limit below)
    for f in (0, 800):                                      # wholly inside the limit
        pre, expr, suf, _ = build(form, mk(f))
        bodies.append(pre + expr + suf)
        cuts.append(is_cut(expr))
        seen.append(True)
    for d in range(1, len(word) + 2):                       # aim at each CHAR(n) and at the literal after
        _, _, _, offs0 = build(form, mk(0))
        for delta in range(-12, 3):
            f = LIMIT + delta - offs0[d]
            pre, expr, suf, offs = build(form, mk(f))
            if f >= 0:
                bodies.append(pre + expr + suf)
                cuts.append(is_cut(expr))
                # a keyword that is only after the cut, spelled with CHAR(n) from its first letter, is not
                # read at all (README: limits); one whose first letter is read must be a hit
                k = word.index("xp_cmdshell") if "xp_cmdshell" in word else 0      # the keyword's first letter
                seen.append(offs[1 + k] + len(mk(f)[1 + k][1]) <= LIMIT)
    assert any(cuts) and not all(cuts) and sum(seen) > 20
    got = scan_modules(rid, bodies)
    bad = [(i, c, g) for i, (c, g, s) in enumerate(zip(cuts, got, seen))
           if s and g != (["REVIEW"] if c else [BASE.get(rid, "CONFIRM")])]
    assert not bad, bad[:10]


# -- a keyword wholly after the cut, split over literals that the source joins in other ways -----------
AFTER_FORMS = [
    "EXEC(N'{F}' + {a} + {b});",
    "EXEC(N'{F}' + ({a}) + ({b}));",
    "EXEC(N'{F}' + ({a} + {b}));",
    "EXEC(N'{F}' + (({a})) + (({b})));",
    "EXEC(N'{F}' + CONCAT({a}, {b}));",
    "EXEC(N'{F}' + CONCAT({a}) + CONCAT({b}));",
    "EXEC(N'{F}' + CONCAT_WS(N'', {a}, {b}));",
    "EXEC(N'{F}' + {a} /* c */ + {b});",
    "EXEC(N'{F}' + ({a}) /* c */ + /* d */ ({b}));",
    "EXEC(N'{F}' + @p + {a} + {b});",
    "DECLARE @s NVARCHAR(MAX) = N'{F}' + ({a}) + ({b}); EXEC(@s);",
    "DECLARE @s NVARCHAR(MAX) = N''; SET @s += N'{F}' + ({a}) + ({b}); EXEC sp_executesql @s;",
    "EXEC sp_executesql N'{F}' + ({a}) + ({b});",
]


@pytest.mark.parametrize("rid,text,k0,k1", KEYWORDS, ids=[f"{k[0][5:]}-{k[1][:18].replace(' ', '_')}" for k in KEYWORDS])
def test_a_keyword_wholly_after_the_cut_is_a_hit_however_its_literals_are_joined(rid, text, k0, k1):
    bodies = []
    for i in range(max(1, k0 + 1), min(len(text), k1)):
        for form in AFTER_FORMS:
            bodies.append("  " + form.format(F=SP * 4100, a=lit(text[:i]), b=lit(text[i:])) + "\n")
    got = scan_modules(rid, bodies)
    bad = [(b[:12], b[-80:], g) for b, g in zip(bodies, got) if g != ["REVIEW"]]
    assert not bad, bad[:6]
