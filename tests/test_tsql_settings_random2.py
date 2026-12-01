"""Task 8, fix round 2: the second random test file. It holds the cut-alignment tests that were in
test_tsql_settings_random.py (moved, not dropped: that file now takes under 80 s) and the new random tests: long
mechanism lists with plain, bracketed, quoted and escaped names; an unknown operand at every position of a list; a REVIEW
statement and a CONFIRM statement on one line. The expected result of every case comes from how the text was built (a
model of T-SQL written here), never from the scanner."""
from __future__ import annotations

import random

import pytest

from tsql_cases import scan_only
from test_tsql_cut import FORMS as CUT_FORMS, cases as cut_cases, scan_modules
from test_tsql_settings_random import BUILDERS, Stmt, exec_form, lit

C3 = "TSQL-CRYPTO-003"


def result(rid: str, text: str) -> str:
    got = {h.confidence for h in scan_only(rid)(text).hits}
    return "CONFIRM" if "CONFIRM" in got else "REVIEW" if got else "NONE"


# -- the cut at every alignment of one keyword of each rule (moved from test_tsql_settings_random.py) ---------------
CUT_TEXTS = [
    ("TSQL-CFG-001", "EXEC sp_configure 'xp_cmdshell', 1;"),
    ("TSQL-CFG-001", "EXEC sp_configure 'clr strict security', 0;"),
    ("TSQL-CFG-002", "ALTER DATABASE d SET RECOVERY SIMPLE, TRUSTWORTHY ON"),
    ("TSQL-CFG-003", "ALTER LOGIN [sa] ENABLE"),
    ("TSQL-LOG-001", "ALTER SERVER AUDIT a WITH (STATE = OFF)"),
    ("TSQL-LOG-001", "DROP DATABASE AUDIT SPECIFICATION s"),
    ("TSQL-LOG-002", "EXEC sp_trace_setstatus 1, 0;"),
    ("TSQL-LOG-002", "EXEC sp_configure 'default trace enabled', 0;"),
    ("TSQL-CRYPTO-001", "SELECT HASHBYTES('MD5', c) FROM t"),
    ("TSQL-CRYPTO-002", "CREATE SYMMETRIC KEY k WITH ALGORITHM = DES ENCRYPTION BY CERTIFICATE c"),
    ("TSQL-CRYPTO-003", "SELECT ENCRYPTBYPASSPHRASE(N'key1', c) FROM t"),
    ("TSQL-CRYPTO-003", "OPEN SYMMETRIC KEY k DECRYPTION BY PASSWORD = 'x1'"),
    ("TSQL-CRYPTO-003", "CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY CERTIFICATE [c d], PASSWORD = 'x1'"),
    ("TSQL-CRYPTO-004", "SELECT PWDENCRYPT(c) FROM t"),
]


@pytest.mark.parametrize("form", CUT_FORMS)
@pytest.mark.parametrize("rid,text", CUT_TEXTS, ids=[f"{r[5:]}-{t[:20].replace(' ', '_')}" for r, t in CUT_TEXTS])
def test_a_condition_at_every_alignment_with_the_cut_gives_a_hit(rid, text, form):
    cs = list(cut_cases(form, text, 0, len(text), rid))
    assert any(c for _, _, c in cs) and any(not c for _, _, c in cs)
    got = scan_modules(rid, [b for _, b, _ in cs])
    bad = []
    for (label, _body, cut), confs in zip(cs, got):
        want = ["REVIEW"] if cut else ["CONFIRM"]
        if confs != want:
            bad.append((label, "cut" if cut else "inside", confs))
    assert not bad, bad[:12]


# -- long lists, any name ---------------------------------------------------------------------------------------------
HEADS = [("CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY ", ""),
         ("ALTER SYMMETRIC KEY k ADD ENCRYPTION BY ", ""),
         ("ALTER SYMMETRIC KEY k DROP ENCRYPTION BY ", ""),
         ("CREATE CERTIFICATE c ENCRYPTION BY ", " WITH SUBJECT = 's'"),
         ("OPEN SYMMETRIC KEY k DECRYPTION BY ", "")]


def random_name(rng: random.Random) -> str:
    """A name of a certificate or a key: plain, bracketed, quoted, with `]]` or `\"\"` in it, of any length up to 150."""
    n = rng.randrange(1, 150)
    kind = rng.choice(["plain", "bracket", "quote", "esc_bracket", "esc_quote"])
    word = "".join(rng.choice("abcxyz_ 019") for _ in range(n))
    if kind == "plain":
        return "n" + word.replace(" ", "_")
    if kind == "bracket":
        return "[" + word + "]"
    if kind == "quote":
        return '"' + word + '"'
    cut = rng.randrange(0, len(word) + 1)
    if kind == "esc_bracket":
        return "[" + word[:cut] + "]]" + word[cut:] + "]"
    return '"' + word[:cut] + '""' + word[cut:] + '"'


def random_list(rng: random.Random):
    """(text, expected): items in any order; the expected result is CONFIRM when an item is PASSWORD = literal."""
    count = rng.choice([1, 2, 5, 40, 150, 400, 700])
    pool = ["cert", "asym", "sym", "lit", "ph", "var"]
    kinds = [rng.choice(pool) for _ in range(count)]
    if rng.random() < 0.4:
        kinds = [k for k in kinds if k != "lit"]
    items = []
    for k in kinds:
        if k == "cert":
            items.append("CERTIFICATE " + random_name(rng))
        elif k == "asym":
            items.append("ASYMMETRIC KEY " + random_name(rng))
        elif k == "sym":
            items.append("SYMMETRIC KEY " + random_name(rng))
        elif k == "lit":
            items.append(rng.choice(["PASSWORD = 'x1'", "PASSWORD = N'x1'", "PASSWORD = N''"]))
        elif k == "ph":
            items.append("PASSWORD = '$(P)'")
        else:
            items.append("PASSWORD = @p")
    head, tail = rng.choice(HEADS)
    sep = rng.choice([", ", ",\n  ", " ,", ",\n/* c */ "] if count <= 40 else [",\n  ", ",\n/* c */ "])   # (a line stays under 20,000)
    after = rng.choice(["", "", "\nCREATE LOGIN l WITH PASSWORD = 'z1'", "\nSELECT 1 AS PASSWORD"])
    text = head + sep.join(items) + tail + after
    assert max(len(x) for x in text.split("\n")) < 20000 or "\n" not in sep
    npw = sum(k in ("ph", "var") for k in kinds)
    return text, ("CONFIRM" if "lit" in kinds else "NONE"), npw


@pytest.mark.parametrize("seed", range(6))
def test_long_lists_with_any_names_in_code_and_executed_text(seed):
    rng = random.Random(f"long/{seed}")
    bad = []
    for n in range(8):
        text, want, npw = random_list(rng)
        if max(len(x) for x in text.split("\n")) >= 19000:
            text = text.replace(", ", ",\n  ")
        code = text + ";\nGO\n"
        run = exec_form(text)
        if max(len(x) for x in run.split("\n")) >= 19000:
            run = "EXEC(" + lit(text.replace(", ", ",\n  ")) + ");\nGO\n"
        for tag, t in (("code", code), ("exec", run)):
            got = result(C3, t)
            # (the engine keeps the 201st match of a statement as REVIEW: a list without a literal that holds 200 PASSWORD words
            # or more is NONE or REVIEW)
            if got != want and not (want == "NONE" and got == "REVIEW" and npw >= 190):
                bad.append((seed, n, tag, want, got, len(text)))
    assert not bad, bad[:5]


# -- an unknown operand at every position of a list ---------------------------------------------------------------------
def list_with_unknown(rng: random.Random):
    """(pieces, expected): a short list of items with one unknown operand in gap g (0: right after BY, g: right after item g-1,
    glued to it). The unknown operand makes everything after it uncertain: an item that is a literal password at index k is
    CONFIRM when it comes before the operand, REVIEW when it comes after, and gap 0 is an item of unknown kind (REVIEW)."""
    m = rng.randrange(1, 6)
    kinds = [rng.choice(["cert", "sym", "lit", "ph", "var"]) for _ in range(m)]
    text = {"cert": "CERTIFICATE c", "sym": "SYMMETRIC KEY [s]]t]", "lit": "PASSWORD = 'x1'", "ph": "PASSWORD = '$(P)'", "var": "PASSWORD = @p"}
    g = rng.randrange(0, m + 1)
    head = "CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY "
    left = head + ", ".join(text[k] for k in kinds[:g])
    right = ", ".join(text[k] for k in kinds[g:])
    if g == 0:
        pieces = [head, right]                     # the unknown operand is the first item
    elif g == m:
        pieces = [left, ""]
    else:
        pieces = [left, ", " + right]
    lits = [i for i, k in enumerate(kinds) if k == "lit"]
    if lits and lits[0] < g:
        want = "CONFIRM"
    elif lits and lits[0] >= g:
        want = "REVIEW"
    else:
        want = "REVIEW" if g == 0 else "NONE"
    return pieces, want


@pytest.mark.parametrize("seed", range(4))
def test_an_unknown_operand_at_every_position_of_a_list(seed):
    rng = random.Random(f"unknown/{seed}")
    bad = []
    for n in range(40):
        pieces, want = list_with_unknown(rng)
        parts = [lit(p) for p in pieces]
        text = "CREATE PROCEDURE dbo.p @p NVARCHAR(10)\nAS\nBEGIN\n  EXEC(" + " + @p + ".join(parts) + ");\nEND\nGO\n"
        got = result(C3, text)
        if got != want:
            bad.append((seed, n, want, got, pieces))
    assert not bad, bad[:4]


# -- a REVIEW statement and a CONFIRM statement on one line -----------------------------------------------------------------
def combine(a: str, b: str) -> str:
    return "CONFIRM" if "CONFIRM" in (a, b) else "REVIEW" if "REVIEW" in (a, b) else "NONE"


@pytest.mark.parametrize("rid", sorted(BUILDERS))
def test_two_statements_on_one_line_give_the_better_of_the_two_results(rid):
    rng = random.Random(f"pair/{rid}")
    bad, kinds = [], set()
    for n in range(45):
        a = rng.choice(BUILDERS[rid])(rng)
        b = rng.choice(BUILDERS[rid])(rng)
        want = combine(a.expect(), b.expect())
        kinds.add((a.expect(), b.expect()))
        ta, tb = a.text(), b.text()
        forms = {
            "code one line": f"{ta}; {tb};\nGO\n",
            "code two lines": f"{ta};\n{tb};\nGO\n",
            "exec one line": exec_form(ta).replace("\nGO\n", " ") + exec_form(tb),
            "exec and code": exec_form(ta).replace("\nGO\n", " ") + tb + ";\nGO\n",
        }
        for tag, t in forms.items():
            got = result(rid, t)
            if got != want:
                bad.append((n, tag, a.expect(), b.expect(), got, ta[:50], tb[:50]))
    assert len(kinds) >= 3
    assert not bad, bad[:4]
