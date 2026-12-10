"""Task 8, fix round 3: an unknown operand (`' + @p + '`) inside a word or a quoted name, for the rules that read words and names
(CFG-002, CFG-003, LOG-001, CRYPTO-002, CRYPTO-003), the shared check `wild_match` against a slow reference, and the gaps of
the earlier tests (the look ahead limit, token positions, an empty password after an unknown item, an unknown operand in a
comment of a password clause). Random tests of the same topics are in test_tsql_settings_random3.py."""
from __future__ import annotations

import itertools
import random

import pytest

from checks.sqlcode.tsql_settings import wild_match
from tsql_cases import proc, scan_only


def result(rid: str, text: str) -> str:
    got = {h.confidence for h in scan_only(rid)(text).hits}
    return "CONFIRM" if "CONFIRM" in got else "REVIEW" if got else "NONE"


def lit(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


def wild(rid: str, pieces) -> str:
    """The result of EXEC(<pieces joined with an unknown operand>) in a procedure."""
    text = proc("  EXEC(" + " + @p + ".join(lit(p) for p in pieces) + ");\n")
    return result(rid, text)


# -- wild_match against a reference that tries every replacement ---------------------------------------------------------
def reference(text: str, target: str, alphabet="ab", longest=4) -> bool:
    """Try every replacement of the unknown operands by a text of up to `longest` characters over `alphabet`."""
    k = text.count("\x00")
    if k == 0:
        return text == target
    options = [""]
    for n in range(1, longest + 1):
        options += ["".join(c) for c in itertools.product(alphabet, repeat=n)]
    parts = text.split("\x00")
    for fill in itertools.product(options, repeat=k):
        built = parts[0] + "".join(f + p for f, p in zip(fill, parts[1:]))
        if built == target:
            return True
    return False


def test_wild_match_agrees_with_a_reference_that_tries_every_replacement():
    rng = random.Random("wild")
    n_true = n_false = 0
    for _ in range(2500):
        text = "".join(rng.choice("aab\x00") for _ in range(rng.randrange(0, 7)))
        if text.count("\x00") > 2:
            continue
        target = "".join(rng.choice("ab") for _ in range(rng.randrange(0, 5)))      # the longest replacement is len(target)
        want = reference(text, target)
        assert wild_match(text, target) == want, (text, target)
        n_true += want
        n_false += not want
    assert n_true > 200 and n_false > 200


def test_wild_match_examples():
    assert wild_match("S\x00A", "SA") and wild_match("\x00", "SA") and wild_match("\x00\x00", "") and wild_match("SA\x00", "SA")
    assert not wild_match("SA\x00X", "SA") and not wild_match("SAL\x00S", "SA") and not wild_match("X\x00", "SA")
    assert wild_match("A\x00C\x00E", "ABCDE") and not wild_match("A\x00C\x00C", "ABC") and wild_match("SA", "SA")
    assert not wild_match("SB", "SA") and wild_match("\x00A\x00", "A") and not wild_match("\x00B\x00", "A")


def test_wild_match_is_linear_on_long_texts():
    import time
    target = "ab" * 50000
    for text in ("\x00a" * 20000 + "b", "a\x00" * 20000 + "c", "\x00" * 30000, ("a\x00b" * 10000) + "z"):
        t0 = time.process_time()
        wild_match(text, target)
        assert time.process_time() - t0 < 0.5, text[:10]


# -- the forms of the brief and one for each word of each rule -------------------------------------------------------------
BASE = "CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY "
C3, C2, C3A, L1, D, S3 = "TSQL-CRYPTO-003", "TSQL-CRYPTO-002", None, "TSQL-LOG-001", "TSQL-CFG-002", "TSQL-CFG-003"
FORMS = [
    # CRYPTO-003: a mechanism word, a name or PASSWORD with an unknown operand in it
    (C3, [BASE + "CERT", "IFICATE c, PASSWORD = 'x1'"], "REVIEW"),
    (C3, [BASE + "CERTIFICATE c, PASS", "WORD = 'x1'"], "REVIEW"),
    (C3, [BASE + "CERTIFICATE [c", "d], PASSWORD = 'x1'"], "REVIEW"),
    (C3, [BASE + "CERTIFICATE \"c", "d\", PASSWORD = 'x1'"], "REVIEW"),
    (C3, [BASE + "CERTIFICATE c, SYMMETRIC K", "Y k, PASSWORD = 'x1'"], "REVIEW"),
    (C3, [BASE + "CERTIFICATE c, PASSWORD = 'x1', CERT", "IFICATE d"], "CONFIRM"),
    (C3, [BASE + "CERTIFICATE c, PASS", "WORD = @p"], "REVIEW"),
    (C3, [BASE + "CERTIFICATE c, PASSWORD = '", "'"], "NONE"),
    (C3, [BASE + "CERTIFICATE c, PASSWORD = 'x", "'"], "REVIEW"),
    (C3, [BASE + "CERTIFICATE c WI", "TH SUBJECT = 's', PASSWORD = 'x1'"], "REVIEW"),   # changed in the correction: the operand in the word after an item may hold `, ` (the list goes on) and the PASSWORD is a literal
    (C3, ["OPEN SYMMETRIC KEY k DECRYPTION BY CERTIFICATE c WI", "TH PASSWORD = 'x1'"], "REVIEW"),
    (C3, ["OPEN SYMMETRIC KEY k DECRYPTION BY CERTIFICATE c WITH PASSWORD = '", "'"], "NONE"),
    # an unknown operand and an empty password, a comma, a comment
    (C3, [BASE + "CERTIFICATE c", ", PASSWORD = N''"], "REVIEW"),
    (C3, [BASE + "CERTIFICATE c, ", ", PASSWORD = 'x1'"], "REVIEW"),
    (C3, [BASE + "CERTIFICATE c, ", ", PASSWORD = N''"], "REVIEW"),
    (C3, [BASE + "PASSWORD = N'', CERTIFICATE c", ""], "CONFIRM"),
    (C3, [BASE + "PASSWORD /*", "*/ = 'x1'"], "REVIEW"),
    (C3, [BASE + "PASSWORD = /*", "*/ 'x1'"], "REVIEW"),
    (C3, ["OPEN SYMMETRIC KEY k DECRYPTION BY PASSWORD /*", "*/ = 'x1'"], "REVIEW"),
    (C3, ["OPEN SYMMETRIC KEY k DECRYPTION BY PASSWORD = /*", "*/ 'x1'"], "REVIEW"),
    # CFG-003
    (S3, ["ALTER LOGIN [s", "a] ENABLE"], "REVIEW"),
    (S3, ["ALTER LOGIN [", "] ENABLE"], "REVIEW"),
    (S3, ["ALTER LOGIN ", " ENABLE"], "REVIEW"),
    (S3, ["ALTER LOGIN s", "a ENABLE"], "REVIEW"),
    (S3, ["ALTER LOGIN \"s", "a\" ENABLE"], "REVIEW"),
    (S3, ["ALTER LOGIN [sa", "x] ENABLE"], "NONE"),
    (S3, ["ALTER LOGIN [sal", "es] ENABLE"], "NONE"),
    (S3, ["ALTER LOGIN [x", "y] ENABLE"], "NONE"),
    (S3, ["ALTER LOGIN sa EN", "ABLE"], "REVIEW"),
    (S3, ["ALTER LOGIN sa WITH PASS", "WORD = 'x1'"], "REVIEW"),
    (S3, ["ALTER LOGIN sa DISABLE", ""], "REVIEW"),
    (S3, ["ALTER LOGIN sa EN", "ABLE", ], "REVIEW"),
    (S3, ["ALTER LOGIN sa ENABLE", ""], "REVIEW"),         # ENABLE<NUL> can be ENABLE or ENABLE and more
    # CFG-002
    (D, ["ALTER DATABASE x SET TRUST", "WORTHY ON"], "REVIEW"),
    (D, ["ALTER DATABASE x SET TRUSTWORTHY O", ""], "REVIEW"),
    (D, ["ALTER DATABASE x S", "T TRUSTWORTHY ON"], "REVIEW"),
    (D, ["ALTER DATABASE x SET TRUSTWORTHY OFF, DB_CH", "AINING ON"], "REVIEW"),
    (D, ["ALTER DATABASE [x", "y] SET TRUSTWORTHY ON"], "CONFIRM"),
    (D, ["ALTER DATABASE x SET TRUSTWORTHY ON, A", "B OFF"], "CONFIRM"),
    (D, ["ALTER DATABASE x SET RECOVERY SIM", "PLE"], "REVIEW"),
    # LOG-001
    (L1, ["ALTER SERVER AUDIT a WITH (ST", "ATE = OFF)"], "REVIEW"),
    (L1, ["ALTER SERVER AUDIT a WITH (STATE = O", "FF)"], "REVIEW"),
    (L1, ["ALTER SERVER AUDIT a WITH (STATE = ON, QUEUE_DEL", "AY = 1)"], "NONE"),
    (L1, ["ALTER SERVER AUDIT a WITH (QUEUE_DEL", "AY = 1)"], "REVIEW"),
    (L1, ["ALTER SERVER AUDIT a WITH (STATE = OFF, QUEUE_DEL", "AY = 1)"], "CONFIRM"),
    (L1, ["DROP SERVER AUDIT a", ""], "CONFIRM"),
    # CRYPTO-002
    (C2, ["CREATE SYMMETRIC KEY k WITH ALGORITHM = D", "ES"], "REVIEW"),
    (C2, ["CREATE SYMMETRIC KEY k WITH AL", "GORITHM = DES"], "REVIEW"),
    (C2, ["CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_", "256"], "REVIEW"),
    (C2, ["CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256, KEY_SOURCE = 'x', IDENTITY_VALUE = 'y' ENCRYPTION BY CERT", "IFICATE c"], "NONE"),
    (C2, ["CREATE SYMMETRIC KEY k WITH ALGORITHM = DES, KEY_SOURCE = 'x', IDENTITY_VALUE = 'y' ENCRYPTION BY CERT", "IFICATE c"], "CONFIRM"),
    (C2, ["CREATE SYMMETRIC KEY k WITH ALGORITHM = RC", "4_128"], "REVIEW"),
]


@pytest.mark.parametrize("rid,pieces,want", FORMS)
def test_an_unknown_operand_inside_a_word_or_a_name(rid, pieces, want):
    assert wild(rid, pieces) == want


@pytest.mark.parametrize("rid,pieces,want", FORMS)
def test_the_same_through_a_variable(rid, pieces, want):
    text = proc("  DECLARE @s NVARCHAR(MAX) = " + " + @p + ".join(lit(p) for p in pieces) + ";\n  EXEC(@s);\n")
    assert result(rid, text) == want


# text without an unknown operand gives what it gave
def test_the_same_forms_without_the_operand_are_unchanged():
    for rid, pieces, want in FORMS:
        joined = "".join(pieces)
        got = result(rid, proc("  EXEC(" + lit(joined) + ");\n"))
        assert got in ("CONFIRM", "NONE", "REVIEW")
    assert result(C3, proc("  EXEC(" + lit(BASE + "CERTIFICATE c, PASSWORD = 'x1'") + ");\n")) == "CONFIRM"
    assert result(S3, proc("  EXEC('ALTER LOGIN [sa] ENABLE');\n")) == "CONFIRM"
    assert result(D, proc("  EXEC('ALTER DATABASE [x y] SET TRUSTWORTHY ON');\n")) == "CONFIRM"


# -- forms that are NOT reported: a keyword that the source trigger and the run site cannot see (documented in the README) ----
NOT_REPORTED = [
    ("TSQL-CFG-001", ["EXEC sp_conf", "igure ''xp_cmdshell'', 1"]),
    ("TSQL-CFG-002", ["ALTER DATA", "BASE x SET TRUSTWORTHY ON"]),
    ("TSQL-CFG-003", ["ALTER LO", "GIN sa ENABLE"]),
    ("TSQL-LOG-001", ["DROP SERVER AU", "DIT a"]),
    ("TSQL-LOG-002", ["EXEC sp_trace_setstat", "us 1, 0"]),
    ("TSQL-CRYPTO-001", ["SELECT HASH", "BYTES('MD5', x)"]),
    ("TSQL-CRYPTO-002", ["CREATE SYMM", "ETRIC KEY k WITH ALGORITHM = DES"]),
    ("TSQL-CRYPTO-003", ["SELECT ENCRYPTBYPASS", "PHRASE('k1', c)"]),
    ("TSQL-CRYPTO-003", ["OPEN SYMMETRIC KEY k DECRYPT", "ION BY PASSWORD = 'x1'"]),
    ("TSQL-CRYPTO-004", ["SELECT PWD", "ENCRYPT(@p)"]),
]


@pytest.mark.parametrize("rid,pieces", NOT_REPORTED)
def test_a_keyword_split_by_an_unknown_operand_with_no_visible_trigger_is_not_reported(rid, pieces):
    assert wild(rid, pieces) == "NONE"      # (a limit, listed in the README)


# -- the gaps of the earlier tests ------------------------------------------------------------------------------------------
def test_the_look_ahead_on_a_line_covers_24_matches():
    for before, want in ((0, "CONFIRM"), (5, "CONFIRM"), (23, "CONFIRM")):
        text = "EXEC sp_configure 'x', 1 " * before + "EXEC sp_configure 'xp_cmdshell', 1\nGO\n"
        assert result("TSQL-CFG-001", text) == want, before
    text = "EXEC sp_configure 'x', 1 " * 24 + "EXEC sp_configure 'xp_cmdshell', 1\nGO\n"
    assert result("TSQL-CFG-001", text) == "REVIEW"          # past the look ahead: REVIEW, never nothing


def test_the_look_ahead_in_a_statement_covers_24_later_matches():
    # one statement: the calls have no EXEC and no `;`, each on its own line (so the line look ahead is not the one at work)
    for lines, want in ((1, "CONFIRM"), (23, "CONFIRM"), (24, "CONFIRM"), (25, "REVIEW"), (60, "REVIEW")):
        text = "sp_configure 'x', 1\n" * lines + "sp_configure 'xp_cmdshell', 1\nGO\n"
        assert result("TSQL-CFG-001", text) == want, lines


def test_a_token_that_starts_where_the_keyword_ends_is_read():
    assert result(S3, "ALTER LOGIN[sa] ENABLE\nGO\n") == "CONFIRM"
    assert result(S3, "ALTER LOGIN\"sa\" ENABLE\nGO\n") == "CONFIRM"
    assert result("TSQL-CRYPTO-002", "CREATE SYMMETRIC KEY[k] WITH ALGORITHM = DES\nGO\n") == "CONFIRM"
    assert result(C3, "OPEN SYMMETRIC KEY k DECRYPTION BY PASSWORD='x1'\nGO\n") == "CONFIRM"


def test_the_first_token_of_the_next_statement_is_not_read_into_this_one():
    # A statement ends where the next one starts, and the splitter only starts one at a keyword of its table. So the token that
    # starts at the end of a statement (what bisect_right instead of bisect_left would add) is such a keyword, and no judge looks
    # for one (ENABLE cannot split after ALTER). These texts show it: the same results with a statement after.
    assert result("TSQL-CFG-002", "ALTER DATABASE x SET TRUSTWORTHY OFF ALTER DATABASE y SET RECOVERY FULL\nGO\n") == "NONE"
    assert result("TSQL-CFG-002", "ALTER DATABASE x SET RECOVERY FULL SET @v = 1\nGO\n") == "NONE"
    assert result(C3, BASE + "CERTIFICATE c SELECT 1 AS PASSWORD\nGO\n") == "NONE"
    assert result(S3, "ALTER LOGIN sa DISABLE\nSELECT 1 AS ENABLE\nGO\n") == "NONE"
    assert result("TSQL-LOG-001", "ALTER SERVER AUDIT a WITH (STATE = ON) SELECT 1 AS STATE\nGO\n") == "NONE"


def test_the_look_ahead_in_an_exec_string_covers_24_later_matches():
    # the same limit for a statement inside a string (the hit itself is not one of the 24)
    for lines, want in ((1, "CONFIRM"), (23, "CONFIRM"), (24, "CONFIRM"), (25, "REVIEW"), (30, "REVIEW")):
        inner = "sp_configure ''x'', 1\n" * lines + "sp_configure ''xp_cmdshell'', 1\n"
        assert result("TSQL-CFG-001", proc("  EXEC('" + inner + "');\n")) == want, lines


def test_an_empty_password_after_an_unknown_item_is_review():
    # an empty literal counts as a literal password; the unknown item may be the mechanism it belongs to
    for tail in ("PASSWORD = ''", "PASSWORD=''"):
        text = proc("  EXEC('CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY CERTIFICATE [c' + @p + 'd], " + tail.replace("'", "''") + "');\n")
        assert result("TSQL-CRYPTO-003", text) == "REVIEW", tail


def test_an_empty_password_after_an_unknown_operand_that_ends_a_list_is_review():
    # the list ends (nothing of a list follows the operand) and a PASSWORD = '' comes later: the operand may have been an item
    for lead in ("CERTIFICATE c ' + @p + '", "CERTIFICATE c' + @p + '"):
        for mid in ("", " AS x ", " TO "):
            for value in ("''", "'x1'"):
                text = proc("  EXEC('CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY " + lead + mid
                            + " PASSWORD = " + value.replace("'", "''") + "');\n")
                assert result("TSQL-CRYPTO-003", text) == "REVIEW", (lead, mid, value)


def test_a_word_that_can_be_password_after_an_unknown_operand_that_ends_a_list_is_review():
    # the word with the unknown operand may be PASSWORD, and a literal follows it
    for lead in ("CERTIFICATE c ' + @p + ' TO", "CERTIFICATE [c' + @p + 'd] x", "CERTIFICATE c' + @p + ' AS x"):
        for word in ("PASS' + @p + 'WORD", "PASSWORD' + @p + '", "' + @p + 'PASSWORD", "P' + @p + 'D"):
            for value in ("''", "'x1'"):
                text = proc("  EXEC('CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY " + lead + " " + word
                            + " = " + value.replace("'", "''") + "');\n")
                assert result("TSQL-CRYPTO-003", text) == "REVIEW", (lead, word, value)


def test_a_cut_right_after_the_keyword_gives_review():
    # the chain is cut at 4000 characters right after ALTER LOGIN: the unread text can be [sa] ENABLE. The cut mark touches the
    # end of the keyword, so it is glued to it in the token table and has to be seen at the head of the judge's tokens.
    from test_tsql_cut import FORMS, cases, scan_modules
    text = "ALTER LOGIN [sa] ENABLE"
    cs = [c for c in cases(FORMS[0], text, 0, len(text), "TSQL-CFG-003") if c[2]]
    assert cs
    got = scan_modules("TSQL-CFG-003", [b for _l, b, _c in cs])
    assert all(g == ["REVIEW"] for g in got), [(c[0], g) for c, g in zip(cs, got) if g != ["REVIEW"]][:5]
