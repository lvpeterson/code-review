"""Task 8, fix round 3 correction: no hit is lost to an unknown operand. Take a statement T that is a hit, and cut any span out of
it (any length from 0, a span of blanks, words, `;` or the end of a name) and put an unknown operand (`' + @p + '`) in its place.
The operand may be exactly the text that was cut, so the new statement can still be T: it is never nothing, whatever the
rule and whatever the span covers. This needs no model of the scanner (the expectation comes from how the text was built).
Not cut: the quote characters of T (an operand in a quoted name is assumed not to close the quotes) and the keywords
of the statement (a keyword that an operand splits is a documented limit), though an operand right beside
the keyword is."""
from __future__ import annotations

import pytest

from tsql_cases import proc, scan_only

OP = "\x01"

# (rule, hit statement, the texts that are not cut)
HITS = [
    ("TSQL-CFG-001", "EXEC sp_configure 'xp_cmdshell', 1", ["sp_configure"]),
    ("TSQL-CFG-001", "EXEC sp_configure @configname = 'clr strict security', @configvalue = 0", ["sp_configure"]),
    ("TSQL-CFG-002", "ALTER DATABASE d SET TRUSTWORTHY ON", ["ALTER DATABASE"]),
    ("TSQL-CFG-002", "ALTER DATABASE [d e] SET RECOVERY SIMPLE, DB_CHAINING ON", ["ALTER DATABASE"]),
    ("TSQL-CFG-003", "ALTER LOGIN sa ENABLE", ["ALTER LOGIN"]),
    ("TSQL-CFG-003", "ALTER LOGIN [sa] WITH PASSWORD = 'x1'", ["ALTER LOGIN"]),
    ("TSQL-LOG-001", "DROP SERVER AUDIT a", ["DROP SERVER AUDIT"]),
    ("TSQL-LOG-001", "ALTER SERVER AUDIT a WITH (QUEUE_DELAY = 1, STATE = OFF)", ["ALTER SERVER AUDIT"]),
    ("TSQL-LOG-002", "EXEC sp_trace_setstatus 1, 0", ["sp_trace_setstatus"]),
    ("TSQL-LOG-002", "EXEC sp_configure 'default trace enabled', 0", ["sp_configure"]),
    ("TSQL-CRYPTO-001", "SELECT HASHBYTES('MD5', c) FROM t", ["HASHBYTES"]),
    ("TSQL-CRYPTO-002", "CREATE SYMMETRIC KEY k WITH ALGORITHM = DES ENCRYPTION BY CERTIFICATE c", ["CREATE SYMMETRIC KEY"]),
    ("TSQL-CRYPTO-003", "CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY CERTIFICATE c, PASSWORD = 'x1'", ["ENCRYPTION BY", "= 'x1'"]),
    ("TSQL-CRYPTO-003", "OPEN SYMMETRIC KEY k DECRYPTION BY CERTIFICATE c WITH PASSWORD = 'x1'", ["OPEN SYMMETRIC KEY", "DECRYPTION BY", "PASSWORD = 'x1'"]),
    ("TSQL-CRYPTO-004", "SELECT PWDENCRYPT(c) FROM t", ["PWDENCRYPT"]),
]
MAX_SPAN = 11


def result(rid: str, text: str) -> str:
    got = {h.confidence for h in scan_only(rid)(text).hits}
    return "CONFIRM" if "CONFIRM" in got else "REVIEW" if got else "NONE"


def exec_text(sql: str) -> str:
    return proc("  EXEC('" + sql.replace("'", "''").replace(OP, "' + @p + '") + "');\n")


def carves(sql: str, protected):
    """Every (i, j) of the statement that can be cut: no quote character in it, and no overlap with a protected text (the
    keywords of the statement, and for a password the `= 'x1'` after it: a value of operands only is no hit)."""
    ranges = [(sql.index(x), sql.index(x) + len(x)) for x in protected]
    out = []
    for i in range(len(sql) + 1):
        for j in range(i, min(len(sql), i + MAX_SPAN) + 1):
            span = sql[i:j]
            if any(c in span for c in "'[]\""):
                break
            if any(i < b and j > a for a, b in ranges):
                continue
            if i == 0 and j == 0 and any(a == 0 for a, _b in ranges):
                continue                   # glued to the first word of a statement: the statement may not be what it was
            out.append((i, j))
    return out


@pytest.mark.parametrize("rid,sql,protected", HITS, ids=[f"{r[5:]}-{s[:28].replace(' ', '_')}" for r, s, _t in HITS])
def test_a_hit_with_a_span_replaced_by_an_unknown_operand_is_never_nothing(rid, sql, protected):
    assert result(rid, exec_text(sql)) == "CONFIRM"
    lost = []
    for i, j in carves(sql, protected):
        text = sql[:i] + OP + sql[j:]
        if result(rid, exec_text(text)) == "NONE":
            lost.append(text.replace(OP, "<?>"))
    assert not lost, (len(lost), lost[:6])


QUOTED_NONE = [
    ("TSQL-CFG-003", "ALTER LOGIN [sa" + OP + "x] ENABLE"),
    ("TSQL-CFG-003", 'ALTER LOGIN "x' + OP + 'sa" ENABLE'),
    ("TSQL-CFG-003", "ALTER LOGIN [s" + OP + "b] ENABLE"),
]


@pytest.mark.parametrize("rid,sql", QUOTED_NONE)
def test_a_quoted_name_that_cannot_be_the_target_stays_nothing(rid, sql):
    assert result(rid, exec_text(sql)) == "NONE"


UNQUOTED_REVIEW = [
    ("TSQL-CFG-003", "ALTER LOGIN sa" + OP + "x ENABLE"),
    ("TSQL-CFG-003", "ALTER LOGIN x" + OP + "sa ENABLE"),
    ("TSQL-CFG-003", "ALTER LOGIN s" + OP + "b ENABLE"),
    ("TSQL-CFG-003", "ALTER LOGIN sa ENABLE" + OP + "x"),
    ("TSQL-CFG-003", "ALTER LOGIN sa EN" + OP + "x"),
    ("TSQL-CFG-002", "ALTER DATABASE d SET TRUSTWORTHY" + OP + "x ON"),
    ("TSQL-CFG-002", "ALTER DATABASE d SET TRUSTWORTHY ON" + OP + "x"),
    ("TSQL-LOG-001", "ALTER SERVER AUDIT a WITH (STATE = OFF" + OP + "x)"),
    ("TSQL-LOG-001", "ALTER SERVER AUDIT a WITH (STATE" + OP + "x = OFF)"),
    ("TSQL-CRYPTO-002", "CREATE SYMMETRIC KEY k WITH ALGORITHM = DES" + OP + "x ENCRYPTION BY CERTIFICATE c"),
    ("TSQL-CRYPTO-002", "CREATE SYMMETRIC KEY k WITH ALGORITHM = x" + OP + "DES ENCRYPTION BY CERTIFICATE c"),
    ("TSQL-CRYPTO-003", "CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY CERTIFICATE c" + OP + "x, PASSWORD = 'x1'"),
    ("TSQL-CRYPTO-003", "CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY CERT" + OP + "x c, PASSWORD = 'x1'"),
    # a word of a list that can only be a mechanism word by its start, its end or a whole word between two operands
    ("TSQL-CRYPTO-003", "CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY CERTIFICATE c, PASSWORD" + OP + "x = 'x1'"),
    ("TSQL-CRYPTO-003", "CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY CERTIFICATE c, x" + OP + "PASSWORD = 'x1'"),
    ("TSQL-CRYPTO-003", "CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY CERTIFICATE c, x" + OP + "PASSWORD" + OP + "y = 'x1'"),
    ("TSQL-CRYPTO-003", "CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY CERTIFICATE c x" + OP + "PASSWORD" + OP + "y = 'x1'"),
]


@pytest.mark.parametrize("rid,sql", UNQUOTED_REVIEW)
def test_an_unquoted_word_with_an_operand_that_can_hold_text_is_review(rid, sql):
    assert result(rid, exec_text(sql)) in ("REVIEW", "CONFIRM"), sql.replace(OP, "<?>")


# -- loose_match (a word outside quotes) --------------------------------------------------------------------------------
LOOSE = [
    ("SA\x00X", "SA", True),            # its first known part starts the target (and wild_match says no)
    ("SA\x00", "SA", True),
    ("X\x00SA", "SA", True),            # its last known part ends the target
    ("X\x00A", "SA", True),
    ("\x00ENABLE", "ENABLE", True),
    ("X\x00ENABLE\x00Y", "ENABLE", True),    # the target is whole between two operands
    ("X\x00ENABLEX\x00Y", "ENABLE", True),
    ("S\x00A", "SA", True),             # some replacement makes it the target
    ("B\x00C", "SA", False),
    ("BOB\x00", "SA", False),
    ("\x00BOB", "SA", False),
    ("X\x00NAB\x00Y", "ENABLE", False),
    ("\x00", "SA", True),               # a lone operand can be anything
]


@pytest.mark.parametrize("text,target,want", LOOSE)
def test_loose_match(text, target, want):
    from checks.sqlcode.tsql_settings import loose_match, wild_match
    assert loose_match(text, target) == want
    if want and not wild_match(text, target):
        assert loose_match(text, target)


def test_a_quoted_word_is_matched_by_wild_match_only():
    from checks.sqlcode.tsql_settings import kw, name_kw
    assert kw(("word", "SA\x00X", 0, 4), "SA") == 1            # outside quotes
    assert name_kw(("ident", '[SA\x00X]', 0, 6), "SA") == 0    # inside quotes: sa<?>x is not sa
    assert name_kw(("ident", '[S\x00A]', 0, 5), "SA") == 1
    assert name_kw(("word", "BOB\x00", 0, 4), "SA") == 1       # a name outside quotes with an operand is always possible


REVIEW_EXACT = [
    # the operand is outside the quotes, right beside the name: it can hold `; ALTER LOGIN sa ENABLE --`
    ("TSQL-CFG-003", "ALTER LOGIN [bob]" + OP + " DISABLE"),
    ("TSQL-CFG-003", "ALTER LOGIN [sa]" + OP + " ENABLE"),
    ("TSQL-CFG-003", 'ALTER LOGIN "bob"' + OP + "WITH DEFAULT_DATABASE = x"),
    ("TSQL-CFG-003", "ALTER LOGIN bob" + OP + " DISABLE"),
    ("TSQL-CFG-003", "ALTER LOGIN " + OP + "bob DISABLE"),
    # an audit name (outside quotes) with an operand in it
    ("TSQL-LOG-001", "ALTER SERVER AUDIT a" + OP + "b WITH (QUEUE_DELAY = 1)"),
    ("TSQL-LOG-001", "ALTER SERVER AUDIT " + OP + "ab WITH (QUEUE_DELAY = 1)"),
    # a database name with an operand in it and no SET
    ("TSQL-CFG-002", "ALTER DATABASE d" + OP + "x MODIFY NAME = y"),
    # the keyword PASSWORD (or WITH) glued to an operand after the list or the key
    ("TSQL-CRYPTO-003", "OPEN SYMMETRIC KEY k DECRYPTION BY CERTIFICATE c WITH" + OP + "PASSWORD = 'x1'"),
    ("TSQL-CRYPTO-003", "OPEN SYMMETRIC KEY k DECRYPTION BY CERTIFICATE c " + OP + "PASSWORD = 'x1'"),
    ("TSQL-CRYPTO-003", "CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY CERTIFICATE [c d]" + OP + "PASSWORD = 'x1'"),
    ("TSQL-CRYPTO-003", "CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY CERTIFICATE c" + OP + "PASSWORD = 'x1'"),
]


@pytest.mark.parametrize("rid,sql", REVIEW_EXACT)
def test_an_operand_beside_a_name_or_keyword_outside_quotes_is_review(rid, sql):
    assert result(rid, exec_text(sql)) == "REVIEW", sql.replace(OP, "<?>")
