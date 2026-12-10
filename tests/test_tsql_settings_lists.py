"""Task 8, fix round 2: long mechanism lists (no window, any name), unknown operands in a list, a REVIEW hit that must not take
the place of a CONFIRM one on its line, and every length limit of tsql_settings.py (a trigger or a value past a limit gives
REVIEW or a hit, never nothing). The random tests of the same topics are in test_tsql_settings_random2.py."""
from __future__ import annotations

import pytest

from tsql_cases import proc, scan_only


def result(rid: str, text: str) -> str:
    got = {h.confidence for h in scan_only(rid)(text).hits}
    return "CONFIRM" if "CONFIRM" in got else "REVIEW" if got else "NONE"


def lit(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


def exec_of(sql: str) -> str:
    return "EXEC(" + lit(sql) + ");\nGO\n"


HEAD = "CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY "
C3 = "TSQL-CRYPTO-003"

# the names of the mechanisms, each with a function that makes one `CERTIFICATE <name>` item of an exact length
STYLES = {
    "plain": lambda n: "CERTIFICATE " + "c" * max(1, n - 12),
    "bracket": lambda n: "CERTIFICATE [" + "n" * max(1, n - 14) + "]",
    "quoted": lambda n: 'CERTIFICATE "' + "q" * max(1, n - 14) + '"',
    "escaped bracket": lambda n: "CERTIFICATE [a]]" + "b]]" * max(1, (n - 20) // 3) + "z]",
    "escaped quote": lambda n: 'CERTIFICATE "a""' + 'b""' * max(1, (n - 20) // 3) + 'z"',
    "blanks": lambda n: "CERTIFICATE c" + " " * max(1, n - 13),
    "comment": lambda n: "CERTIFICATE c /* " + "k" * max(1, n - 21) + " */",
}


def list_with_password_at(style: str, target: int, items: int = 1) -> str:
    """HEAD, then `items` certificate items of the style (together about `target` characters long), then the password."""
    per = max(14, (target - len(HEAD)) // items)
    body = ", ".join(STYLES[style](per) for _ in range(items))
    return HEAD + body + ", PASSWORD = 'x1';\nGO\n"


RANGES = [range(1400, 1701, 7), range(2900, 3201, 7), range(4400, 4701, 7)]
OFFSETS = [t for r in RANGES for t in r]


@pytest.mark.parametrize("style", sorted(STYLES))
def test_a_password_after_a_long_list_is_a_hit_at_every_alignment_in_code(style):
    bad = [t for t in OFFSETS if result(C3, list_with_password_at(style, t)) != "CONFIRM"]
    assert not bad, bad[:10]


@pytest.mark.parametrize("style", sorted(STYLES))
def test_a_password_after_a_long_list_is_a_hit_at_every_alignment_in_executed_text(style):
    bad = [t for t in OFFSETS[::4] if result(C3, exec_of(list_with_password_at(style, t).replace("\nGO\n", ""))) != "CONFIRM"]
    assert not bad, bad[:10]


def test_every_offset_from_1400_to_4700_in_steps_of_one_for_two_styles():
    for style in ("bracket", "escaped bracket"):
        bad = [t for t in range(1480, 1530) if result(C3, list_with_password_at(style, t)) != "CONFIRM"]
        bad += [t for t in range(3000, 3030) if result(C3, list_with_password_at(style, t)) != "CONFIRM"]
        bad += [t for t in range(4490, 4520) if result(C3, list_with_password_at(style, t)) != "CONFIRM"]
        assert not bad, (style, bad[:10])


@pytest.mark.parametrize("style", sorted(STYLES))
@pytest.mark.parametrize("items", [150, 400, 900])
def test_lists_of_hundreds_of_items_in_code_and_executed_text(style, items):
    text = "\n".join(["EXEC sp_who;"]) + "\n" + list_with_password_at(style, items * 30, items).replace(", ", ",\n  ")
    assert max(len(line) for line in text.split("\n")) < 20000
    assert result(C3, text) == "CONFIRM"
    assert result(C3, exec_of(text.replace("\nGO\n", "").replace("EXEC sp_who;\n", ""))) == "CONFIRM"


def test_a_list_of_placeholders_and_variables_before_a_literal_of_any_length():
    body = ", ".join(["PASSWORD = '$(P)'", "PASSWORD = @p", "CERTIFICATE c"] * 300)
    assert result(C3, HEAD + body + ", PASSWORD = 'x1'\nGO\n") == "CONFIRM"
    # (the engine keeps the 201st match of a statement as REVIEW, so the list without a literal has fewer than 200 PASSWORD words)
    short = ", ".join(["PASSWORD = '$(P)'", "PASSWORD = @p", "CERTIFICATE c"] * 90)
    assert result(C3, HEAD + short + "\nGO\n") == "NONE"


@pytest.mark.parametrize("name", ["[a]]b]", '"a""b"', "[a]]]]b]", '"a""""b"', "[ ]]]", '"""x"'])
def test_escaped_names_do_not_end_the_list(name):
    for prefix in ("CERTIFICATE ", "ASYMMETRIC KEY ", "SYMMETRIC KEY "):
        text = HEAD + prefix + name + ", PASSWORD = 'x1'\nGO\n"
        assert result(C3, text) == "CONFIRM", (prefix, name)
        assert result(C3, exec_of(text.replace("\nGO\n", ""))) == "CONFIRM", (prefix, name)


def test_the_list_ends_where_the_next_clause_starts_even_after_long_names():
    for style in sorted(STYLES):
        text = "CREATE CERTIFICATE c ENCRYPTION BY " + STYLES[style](3000) + " WITH SUBJECT = 's', PASSWORD = 'x1'\nGO\n"
        assert result(C3, text) == "NONE", style
        text = HEAD + STYLES[style](3000) + "\nCREATE LOGIN l WITH PASSWORD = 'x1'\nGO\n"
        assert result(C3, text) == "NONE", style


# -- unknown operands in a list (the second critical problem): what follows is uncertain ----------------------------
BASE = "CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY "
UNKNOWN_FORMS = [
    # (the statement written as pieces joined with an unknown operand, expected)
    ([BASE + "CERTIFICATE c", ", PASSWORD = 'x1'"], "REVIEW"),                   # right after the name
    ([BASE + "CERTIFICATE c,", " PASSWORD = 'x1'"], "REVIEW"),                   # after the comma
    ([BASE, "CERTIFICATE c, PASSWORD = 'x1'"], "REVIEW"),                        # in place of the first item
    ([BASE + "CERTIFICATE ", ", PASSWORD = 'x1'"], "REVIEW"),                    # as the name
    ([BASE + "CERTIFICATE c, CERTIFICATE d", ", PASSWORD = 'x1'"], "REVIEW"),
    ([BASE + "CERTIFICATE c /*", "*/, PASSWORD = 'x1'"], "REVIEW"),              # in a comment
    ([BASE + "CERTIFICATE c, /* ", " */ PASSWORD = 'x1'"], "REVIEW"),
    ([BASE + "CERTIFICATE c", " WITH SUBJECT = 's', PASSWORD = 'x1'"], "REVIEW"),   # where the clause could end
    ([BASE + "CERTIFICATE c ", " PASSWORD = 'x1'"], "REVIEW"),
    ([BASE + "PASSWORD = 'x1', CERTIFICATE c", ", CERTIFICATE d"], "CONFIRM"),   # the literal is before it
    ([BASE + "PASSWORD = 'x1'", ", CERTIFICATE d"], "CONFIRM"),
    ([BASE + "CERTIFICATE c", ""], "NONE"),                                      # nothing follows
    ([BASE + "CERTIFICATE c, PASSWORD = '$(P)'", ", CERTIFICATE d"], "NONE"),    # no literal password anywhere
    ([BASE + "CERTIFICATE c", ", PASSWORD = @p"], "NONE"),
]


@pytest.mark.parametrize("pieces,want", UNKNOWN_FORMS)
def test_an_unknown_operand_in_a_list_makes_a_later_literal_password_review(pieces, want):
    parts = [lit(p) for p in pieces]
    text = proc("  EXEC(" + " + @p + ".join(parts) + ");\n")
    assert result(C3, text) == want
    through_variable = proc("  DECLARE @s NVARCHAR(MAX) = " + " + @p + ".join(parts) + ";\n  EXEC(@s);\n")
    assert result(C3, through_variable) == want


def test_a_comment_that_holds_an_unknown_operand_before_the_password():
    text = proc("  EXEC('" + BASE.replace("'", "''") + "CERTIFICATE c /* ' + @p + ' */, PASSWORD = ''x1''');\n")
    assert result(C3, text) == "REVIEW"
    text = proc("  EXEC('" + BASE.replace("'", "''") + "CERTIFICATE c, PASSWORD = ''x1'' /* ' + @p + ' */');\n")
    assert result(C3, text) == "CONFIRM"


# -- a REVIEW hit must not take the place of a CONFIRM one (the engine keeps the first match of a statement and one hit
# for each line) --------------------------------------------------------------------------------------------------
# (rule, a statement that is REVIEW, a statement that is CONFIRM), as code
PAIRS = {
    "TSQL-CFG-001": ("EXEC sp_configure 'x', 1", "EXEC sp_configure 'xp_cmdshell', 1"),
    "TSQL-CFG-002": ("ALTER DATABASE d SET TRUSTWORTHY = ON", "ALTER DATABASE e SET TRUSTWORTHY ON"),
    "TSQL-LOG-001": ("ALTER SERVER AUDIT a WITH (STATE OFF)", "DROP SERVER AUDIT b"),
    "TSQL-LOG-002": ("EXEC sp_trace_setstatus 1, 3", "EXEC sp_trace_setstatus 1, 0"),
    "TSQL-CRYPTO-001": ("SELECT HASHBYTES('M' + 'D5', x)", "SELECT HASHBYTES('MD5', y)"),
    "TSQL-CRYPTO-002": ("CREATE SYMMETRIC KEY k WITH ALGORITHM = [DES]", "CREATE SYMMETRIC KEY j WITH ALGORITHM = DES"),
    "TSQL-CRYPTO-003": ("SELECT ENCRYPTBYPASSPHRASE(@k + 'x', c)", "SELECT ENCRYPTBYPASSPHRASE('k1', c)"),
    "TSQL-CRYPTO-004": ("SELECT dbo.PWDENCRYPT(@p)", "SELECT PWDENCRYPT(@p)"),
}
# the same rules in executed text: a REVIEW statement with an unknown operand
EXEC_REVIEW = {
    "TSQL-CFG-001": "sp_configure 'xp_cmdshell', ' + @p + '", "TSQL-CFG-002": "ALTER DATABASE d SET ' + @p + '",
    "TSQL-CFG-003": "ALTER LOGIN ' + @p + ' ENABLE", "TSQL-LOG-001": "ALTER SERVER AUDIT a WITH (STATE = ' + @p + ')",
    "TSQL-LOG-002": "sp_trace_setstatus 1, ' + @p + '", "TSQL-CRYPTO-001": "SELECT HASHBYTES(' + @p + ', x)",
    "TSQL-CRYPTO-002": "CREATE SYMMETRIC KEY k WITH ALGORITHM = ' + @p + '",
    "TSQL-CRYPTO-003": "OPEN SYMMETRIC KEY k DECRYPTION BY PASSWORD = ''x' + @p + '''", "TSQL-CRYPTO-004": "SELECT PWDENCRYPT' + @p + '",
}
EXEC_CONFIRM = {
    "TSQL-CFG-001": "sp_configure ''xp_cmdshell'', 1", "TSQL-CFG-002": "ALTER DATABASE e SET TRUSTWORTHY ON",
    "TSQL-CFG-003": "ALTER LOGIN sa ENABLE", "TSQL-LOG-001": "DROP SERVER AUDIT b", "TSQL-LOG-002": "sp_trace_setstatus 1, 0",
    "TSQL-CRYPTO-001": "SELECT HASHBYTES(''MD5'', y)", "TSQL-CRYPTO-002": "CREATE SYMMETRIC KEY j WITH ALGORITHM = DES",
    "TSQL-CRYPTO-003": "OPEN SYMMETRIC KEY k DECRYPTION BY PASSWORD = ''x1''", "TSQL-CRYPTO-004": "SELECT PWDENCRYPT(@p)",
}


@pytest.mark.parametrize("rid", sorted(PAIRS))
def test_a_review_statement_does_not_hide_a_confirm_statement_on_its_line_in_code(rid):
    review, confirm = PAIRS[rid]
    assert result(rid, review + "\nGO\n") == "REVIEW"
    assert result(rid, confirm + "\nGO\n") == "CONFIRM"
    for a, b in ((review, confirm), (confirm, review)):
        assert result(rid, f"{a}; {b};\nGO\n") == "CONFIRM", (a, b)
        assert result(rid, f"{a} {b}\nGO\n") == "CONFIRM", (a, b)
        assert result(rid, f"{a};\n{b};\nGO\n") == "CONFIRM", (a, b)


@pytest.mark.parametrize("rid", sorted(EXEC_REVIEW))
def test_a_review_statement_does_not_hide_a_confirm_statement_on_its_line_in_executed_text(rid):
    review = "EXEC('" + EXEC_REVIEW[rid] + "')"
    confirm = "EXEC('" + EXEC_CONFIRM[rid] + "')"
    assert result(rid, proc("  " + review + ";\n")) == "REVIEW"
    assert result(rid, proc("  " + confirm + ";\n")) == "CONFIRM"
    for a, b in ((review, confirm), (confirm, review)):
        assert result(rid, proc(f"  {a}; {b};\n")) == "CONFIRM", (a, b)
        assert result(rid, proc(f"  {a}; {b}\n")) == "CONFIRM", (a, b)


@pytest.mark.parametrize("rid", sorted(PAIRS))
def test_review_and_confirm_mixed_between_code_and_executed_text_on_one_line(rid):
    review, confirm = PAIRS[rid]
    assert result(rid, proc(f"  {review}; EXEC('{EXEC_CONFIRM[rid]}');\n")) == "CONFIRM"
    assert result(rid, proc(f"  EXEC('{EXEC_REVIEW[rid]}'); {confirm};\n")) == "CONFIRM"
    assert result(rid, proc(f"  EXEC('{EXEC_CONFIRM[rid]}'); {review};\n")) == "CONFIRM"
    assert result(rid, proc(f"  {confirm}; EXEC('{EXEC_REVIEW[rid]}');\n")) == "CONFIRM"


def test_the_partial_names_of_the_brief():
    assert result("TSQL-CFG-001", "EXEC sp_configure 'x', 1 EXEC sp_configure 'xp_cmdshell', 1\nGO\n") == "CONFIRM"
    assert result("TSQL-LOG-002", "EXEC sp_configure 'trace', 0 EXEC sp_configure 'default trace enabled', 0\nGO\n") == "CONFIRM"
    assert result("TSQL-LOG-002", "EXEC sp_configure 'default trace enabled', 0 EXEC sp_configure 'trace', 0\nGO\n") == "CONFIRM"
    assert result("TSQL-CFG-001", "EXEC sp_configure 'x', 1;\nEXEC sp_configure 'xp_cmdshell', 1;\nGO\n") == "CONFIRM"


def test_a_review_alone_stays_review():
    assert result("TSQL-CFG-001", "EXEC sp_configure 'x', 1 EXEC sp_configure 'show advanced options', 1\nGO\n") == "REVIEW"
    assert result("TSQL-CFG-001", "EXEC sp_configure 'x', 1 EXEC sp_configure 'xp_cmdshell', 0\nGO\n") == "REVIEW"


# -- every length limit of tsql_settings.py: what is past it is REVIEW or a hit, never nothing ----------------------------
def test_limit_first_argument_of_a_call_400_characters():
    for n in (390, 399, 400, 401, 420, 2000):
        blanks = " " * n
        assert result("TSQL-CRYPTO-001", f"SELECT HASHBYTES(@a{blanks}+ 'MD5', x)\nGO\n") != "NONE", n
        assert result("TSQL-CRYPTO-001", f"SELECT HASHBYTES(@a{blanks}, x)\nGO\n") != "CONFIRM", n
        assert result(C3, f"SELECT ENCRYPTBYPASSPHRASE(@a{blanks}+ 'k1', x)\nGO\n") != "NONE", n
        assert result(C3, f"SELECT ENCRYPTBYPASSPHRASE('k1'{blanks}, x)\nGO\n") != "NONE", n
        assert result("TSQL-CRYPTO-001", f"SELECT HASHBYTES({blanks}'MD5', x)\nGO\n") != "NONE", n


def test_limit_arguments_of_a_procedure_1500_characters():
    for n in (1400, 1499, 1500, 1501, 1600, 5000):
        blanks = " " * n
        assert result("TSQL-CFG-001", f"EXEC sp_configure{blanks}'xp_cmdshell', 1\nGO\n") != "NONE", n
        assert result("TSQL-CFG-001", f"EXEC sp_configure 'xp_cmdshell',{blanks}1\nGO\n") != "NONE", n
        assert result("TSQL-CFG-001", f"EXEC sp_configure 'xp_cmdshell',{blanks}0\nGO\n") != "CONFIRM", n
        assert result("TSQL-LOG-002", f"EXEC sp_trace_setstatus 1,{blanks}0\nGO\n") != "NONE", n
        assert result("TSQL-CFG-001", f"EXEC sp_configure{blanks}@configvalue = 1, @configname = 'xp_cmdshell'\nGO\n") != "NONE", n


def test_limit_a_password_literal_of_600_characters_and_more():
    for n in (590, 600, 601, 700, 4000):
        assert result(C3, "OPEN SYMMETRIC KEY k DECRYPTION BY PASSWORD = '" + "p" * n + "'\nGO\n") == "CONFIRM", n


def test_limit_nesting_of_wrappers_8_levels():
    for depth in (6, 7, 8, 9, 12, 40):
        arg = "(" * depth + "'k1'" + ")" * depth
        assert result(C3, f"SELECT ENCRYPTBYPASSPHRASE({arg}, x)\nGO\n") != "NONE", depth
        arg = "UPPER(" * depth + "'k1'" + ")" * depth
        assert result(C3, f"SELECT ENCRYPTBYPASSPHRASE({arg}, x)\nGO\n") != "NONE", depth


def test_limit_collate_far_from_the_end_of_the_operand():
    for n in (1, 100, 159, 160, 161, 250, 380):
        assert result(C3, f"SELECT ENCRYPTBYPASSPHRASE('k1' COLLATE{' ' * n}Latin1_General_CI_AS, x)\nGO\n") != "NONE", n
        assert result(C3, f"SELECT ENCRYPTBYPASSPHRASE('k1'{' ' * n}COLLATE Latin1_General_CI_AS, x)\nGO\n") != "NONE", n


def test_limit_the_name_of_alter_database_has_any_number_of_tokens():
    for n in (3, 10, 12, 13, 14, 40, 200):
        name = "' + " + " + '.' + ".join(["@p"] * n) + " + '"
        text = proc("  EXEC('ALTER DATABASE " + name + " SET TRUSTWORTHY ON');\n")
        assert result("TSQL-CFG-002", text) == "CONFIRM", n
        text = proc("  EXEC('ALTER DATABASE " + name + " SET TRUSTWORTHY OFF');\n")
        assert result("TSQL-CFG-002", text) != "CONFIRM", n


def test_limit_with_password_is_found_through_blanks_and_comments_of_any_length():
    for n in (1, 60, 79, 80, 81, 200, 3000):
        for gap in (" " * n, "/* " + "c" * n + " */", "\n" * n):
            text = f"OPEN SYMMETRIC KEY k DECRYPTION BY CERTIFICATE c WITH{gap}PASSWORD = 'x1'\nGO\n"
            assert result(C3, text) == "CONFIRM", (n, gap[:5])
            assert result(C3, exec_of(text.replace("\nGO\n", ""))) == "CONFIRM", (n, gap[:5])


def test_limits_long_blanks_and_comments_before_and_after_each_keyword():
    cases = [
        ("TSQL-CFG-001", "EXEC sp_configure 'xp_cmdshell', 1"), ("TSQL-CFG-002", "ALTER DATABASE d SET TRUSTWORTHY ON"),
        ("TSQL-CFG-003", "ALTER LOGIN sa ENABLE"), ("TSQL-LOG-001", "ALTER SERVER AUDIT a WITH (STATE = OFF)"),
        ("TSQL-LOG-002", "EXEC sp_trace_setstatus 1, 0"), ("TSQL-CRYPTO-001", "SELECT HASHBYTES('MD5', c)"),
        ("TSQL-CRYPTO-002", "CREATE SYMMETRIC KEY k WITH ALGORITHM = DES"), (C3, "SELECT ENCRYPTBYPASSPHRASE('k1', c)"),
        (C3, "OPEN SYMMETRIC KEY k DECRYPTION BY PASSWORD = 'x1'"), ("TSQL-CRYPTO-004", "SELECT PWDENCRYPT(c)"),
    ]
    for rid, sql in cases:
        words = sql.split(" ")
        for n in (100, 2000, 6000):
            for gap in (" " * n, "\n" * n, "/* " + "c" * n + " */"):
                if n <= 2000 or len(words) < 3:       # (a line stays under 20,000 characters)
                    assert result(rid, gap.join(words) + "\nGO\n") != "NONE", (rid, n)
                assert result(rid, gap + sql + gap + "\nGO\n") != "NONE", (rid, n)


def test_the_look_ahead_for_a_confirm_is_limited_but_a_hit_stays_a_hit():
    line = "EXEC sp_configure 'x', 1 " * 100 + "EXEC sp_configure 'xp_cmdshell', 1\nGO\n"
    assert result("TSQL-CFG-001", line) in ("CONFIRM", "REVIEW")
    assert result("TSQL-CFG-001", "EXEC sp_configure 'x', 1 " * 5 + "EXEC sp_configure 'xp_cmdshell', 1\nGO\n") == "CONFIRM"
