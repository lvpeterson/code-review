"""Task 8: server settings, auditing and cryptography (TSQL-CFG-001..003, TSQL-LOG-001..002,
TSQL-CRYPTO-001..004). The brief's spec rows and cases are in tsql_cases.py; this file holds the named
tests of the brief (the first positive of each rule wrapped in EXEC('...') and in PRINT '...'), the
forms (tsql_settings_forms.py: every form is scanned in code and wrapped in EXEC) and the tests of the
decisions the brief left open. Random tests are in test_tsql_settings_random.py and growth tests in
test_tsql_growth_settings.py."""
from __future__ import annotations

import re

import pytest

from checks.sqlcode import engine
from tsql_cases import first_positive, hits, ids, proc, rule_by_id, scan_only
from tsql_settings_forms import FORMS

RULES = ["TSQL-CFG-001", "TSQL-CFG-002", "TSQL-CFG-003", "TSQL-LOG-001", "TSQL-LOG-002",
         "TSQL-CRYPTO-001", "TSQL-CRYPTO-002", "TSQL-CRYPTO-003", "TSQL-CRYPTO-004"]


def _body(text: str) -> str:
    """The text of a case without its GO lines (a GO cannot be inside a string)."""
    return re.sub(r"(?m)^GO\r?\n", "", text)


def wrapped_exec(text: str) -> str:
    """The text as one EXEC('...') with every quote doubled."""
    return "EXEC('" + _body(text).replace("'", "''") + "');\nGO\n"


def wrapped_print(text: str) -> str:
    return "PRINT '" + _body(text).replace("'", "''") + "';\nGO\n"


def result(rid: str, text: str) -> str:
    """CONFIRM, REVIEW or NONE: what the one rule `rid` reports for the text (CONFIRM when any hit is one)."""
    got = {h.confidence for h in scan_only(rid)(text).hits}
    return "CONFIRM" if "CONFIRM" in got else "REVIEW" if got else "NONE"


# -- the brief's named test ----------------------------------------------------------------------------
@pytest.mark.parametrize("rid", RULES)
def test_first_positive_wrapped_in_exec_fires(tmp_path, rid):
    assert rid in ids(tmp_path, wrapped_exec(first_positive(rid)))


@pytest.mark.parametrize("rid", RULES)
def test_first_positive_wrapped_in_exec_keeps_its_confidence(tmp_path, rid):
    """A required string argument ('xp_cmdshell', 'MD5', a passphrase) is a nested literal in the run text and
    that does not lower the confidence; the keyword is in code of the run text."""
    got = {h.confidence for h in hits(tmp_path, wrapped_exec(first_positive(rid))) if h.rule.id == rid}
    assert "CONFIRM" in got or got == {"CONFIRM"}, (rid, got)


@pytest.mark.parametrize("rid", RULES)
def test_first_positive_wrapped_in_print_does_not_fire(tmp_path, rid):
    assert rid not in ids(tmp_path, wrapped_print(first_positive(rid)))


@pytest.mark.parametrize("rid", RULES)
def test_first_positive_is_a_hit_in_code(tmp_path, rid):
    assert rid in ids(tmp_path, first_positive(rid))


# -- the forms ---------------------------------------------------------------------------------------------
@pytest.mark.parametrize("rid,text,want,want_exec", FORMS)
def test_form_in_code(rid, text, want, want_exec):
    assert result(rid, text) == want


@pytest.mark.parametrize("rid,text,want,want_exec", [f for f in FORMS if f[3] is not None])
def test_form_wrapped_in_exec(rid, text, want, want_exec):
    assert result(rid, wrapped_exec(text)) == want_exec


def test_every_rule_has_forms_of_every_result():
    for rid in RULES:
        got = {w for r, _t, w, _e in FORMS if r == rid}
        assert {"CONFIRM", "NONE"} <= got, rid
    assert len(FORMS) >= 400


# -- decisions the brief left open (each is also in languages/sql/README.md) -----------------------------------
def test_a_value_in_a_variable_is_not_followed_in_code_and_in_a_string():
    for rid, code in (("TSQL-CFG-001", "EXEC sp_configure 'xp_cmdshell', @v\nGO\n"),
                      ("TSQL-LOG-002", "EXEC sp_trace_setstatus 1, @s\nGO\n"),
                      ("TSQL-CRYPTO-001", "SELECT HASHBYTES(@alg, @p)\nGO\n"),
                      ("TSQL-CRYPTO-003", "OPEN SYMMETRIC KEY k DECRYPTION BY PASSWORD = @pw\nGO\n")):
        assert result(rid, code) == "NONE", code
        assert result(rid, wrapped_exec(code)) == "NONE", code


def test_an_unknown_operand_in_the_value_is_review():
    body = proc("  EXEC('sp_configure ''xp_cmdshell'', ' + @p);\n")
    assert result("TSQL-CFG-001", body) == "REVIEW"
    body = proc("  EXEC('sp_configure ''' + @p + ''', 1');\n")
    assert result("TSQL-CFG-001", body) == "REVIEW"


def test_the_secret_in_an_unknown_operand_alone_is_no_hit_and_mixed_is_review():
    assert result("TSQL-CRYPTO-003", proc("  EXEC('OPEN SYMMETRIC KEY k DECRYPTION BY PASSWORD = ''' + @p + '''');\n")) == "NONE"
    assert result("TSQL-CRYPTO-003", proc("  EXEC('OPEN SYMMETRIC KEY k DECRYPTION BY PASSWORD = ''x' + @p + '''');\n")) == "REVIEW"


def test_keyword_and_value_split_over_literals_are_one_text():
    for text in (proc("  EXEC('sp_configure ''xp_cmd' + 'shell'', 1');\n"),
                 proc("  EXEC('sp_conf' + 'igure ''xp_cmdshell'', ' + '1;');\n"),
                 proc("  EXEC('sp_configure ''xp_' + 'cmd' + 'shell'', ' + CHAR(49) + ';');\n")):
        assert result("TSQL-CFG-001", text) == "CONFIRM", text


def test_a_keyword_built_with_char_is_found_at_the_run_site():
    text = proc("  EXEC('sp_conf' + CHAR(105) + 'gure ''xp_cmdshell'', 1');\n")
    assert result("TSQL-CFG-001", text) == "CONFIRM"
    text = proc("  EXEC('ALTER DATAB' + CHAR(65) + 'SE x SET TRUSTWORTHY ON');\n")
    assert result("TSQL-CFG-002", text) == "CONFIRM"


def test_doubly_nested_text_is_review():
    text = proc("  EXEC('EXEC(''sp_configure ''''xp_cmdshell'''', 1'')');\n")
    assert result("TSQL-CFG-001", text) == "REVIEW"


def test_a_call_passed_to_an_unknown_procedure_is_review():
    assert result("TSQL-CFG-001", "EXEC dbo.run_it N'sp_configure ''xp_cmdshell'', 1';\nGO\n") == "REVIEW"
    assert result("TSQL-CFG-001", proc("  RAISERROR('sp_configure ''xp_cmdshell'', 1', 10, 1);\n")) == "NONE"


def test_a_part_of_an_option_name_is_review():
    assert result("TSQL-CFG-001", "EXEC sp_configure 'clr', 1\nGO\n") == "REVIEW"
    assert result("TSQL-CFG-001", "EXEC sp_configure 'clr e', 1\nGO\n") == "REVIEW"
    assert result("TSQL-CFG-001", "EXEC sp_configure 'xp_cmd', 1\nGO\n") == "REVIEW"
    assert result("TSQL-LOG-002", "EXEC sp_configure 'default', 0\nGO\n") == "REVIEW"


@pytest.mark.parametrize("value,want", [("1", "CONFIRM"), ("'1'", "CONFIRM"), ("N'1'", "CONFIRM"), ("01", "CONFIRM"),
                                        ("0x1", "REVIEW"), ("1.0", "REVIEW"), ("-1", "REVIEW"), ("2", "REVIEW"),
                                        ("0", "NONE"), ("'0'", "NONE"), ("0x0", "NONE")])
def test_value_forms_of_sp_configure(value, want):
    assert result("TSQL-CFG-001", f"EXEC sp_configure 'xp_cmdshell', {value}\nGO\n") == want


@pytest.mark.parametrize("name,value,want", [("clr strict security", "0", "CONFIRM"), ("clr strict security", "1", "NONE"),
                                             ("clr enabled", "0", "NONE"), ("clr enabled", "1", "CONFIRM")])
def test_clr_strict_security_is_bad_at_zero_and_the_others_at_one(name, value, want):
    assert result("TSQL-CFG-001", f"EXEC sp_configure '{name}', {value}\nGO\n") == want


def test_a_call_with_only_the_option_name_shows_the_value_and_is_no_hit():
    for name in ("xp_cmdshell", "clr strict security"):
        assert result("TSQL-CFG-001", f"EXEC sp_configure '{name}'\nGO\n") == "NONE"
    assert result("TSQL-LOG-002", "EXEC sp_configure 'default trace enabled'\nGO\n") == "NONE"


def test_a_safe_entry_does_not_hide_a_later_unsafe_one():
    assert result("TSQL-CFG-001", "EXEC sp_configure 'xp_cmdshell', 0; EXEC sp_configure 'clr enabled', 1;\nGO\n") == "CONFIRM"
    assert result("TSQL-CFG-002", "ALTER DATABASE a SET TRUSTWORTHY OFF; ALTER DATABASE b SET TRUSTWORTHY ON;\nGO\n") == "CONFIRM"
    assert result("TSQL-CFG-002", "ALTER DATABASE a SET TRUSTWORTHY OFF, DB_CHAINING ON\nGO\n") == "CONFIRM"
    assert result("TSQL-LOG-001", "ALTER SERVER AUDIT a WITH (STATE = ON) ALTER SERVER AUDIT b WITH (STATE = OFF)\nGO\n") == "CONFIRM"
    assert result("TSQL-CRYPTO-001", "SELECT HASHBYTES('SHA2_256', HASHBYTES('MD5', @p))\nGO\n") == "CONFIRM"
    # not valid T-SQL (a statement has one STATE and one ALGORITHM), but a safe value never hides an unsafe one
    assert result("TSQL-LOG-001", "ALTER SERVER AUDIT a WITH (STATE = ON, STATE = OFF)\nGO\n") == "CONFIRM"
    assert result("TSQL-CRYPTO-002", "CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256, ALGORITHM = DES\nGO\n") == "CONFIRM"
    assert result("TSQL-CRYPTO-002", "CREATE SYMMETRIC KEY a WITH ALGORITHM = AES_256 ENCRYPTION BY CERTIFICATE c "
                  "CREATE SYMMETRIC KEY b WITH ALGORITHM = DES ENCRYPTION BY CERTIFICATE c\nGO\n") == "CONFIRM"
    assert result("TSQL-CRYPTO-003", "SELECT ENCRYPTBYPASSPHRASE(@k, 'plain'), ENCRYPTBYPASSPHRASE('k', @p)\nGO\n") == "CONFIRM"


def test_sp_trace_setstatus_by_name_and_by_position():
    assert result("TSQL-LOG-002", "EXEC sp_trace_setstatus @status = 2, @traceid = 3\nGO\n") == "CONFIRM"
    assert result("TSQL-LOG-002", "EXEC sp_trace_setstatus 3, 2\nGO\n") == "CONFIRM"
    assert result("TSQL-LOG-002", "EXEC sp_trace_setstatus 3, @status = 0\nGO\n") == "CONFIRM"
    assert result("TSQL-LOG-002", "EXEC sp_trace_setstatus 0, 1\nGO\n") == "NONE"       # trace 0 started, not stopped
    assert result("TSQL-LOG-002", "EXEC sp_trace_setstatus 2, 1\nGO\n") == "NONE"


def test_drop_of_an_audit_specification_is_not_read_as_a_drop_of_an_audit_and_the_reverse():
    for text in ("DROP SERVER AUDIT SPECIFICATION s\nGO\n", "DROP SERVER AUDIT s\nGO\n",
                 "DROP DATABASE AUDIT SPECIFICATION s\nGO\n"):
        assert result("TSQL-LOG-001", text) == "CONFIRM", text
    for text in ("DROP SERVER ROLE r\nGO\n", "DROP DATABASE d\nGO\n", "DROP DATABASE SCOPED CREDENTIAL c\nGO\n"):
        assert result("TSQL-LOG-001", text) == "NONE", text


def test_state_is_off_in_any_with_list_or_as_its_own_clause():
    for text in ("ALTER SERVER AUDIT a WITH (QUEUE_DELAY = 1000, ON_FAILURE = CONTINUE, STATE = OFF)\nGO\n",
                 "ALTER SERVER AUDIT a TO FILE (FILEPATH = 'c:\\x') WITH (STATE = OFF)\nGO\n",
                 "ALTER SERVER AUDIT SPECIFICATION s FOR SERVER AUDIT a DROP (X_GROUP) WITH (STATE = OFF)\nGO\n",
                 "ALTER DATABASE AUDIT SPECIFICATION s\n  WITH\n  (\n    STATE\n    =\n    OFF\n  )\nGO\n"):
        assert result("TSQL-LOG-001", text) == "CONFIRM", text
    assert result("TSQL-LOG-001", "CREATE SERVER AUDIT a TO FILE (FILEPATH = 'x') WITH (STATE = OFF)\nGO\n") == "NONE"


def test_sa_with_a_placeholder_password_is_still_the_use_of_sa():
    assert result("TSQL-CFG-003", "ALTER LOGIN sa WITH PASSWORD = '$(P)'\nGO\n") == "CONFIRM"
    assert result("TSQL-CFG-003", "ALTER LOGIN sa WITH DEFAULT_DATABASE = x\nGO\n") == "NONE"
    assert result("TSQL-CFG-003", "ALTER LOGIN sa WITH NAME = [x]\nGO\n") == "NONE"      # renaming is not in the brief


def test_cred_001_is_the_primary_finding_of_sa_with_a_password(tmp_path):
    (h,) = hits(tmp_path, "ALTER LOGIN sa WITH PASSWORD = 'x1'\nGO\n")
    assert (h.rule.id, h.also_matched) == ("TSQL-CRED-001", ["TSQL-CFG-003"])
    (h,) = hits(tmp_path, "ALTER LOGIN sa ENABLE\nGO\n")
    assert (h.rule.id, h.also_matched) == ("TSQL-CFG-003", [])


def test_crypto_001_exactly_the_listed_names():
    for name in ("MD2", "MD4", "MD5", "SHA", "SHA1", "md5", "Sha1"):
        assert result("TSQL-CRYPTO-001", f"SELECT HASHBYTES('{name}', c)\nGO\n") == "CONFIRM", name
    for name in ("SHA2_256", "SHA2_512", "SHA256", "SHA3_256", "MD", "MD55", "SHA11"):
        assert result("TSQL-CRYPTO-001", f"SELECT HASHBYTES('{name}', c)\nGO\n") == "NONE", name


def test_crypto_001_an_expression_for_the_algorithm_is_review():
    for arg in ("'M' + 'D5'", "CASE WHEN @x = 1 THEN 'MD5' ELSE 'SHA2_256' END", "COALESCE(@a, 'MD5')", "' MD5'"):
        assert result("TSQL-CRYPTO-001", f"SELECT HASHBYTES({arg}, c)\nGO\n") == "REVIEW", arg


def test_crypto_002_asymmetric_keys_and_certificates_are_not_in_the_rule():
    assert result("TSQL-CRYPTO-002", "CREATE ASYMMETRIC KEY a WITH ALGORITHM = RSA_512\nGO\n") == "NONE"
    assert result("TSQL-CRYPTO-002", "CREATE DATABASE ENCRYPTION KEY WITH ALGORITHM = TRIPLE_DES_3KEY ENCRYPTION BY SERVER CERTIFICATE c\nGO\n") == "NONE"


@pytest.mark.parametrize("arg,want", [("N'k'", "CONFIRM"), ("'k' + 'l'", "CONFIRM"), ("CAST('k' AS NVARCHAR(9))", "CONFIRM"),
                                      ("UPPER('k')", "CONFIRM"), ("''", "CONFIRM"), ("'$(Phrase)'", "REVIEW"),
                                      ("@k + 'x'", "REVIEW"), ("CONCAT(@k, 'x')", "REVIEW"), ("ISNULL(@k, 'd')", "REVIEW"),
                                      ("@k", "NONE"), ("dbo.f('a')", "NONE"), ("NEWID()", "NONE"), ("(SELECT v FROM t WHERE k = 'a')", "NONE")])
def test_crypto_003_the_text_of_the_first_argument(arg, want):
    assert result("TSQL-CRYPTO-003", f"SELECT ENCRYPTBYPASSPHRASE({arg}, @p)\nGO\n") == want
    assert result("TSQL-CRYPTO-003", f"SELECT DECRYPTBYPASSPHRASE({arg}, @b)\nGO\n") == want


def test_crypto_003_a_literal_in_a_later_argument_is_not_a_hit():
    assert result("TSQL-CRYPTO-003", "SELECT ENCRYPTBYPASSPHRASE(@k, N'plain', 1, N'x')\nGO\n") == "NONE"


def test_crypto_003_master_key_passwords_belong_to_cred_001(tmp_path):
    for text in ("CREATE MASTER KEY ENCRYPTION BY PASSWORD = 'x1'\nGO\n", "ALTER MASTER KEY ADD ENCRYPTION BY PASSWORD = 'x1'\nGO\n"):
        assert result("TSQL-CRYPTO-003", text) == "NONE", text
        assert "TSQL-CRED-001" in ids(tmp_path, text), text
    # nobody reports OPEN MASTER KEY ... DECRYPTION BY PASSWORD in TSQL-CRED-001, so this rule does
    text = "OPEN MASTER KEY DECRYPTION BY PASSWORD = 'x1'\nGO\n"
    assert result("TSQL-CRYPTO-003", text) == "CONFIRM"
    assert "TSQL-CRED-001" not in ids(tmp_path, text)


def test_crypto_003_an_empty_literal_counts_and_a_placeholder_does_not():
    assert result("TSQL-CRYPTO-003", "OPEN SYMMETRIC KEY k DECRYPTION BY PASSWORD = ''\nGO\n") == "CONFIRM"
    assert result("TSQL-CRYPTO-003", "OPEN SYMMETRIC KEY k DECRYPTION BY PASSWORD = '$(KeyPassword)'\nGO\n") == "NONE"


def test_crypto_004_qualified_names_are_review_and_other_names_are_not_calls():
    assert result("TSQL-CRYPTO-004", "SELECT dbo.PWDENCRYPT(@p)\nGO\n") == "REVIEW"
    assert result("TSQL-CRYPTO-004", "SELECT [PWDENCRYPT](@p)\nGO\n") == "REVIEW"
    for name in ("my_pwdencrypt", "pwdencrypt2", "x_PWDCOMPARE"):
        assert result("TSQL-CRYPTO-004", f"SELECT {name}(@p)\nGO\n") == "NONE", name


def test_new_rules_are_api_surface_and_mapped():
    from core.owasp_web import RULES as OWASP
    for rid in RULES:
        assert OWASP[rid][3] == "api_surface" if len(OWASP[rid]) > 3 else True
        r = rule_by_id(rid)
        assert r.match_statement and r.match_in_strings and r.post_check in engine.POST_CHECKS


def test_the_other_rules_still_report_what_they_reported(tmp_path):
    text = "EXEC xp_cmdshell 'dir'\nGRANT SELECT ON t TO public\nEXEC sp_configure 'xp_cmdshell', 1\nGO\n"
    got = ids(tmp_path, text)
    assert {"TSQL-CMD-001", "TSQL-AUTHZ-002", "TSQL-CFG-001"} <= got


# -- text that was not read (the 4,000-character limit of a chain) and long blank runs ---------------------------
SAFE_STATEMENT = {
    "TSQL-CFG-001": "EXEC sp_configure 'xp_cmdshell', 0;", "TSQL-CFG-002": "ALTER DATABASE d SET TRUSTWORTHY OFF;",
    "TSQL-CFG-003": "ALTER LOGIN sa DISABLE;", "TSQL-LOG-001": "ALTER SERVER AUDIT a WITH (STATE = ON);",
    "TSQL-LOG-002": "EXEC sp_trace_setstatus 1, 1;", "TSQL-CRYPTO-001": "SELECT HASHBYTES('SHA2_256', c);",
    "TSQL-CRYPTO-002": "CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256;",
    "TSQL-CRYPTO-003": "OPEN SYMMETRIC KEY k DECRYPTION BY PASSWORD = '$(P)';",
}


@pytest.mark.parametrize("rid", sorted(SAFE_STATEMENT))
def test_a_safe_statement_in_text_after_a_cut_is_review_not_nothing(rid):
    """What comes before the text was not read (it can open a comment or a literal), so a safe value excuses nothing."""
    body = "  EXEC(N'" + " " * 4100 + "' + @p + N'" + SAFE_STATEMENT[rid].replace("'", "''") + "');\n"
    assert result(rid, proc(body)) == "REVIEW"
    assert result(rid, proc(body.replace("N'" + " " * 4100 + "' + @p + N'", "N'"))) == "NONE"      # the same text, read in full


# the first words of each keyword that the limit can cut off; the rest of the keyword is joined with so many literals
# that the trigger of the source cannot see it, so only the place where the text is run can find it
CUT_KEYWORDS = {
    "TSQL-CFG-001": ("sp_conf", "igure 'xp_cmdshell', 1"), "TSQL-CFG-002": ("ALTER DATAB", "ASE d SET TRUSTWORTHY ON"),
    "TSQL-CFG-003": ("ALTER LOG", "IN sa ENABLE"), "TSQL-LOG-001": ("DROP SERVER AU", "DIT a"),
    "TSQL-LOG-002": ("sp_trace_sets", "tatus 1, 0"), "TSQL-CRYPTO-001": ("HASHBY", "TES('MD5', c)"),
    "TSQL-CRYPTO-002": ("CREATE SYMMETRIC K", "EY k WITH ALGORITHM = DES"),
    "TSQL-CRYPTO-003": ("DECRYPTION BY PASSW", "ORD = 'x1'"), "TSQL-CRYPTO-004": ("PWDENC", "RYPT(c)"),
}


@pytest.mark.parametrize("rid", sorted(CUT_KEYWORDS))
@pytest.mark.parametrize("pad", [3990, 3992, 3994, 3996, 3998, 4000])
def test_a_keyword_cut_in_two_by_the_limit_is_found_where_the_text_is_run(rid, pad):
    first, rest = CUT_KEYWORDS[rid]
    joins = " + N'' + N'' + N'' + N'' + "
    cut = f"  EXEC(N'{' ' * pad}{first}'{joins}N'{rest.replace(chr(39), chr(39) * 2)}');\n"
    whole = f"  EXEC(N'{first}'{joins}N'{rest.replace(chr(39), chr(39) * 2)}');\n"
    assert result(rid, proc(whole)) in ("CONFIRM", "REVIEW")
    assert result(rid, proc(cut)) in ("REVIEW", "CONFIRM")        # a hit, and one when it is cut
    got = {h.confidence for h in scan_only(rid)(proc(cut)).hits}
    assert got, (rid, pad)


@pytest.mark.parametrize("n", [1400, 1500, 1600, 3000, 9000])
def test_a_call_followed_by_a_long_blank_run_is_read_to_its_end(n):
    gap = "\n" + " " * n + "\n"
    assert result("TSQL-CFG-001", "EXEC sp_configure 'xp_cmdshell', 1" + gap + "RECONFIGURE\nGO\n") == "CONFIRM"
    assert result("TSQL-CFG-001", wrapped_exec("EXEC sp_configure 'xp_cmdshell', 1" + gap + "RECONFIGURE\nGO\n")) == "CONFIRM"
    assert result("TSQL-LOG-002", "EXEC sp_trace_setstatus 1, 0" + gap + "RECONFIGURE\nGO\n") == "CONFIRM"
    assert result("TSQL-CFG-001", "EXEC sp_configure 'xp_cmdshell', 0" + gap + "RECONFIGURE\nGO\n") == "NONE"


# -- Fix round 1: mechanism lists and parts of option names ------------------------------------------------------
LISTS = [
    # (text, expected in code, expected in EXEC) -- the password is not the first item of the list
    ("CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY CERTIFICATE c, PASSWORD = 'secret1';\nGO\n", "CONFIRM"),
    ("CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY CERTIFICATE c, PASSWORD = N'secret1', SYMMETRIC KEY s;\nGO\n", "CONFIRM"),
    ("CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY PASSWORD = '$(P)', PASSWORD = 'secret1'\nGO\n", "CONFIRM"),
    ("CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY PASSWORD = @p, CERTIFICATE c, PASSWORD = 'secret1'\nGO\n", "CONFIRM"),
    ("CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY\n  ASYMMETRIC KEY [a b],\n  /* c */ PASSWORD /* d */ =\n  'secret1'\nGO\n", "CONFIRM"),
    ("CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY \"c\", [PASSWORD2] = 'x', PASSWORD = 'secret1'\nGO\n", "NONE"),
    ("ALTER SYMMETRIC KEY k ADD ENCRYPTION BY CERTIFICATE c, PASSWORD = 'secret1'\nGO\n", "CONFIRM"),
    ("ALTER SYMMETRIC KEY k DROP ENCRYPTION BY CERTIFICATE c, PASSWORD = 'secret1'\nGO\n", "CONFIRM"),
    ("CREATE ASYMMETRIC KEY a WITH ALGORITHM = RSA_2048 ENCRYPTION BY PASSWORD = '$(P)'\nGO\n", "NONE"),
    ("CREATE CERTIFICATE c ENCRYPTION BY PASSWORD = 'secret1' WITH SUBJECT = 's'\nGO\n", "CONFIRM"),
    ("ALTER CERTIFICATE c WITH PRIVATE KEY (DECRYPTION BY PASSWORD = '$(P)', ENCRYPTION BY PASSWORD = 'secret1')\nGO\n", "CONFIRM"),
    ("BACKUP CERTIFICATE c TO FILE = 'f' WITH PRIVATE KEY (FILE = 'k', ENCRYPTION BY PASSWORD = @p, DECRYPTION BY PASSWORD = 'secret1')\nGO\n", "CONFIRM"),
    ("CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY CERTIFICATE c, CERTIFICATE d\nGO\n", "NONE"),
    ("CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY PASSWORD = @p, CERTIFICATE c\nGO\n", "NONE"),
    ("CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY CERTIFICATE c;\nCREATE LOGIN l WITH PASSWORD = 'secret1';\nGO\n", "NONE"),
    ("CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY CERTIFICATE c\nCREATE LOGIN l WITH PASSWORD = 'secret1'\nGO\n", "NONE"),
    ("CREATE CERTIFICATE c ENCRYPTION BY CERTIFICATE d WITH SUBJECT = 's', PASSWORD = 'secret1'\nGO\n", "NONE"),
    ("CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY CERTIFICATE c, PASSWORD = 'secret1'\nCREATE MASTER KEY ENCRYPTION BY PASSWORD = 'x'\nGO\n", "CONFIRM"),
    ("CREATE MASTER KEY ENCRYPTION BY CERTIFICATE c, PASSWORD = 'secret1'\nGO\n", "NONE"),
    ("ALTER MASTER KEY ADD ENCRYPTION BY PASSWORD = 'secret1'\nGO\n", "NONE"),
    ("CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY CERTIFICATE c, PASSWORD = 'secret1'", "CONFIRM"),
    ("CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY CERTIFICATE c, PASSWORD = 0x0102\nGO\n", "REVIEW"),
]


@pytest.mark.parametrize("text,want", LISTS)
def test_mechanism_lists_in_code(text, want):
    assert result("TSQL-CRYPTO-003", text) == want


@pytest.mark.parametrize("text,want", LISTS)
def test_mechanism_lists_in_executed_text(text, want):
    assert result("TSQL-CRYPTO-003", wrapped_exec(text)) == want


def test_mechanism_lists_with_unknown_operands_splits_and_cuts():
    base = "CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY CERTIFICATE c, PASSWORD = "
    assert result("TSQL-CRYPTO-003", proc("  EXEC('" + base + "''secret1''');\n")) == "CONFIRM"
    assert result("TSQL-CRYPTO-003", proc("  EXEC('" + base + "''sec' + 'ret1''');\n")) == "CONFIRM"
    assert result("TSQL-CRYPTO-003", proc("  EXEC('" + base + "''sec' + @p + '''');\n")) == "REVIEW"
    assert result("TSQL-CRYPTO-003", proc("  EXEC('" + base + "' + @p);\n")) == "NONE"
    assert result("TSQL-CRYPTO-003", proc("  EXEC('CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY CERTIFICATE c, ' + @p);\n")) == "REVIEW"
    assert result("TSQL-CRYPTO-003", proc("  EXEC('CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY CERTIFICATE c, PASS' + 'WORD = ''secret1''');\n")) == "CONFIRM"
    open_end = proc("  DECLARE @s NVARCHAR(MAX) = N'CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY CERTIFICATE c';\n  SET @s += @p;\n  EXEC(@s);\n")
    assert result("TSQL-CRYPTO-003", open_end) == "REVIEW"


PARTS = [
    # (name argument, value, expected): the full name has normal confidence; a part of a target name is REVIEW when a
    # target name that holds it is unsafe at that value; text that is part of no target name is nothing
    ("'xp_cmdshell'", "1", "CONFIRM"), ("N'  XP_CmdShell '", "1", "CONFIRM"), ("'xp_cmdshell'", "0", "NONE"),
    ("'xp_cmd'", "1", "REVIEW"), ("'xp_cmd'", "0", "NONE"), ("'cmdshell'", "1", "REVIEW"), ("'shell'", "1", "REVIEW"),
    ("'external'", "1", "REVIEW"), ("'external scripts'", "1", "REVIEW"), ("'external'", "0", "NONE"),
    ("'clr'", "1", "REVIEW"), ("'clr'", "0", "REVIEW"), ("'strict'", "1", "NONE"), ("'strict'", "0", "REVIEW"),
    ("'clr strict'", "0", "REVIEW"), ("'clr strict security'", "0", "CONFIRM"), ("'clr strict security'", "1", "NONE"),
    ("'trace'", "0", "NONE"), ("'max degree of parallelism'", "1", "NONE"), ("'xp_cmdshell2'", "1", "NONE"),
    ("''", "1", "NONE"), ("'   '", "1", "NONE"), ("'xp_cmdshell'", "2", "REVIEW"), ("'xp_cmd'", "2", "REVIEW"),
    ("'xp_cmd'", "@v", "NONE"), ("'remote admin connections'", "1", "CONFIRM"), ("'remote admin'", "1", "REVIEW"),
    ("'access'", "1", "NONE"), ("'chaining'", "1", "REVIEW"), ("'ole'", "1", "REVIEW"), ("'ole automation procedures'", "1", "CONFIRM"),
]


@pytest.mark.parametrize("name,value,want", PARTS)
def test_option_name_parts_in_code(name, value, want):
    assert result("TSQL-CFG-001", f"EXEC sp_configure {name}, {value}\nGO\n") == want


@pytest.mark.parametrize("name,value,want", PARTS)
def test_option_name_parts_in_executed_text(name, value, want):
    assert result("TSQL-CFG-001", wrapped_exec(f"EXEC sp_configure {name}, {value}\nGO\n")) == want


@pytest.mark.parametrize("name,value,want", [("'default trace enabled'", "0", "CONFIRM"), ("'default trace'", "0", "REVIEW"),
                                             ("'c2 audit mode'", "0", "CONFIRM"), ("'c2'", "0", "REVIEW"), ("'audit'", "0", "REVIEW"),
                                             ("'audit'", "1", "NONE"), ("'trace'", "0", "REVIEW"), ("'default'", "0", "REVIEW"),
                                             ("'cmdshell'", "0", "NONE"), ("''", "0", "NONE")])
def test_option_name_parts_of_the_audit_options(name, value, want):
    assert result("TSQL-LOG-002", f"EXEC sp_configure {name}, {value}\nGO\n") == want
    assert result("TSQL-LOG-002", wrapped_exec(f"EXEC sp_configure {name}, {value}\nGO\n")) == want


def test_a_name_with_a_known_part_and_an_unknown_operand_is_review():
    assert result("TSQL-CFG-001", proc("  EXEC('sp_configure ''xp_' + @p + ''', 1');\n")) == "REVIEW"
    assert result("TSQL-CFG-001", proc("  EXEC('sp_configure ''' + @p + ''', 1');\n")) == "REVIEW"
    assert result("TSQL-CFG-001", proc("  EXEC('sp_configure ' + @p + ', 1');\n")) == "REVIEW"
