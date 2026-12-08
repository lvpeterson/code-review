"""T-SQL supply chain and integrity rules (Task 9): the forms of every rule (code, executed text, unknown operands),
the project fact `signed_assemblies` and the named tests of the brief. The brief's rows are in tsql_cases.py."""
from __future__ import annotations

import pytest

from checks.sqlcode import tsql_rules
from tsql_cases import hits, ids, proc, scan_only
from tsql_supply_forms import (
    INT1_NEGATIVE, INT1_PLAIN_NEGATIVE, INT1_POSITIVE, NEGATIVE, POSITIVE, SC5_NEGATIVE, SC5_POSITIVE, body_forms,
    code_forms, maybe_forms, run_forms, scripts_for,
)


def confidences(rid, text):
    return [h.confidence for h in scan_only(rid)(text).hits]


def _check_positive(rid):
    bad = []
    for stmt, conf in POSITIVE[rid]:
        for label, text in code_forms(stmt):
            if confidences(rid, text) != [conf]:
                bad.append((label, stmt))
        for label, text in run_forms(stmt):
            if confidences(rid, text) != [conf]:
                bad.append((label, stmt))
        for label, text in maybe_forms(stmt):
            if not confidences(rid, text):
                bad.append((label, stmt))
    assert not bad, bad[:8]


def _check_negative(rid):
    bad = []
    for stmt, where in NEGATIVE[rid]:
        for label, text in scripts_for(stmt, where):
            if confidences(rid, text):
                bad.append((label, stmt))
    assert not bad, bad[:8]


@pytest.mark.parametrize("rid", sorted(POSITIVE))
def test_every_form_of_a_statement_is_found(rid):
    """At least 10 statements of each rule, each written 16 ways as code and 8 ways as text that is run, and with an
    unknown operand beside it: a hit with the confidence the rule gives (CONFIRM only for the rules that say so)."""
    assert len(POSITIVE[rid]) >= 10
    _check_positive(rid)


@pytest.mark.parametrize("rid", sorted(NEGATIVE))
def test_no_form_of_a_near_miss_is_a_hit(rid):
    assert sum(1 for _s, w in NEGATIVE[rid] if w == "all") >= 7
    _check_negative(rid)


def test_int_001_forms():
    bad = []
    for stmt in INT1_POSITIVE:
        for label, text in code_forms(stmt):
            if confidences("TSQL-INT-001", text) != ["REVIEW"]:
                bad.append((label, stmt))
    assert not bad, bad[:8]
    for stmt in INT1_NEGATIVE:
        for label, text in code_forms(stmt):
            assert not confidences("TSQL-INT-001", text), (label, stmt)
    for stmt in INT1_PLAIN_NEGATIVE:
        for label, text in scripts_for(stmt, "plain"):
            assert not confidences("TSQL-INT-001", text), (label, stmt)


def test_sc_005_forms():
    assert len(SC5_POSITIVE) >= 15
    for body in SC5_POSITIVE:
        for label, text in body_forms(body):
            assert confidences("TSQL-SC-005", text) == ["CONFIRM"], (label, body)
    for body in SC5_NEGATIVE:
        for label, text in body_forms(body):
            assert not confidences("TSQL-SC-005", text), (label, body)


# -- unknown operands in executed text: (rule, text that is run, expected confidence or None) -------------------
UNKNOWN = [
    ("TSQL-SC-001", "EXEC('CREATE ASSEMBLY a FROM 0x00 WITH PERMISSION_SET = ' + @p)", "REVIEW"),
    ("TSQL-SC-001", "EXEC('ALTER ASSEMBLY a WITH PERMISSION_SET = UN' + @p)", "REVIEW"),
    ("TSQL-SC-001", "EXEC('ALTER ASSEMBLY a WITH PERMISSION_' + @p + 'SET = UNSAFE')", "REVIEW"),
    ("TSQL-SC-001", "EXEC('ALTER ASSEMBLY ' + @p + ' WITH PERMISSION_SET = UNSAFE')", "CONFIRM"),
    ("TSQL-SC-001", "EXEC('ALTER ASSEMBLY a ' + @p)", "REVIEW"),
    ("TSQL-SC-001", "EXEC('ALTER ASSEMBLY a WITH PERMISSION_SET = SAFE' + @p)", "REVIEW"),
    ("TSQL-SC-001", "EXEC('ALTER ASSEMBLY a WITH PERMISSION_SET = SAFE; ' + @p)", None),
    ("TSQL-SC-001", "EXEC(@p + 'ALTER ASSEMBLY a WITH PERMISSION_SET = UNSAFE')", "REVIEW"),
    ("TSQL-SC-001", "ALTER ASSEMBLY a WITH PERMISSION_SET = @v", "REVIEW"),
    ("TSQL-SC-001", "ALTER ASSEMBLY a WITH PERMISSION_SET = [UNSAFE]", "REVIEW"),
    ("TSQL-SC-001", "SELECT 1; ALTER ASSEMBLY a WITH PERMISSION_SET = SAFE; ALTER ASSEMBLY b WITH PERMISSION_SET = UNSAFE", "CONFIRM"),
    ("TSQL-SC-004", "EXEC('sp_addlogin ' + @p)", "CONFIRM"),
    ("TSQL-SC-004", "EXEC('SETUSER ' + @p)", "CONFIRM"),
    ("TSQL-SC-004", "EXEC('RAISERROR 50001 ' + @p)", "REVIEW"),
    ("TSQL-SC-004", "EXEC('RAISERROR ' + @p)", "REVIEW"),
    ("TSQL-SC-004", "EXEC('RAISERROR 50001' + @p)", "REVIEW"),
    ("TSQL-SC-004", "EXEC('RAISERROR ' + @p + ' ''x''')", "REVIEW"),
    ("TSQL-SC-004", "EXEC('CREATE ENDPOINT e AS HTTP (PATH = ''/x'') FOR ' + @p)", "REVIEW"),
    ("TSQL-SC-004", "EXEC('CREATE ENDPOINT e AS HTTP (PATH = ''/x'') FOR SOAP' + @p)", "REVIEW"),
    ("TSQL-SC-004", "EXEC('CREATE ENDPOINT e ' + @p)", "REVIEW"),
    ("TSQL-SC-004", "EXEC('GRANT EXECUTE ON sp_addlogin TO u')", None),
    ("TSQL-SC-004", "EXEC('EXEC sp_addlogin ''a''')", "CONFIRM"),
    ("TSQL-SC-004", "IF @x = 1 RAISERROR 50001 'x'", "CONFIRM"),
    ("TSQL-SC-004", "IF @x = 1 SETUSER 'x' ELSE SETUSER", "CONFIRM"),
    ("TSQL-SC-004", "BEGIN TRY SELECT 1 END TRY BEGIN CATCH RAISERROR 50001 'x' END CATCH", "CONFIRM"),
    ("TSQL-SC-004", "PRINT 'a'; EXEC sp_addlogin 'a'; RAISERROR(@m, 16, 1)", "CONFIRM"),
    ("TSQL-SC-004", "RAISERROR(@m, 16, 1); EXEC sp_addlogin 'a'", "CONFIRM"),
    ("TSQL-SC-004", "SELECT 1\nRAISERROR 50001 'x'\nSELECT 2", "CONFIRM"),
    ("TSQL-SC-002", "EXEC('sp_add_trusted_assembly 0x01')", "REVIEW"),
    ("TSQL-SC-003", "EXEC('EXEC sp_execute_external_script @language = N''R''')", "REVIEW"),
    ("TSQL-SC-003", "EXEC('sp_execute_external_script ' + @p)", "REVIEW"),
    ("TSQL-SC-003", "DECLARE @n SYSNAME = N'sp_execute_external_script'; EXEC @n @language = N'R', @script = N'x'", "REVIEW"),
    ("TSQL-INT-003", "EXEC('DISABLE TRIGGER ' + @p)", "REVIEW"),
    ("TSQL-INT-003", "EXEC('DISABLE TRIGGER ALL ON ' + @p)", "REVIEW"),
    ("TSQL-INT-003", "EXEC('ALTER TABLE ' + @p + ' NOCHECK CONSTRAINT ALL')", "REVIEW"),
    ("TSQL-INT-003", "EXEC('DISABLE ' + @p)", "REVIEW"),
    ("TSQL-INT-002", "EXEC('CREATE ASSEMBLY lib FROM ' + @p)", "REVIEW"),
    ("TSQL-INT-002", "EXEC('CREATE ASSEMBLY ' + @p)", "REVIEW"),
]


@pytest.mark.parametrize("rid,body,expected", UNKNOWN)
def test_unknown_operands(rid, body, expected):
    got = confidences(rid, proc("  " + body + ";\n"))
    assert got == ([expected] if expected else []), got


# -- bare procedure names (no EXEC as the first statement of a batch) -------------------------------------------
@pytest.mark.parametrize("rid,stmt,conf", [
    ("TSQL-SC-004", "sp_addlogin 'app', 'x1'", "CONFIRM"),
    ("TSQL-SC-004", "sys.sp_password NULL, 'n', 'app'", "CONFIRM"),
    ("TSQL-SC-004", "sp_grantlogin 'app'", "CONFIRM"),
    ("TSQL-SC-004", "[sp_change_users_login] 'Auto_Fix', 'app'", "CONFIRM"),
    ("TSQL-SC-002", "sp_add_trusted_assembly @hash = 0x01", "REVIEW"),
    ("TSQL-SC-003", "sp_execute_external_script @language = N'R', @script = N'x'", "REVIEW"),
])
def test_a_bare_name_starts_the_batch(rid, stmt, conf):
    assert confidences(rid, stmt + "\nGO\n") == [conf]
    assert confidences(rid, "SELECT 1;\n" + stmt + "\nGO\n") != []        # mid-batch: kept (REVIEW or better), never dropped


def test_a_name_that_is_not_called_is_review_for_the_confirm_rule():
    got = confidences("TSQL-SC-004", "SELECT sp_addlogin FROM t\nGO\n")
    assert got == ["REVIEW"]


# -- named tests of the brief ------------------------------------------------------------------------------------
def test_sc_005_is_primary_and_sc_003_is_also_matched(tmp_path):
    text = proc("  DECLARE @s NVARCHAR(MAX) = N'x <- ' + @p;\n  EXEC sp_execute_external_script\n    @language = N'R',\n"
                "    @script = @s;\n")
    (h,) = [h for h in hits(tmp_path, text) if h.rule.id in ("TSQL-SC-005", "TSQL-SC-003")]
    assert h.rule.id == "TSQL-SC-005" and h.confidence == "CONFIRM" and "TSQL-SC-003" in h.also_matched
    h2 = [h for h in hits(tmp_path, proc("  EXEC sp_execute_external_script @language = N'R', @script = N'x <- 1';\n"))]
    assert [x.rule.id for x in h2 if x.rule.id.startswith("TSQL-SC")] == ["TSQL-SC-003"]


def test_sc_005_reads_only_the_script_and_only_its_own_unit(tmp_path):
    other = ("CREATE PROC a @p NVARCHAR(10) AS\nBEGIN\n  DECLARE @s NVARCHAR(MAX) = N'x' + @p;\n  PRINT @s;\nEND\nGO\n"
             "CREATE PROC b AS\nBEGIN\n  DECLARE @s NVARCHAR(MAX) = N'x <- 1';\n"
             "  EXEC sp_execute_external_script @language = N'R', @script = @s;\nEND\nGO\n")
    assert "TSQL-SC-005" not in ids(tmp_path, other) and "TSQL-SC-003" in ids(tmp_path, other)
    inputs = proc("  EXEC sp_execute_external_script @language = N'R', @script = N'x <- 1', @input_data_1 = N'SELECT ' + @p;\n")
    assert "TSQL-SC-005" not in ids(tmp_path, inputs)


def test_sc_001_takes_the_line_and_int_002_is_listed_under_it(tmp_path):
    (h,) = [h for h in hits(tmp_path, "CREATE ASSEMBLY a FROM 'a.dll'\n  WITH PERMISSION_SET = UNSAFE;\nGO\n")]
    assert h.rule.id == "TSQL-SC-001" and h.confidence == "CONFIRM" and "TSQL-INT-002" in h.also_matched


def test_sc_004_is_always_tagged_and_the_others_are_api_surface():
    from core.owasp_web import RULES
    assert RULES["TSQL-SC-004"] == ("A03", "A06", "API9", "always")
    for rid in ("TSQL-SC-001", "TSQL-SC-002", "TSQL-SC-003", "TSQL-SC-005"):
        assert RULES[rid] == ("A03", "A08", None, "api_surface")
    for rid in ("TSQL-INT-001", "TSQL-INT-002", "TSQL-INT-003"):
        assert RULES[rid] == ("A08", "A08", None, "api_surface")


# -- INT-002 and signed_assemblies -------------------------------------------------------------------------------
CREATE = "CREATE ASSEMBLY [Lib]\n  FROM 0x4D5A;\nGO\n"


def int_002(tmp_path, **files):
    """Does x.sql get TSQL-INT-002 when the project also holds the other files? (a bytes value is written as bytes; a
    value that is a directory marker makes an unreadable path)"""
    from pathlib import Path
    paths = []
    for stem, t in {"x": CREATE, **files}.items():
        p = tmp_path / f"{stem}.sql"
        if t is DIRECTORY:
            p.mkdir()
        elif isinstance(t, bytes):
            p.write_bytes(t)
        else:
            p.write_text(t, encoding="utf-8")
        paths.append(p)
    out = tsql_rules.scan_paths(paths)
    return any("TSQL-INT-002" in (h.rule.id, *h.also_matched) for h in out.hits if h.file.endswith("x.sql"))


DIRECTORY = object()


def facts_of(tmp_path, **files):
    paths = []
    for stem, t in files.items():
        p = tmp_path / f"{stem}.sql"
        p.write_text(t, encoding="utf-8")
        paths.append(p)
    return tsql_rules.build_facts(paths).values


def test_int_002_without_a_signature_fires(tmp_path):
    assert int_002(tmp_path)


@pytest.mark.parametrize("text", [
    "ADD SIGNATURE TO ASSEMBLY::[lib] BY CERTIFICATE c;\nGO\n",
    "add signature to assembly :: LIB\n  by certificate c\nGO\n",
    "ADD SIGNATURE TO ASSEMBLY::\"Lib\" BY CERTIFICATE c WITH SIGNATURE = 0x01;\nGO\n",
    "CREATE CERTIFICATE c FROM ASSEMBLY [lib];\nGO\nCREATE LOGIN l FROM CERTIFICATE c;\nGO\n",
    "CREATE ASYMMETRIC KEY k FROM ASSEMBLY lib;\nGO\nCREATE LOGIN [l] FROM ASYMMETRIC KEY [K] WITH CREDENTIAL = cr;\nGO\n",
    "CREATE ASYMMETRIC KEY k AUTHORIZATION dbo FROM ASSEMBLY lib\nCREATE LOGIN l FROM ASYMMETRIC KEY k\nGO\n",
])
def test_int_002_is_suppressed_by_a_signature_in_another_file(tmp_path, text):
    assert not int_002(tmp_path, y=text)
    assert "lib" in facts_of(tmp_path, x=CREATE, y=text)["signed_assemblies"]


@pytest.mark.parametrize("text", [
    "ADD SIGNATURE TO ASSEMBLY::[other] BY CERTIFICATE c;\nGO\n",
    "CREATE ASYMMETRIC KEY k FROM ASSEMBLY lib;\nGO\n",
    "CREATE CERTIFICATE c FROM ASSEMBLY lib;\nGO\nCREATE USER u FROM CERTIFICATE c;\nGO\n",
    "CREATE ASYMMETRIC KEY k FROM ASSEMBLY lib;\nGO\nCREATE LOGIN l FROM CERTIFICATE k;\nGO\n",
    "CREATE ASYMMETRIC KEY k FROM ASSEMBLY lib;\nGO\nCREATE LOGIN l FROM ASYMMETRIC KEY k2;\nGO\n",
    "CREATE CERTIFICATE c FROM ASSEMBLY other;\nGO\nCREATE LOGIN l FROM CERTIFICATE c;\nGO\n",
    "ADD COUNTER SIGNATURE TO ASSEMBLY::lib BY CERTIFICATE c;\nGO\n",
    "ADD SIGNATURE TO OBJECT::lib BY CERTIFICATE c;\nGO\n",
    "ADD SIGNATURE TO ASSEMBLY lib BY CERTIFICATE c;\nGO\n",
    "CREATE LOGIN l FROM CERTIFICATE c;\nGO\n",
])
def test_int_002_is_kept_when_the_signature_is_not_for_this_assembly(tmp_path, text):
    assert int_002(tmp_path, y=text)
    assert "lib" not in facts_of(tmp_path, x=CREATE, y=text)["signed_assemblies"]


@pytest.mark.parametrize("text", [
    "-- ADD SIGNATURE TO ASSEMBLY::[lib] BY CERTIFICATE c;\nGO\n",
    "/* ADD SIGNATURE TO ASSEMBLY::[lib] BY CERTIFICATE c */\nGO\n",
    "PRINT 'ADD SIGNATURE TO ASSEMBLY::lib BY CERTIFICATE c';\nGO\n",
    "EXEC('ADD SIGNATURE TO ASSEMBLY::lib BY CERTIFICATE c');\nGO\n",
    "/* CREATE CERTIFICATE c FROM ASSEMBLY lib */\nGO\nCREATE LOGIN l FROM CERTIFICATE c;\nGO\n",
    "CREATE CERTIFICATE c FROM ASSEMBLY lib;\nGO\n-- CREATE LOGIN l FROM CERTIFICATE c;\nGO\n",
    "CREATE CERTIFICATE c FROM ASSEMBLY lib;\nGO\nEXEC('CREATE LOGIN l FROM CERTIFICATE c');\nGO\n",
])
def test_int_002_is_kept_when_the_only_match_is_in_a_comment_or_a_string(tmp_path, text):
    assert int_002(tmp_path, y=text)
    assert "lib" not in facts_of(tmp_path, x=CREATE, y=text)["signed_assemblies"]


def test_int_002_is_kept_when_a_file_cannot_be_read(tmp_path):
    sig = "ADD SIGNATURE TO ASSEMBLY::lib BY CERTIFICATE c;\nGO\n"
    assert not int_002(tmp_path, y=sig)
    d = tmp_path / "again"
    d.mkdir()
    assert int_002(d, y=sig, z=DIRECTORY)


@pytest.mark.parametrize("tail", ["/* never closed\n", "'never closed\n", "-- " + "x" * 30000 + "\n"])
def test_int_002_is_kept_when_a_file_is_not_read_in_full(tmp_path, tail):
    assert int_002(tmp_path, y="ADD SIGNATURE TO ASSEMBLY::lib BY CERTIFICATE c;\nGO\n" + tail)


def test_int_002_in_the_same_file_and_in_executed_text(tmp_path):
    sig = "ADD SIGNATURE TO ASSEMBLY::lib BY CERTIFICATE c;\nGO\n"
    assert "TSQL-INT-002" not in ids(tmp_path, CREATE + sig)
    run = "EXEC('CREATE ASSEMBLY lib FROM 0x00');\nGO\n"
    assert "TSQL-INT-002" in ids(tmp_path, run)
    assert "TSQL-INT-002" not in ids(tmp_path, run + sig)
    other = "EXEC('CREATE ASSEMBLY ' + @n + ' FROM 0x00');\nGO\n"
    assert "TSQL-INT-002" in ids(tmp_path, other + sig)        # the name is not known


def test_the_signature_hides_only_int_002(tmp_path):
    text = "CREATE ASSEMBLY lib FROM 0x00 WITH PERMISSION_SET = UNSAFE;\nGO\nADD SIGNATURE TO ASSEMBLY::lib BY CERTIFICATE c;\nGO\n"
    found = ids(tmp_path, text)
    assert "TSQL-SC-001" in found and "TSQL-INT-002" not in found


def test_alter_assembly_from_is_int_002_and_other_alters_are_not(tmp_path):
    assert "TSQL-INT-002" in ids(tmp_path, "ALTER ASSEMBLY lib FROM 0x4D5A;\nGO\n")
    assert "TSQL-INT-002" not in ids(tmp_path, "ALTER ASSEMBLY lib WITH VISIBILITY = ON;\nGO\n")


def test_signed_assemblies_is_always_in_the_facts(tmp_path):
    assert facts_of(tmp_path, x="SELECT 1\nGO\n")["signed_assemblies"] == set()
    assert facts_of(tmp_path, x="ADD SIGNATURE TO ASSEMBLY::[A.B] BY CERTIFICATE c\nGO\n")["signed_assemblies"] == {"a.b"}
