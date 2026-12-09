"""T-SQL network, mail, data exposure and external response rules (Task 10): the forms of every rule (code, executed
text, unknown operands), the guards of CONSUME-001 and the named tests of the brief. The brief's rows are in
tsql_cases.py."""
from __future__ import annotations

import pytest

from checks.sqlcode import tsql_rules
from tsql_cases import REST, SPEC, hits, ids, proc, scan_only
from tsql_network_forms import (
    CONSUME_NEGATIVE, CONSUME_OTHER_UNIT, CONSUME_POSITIVE, DATA1_NEGATIVE, DATA1_POSITIVE, DATA2_NEGATIVE,
    DATA2_POSITIVE, NEGATIVE, OQ_NEGATIVE, OQ_POSITIVE, POSITIVE, XSS_NEGATIVE, XSS_OTHER_UNIT, XSS_POSITIVE,
    body_forms, code_forms, maybe_forms, run_forms, scripts_for,
)


def confidences(rid, text):
    return [h.confidence for h in scan_only(rid)(text).hits]


def test_spec_has_47_ids():
    assert len(SPEC) == 47
    assert {r.id for r in tsql_rules.RULES} == set(SPEC)


# -- the statement rules: code, text that is run, an unknown operand ------------------------------------------------
@pytest.mark.parametrize("rid", sorted(POSITIVE))
def test_every_form_of_a_statement_is_found(rid):
    """At least 30 statements of each rule, each written 16 ways as code, 8 ways as text that is run, and with an
    unknown operand beside it: a hit (REVIEW, the confidence of the rule), never nothing."""
    assert len(POSITIVE[rid]) >= 30
    bad = []
    for stmt, conf in POSITIVE[rid]:
        for label, text in code_forms(stmt) + run_forms(stmt):
            if confidences(rid, text) != [conf]:
                bad.append((label, stmt))
        for label, text in maybe_forms(stmt):
            if not confidences(rid, text):
                bad.append((label, stmt))
    assert not bad, bad[:8]


@pytest.mark.parametrize("rid", sorted(NEGATIVE))
def test_no_form_of_a_near_miss_is_a_hit(rid):
    assert len(NEGATIVE[rid]) >= 15
    bad = []
    for stmt, where in NEGATIVE[rid]:
        for label, text in scripts_for(stmt, where):
            if confidences(rid, text):
                bad.append((label, stmt))
    assert not bad, bad[:8]


# -- OPENQUERY: only in the text of a tainted chain that is run ------------------------------------------------------
@pytest.mark.parametrize("body", OQ_POSITIVE)
def test_openquery_in_text_with_input_is_found(body):
    for label, text in body_forms(body):
        assert confidences("TSQL-NET-002", text) == ["REVIEW"], (label, body)


@pytest.mark.parametrize("body", OQ_NEGATIVE)
def test_openquery_without_input_is_not_found(body):
    for label, text in body_forms(body):
        assert not confidences("TSQL-NET-002", text), (label, body)


def test_openquery_with_only_a_numeric_conversion_is_review_and_a_literal_is_nothing():
    text = proc("  DECLARE @n INT;\n  EXEC('SELECT a FROM OPENQUERY(srv, ''SELECT ' + CAST(@n AS NVARCHAR(10)) + ''')');\n")
    assert confidences("TSQL-NET-002", text) == ["REVIEW"]
    assert not confidences("TSQL-NET-002", proc("  EXEC('SELECT a FROM OPENQUERY(srv, ' + 'x' + ')');\n"))


def test_openquery_in_text_that_is_not_fully_known_is_kept():
    """A text made of several assignments (`SET @s = @s + ...` after a branch) is a guess, so it is REVIEW."""
    text = proc("  DECLARE @s NVARCHAR(MAX) = N'SELECT 1';\n  IF @p = N'a' SET @s = N'SELECT a FROM OPENQUERY(srv, ''x'')';\n"
                "  EXEC(@s);\n")
    assert confidences("TSQL-NET-002", text) in ([], ["REVIEW"])        # either: never a CONFIRM
    text = proc("  DECLARE @s NVARCHAR(MAX) = N'SELECT a FROM OPENQUERY(srv, ''x'')';\n  SET @s = @s + @p;\n  EXEC(@s);\n")
    assert confidences("TSQL-NET-002", text) == ["REVIEW"]


# -- unknown operands in executed text: (rule, text that is run, expected number of hits) -----------------------
UNKNOWN = [
    ("TSQL-NET-001", "EXEC('EXEC sp_invoke_external_rest_endpoint @url = ' + @p)", 1),
    ("TSQL-NET-001", "EXEC('sp_invoke_external_rest_endpoint ' + @p)", 1),
    ("TSQL-NET-001", "EXEC('EXEC sp_OACreate ''MSXML2.XMLHTTP'', @o OUT; EXEC sp_OAMethod @o, ''se' + @p + 'nd''')", 1),
    ("TSQL-NET-001", "EXEC('GRANT EXECUTE ON sp_invoke_external_rest_endpoint TO u')", 0),
    ("TSQL-NET-002", "EXEC('SELECT a FROM OPENROWSET(' + @p + ')')", 1),
    ("TSQL-NET-002", "EXEC('SELECT a FROM OPENROWSET(BU' + @p + ' ''x'', SINGLE_CLOB)')", 1),
    ("TSQL-NET-002", "EXEC('SELECT a FROM OPENROWSET(BULK ''x'', SINGLE_CLOB)' + @p)", 0),
    ("TSQL-NET-002", "EXEC('SELECT a FROM OPENDATASOURCE(' + @p + ').db.dbo.t')", 1),
    ("TSQL-NET-002", "EXEC('SELECT a FROM OPENROWSET(''MSOLEDBSQL'', ''x'', ''SELECT 1'')')", 1),
    ("TSQL-NET-002", "EXEC('SELECT ''OPENROWSET(x)'' AS t')", 1),
    ("TSQL-NET-003", "EXEC('BULK INSERT t FROM ''' + @p + '''')", 1),
    ("TSQL-NET-003", "EXEC('BULK ' + @p)", 1),
    ("TSQL-NET-003", "EXEC('SELECT a FROM OPENROWSET(' + @p + ')')", 1),
    ("TSQL-NET-003", "EXEC('SELECT a FROM OPENROWSET(BULK ' + @p + ', SINGLE_CLOB)')", 1),
    ("TSQL-NET-003", "EXEC('EXEC xp_dirtree ' + @p)", 1),
    ("TSQL-NET-003", "DECLARE @n SYSNAME = N'xp_dirtree'; EXEC @n @p", 1),
    ("TSQL-NET-003", "EXEC('GRANT EXECUTE ON xp_dirtree TO u')", 0),
]


@pytest.mark.parametrize("rid,body,count", UNKNOWN)
def test_unknown_operands(rid, body, count):
    got = confidences(rid, proc("  " + body + ";\n"))
    assert got == ["REVIEW"] * count, got


# -- bare procedure names (no EXEC as the first statement of a batch) -------------------------------------------
@pytest.mark.parametrize("rid,stmt", [
    ("TSQL-NET-001", "sp_invoke_external_rest_endpoint @url = @u, @response = @r OUTPUT"),
    ("TSQL-NET-001", "EXEC sp_OACreate 'MSXML2.XMLHTTP', @o OUT\nsp_OAMethod @o, 'send'"),
    ("TSQL-NET-003", "xp_dirtree 'C:/', 1, 1"),
    ("TSQL-NET-003", "master.sys.xp_fileexist @f"),
])
def test_a_bare_name_starts_the_batch(rid, stmt):
    assert confidences(rid, stmt + "\nGO\n") == ["REVIEW"]
    assert confidences(rid, "SELECT 1;\n" + stmt + "\nGO\n") == ["REVIEW"]


# -- the units of sp_OACreate ---------------------------------------------------------------------------------------
def test_the_progid_must_be_in_the_same_unit():
    other = ("CREATE PROCEDURE dbo.a AS BEGIN\n  EXEC sp_OACreate 'MSXML2.XMLHTTP', @o OUT;\nEND\nGO\n"
             "CREATE PROCEDURE dbo.b AS BEGIN\n  EXEC sp_OAMethod @o, 'send';\nEND\nGO\n")
    assert not confidences("TSQL-NET-001", other)
    same = other.replace("END\nGO\nCREATE PROCEDURE dbo.b AS BEGIN\n", "")
    assert confidences("TSQL-NET-001", same) == ["REVIEW"]


def test_a_progid_in_text_that_is_run_counts():
    text = proc("  EXEC('EXEC sp_OACreate ''MSXML2.XMLHTTP'', @o OUT');\n  EXEC sp_OAMethod @o, 'send';\n")
    assert confidences("TSQL-NET-001", text) == ["REVIEW"]
    text = proc("  EXEC('EXEC sp_OACreate ''Scripting.FileSystemObject'', @o OUT');\n  EXEC sp_OAMethod @o, 'open';\n")
    assert not confidences("TSQL-NET-001", text)                    # a literal ProgID in the text that is not HTTP
    text = proc("  EXEC('EXEC sp_OACreate ' + @prog + ', @o OUT');\n  EXEC sp_OAMethod @o, 'open';\n")
    assert confidences("TSQL-NET-001", text) == ["REVIEW"]          # a ProgID that is not known: kept


def test_the_progid_in_a_comment_does_not_count():
    text = proc("  -- EXEC sp_OACreate 'MSXML2.XMLHTTP', @o OUT\n  EXEC sp_OAMethod @o, 'send';\n")
    assert not confidences("TSQL-NET-001", text)


def test_a_progid_that_is_not_known_keeps_the_hit_with_a_note(tmp_path):
    h = [h for h in hits(tmp_path, proc("  EXEC sp_OACreate @prog, @o OUT;\n  EXEC sp_OAMethod @o, 'send';\n"))
         if h.rule.id == "TSQL-NET-001"]
    assert len(h) == 1 and "ProgID" in h[0].block_note


# -- XSS-001 -------------------------------------------------------------------------------------------------------
def test_xss_001_forms():
    assert len(XSS_POSITIVE) >= 30 and len(XSS_NEGATIVE) >= 15
    for body in XSS_POSITIVE:
        for label, text in body_forms(body):
            assert confidences("TSQL-XSS-001", text) == ["REVIEW"], (label, body)
    for body in XSS_NEGATIVE:
        for label, text in body_forms(body):
            assert not confidences("TSQL-XSS-001", text), (label, body)


def test_xss_001_a_tainted_assignment_in_another_module_does_not_count():
    assert not confidences("TSQL-XSS-001", XSS_OTHER_UNIT)


def test_xss_001_reads_the_format_of_its_own_call(tmp_path):
    two = proc("  DECLARE @h NVARCHAR(MAX) = N'<p>' + @p;\n  EXEC msdb.dbo.sp_send_dbmail @body = @h, @body_format = 'TEXT'; "
               "EXEC msdb.dbo.sp_send_dbmail @body = N'<p>ok</p>', @body_format = 'HTML';\n")
    assert not ids(tmp_path, two) & {"TSQL-XSS-001"}
    assert ids(tmp_path, two.replace("'TEXT'", "'HTML'")) & {"TSQL-XSS-001"}


def test_xss_001_a_format_that_is_not_a_literal_and_positional_arguments_say_so(tmp_path):
    base = "  DECLARE @h NVARCHAR(MAX) = N'<p>' + @p;\n  DECLARE @f VARCHAR(20) = 'HTML';\n"
    (h,) = [h for h in hits(tmp_path, proc(base + "  EXEC msdb.dbo.sp_send_dbmail @body = @h, @body_format = @f;\n"))
            if h.rule.id == "TSQL-XSS-001"]
    assert tsql_rules.FORMAT_NOTE in h.block_note
    (h,) = [h for h in hits(tmp_path, proc(base + "  EXEC msdb.dbo.sp_send_dbmail 'p', 'a@x.com', NULL, NULL, N's', @h, 'HTML';\n"))
            if h.rule.id == "TSQL-XSS-001"]
    assert tsql_rules.POSITIONAL_NOTE in h.block_note


# -- DATA-001 and DATA-002 ------------------------------------------------------------------------------------------
@pytest.mark.parametrize("rid,pos,neg", [("TSQL-DATA-001", DATA1_POSITIVE, DATA1_NEGATIVE),
                                         ("TSQL-DATA-002", DATA2_POSITIVE, DATA2_NEGATIVE)])
def test_data_forms(rid, pos, neg):
    assert len(pos) >= 30 and len(neg) >= 15
    for body in pos:
        for label, text in body_forms(body):
            assert confidences(rid, text) and set(confidences(rid, text)) == {"REVIEW"}, (label, body)
    for body in neg:
        for label, text in body_forms(body):
            assert not confidences(rid, text), (label, body)


def test_data_001_in_a_select_list_only_the_wildcard_counts(tmp_path):
    assert ids(tmp_path, proc("  SELECT a, * FROM t;\n")) & {"TSQL-DATA-001"} == set()   # not directly after SELECT
    assert "TSQL-DATA-001" in ids(tmp_path, proc("  SELECT * FROM t WHERE a = 1;\n"))


def test_data_001_is_low_and_data_002_is_medium(tmp_path):
    got = {h.rule.id: h.rule.severity for h in hits(tmp_path, proc("  SELECT * FROM t;\n  SELECT ssn FROM t;\n"))}
    assert got["TSQL-DATA-001"] == "LOW" and got["TSQL-DATA-002"] == "MEDIUM"


# -- CONSUME-001 ----------------------------------------------------------------------------------------------------
def test_consume_001_forms():
    assert len(CONSUME_POSITIVE) >= 30 and len(CONSUME_NEGATIVE) >= 15
    for body in CONSUME_POSITIVE:
        for label, text in body_forms(body):
            assert "REVIEW" in confidences("TSQL-CONSUME-001", text), (label, body)
    for body in CONSUME_NEGATIVE:
        for label, text in body_forms(body):
            assert not confidences("TSQL-CONSUME-001", text), (label, body)


def test_consume_001_a_sink_in_another_module_does_not_count():
    assert not confidences("TSQL-CONSUME-001", CONSUME_OTHER_UNIT)


def test_consume_001_is_reported_on_the_line_of_response_and_net_001_on_the_name(tmp_path):
    text = proc(REST + "  INSERT INTO t (v) VALUES (@r);\n")
    by = {h.rule.id: h for h in hits(tmp_path, text)}
    lines = text.splitlines()
    assert "@response" in lines[by["TSQL-CONSUME-001"].line_no - 1]
    assert "sp_invoke_external_rest_endpoint" in lines[by["TSQL-NET-001"].line_no - 1]


def test_consume_001_and_net_001_are_both_reported_on_a_call_written_on_one_line(tmp_path):
    # their OWASP tags differ (A08/API10 and A10/API7), so dedup keeps them apart (keep_apart)
    text = proc("  DECLARE @r NVARCHAR(MAX);\n  EXEC sp_invoke_external_rest_endpoint @url = @u, @response = @r OUTPUT;\n"
                "  INSERT INTO t (v) VALUES (@r);\n")
    got = [h for h in hits(tmp_path, text) if h.rule.id in ("TSQL-CONSUME-001", "TSQL-NET-001")]
    assert sorted(h.rule.id for h in got) == ["TSQL-CONSUME-001", "TSQL-NET-001"]
    assert all(h.also_matched == [] for h in got)
    ruleids = [r.id for r in tsql_rules.RULES]
    assert ruleids.index("TSQL-CONSUME-001") < ruleids.index("TSQL-NET-001")


def test_consume_001_validator_of_another_variable_does_not_cover_this_one():
    text = proc(REST + "  DECLARE @o NVARCHAR(MAX) = N'x';\n  IF ISJSON(@o) = 1\n    INSERT INTO t (v) VALUES (@r);\n")
    assert confidences("TSQL-CONSUME-001", text) == ["REVIEW"]


def test_consume_001_a_validator_called_on_a_longer_name_is_not_a_validator():
    text = proc(REST + "  IF MYISJSON(@r) = 1\n    INSERT INTO t (v) VALUES (@r);\n")
    assert confidences("TSQL-CONSUME-001", text) == ["REVIEW"]
    text = proc(REST + "  IF @r_ISJSON = 1\n    INSERT INTO t (v) VALUES (@r);\n")
    assert confidences("TSQL-CONSUME-001", text) == ["REVIEW"]


def test_net_002_and_net_003_split_openrowset_by_the_first_argument(tmp_path):
    bulk = proc("  SELECT a FROM OPENROWSET(BULK 'x', SINGLE_CLOB) AS b;\n")
    plain = proc("  SELECT a FROM OPENROWSET('MSOLEDBSQL', 'x', 'SELECT 1') AS b;\n")
    assert ids(tmp_path, bulk) & {"TSQL-NET-002", "TSQL-NET-003"} == {"TSQL-NET-003"}
    assert ids(tmp_path, plain) & {"TSQL-NET-002", "TSQL-NET-003"} == {"TSQL-NET-002"}


def test_net_001_and_net_002_are_always_tagged_and_the_others_are_api_surface():
    from core.owasp_web import RULES as OWASP
    always = {rid for rid in SPEC if OWASP[rid][3] == "always" and rid.startswith("TSQL-")}
    assert {"TSQL-NET-001", "TSQL-NET-002", "TSQL-CONSUME-001"} <= always
    assert OWASP["TSQL-NET-003"][3] == OWASP["TSQL-XSS-001"][3] == OWASP["TSQL-DATA-001"][3] == "api_surface"
    assert OWASP["TSQL-DATA-002"][3] == "api_surface"


# -- nothing hides a later finding -------------------------------------------------------------------------------
@pytest.mark.parametrize("rid,body", [
    ("TSQL-DATA-001", "  IF EXISTS (SELECT * FROM a) SELECT * FROM b;\n"),
    ("TSQL-DATA-001", "  SELECT a FROM t WHERE EXISTS (SELECT * FROM u); SELECT * FROM v;\n"),
    ("TSQL-DATA-001", "  SELECT a FROM t WHERE EXISTS (SELECT * FROM u)\n  SELECT * FROM v\n"),
    ("TSQL-DATA-001", "  SELECT COUNT(*), a * 2 FROM t SELECT * FROM v\n"),
    ("TSQL-DATA-001", "  SELECT a FROM t WHERE EXISTS (SELECT * FROM u\n  SELECT * FROM v\n"),        # unclosed paren
    ("TSQL-NET-002", "  SELECT a FROM OPENROWSET(BULK 'x', SINGLE_CLOB) AS b; SELECT a FROM OPENROWSET('p', 'x', 'q');\n"),
    ("TSQL-NET-002", "  SELECT a FROM OPENQUERY(srv, 'SELECT 1'), OPENDATASOURCE('p', 'x').db.dbo.t;\n"),
    ("TSQL-NET-003", "  SELECT a FROM OPENROWSET('p', 'x', 'q'); BULK INSERT t FROM 'x';\n"),
    ("TSQL-NET-003", "  GRANT EXECUTE ON xp_dirtree TO u1; EXEC xp_dirtree 'C:/';\n"),
    ("TSQL-NET-003", "  EXEC sp_configure 'x', 1\n  EXEC xp_fileexist @f\n"),
    ("TSQL-NET-001", "  GRANT EXECUTE ON sys.sp_invoke_external_rest_endpoint TO u1; EXEC sys.sp_invoke_external_rest_endpoint @url = @u;\n"),
    ("TSQL-NET-001", "  EXEC sp_OACreate 'Scripting.FileSystemObject', @f OUT;\n  EXEC sp_OAMethod @f, 'open';\n"
                     "  EXEC sp_OACreate 'MSXML2.XMLHTTP', @h OUT;\n  EXEC sp_OAMethod @h, 'send';\n"),
    ("TSQL-NET-001", "  EXEC sp_OACreate 'MSXML2.XMLHTTP', @h OUT;\n  EXEC sp_OAMethod @h, 'Close'; EXEC sp_OAMethod @h, 'send';\n"),
    ("TSQL-XSS-001", "  DECLARE @h NVARCHAR(MAX) = N'<p>' + @p;\n  EXEC sp_send_dbmail @body = N'ok', @body_format = 'HTML'\n"
                     "  EXEC sp_send_dbmail @body = @h, @body_format = 'HTML'\n"),
    ("TSQL-XSS-001", "  DECLARE @h NVARCHAR(MAX) = N'<p>' + @p;\n  EXEC sp_send_dbmail @body = @h, @body_format = 'TEXT', @subject = (\n"
                     "  EXEC sp_send_dbmail @body = @h, @body_format = 'HTML'\n"),
    ("TSQL-CONSUME-001", REST + "  IF ISJSON(@x) = 1 INSERT INTO t (v) VALUES (@x);\n  INSERT INTO t (v) VALUES (@r);\n"),
    ("TSQL-CONSUME-001", REST + "  INSERT INTO t (v) VALUES (@r\n"),                                         # unclosed paren
    ("TSQL-CONSUME-001", "  DECLARE @a NVARCHAR(MAX), @r NVARCHAR(MAX);\n"
                         "  EXEC sp_invoke_external_rest_endpoint @url = N'x', @response = @a OUTPUT;\n  IF ISJSON(@a) = 1 PRINT 1;\n"
                         "  EXEC sp_invoke_external_rest_endpoint @url = N'y', @response = @r OUTPUT;\n  EXEC(@r);\n"),
])
def test_a_safe_match_before_does_not_hide_the_finding(rid, body):
    for label, text in body_forms(body):
        assert confidences(rid, text), (label, body)
