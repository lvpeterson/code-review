"""T-SQL rules, every rule: the spec table, one table of cases per rule, a positive and a
near-miss for each rule, pattern spans and the named tests of Tasks 3 and 4. Task 4's
injection tests are in test_tsql_injection.py and the growth tests in test_tsql_growth.py."""
from __future__ import annotations

import pytest

from checks.sqlcode import engine, tsql_rules
from core.owasp_web import RULES as OWASP
from tsql_cases import CASES, CATEGORIES, CATEGORY_BY_ID, SPEC, hits, ids, one, proc


def test_spec_matches_rules():
    assert {r.id for r in tsql_rules.RULES} == set(SPEC)
    for r in tsql_rules.RULES:
        sev, conf, owasp = SPEC[r.id]
        assert (r.severity, r.confidence, OWASP[r.id]) == (sev, conf, owasp), r.id
        assert r.category == (CATEGORY_BY_ID.get(r.id) or CATEGORIES[r.id.split("-")[1]]), r.id
        assert r.post_check in engine.POST_CHECKS and r.post_check.startswith("tsql_")


@pytest.mark.parametrize("rid,text,fires", CASES)
def test_rule_case(tmp_path, rid, text, fires):
    assert (rid in ids(tmp_path, text)) is fires


def test_every_rule_has_a_positive_and_a_near_miss():
    for rid in SPEC:
        assert any(r == rid and f for r, _t, f in CASES), rid
        assert any(r == rid and not f for r, _t, f in CASES), rid


def test_patterns_have_no_unbounded_spans():
    for r in tsql_rules.RULES:
        for bad in ("[^;]*", "[^;]+", ".*", ".+"):
            assert bad not in r.pattern, (r.id, bad)


# -- Named tests ----------------------------------------------------------------
def test_ambiguous_chain_is_review_with_the_note(tmp_path):
    h = one(tmp_path, proc("  EXEC(@a + @b);\n"), "TSQL-INJ-001")
    assert h.confidence == "REVIEW" and tsql_rules.UNRESOLVED_NOTE in h.block_note
    assert tsql_rules.UNRESOLVED_NOTE == ("The concatenation could not be fully resolved; "
                                          "confirm what reaches this string.")


def test_declared_string_chain_is_confirm(tmp_path):
    h = one(tmp_path, proc("  DECLARE @a NVARCHAR(10), @b NVARCHAR(10);\n  EXEC(@a + @b);\n"), "TSQL-INJ-001")
    assert h.confidence == "CONFIRM" and tsql_rules.UNRESOLVED_NOTE not in (h.block_note or "")


def test_numeric_chain_is_dropped(tmp_path):
    assert "TSQL-INJ-001" not in ids(tmp_path, proc("  DECLARE @a INT, @b INT;\n  EXEC(@a + @b);\n"))
    assert "TSQL-INJ-003" not in ids(
        tmp_path, proc("  DECLARE @a INT, @sql NVARCHAR(MAX);\n  SET @sql = @a + @a;\n  EXEC(@sql);\n"))


def test_5000_char_literal_chain_is_inj_003_review(tmp_path):
    lits = " + ".join(["N'" + "x" * 48 + "'"] * 80)
    assert len(lits) > 4000
    text = proc(f"  DECLARE @sql NVARCHAR(MAX);\n  SET @sql = {lits};\n  EXEC(@sql);\n")
    h = one(tmp_path, text, "TSQL-INJ-003")
    assert h.confidence == "REVIEW" and tsql_rules.UNRESOLVED_NOTE in h.block_note


def test_inj_004_is_listed_under_also_matched_when_003_fires(tmp_path):
    (h,) = [h for h in hits(tmp_path, proc("  DECLARE @sql NVARCHAR(MAX) = N'x' + @p;\n  EXEC(@sql);\n"))
            if h.rule.id == "TSQL-INJ-003"]
    assert "TSQL-INJ-004" in h.also_matched


def test_unit_not_ok_makes_the_hit_review(tmp_path):
    text = ("CREATE PROC p @p NVARCHAR(10) AS\nBEGIN\n DECLARE @sql NVARCHAR(MAX) = N'a' + @p\n"
            " EXEC(@sql)\nGO\n")
    h = one(tmp_path, text, "TSQL-INJ-003")
    assert h.confidence == "REVIEW"
