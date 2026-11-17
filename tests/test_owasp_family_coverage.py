import pytest
import owasp_inventory as inv
from core import owasp_web
from core.owasp_web import RULES, TITLES, NOT_APPLICABLE

def missing_for(rules, family, na):
    web, api = inv.covered_codes(rules, family)
    fam_na = na.get(family, {})
    out = [f"2025 {c}" for c in TITLES["2025"] if c not in web and c not in fam_na]
    out += [f"api2023 {c}" for c in TITLES["api2023"] if c not in api and c not in fam_na]
    return out

@pytest.mark.parametrize("family", sorted(inv.FULL_COVERAGE_FAMILIES))
def test_family_covers_every_category_or_marks_it_not_applicable(family):
    if family == "sql":
        pytest.xfail("sql reaches full coverage in Plan 4 (ORDS)")  # removed in Plan 4
    assert missing_for(RULES, family, NOT_APPLICABLE) == []

def test_no_code_is_both_covered_and_not_applicable():
    for family, codes in NOT_APPLICABLE.items():
        web, api = inv.covered_codes(RULES, family)
        assert not (set(codes) & (web | api)), family

def test_not_applicable_entries_are_well_formed():
    valid = set(TITLES["2025"]) | set(TITLES["api2023"])
    for family, codes in NOT_APPLICABLE.items():
        assert family in inv.FAMILIES
        for code, why in codes.items():
            assert code in valid and why.strip()

def test_coverage_check_names_a_dropped_category():
    sql_a05 = {r for r in inv.rule_ids()
               if r in RULES and RULES[r][0] == "A05" and "sql" in inv.families_of(r)}
    assert sql_a05
    reduced = {r: v for r, v in RULES.items() if r not in sql_a05}
    assert "2025 A05" in missing_for(reduced, "sql", NOT_APPLICABLE)
