import pytest
from checks.sqlcode import plsql_rules
from checks.sqlcode.dialect import classify_project
from core.owasp_web import RULES

@pytest.fixture(autouse=True)
def _clear():
    classify_project.cache_clear(); yield; classify_project.cache_clear()

def unit(body: str) -> str:
    """A clean Oracle procedure (AUTHID set, handler re-raises) around `body`."""
    return ("CREATE OR REPLACE PROCEDURE p(p_in VARCHAR2) AUTHID CURRENT_USER IS\n"
            "  v VARCHAR2(4000);\n  v_resp VARCHAR2(32767);\nBEGIN\n" + body +
            "EXCEPTION\n  WHEN OTHERS THEN RAISE;\nEND;\n")

def hits(tmp_path, text, name="x.sql"):
    (tmp_path / "anchor.pkb").write_text("CREATE PACKAGE BODY a AS END;\n", encoding="utf-8")
    (tmp_path / name).write_text(text, encoding="utf-8")
    return [h for h in plsql_rules.scan_project(tmp_path) if h.file.endswith(name)]

def ids(tmp_path, text, name="x.sql"):
    out = set()
    for h in hits(tmp_path, text, name):
        out.add(h.rule.id); out.update(h.also_matched)
    return out

EXPECTED_MAPPINGS: dict[str, tuple] = {
    **{f"PLSQL-INJ-00{n}": ("A05", "A03", "API8", "api_surface") for n in range(1, 7)},
    **{f"PLSQL-AUTHZ-00{n}": ("A01", "A01", "API5", "api_surface") for n in range(1, 6)},
    **{f"PLSQL-CRED-00{n}": ("A07", "A07", "API2", "api_surface") for n in range(1, 4)},
    "PLSQL-NET-001": ("A01", "A10", "API7", "always"),
    "PLSQL-DATA-001": ("A06", "A04", "API3", "api_surface"),
}

def test_expected_mappings():
    for rid, want in EXPECTED_MAPPINGS.items():
        assert RULES[rid] == want, rid

CASES: list[tuple[str, str, bool]] = []    # (rule id, file text, should fire), filled task by task

@pytest.mark.parametrize("rid,text,fires", CASES)
def test_rule_case(tmp_path, rid, text, fires):
    assert (rid in ids(tmp_path, text)) is fires
