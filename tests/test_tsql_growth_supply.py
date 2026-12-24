"""Task 9: timing of hostile input for the supply chain and integrity rules and for the signed-assembly facts.
The two regexes of tsql_supply (`_ASSEMBLY_WORD`, `_FROM_KEY`) are linear: each starts at a fixed word, has one blank run
that nothing can give back, and a lookahead of one character. Time is counted with assert_growth (4x input, 8x time)."""
from __future__ import annotations

import pytest

from sql_growth import assert_growth
from tsql_cases import proc, scan_only

RULES = ("TSQL-SC-001", "TSQL-SC-002", "TSQL-SC-003", "TSQL-SC-004", "TSQL-SC-005",
         "TSQL-INT-001", "TSQL-INT-002", "TSQL-INT-003")
HEADS = {
    "TSQL-SC-001": "CREATE ASSEMBLY a FROM 0x01 WITH PERMISSION_SET = UNSAFE;",
    "TSQL-SC-002": "EXEC sp_add_trusted_assembly @hash = 0x01;",
    "TSQL-SC-003": "EXEC sp_execute_external_script @language = N'R', @script = N'x';",
    "TSQL-SC-004": "SETUSER 'x';",
    "TSQL-SC-005": "CREATE ASSEMBLY a FROM 0x01 WITH PERMISSION_SET = UNSAFE;",
    "TSQL-INT-001": "CREATE PROCEDURE p WITH ENCRYPTION AS SELECT 1;",
    "TSQL-INT-002": "CREATE ASSEMBLY a FROM 0x01;",
    "TSQL-INT-003": "ALTER TABLE t WITH NOCHECK ADD CONSTRAINT c CHECK (a > 0);",
}


@pytest.mark.parametrize("rid", RULES)
def test_repeated_statement_grows_linearly(rid):
    head = HEADS[rid]
    assert_growth(lambda n: proc("\n".join([head] * n)), scan_only(rid), small=250, big=1000, slack=0.1)


@pytest.mark.parametrize("rid", RULES)
def test_repeated_comment_markers_blanks_and_quotes_after_the_keyword(rid):
    head = HEADS[rid]
    for sep in (" -- a\n", " /* a */ ", " /* ", " '", " [", " " * 40):
        text = proc((head + sep) * 400)
        assert_growth(lambda n, s=sep: proc((head + s) * n), scan_only(rid), small=100, big=400, slack=0.1)
        assert text


def test_signed_assembly_facts_grow_linearly_on_blanks_and_many_from_keys():
    from checks.sqlcode import tsql_supply
    from tsql_cases import view_of

    def run(text):
        tsql_supply.Signed().add_file(view_of(text))

    assert_growth(lambda n: "FROM" + " " * (n * 50) + "CERTIFICATEX", run, small=1000, big=4000, slack=0.1)
    assert_growth(lambda n: "FROM CERTIFICATE ASSEMBLY " * n, run, small=1000, big=4000, slack=0.1)
    assert_growth(lambda n: "ADD SIGNATURE TO ASSEMBLY::a BY CERTIFICATE c; " * n, run, small=500, big=2000, slack=0.1)
    assert_growth(lambda n: "DROP CERTIFICATE k; DROP LOGIN l; DROP SIGNATURE FROM ASSEMBLY::a BY CERTIFICATE c; " * n,
                  run, small=500, big=2000, slack=0.1)
    assert_growth(lambda n: "DROP" + " " * (n * 50) + "CERTIFICATEX", run, small=1000, big=4000, slack=0.1)
    assert_growth(lambda n: "USE d; CREATE ASSEMBLY a FROM 0x00; ADD SIGNATURE TO ASSEMBLY::a BY CERTIFICATE c; " * n,
                  run, small=500, big=2000, slack=0.1)
