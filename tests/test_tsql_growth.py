"""Growth and long-line timing tests for every T-SQL rule."""
from __future__ import annotations

import re
import tempfile
import time
from pathlib import Path

import pytest

from checks.sqlcode import engine, tsql_rules
from checks.sqlcode.tsql_dialect import TSQL
from sql_growth import assert_growth
from tsql_cases import CASES, SPEC, first_positive, proc, scan_only


# -- Growth ---------------------------------------------------------------------
@pytest.mark.parametrize("rid", sorted(SPEC))
@pytest.mark.parametrize("go", ["with GO", "no GO"])
def test_each_rule_grows_linearly(rid, go):
    text = first_positive(rid)
    if go == "no GO":
        text = re.sub(r"(?m)^GO\r?\n", "", text)
    assert_growth(lambda n: text * n, scan_only(rid), small=1000, big=4000, slack=0.1)


@pytest.mark.parametrize("rid", sorted(SPEC))
def test_long_line_is_fast(rid):
    line = first_positive(rid).replace("\n", " ")
    text = line * (19000 // len(line))
    assert len(text) <= 19000
    t0 = time.process_time()
    scan_only(rid)(text)
    assert time.process_time() - t0 < 1


# Task 8: with 32 rules the one test over every positive case took 19 s of its 20 s ceiling (12.5 s with 23 rules; the
# engine searches the text once for each rule and statement), so it is split by rule group: each group is scanned
# with its own rules over its own cases, with the sizes, the ceiling and the slack the one test had (x100 and x400,
# ceiling 20, slack 0.25), and one shorter test runs every rule together.
GROUPS = {
    "injection, commands and integrity": ("INJ", "CMD", "PRIV", "INT"),
    "errors and logging": ("EXC", "LOG"),
    "access, credentials, network and data exposure": ("AUTHZ", "CRED", "NET", "XSS", "DATA", "CONSUME"),
    "settings, audit, cryptography and supply chain": ("CFG", "CRYPTO", "SC"),
}
_SETTINGS_GROUP = "settings, audit, cryptography and supply chain"
GROUP_OF_ID = {"TSQL-LOG-001": _SETTINGS_GROUP, "TSQL-LOG-002": _SETTINGS_GROUP, "TSQL-LOG-003": "errors and logging"}


def group_of(rid):
    if rid in GROUP_OF_ID:
        return GROUP_OF_ID[rid]
    (name,) = [g for g, fams in GROUPS.items() if rid.split("-")[1] in fams]
    return name


def _scan_with(rules):
    def run(text):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.sql"
            p.write_text(text, encoding="utf-8")
            return engine.scan_files([p], rules, TSQL, tsql_rules.build_facts)
    return run


def test_every_rule_and_every_case_is_in_exactly_one_group():
    assert {group_of(r.id) for r in tsql_rules.RULES} == set(GROUPS)
    assert sorted(r.id for g in GROUPS for r in tsql_rules.RULES if group_of(r.id) == g) == sorted(r.id for r in tsql_rules.RULES)
    assert all(rid in SPEC for rid, _t, _f in CASES)


@pytest.mark.parametrize("group", sorted(GROUPS))
def test_each_rule_group_grows_linearly(group):
    block = "".join(t for r, t, f in CASES if f and group_of(r) == group)
    rules = [r for r in tsql_rules.RULES if group_of(r.id) == group]
    assert block and rules
    assert_growth(lambda n: block * n, _scan_with(rules), small=100, big=400, slack=0.25, ceiling=20)


def test_all_rules_together_grow_linearly():
    block = "".join(t for r, t, f in CASES if f)
    assert_growth(lambda n: block * n, _scan_with(tsql_rules.RULES), small=25, big=100, slack=0.25, ceiling=20)


# -- Growth of the new lookups -----------------------------------------------------
_ASSIGN = "  DECLARE @s NVARCHAR(MAX) = N'a' + @p;\n"
_NEW_SHAPES = {
    "wrapper depth": lambda n: _ASSIGN + "  EXEC(" + "CAST(\n" * n + "@s" + " AS NVARCHAR(MAX))\n" * n + ");\n",
    "paren depth": lambda n: _ASSIGN + "  EXEC(" + "(\n" * n + "@s" + ")\n" * n + ");\n",
    "coalesce args": lambda n: _ASSIGN + "  EXEC(COALESCE(" + ",\n".join(f"@a{i}" for i in range(n)) + ",@s));\n",
    "isnull chain": lambda n: _ASSIGN + "  EXEC(" + "ISNULL(\n" * n + "@s" + ", N'')\n" * n + ");\n",
    "declarations and conversions": lambda n: (
        "  DECLARE @v INT;\n  DECLARE @s NVARCHAR(MAX);\n"
        + "  SET @s = N'a' + CAST(@v AS NVARCHAR(10));\n  DECLARE @v INT;\n" * n + "  EXEC(@s);\n"),
    "many conversions in assignments": lambda n: (
        "  DECLARE @v INT, @s NVARCHAR(MAX);\n"
        + "  SET @s = N'a' + CONVERT(NVARCHAR(10), @v);\n  EXEC(@s);\n" * n),
}


@pytest.mark.parametrize("rid", ["TSQL-INJ-003", "TSQL-INJ-004"])
@pytest.mark.parametrize("shape", sorted(_NEW_SHAPES))
def test_new_lookups_grow_linearly(rid, shape):
    make = _NEW_SHAPES[shape]
    assert_growth(lambda n: proc(make(n)), scan_only(rid), small=4000, big=16000, slack=0.1)
