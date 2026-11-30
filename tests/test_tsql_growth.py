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


def test_all_rules_together_grow_linearly():
    block = "".join(t for r, t, f in CASES if f)

    def run(text):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.sql"
            p.write_text(text, encoding="utf-8")
            return engine.scan_files([p], tsql_rules.RULES, TSQL, tsql_rules.build_facts)
    assert_growth(lambda n: block * n, run, small=100, big=400, slack=0.25, ceiling=20)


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


# -- Task 5: strings, commands and dynamic DDL ---------------------------------------
# Each shape makes a body of n pieces, with the rules that read it. They cover the cost of
# string_context's tables and lookups: assigning a string to a run variable, a chain of
# copies, the list values of a unit that runs variables, and strings that a rule rejects.
_S5_SHAPES = {
    "assignments then executions": (1000, lambda n: (
        "  DECLARE @s NVARCHAR(MAX);\n" + "  SET @s = N'DROP TABLE t; GRANT CONTROL TO u; EXEC xp_cmdshell ''dir''';\n" * n
        + "  EXEC(@s);\n" * n), ["TSQL-PRIV-002", "TSQL-CMD-001", "TSQL-INT-004"]),
    "chain of copies": (1000, lambda n: (
        "  DECLARE @v0 NVARCHAR(MAX) = N'x';\n"
        + "".join(f"  DECLARE @v{i} NVARCHAR(MAX) = N'DROP TABLE t' + @v{i - 1};\n" for i in range(1, n + 1))
        + f"  EXEC(@v{n});\n"), ["TSQL-PRIV-002"]),
    "list values in a unit that runs variables": (1000, lambda n: (
        "".join(f"  DECLARE @s{i} NVARCHAR(MAX) = N'x';\n  EXEC(@s{i});\n  SELECT N'DROP TABLE t' AS c;\n" for i in range(n))),
        ["TSQL-PRIV-002"]),
    "messages": (4000, lambda n: "  PRINT 'DROP TABLE t; GRANT x; xp_cmdshell; sp_OACreate';\n" * n,
                 ["TSQL-PRIV-002", "TSQL-CMD-002"]),
    "literals run directly": (1000, lambda n: "  EXEC('DROP TABLE ' + @p);\n  EXEC('CREATE PROC ' + @p);\n" * n,
                              ["TSQL-PRIV-002", "TSQL-INT-004"]),
    "calls that may run them": (4000, lambda n: "  EXEC dbo.run_ddl N'DROP TABLE t';\n" * n, ["TSQL-PRIV-002"]),
    "keywords split over literals": (1000, lambda n: "  EXEC('DR' + 'OP ' + 'TABLE t' + @p);\n" * n, ["TSQL-PRIV-002"]),
    "strings that span lines": (4000, lambda n: "  EXEC('SELECT 1;\n    DROP\n   TABLE t');\n" * n, ["TSQL-PRIV-002"]),
    "job steps with a variable subsystem": (1000, lambda n: (
        "  DECLARE @sub NVARCHAR(20);\n" + "  SET @sub = N'TSQL';\n  EXEC msdb.dbo.sp_add_jobstep @job_name = N'j', @subsystem = @sub, @command = N'x';\n" * n),
        ["TSQL-CMD-002"]),
    "parenthesis depth": (16000, lambda n: "  EXEC(" + "(\n" * n + "N'DROP TABLE t'" + ")\n" * n + ");\n", ["TSQL-PRIV-002"]),
}


@pytest.mark.parametrize("shape,rid", [(s, r) for s in sorted(_S5_SHAPES) for r in _S5_SHAPES[s][2]])
def test_string_rules_grow_linearly(shape, rid):
    small, make, _rules = _S5_SHAPES[shape]
    assert_growth(lambda n: proc(make(n)), scan_only(rid), small=small, big=4 * small, slack=0.1)
