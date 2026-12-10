"""Growth tests for the string rules of Task 5 (string_context, CMD, PRIV, INT-004)."""
from __future__ import annotations

import pytest

from sql_growth import assert_growth
from tsql_cases import proc, scan_only


# -- Task 5: strings, commands and dynamic DDL ---------------------------------------
# Each shape makes a body of n pieces, with the rules that read it. They cover the cost of
# string_context's tables and lookups: assigning a string to a run variable, a chain of
# copies, the list values of a unit that runs variables, and strings that a rule rejects.
_S5_SHAPES = {
    "assignments then executions": (2000, lambda n: (
        "  DECLARE @s NVARCHAR(MAX);\n" + "  SET @s = N'DROP TABLE t; GRANT CONTROL TO u; EXEC xp_cmdshell ''dir''';\n" * n
        + "  EXEC(@s);\n" * n), ["TSQL-PRIV-002", "TSQL-CMD-001", "TSQL-INT-004"]),
    "chain of copies": (1000, lambda n: (
        "  DECLARE @v0 NVARCHAR(MAX) = N'x';\n"
        + "".join(f"  DECLARE @v{i} NVARCHAR(MAX) = N'DROP TABLE t' + @v{i - 1};\n" for i in range(1, n + 1))
        + f"  EXEC(@v{n});\n"), ["TSQL-PRIV-002"]),
    "list values in a unit that runs variables": (2000, lambda n: (
        "".join(f"  DECLARE @s{i} NVARCHAR(MAX) = N'x';\n  EXEC(@s{i});\n  SELECT N'DROP TABLE t' AS c;\n" for i in range(n))),
        ["TSQL-PRIV-002"]),
    "messages": (4000, lambda n: "  PRINT 'DROP TABLE t; GRANT x; xp_cmdshell; sp_OACreate';\n" * n,
                 ["TSQL-PRIV-002", "TSQL-CMD-002"]),
    "literals run directly": (2000, lambda n: "  EXEC('DROP TABLE ' + @p);\n  EXEC('CREATE PROC ' + @p);\n" * n,
                              ["TSQL-PRIV-002", "TSQL-INT-004"]),
    "calls that may run them": (4000, lambda n: "  EXEC dbo.run_ddl N'DROP TABLE t';\n" * n, ["TSQL-PRIV-002"]),
    "strings in a function": (2000, lambda n: "  EXEC(REPLACE(N'DR' + N'OP TABLE t', N'a', N'b'));\n" * n, ["TSQL-PRIV-002"]),
    "keywords split over literals": (1000, lambda n: "  EXEC('DR' + 'OP ' + 'TABLE t' + @p);\n" * n, ["TSQL-PRIV-002"]),
    "strings that span lines": (4000, lambda n: "  EXEC('SELECT 1;\n    DROP\n   TABLE t');\n" * n, ["TSQL-PRIV-002"]),
    "job steps with a variable subsystem": (1000, lambda n: (
        "  DECLARE @sub NVARCHAR(20);\n" + "  SET @sub = N'TSQL';\n  EXEC msdb.dbo.sp_add_jobstep @job_name = N'j', @subsystem = @sub, @command = N'x';\n" * n),
        ["TSQL-CMD-002"]),
    "partial keywords": (1000, lambda n: "  EXEC(N'DROP ' + @p);\n  DECLARE @s NVARCHAR(MAX) = N'CREATE ';\n  SET @s += @p;\n  EXEC(@s);\n" * n,
                         ["TSQL-PRIV-002", "TSQL-INT-004"]),
    "many CONCAT_WS arguments": (200, lambda n: ("  EXEC(CONCAT_WS(N'', N'DR', N'OP TABLE t'" + ", N'x'" * 20 + ", @p));\n") * n,
                                 ["TSQL-PRIV-002"]),
    "one long CONCAT, keyword first": (16000, lambda n: "  EXEC(CONCAT(N'DR', N'OP TABLE t'" + ",\n N'y'" * n + ", @p));\n  SELECT 1;\n",
                                       ["TSQL-PRIV-002"]),
    "one long CONCAT, keyword last": (16000, lambda n: "  EXEC(CONCAT(N'x'" + ",\n N'y'" * n + ", N'DR', N'OP TABLE t', @p));\n  SELECT 1;\n",
                                      ["TSQL-PRIV-002"]),
    "nested quotes": (1000, lambda n: ("  EXEC(N'" + "''a'' ; DROP TABLE t " * 20 + "');\n") * n, ["TSQL-PRIV-002"]),
    "one long assignment run again and again": (2000, lambda n: (
        "  DECLARE @s NVARCHAR(MAX) = N'x ' + @p" + "\n    + N'CREATE /* c */ PROC x AS ' + @p" * n + ";\n" + "  EXEC(@s);\n" * n), ["TSQL-INT-004"]),
    "many other uses of @subsystem": (1000, lambda n: (
        "  DECLARE @sub NVARCHAR(20) = N'TSQL';\n" + "  SELECT 1 FROM t WHERE c = @sub;\n" * n
        + "  EXEC msdb.dbo.sp_add_jobstep @job_name = N'j', @subsystem = @sub, @command = N'x';\n" * n), ["TSQL-CMD-002"]),
    "parenthesis depth": (16000, lambda n: "  EXEC(" + "(\n" * n + "N'DROP TABLE t'" + ")\n" * n + ");\n", ["TSQL-PRIV-002"]),
    # -- fix round 2: one masked run text per chain. Each shape is built so that a version that
    # rebuilds a run text (its masks, its position map or its keyword list) for each hit or each
    # trigger is not linear: the number of rejected triggers in one run text, or of literals in one
    # group, grows with n up to the engine's cap (200 rejected triggers) and the chain limit.
    "many chains": (500, lambda n: ("  EXEC(N'SELECT 1 -- it''s' + CHAR(10) + N'DROP TABLE t' + @p);\n"
                                    "  EXEC(N'-- a''b' + CHAR(10) + N'CREATE PROC p AS ' + @p);\n") * n,
                    ["TSQL-PRIV-002", "TSQL-INT-004"]),
    "many operands": (50, lambda n: ("  EXEC(CONCAT(N'-- it''s', CHAR(10), N'DR', N'OP TABLE t'" + ", N'x'" * (n * 2) + ", @p));\n") * 150,
                      ["TSQL-PRIV-002"]),
    "one long run text": (50, lambda n: ("  EXEC(N'-- c''d' + CHAR(10)" + " + N'DROP TABLE t;'" * n + " + @p);\n") * 150,
                          ["TSQL-PRIV-002"]),
    "many triggers in one run text": (50, lambda n: ("  EXEC(N'" + "DROPPED " * n + "' + @p);\n") * 150, ["TSQL-PRIV-002"]),
    "many triggers in one run text (GRANT)": (50, lambda n: ("  EXEC(N'" + "GRANTED " * n + "' + @p);\n") * 150, ["TSQL-PRIV-001"]),
    "many triggers in one run text (xp_cmdshell)": (50, lambda n: ("  EXEC(N'" + "xp_cmdshellx " * n + "' + @p);\n") * 150,
                                                    ["TSQL-CMD-001"]),
    "many separate literals": (500, lambda n: ("  DECLARE @r NVARCHAR(MAX) = N'x';\n  EXEC(@r);\n" + "  SELECT N'DROPPED x';\n" * n),
                               ["TSQL-PRIV-002"]),
    # -- fix round 3: plain parentheses (each group is looked into once per level, at most 10 levels
    # unpacked and 64 searched) and the comment regex (no backtracking on `--`)
    "parenthesised operands": (500, lambda n: "  EXEC(N'x ' + (N'DR' + (N'OP TABLE t')) + ((@p)));\n" * n,
                               ["TSQL-PRIV-002", "TSQL-INJ-001"]),
    "deep parentheses in an operand": (250, lambda n: ("  EXEC(N'x ' + " + "(" * n + "N'DROP TABLE t'" + ")" * n + " + @p);\n") * 20,
                                       ["TSQL-PRIV-002", "TSQL-INJ-001"]),
    "many groups in one chain": (100, lambda n: ("  EXEC(N'x '" + " + (N'a' + N'b')" * n + " + @p);\n") * 30,
                                 ["TSQL-PRIV-002", "TSQL-INJ-001"]),
    "many line comments after keywords": (50, lambda n: ("  EXEC(N'DROP " + "-- a " * 12 + "' + @p);\n") * n,
                                          ["TSQL-PRIV-002"]),
    "many literals of one group": (50, lambda n: ("  DECLARE @r NVARCHAR(MAX) = N'x';\n  EXEC(@r);\n"
                                                  + ("  SELECT " + ", ".join(["N'DROPPED x'"] * n) + ";\n") * 150),
                                   ["TSQL-PRIV-002"]),
}


@pytest.mark.parametrize("shape,rid", [(s, r) for s in sorted(_S5_SHAPES) for r in _S5_SHAPES[s][2]])
def test_string_rules_grow_linearly(shape, rid):
    small, make, _rules = _S5_SHAPES[shape]
    assert_growth(lambda n: proc(make(n)), scan_only(rid), small=small, big=4 * small, slack=0.1)
