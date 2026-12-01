"""Task 7: growth tests for the access control and credential rules (TSQL-AUTHZ-001..005, TSQL-CRED-001..003)
and for build_facts.

A scan of 4x the input must not take much more than 8x the time (assert_growth, which counts the smaller run as
at least 0.032 s and adds `slack`). Every shape names the table or lookup it guards: a version that reads a
statement, a unit or the file once per hit (the slow versions are timed in the task report) fails it. Lines stay
under 20,000 characters (a longer line is not scanned), so a long statement is written over many lines. The
sizes are chosen so that the bigger run takes about 0.2 s or more."""
from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from checks.sqlcode import tsql_rules
from sql_growth import assert_growth
from tsql_cases import proc, scan_only

EXEC_AS = "  EXECUTE AS USER = 'svc';\n"


def lines(n, make):
    return "".join(make(i) for i in range(n))


def csv(n, make, per_line=8):
    """n items joined by commas, `per_line` to a line"""
    items = [make(i) for i in range(n)]
    return ",\n  ".join(", ".join(items[k:k + per_line]) for k in range(0, n, per_line))


# shape name -> (rule, text of size n, small n, slack): one table lookup or one pass per statement
SHAPES = {
    # AUTHZ-001: the header of each module is read once
    "authz1 many headers": ("TSQL-AUTHZ-001", lambda n: lines(n, lambda i: f"CREATE PROC p{i} WITH EXECUTE AS OWNER AS SELECT 1;\nGO\n"), 1500),
    "authz1 queue with many options": ("TSQL-AUTHZ-001", lambda n: "CREATE QUEUE q WITH ACTIVATION (" + csv(n, lambda i: f"MAX_QUEUE_READERS = {i}") + ", EXECUTE AS OWNER);\nGO\n", 6000),
    "authz1 no GO": ("TSQL-AUTHZ-001", lambda n: lines(n, lambda i: f"CREATE PROC p{i} WITH EXECUTE AS SELF AS SELECT 1;\n"), 2500),
    # AUTHZ-002: the TO list is read once per GRANT
    "authz2 many grants": ("TSQL-AUTHZ-002", lambda n: lines(n, lambda i: f"GRANT SELECT ON t{i} TO public;\n"), 3000),
    "authz2 one long list": ("TSQL-AUTHZ-002", lambda n: "GRANT SELECT ON t TO\n  " + csv(n, lambda i: f"u{i}") + ",\n  public;\nGO\n", 12000),
    "authz2 many rejected": ("TSQL-AUTHZ-002", lambda n: lines(n, lambda i: f"GRANT SELECT ON t TO a{i} WITH GRANT OPTION AS public;\n") + "GRANT SELECT ON t TO guest;\n", 3000),
    # AUTHZ-003: roles, permission lists, and a role in a variable (one table of assignments, bisect)
    "authz3 many calls": ("TSQL-AUTHZ-003", lambda n: lines(n, lambda i: f"EXEC sp_addrolemember N'db_owner', N'u{i}';\n"), 3000),
    "authz3 many add member": ("TSQL-AUTHZ-003", lambda n: lines(n, lambda i: f"ALTER ROLE db_owner ADD MEMBER u{i};\n"), 3000),
    "authz3 long permission list": ("TSQL-AUTHZ-003", lambda n: "GRANT\n  " + csv(n, lambda i: f"SELECT (c{i})") + ",\n  CONTROL SERVER TO app;\nGO\n", 6000),
    "authz3 many variables": ("TSQL-AUTHZ-003", lambda n: "DECLARE @r SYSNAME = N'db_owner';\n" + lines(n, lambda i: f"EXEC sp_addrolemember @r, N'u{i}';\n"), 1500),
    "authz3 many assignments of the variable": ("TSQL-AUTHZ-003", lambda n: "DECLARE @r SYSNAME;\n" + lines(n, lambda i: f"SET @r = N'db_datareader';\nEXEC sp_addrolemember @r, N'u{i}';\n") + "SET @r = N'db_owner';\nEXEC sp_addrolemember @r, N'x';\n", 1500),
    "authz3 many rejected": ("TSQL-AUTHZ-003", lambda n: lines(n, lambda i: f"ALTER ROLE db_datareader DROP MEMBER u{i};\nEXEC sp_addrolemember 'db_datareader', 'u{i}';\n") + "EXEC sp_addrolemember 'db_owner', 'x';\n", 1500),
    # AUTHZ-004: the conditions of a statement are worked out once
    "authz4 many conditions": ("TSQL-AUTHZ-004", lambda n: lines(n, lambda i: f"IF HOST_NAME() = 'h{i}' SELECT 1;\n"), 3000),
    "authz4 one long where": ("TSQL-AUTHZ-004", lambda n: "SELECT 1 FROM t WHERE\n" + "".join(f"  c{i} = {i} AND\n" for i in range(n)) + "  c = HOST_NAME();\nGO\n", 6000),
    "authz4 many calls outside a condition": ("TSQL-AUTHZ-004", lambda n: "SELECT\n" + "".join(f"  HOST_NAME() AS h{i},\n" for i in range(n)) + "  1 AS z FROM t WHERE c = HOST_NAME();\nGO\n", 3000),
    "authz4 deep parentheses": ("TSQL-AUTHZ-004", lambda n: "SELECT 1 FROM t WHERE " + "(\n" * n + "c = HOST_NAME()" + "\n)" * n + ";\nGO\n", 12000),
    "authz4 many case blocks": ("TSQL-AUTHZ-004", lambda n: "SELECT " + "CASE WHEN a = 1 THEN\n" * n + "HOST_NAME()" + "\nEND" * n + " WHERE HOST_NAME() = 'x';\nGO\n", 3000),
    # AUTHZ-005: the brief's shape and others; the REVERT positions are one sorted list
    # the brief's shape: n EXECUTE AS lines, then n REVERT lines (nothing is reported: every one has a REVERT after
    # it, so this one only times the scan); and the same with one more EXECUTE AS at the end (one hit)
    "authz5 n execute as then n revert": ("TSQL-AUTHZ-005", lambda n: proc(EXEC_AS * n + "  REVERT;\n" * n), 3000),
    "authz5 n execute as then n revert then one": ("TSQL-AUTHZ-005", lambda n: proc(EXEC_AS * n + "  REVERT;\n" * n + EXEC_AS), 3000),
    "authz5 n execute as no revert": ("TSQL-AUTHZ-005", lambda n: proc(EXEC_AS * n), 3000),
    "authz5 revert and execute as alternate": ("TSQL-AUTHZ-005", lambda n: proc("  REVERT;\n" + EXEC_AS * 1 + ("  REVERT;\n" + EXEC_AS) * n), 3000),
    "authz5 revert before": ("TSQL-AUTHZ-005", lambda n: proc("  REVERT;\n" * n + EXEC_AS), 10000),
    "authz5 many units": ("TSQL-AUTHZ-005", lambda n: lines(n, lambda i: f"EXECUTE AS USER = 'u{i}';\nSELECT 1;\nGO\n"), 3000),
    "authz5 reverts that are not": ("TSQL-AUTHZ-005", lambda n: proc("  SELECT 1 AS [revert];\n  PRINT 'REVERT';\n" * n + EXEC_AS), 3000),
    # CRED-001: DDL in code, and executed text
    "cred1 many logins": ("TSQL-CRED-001", lambda n: lines(n, lambda i: f"CREATE LOGIN l{i} WITH PASSWORD = 'p{i}';\n"), 3000),
    "cred1 one statement many options": ("TSQL-CRED-001", lambda n: "ALTER LOGIN a WITH\n" + "".join(f"  PASSWORD = 0x01 HASHED,\n" for _ in range(n)) + "  OLD_PASSWORD = 'real';\nGO\n", 6000),
    "cred1 many placeholders": ("TSQL-CRED-001", lambda n: "CREATE LOGIN a WITH\n" + "".join("  PASSWORD = '$(P)',\n" for _ in range(n)) + "  OLD_PASSWORD = 'real';\nGO\n", 12000),
    "cred1 many linked server logins": ("TSQL-CRED-001", lambda n: lines(n, lambda i: f"EXEC sp_addlinkedsrvlogin 's{i}', 'false', NULL, 'u', 'pw{i}';\n"), 1500),
    "cred1 many executed": ("TSQL-CRED-001", lambda n: lines(n, lambda i: f"EXEC(N'CREATE LOGIN l{i} WITH PASSWORD = ''p{i}''');\n"), 1500),
    "cred1 executed variables": ("TSQL-CRED-001", lambda n: lines(n, lambda i: f"DECLARE @s{i} NVARCHAR(MAX) = N'CREATE LOGIN l WITH PASSWORD = ''p{i}''';\nEXEC(@s{i});\n"), 1500),
    "cred1 one run text with many keywords": ("TSQL-CRED-001", lambda n: "EXEC(N'CREATE LOGIN a WITH ' +\n" + "".join("  N'PASSWORD = ''$(P)'' ' +\n" for _ in range(n)) + "  N'OLD_PASSWORD = ''real''');\nGO\n", 4800),
    "cred1 one literal with many keywords": ("TSQL-CRED-001", lambda n: "EXEC(N'CREATE LOGIN a WITH\n" + "PASSWORD = ''''\n" * n + "OLD_PASSWORD = ''real''');\nGO\n", 12000),
    # CRED-002: one table of assignments, parameters and named arguments
    "cred2 many assignments": ("TSQL-CRED-002", lambda n: lines(n, lambda i: f"DECLARE @password{i} NVARCHAR(10) = N'p{i}';\n"), 3000),
    "cred2 one declare with many variables": ("TSQL-CRED-002", lambda n: "DECLARE\n  " + ",\n  ".join(f"@v{i} INT" for i in range(n)) + ",\n  @password NVARCHAR(10) = N'p';\nGO\n", 6000),
    "cred2 many parameters": ("TSQL-CRED-002", lambda n: "CREATE PROC p\n  " + ",\n  ".join(f"@a{i} INT = {i}" for i in range(n)) + ",\n  @token NVARCHAR(10) = 'k'\nAS SELECT 1;\nGO\n", 4500),
    "cred2 many named arguments": ("TSQL-CRED-002", lambda n: "EXEC dbo.p\n  " + ",\n  ".join(f"@a{i} = {i}" for i in range(n)) + ",\n  @password = N'x';\nGO\n", 6000),
    "cred2 many comparisons": ("TSQL-CRED-002", lambda n: lines(n, lambda i: "IF @token = 'a' SELECT 1;\n") + "SET @token = 'x';\n", 3000),
    # CRED-003
    "cred3 many logins": ("TSQL-CRED-003", lambda n: lines(n, lambda i: f"ALTER LOGIN l{i} WITH CHECK_POLICY = OFF;\n"), 3000),
    "cred3 one statement many options": ("TSQL-CRED-003", lambda n: "ALTER LOGIN a WITH\n" + "".join("  CHECK_POLICY = ON,\n" for _ in range(n)) + "  CHECK_EXPIRATION = OFF;\nGO\n", 12000),
}


@pytest.mark.parametrize("name", sorted(SHAPES))
def test_rule_shapes_grow_linearly(name):
    rid, make, small = SHAPES[name]
    one = scan_only(rid)

    def run(text):
        out = one(text)
        assert out.hits or name in NO_HIT, "the scan must find something, or the shape is not what it should be"
        return out
    assert_growth(make, run, small=small, big=4 * small, slack=0.1)


NO_HIT = {"authz5 n execute as then n revert"}


# -- build_facts ----------------------------------------------------------------------------------------
def facts_of(text):
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "x.sql"
        p.write_text(text, encoding="utf-8")
        return tsql_rules.build_facts([p])


FACT_SHAPES = {
    "calls in one file": lambda n: lines(n, lambda i: f"EXEC sys.sp_set_session_context N'k{i}', N'v', 1;\n"),
    "named calls in one file": lambda n: lines(n, lambda i: f"EXEC sp_set_session_context @value = N'v', @read_only = 1, @key = N'k{i}';\n"),
    "calls with the same key": lambda n: lines(n, lambda i: "EXEC sp_set_session_context N'k', N'v', 1;\n"),
    "executed strings": lambda n: lines(n, lambda i: f"EXEC(N'EXEC sp_set_session_context N''k{i}'', N''v'', 1');\n"),
    # fix round 1: every executed text must be known; the variable of each is looked up in its unit
    "n executed texts through variables": lambda n: lines(n, lambda i: f"DECLARE @s{i} NVARCHAR(MAX) = N'SELECT {i}';\nEXEC(@s{i});\n"),
    "n units with the same variable": lambda n: lines(n, lambda i: f"DECLARE @s NVARCHAR(MAX) = N'SELECT {i}';\nEXEC(@s);\nGO\n"),
    "n assignments to one variable": lambda n: "DECLARE @s NVARCHAR(MAX) = N'SELECT 0';\n" + lines(n, lambda i: f"SET @s = N'SELECT {i}';\n") + "EXEC(@s);\n",
    # the text of the variable is as long as the number of times it is run: nothing may be read again for each use
    # (the text stays under 4,000 characters at the big size: a longer chain is cut, so it would not be known)
    "one variable executed n times": lambda n: "DECLARE @s NVARCHAR(MAX) = N'" + "x" * n + "';\n" + "EXEC(@s);\n" * n,
    "n runner calls the index reads": lambda n: lines(n, lambda i: f"EXEC sp_executesql N'SELECT {i}', N'@a int', @a = 1;\n") + "GRANT EXECUTE ON sp_executesql TO app;\n",
    "n runners with known text": lambda n: lines(n, lambda i: f"EXEC sp_executesql N'SELECT {i}';\n"),
    "n known texts with a call": lambda n: lines(n, lambda i: f"EXEC(N'EXEC sp_set_session_context N''k{i}'', N''v'', 0');\n"),
    "executed variables": lambda n: lines(n, lambda i: f"DECLARE @s NVARCHAR(MAX) = N'EXEC sp_set_session_context N''k{i}'', N''v'', 1';\nEXEC(@s);\n"),
    "strings that only mention the name": lambda n: lines(n, lambda i: "PRINT 'sp_set_session_context';\n"),
    "calls passed to another procedure": lambda n: lines(n, lambda i: f"EXEC sp_help sp_set_session_context;\n"),
    "procedure variables": lambda n: "DECLARE @p SYSNAME = N'dbo.other';\n" + "EXEC @p 1;\n" * n,
    "EXEC( ) that mention nothing": lambda n: lines(n, lambda i: f"EXEC(N'SELECT ' + CAST({i} AS NVARCHAR(10)));\n"),
    "calls in comments": lambda n: lines(n, lambda i: "-- EXEC sp_set_session_context N'k', 1;\n"),
    "one long call": lambda n: "EXEC sp_set_session_context\n" + "".join(f"  @x{i} = {i},\n" for i in range(n)) + "  @key = N'k', @value = 1, @read_only = 1;\n",
}


FACT_SIZES = {"calls in comments": 12000, "calls passed to another procedure": 6000, "one long call": 24000,
              "procedure variables": 12000, "n assignments to one variable": 6000, "n units with the same variable": 4000, "n runners with known text": 3000, "one variable executed n times": 900, "strings that only mention the name": 12000}


@pytest.mark.parametrize("name", sorted(FACT_SHAPES))
def test_build_facts_grows_linearly_in_one_file(name):
    make = FACT_SHAPES[name]
    small = FACT_SIZES.get(name, 1500)
    assert_growth(make, facts_of, small=small, big=4 * small, slack=0.1)


def test_build_facts_grows_linearly_in_the_number_of_files():
    def run(n):
        with tempfile.TemporaryDirectory() as d:
            paths = []
            for i in range(n):
                p = Path(d) / f"f{i}.sql"
                p.write_text(f"EXEC sys.sp_set_session_context N'k{i}', N'v', 1;\nEXEC(N'SELECT 1');\n", encoding="utf-8")
                paths.append(p)
            return tsql_rules.build_facts(paths)
    assert_growth(lambda n: n, run, small=500, big=2000, slack=0.1)


def test_build_facts_of_a_file_with_many_calls_gives_every_key():
    facts = facts_of(FACT_SHAPES["calls in one file"](300))
    assert facts.values["readonly_context_keys"] == {f"k{i}" for i in range(300)}
