"""Task 8: the shapes and the keywords of the growth tests for the settings, auditing and cryptography rules (TSQL-CFG-001..003, TSQL-LOG-001..002,
TSQL-CRYPTO-001..004), in code and in executed text, and timing of hostile input for each new regex.

A scan of 4x the input must not take much more than 8x the time (assert_growth, which counts the smaller run as at
least 0.032 s and adds `slack`). Every shape names the table or the lookup it guards: a version that reads the
statement, the argument list or the run text once for each hit (the slow versions are timed in the task report)
fails it. Lines stay under 20,000 characters (a longer line is not scanned), so a long statement is written over
many lines. The sizes are chosen so that the bigger run takes about 0.2 s or more."""
from __future__ import annotations

import time

from tsql_cases import proc, scan_only


def lines(n, make):
    return "".join(make(i) for i in range(n))


def csv(n, make, per_line=8):
    """n items joined by commas, `per_line` to a line"""
    items = [make(i) for i in range(n)]
    return ",\n  ".join(", ".join(items[k:k + per_line]) for k in range(0, n, per_line))


def ex(sql: str) -> str:
    """One EXEC('...') with every quote of `sql` doubled."""
    return "EXEC(N'" + sql.replace("'", "''") + "');\n"


def wexec(sql: str) -> str:
    """One EXEC('...') of `sql`; each \x01 in it is an unknown operand (`' + @p + '`, put on a line of its own)."""
    return "  EXEC('" + sql.replace("'", "''").replace("\x01", "' + @p +\n  '") + "');\n"


def wproc(sql: str) -> str:
    return proc(wexec(sql))


# shape name -> (rule, text of size n, small n): one table lookup or one pass for each statement or run text
SHAPES = {
    # -- CFG-001 (and the sp_configure half of LOG-002) ------------------------------------------------------------
    "cfg1 many calls": ("TSQL-CFG-001", lambda n: lines(n, lambda i: "EXEC sp_configure 'xp_cmdshell', 1;\n"), 3000),
    "cfg1 many safe calls then one": ("TSQL-CFG-001", lambda n: lines(n, lambda i: "EXEC sp_configure 'xp_cmdshell', 0;\n") + "EXEC sp_configure 'clr enabled', 1;\n", 3000),
    "cfg1 many executed": ("TSQL-CFG-001", lambda n: lines(n, lambda i: ex("sp_configure 'clr enabled', 1")), 2000),
    "cfg1 one statement many calls": ("TSQL-CFG-001", lambda n: "sp_configure 'max server memory (MB)', 1\n" * n + "EXEC sp_configure 'xp_cmdshell', 1;\n", 3000),
    "cfg1 one run text many calls": ("TSQL-CFG-001", lambda n: "EXEC(N'" + "EXEC sp_configure ''xp_cmdshell'', 0;\n" * n + "EXEC sp_configure ''clr enabled'', 1;');\n", 2500),
    "cfg1 blanks after the call": ("TSQL-CFG-001", lambda n: lines(n, lambda i: "EXEC sp_configure 'xp_cmdshell', 1" + " " * 600 + "\n"), 400),
    "cfg1 long argument lists": ("TSQL-CFG-001", lambda n: lines(n, lambda i: "EXEC sp_configure 'xp_cmdshell', 1" + ", 1" * 200 + ";\n"), 400),
    "cfg1 unknown operands": ("TSQL-CFG-001", lambda n: proc(lines(n, lambda i: "  EXEC('sp_configure ''xp_cmdshell'', ' + @p);\n")), 1500),
    # -- CFG-002 ------------------------------------------------------------------------------------------------------
    "cfg2 many databases": ("TSQL-CFG-002", lambda n: lines(n, lambda i: f"ALTER DATABASE d{i} SET TRUSTWORTHY OFF;\n"), 3000),
    "cfg2 one long option list": ("TSQL-CFG-002", lambda n: "ALTER DATABASE d SET\n  " + csv(n, lambda i: "AUTO_CLOSE OFF") + ",\n  TRUSTWORTHY ON;\nGO\n", 6000),
    "cfg2 many safe lists then one": ("TSQL-CFG-002", lambda n: lines(n, lambda i: "ALTER DATABASE d SET RECOVERY SIMPLE, TRUSTWORTHY OFF;\n") + "ALTER DATABASE e SET DB_CHAINING ON;\n", 2500),
    "cfg2 many executed": ("TSQL-CFG-002", lambda n: lines(n, lambda i: ex("ALTER DATABASE d SET TRUSTWORTHY ON")), 2000),
    "cfg2 one run text with many heads": ("TSQL-CFG-002", lambda n: "EXEC(N'" + "ALTER DATABASE d SET TRUSTWORTHY OFF;\n" * n + "ALTER DATABASE e SET TRUSTWORTHY ON;');\n", 2500),
    "cfg2 head in many literals": ("TSQL-CFG-002", lambda n: "PRINT N'" + "ALTER DATABASE d SET TRUSTWORTHY ON ' + \n" * n + "N'x';\n", 3000),
    # -- CFG-003 ------------------------------------------------------------------------------------------------------
    "cfg3 many logins": ("TSQL-CFG-003", lambda n: lines(n, lambda i: f"ALTER LOGIN l{i} ENABLE;\n"), 3000),
    "cfg3 one long with list": ("TSQL-CFG-003", lambda n: "ALTER LOGIN sa WITH\n  " + csv(n, lambda i: "CHECK_POLICY = ON") + ",\n  PASSWORD = 'x1';\nGO\n", 6000),
    "cfg3 many executed": ("TSQL-CFG-003", lambda n: lines(n, lambda i: ex("ALTER LOGIN sa ENABLE")), 2000),
    "cfg3 many disables": ("TSQL-CFG-003", lambda n: lines(n, lambda i: "ALTER LOGIN sa DISABLE;\n") + "ALTER LOGIN sa ENABLE;\n", 3000),
    # -- LOG-001 ------------------------------------------------------------------------------------------------------
    "log1 many drops": ("TSQL-LOG-001", lambda n: lines(n, lambda i: f"DROP SERVER AUDIT a{i};\n"), 3000),
    "log1 many safe alters then one": ("TSQL-LOG-001", lambda n: lines(n, lambda i: "ALTER SERVER AUDIT a WITH (STATE = ON);\n") + "ALTER SERVER AUDIT a WITH (STATE = OFF);\n", 3000),
    "log1 one long with list": ("TSQL-LOG-001", lambda n: "ALTER SERVER AUDIT a WITH (\n  " + csv(n, lambda i: "QUEUE_DELAY = 1000") + ",\n  STATE = OFF);\nGO\n", 6000),
    "log1 many executed": ("TSQL-LOG-001", lambda n: lines(n, lambda i: ex("DROP DATABASE AUDIT SPECIFICATION s")), 2000),
    "log1 other drops": ("TSQL-LOG-001", lambda n: lines(n, lambda i: f"DROP TABLE t{i}; DROP SERVER ROLE r{i};\n") + "DROP SERVER AUDIT a;\n", 2500),
    # -- LOG-002 ------------------------------------------------------------------------------------------------------
    "log2 many traces": ("TSQL-LOG-002", lambda n: lines(n, lambda i: f"EXEC sp_trace_setstatus {i}, 0;\n"), 3000),
    "log2 many safe then one": ("TSQL-LOG-002", lambda n: lines(n, lambda i: f"EXEC sp_trace_setstatus {i}, 1;\n") + "EXEC sp_trace_setstatus 1, 2;\n", 3000),
    "log2 many config": ("TSQL-LOG-002", lambda n: lines(n, lambda i: "EXEC sp_configure 'default trace enabled', 0;\n"), 3000),
    "log2 many executed": ("TSQL-LOG-002", lambda n: lines(n, lambda i: ex("sp_trace_setstatus 1, 0")), 2000),
    "log2 blanks after the call": ("TSQL-LOG-002", lambda n: lines(n, lambda i: "EXEC sp_trace_setstatus 1, 0" + " " * 600 + "\n"), 400),
    # -- CRYPTO-001 ---------------------------------------------------------------------------------------------------
    "crypto1 many calls": ("TSQL-CRYPTO-001", lambda n: lines(n, lambda i: "SELECT HASHBYTES('MD5', c) FROM t;\n"), 3000),
    "crypto1 many safe then one": ("TSQL-CRYPTO-001", lambda n: lines(n, lambda i: "SELECT HASHBYTES('SHA2_256', c) FROM t;\n") + "SELECT HASHBYTES('MD5', c);\n", 3000),
    "crypto1 many calls in one statement": ("TSQL-CRYPTO-001", lambda n: "SELECT\n" + "".join(f"  HASHBYTES('SHA2_256', c{i}),\n" for i in range(n)) + "  HASHBYTES('MD5', c)\nFROM t;\nGO\n", 3000),
    "crypto1 deeply nested calls": ("TSQL-CRYPTO-001", lambda n: "SELECT " + "HASHBYTES('SHA2_256',\n" * n + "c" + ")\n" * n + ";\nGO\n", 3000),
    "crypto1 long first arguments": ("TSQL-CRYPTO-001", lambda n: lines(n, lambda i: "SELECT HASHBYTES(" + "(" * 300 + "'SHA2_256'" + ")" * 300 + ", c);\n"), 150),
    "crypto1 many executed": ("TSQL-CRYPTO-001", lambda n: lines(n, lambda i: ex("SELECT HASHBYTES('MD5', c)")), 2000),
    # -- CRYPTO-002 ---------------------------------------------------------------------------------------------------
    "crypto2 many keys": ("TSQL-CRYPTO-002", lambda n: lines(n, lambda i: f"CREATE SYMMETRIC KEY k{i} WITH ALGORITHM = DES ENCRYPTION BY CERTIFICATE c;\n"), 3000),
    "crypto2 many safe then one": ("TSQL-CRYPTO-002", lambda n: lines(n, lambda i: "CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY CERTIFICATE c;\n") + "CREATE SYMMETRIC KEY j WITH ALGORITHM = RC4 ENCRYPTION BY CERTIFICATE c;\n", 3000),
    "crypto2 one long option list": ("TSQL-CRYPTO-002", lambda n: "CREATE SYMMETRIC KEY k WITH\n  " + csv(n, lambda i: f"IDENTITY_VALUE = 'i{i}'") + ",\n  ALGORITHM = DES;\nGO\n", 6000),
    "crypto2 many other creates": ("TSQL-CRYPTO-002", lambda n: lines(n, lambda i: f"CREATE TABLE t{i} (a INT);\n") + "CREATE SYMMETRIC KEY k WITH ALGORITHM = DES;\n", 3000),
    "crypto2 many executed": ("TSQL-CRYPTO-002", lambda n: lines(n, lambda i: ex("CREATE SYMMETRIC KEY k WITH ALGORITHM = DES ENCRYPTION BY CERTIFICATE c")), 1500),
    # -- CRYPTO-003 ---------------------------------------------------------------------------------------------------
    "crypto3 many calls": ("TSQL-CRYPTO-003", lambda n: lines(n, lambda i: "SELECT ENCRYPTBYPASSPHRASE(N'k1', c) FROM t;\n"), 3000),
    "crypto3 many safe calls then one": ("TSQL-CRYPTO-003", lambda n: lines(n, lambda i: "SELECT ENCRYPTBYPASSPHRASE(@k, N'x') FROM t;\n") + "SELECT ENCRYPTBYPASSPHRASE(N'k1', c);\n", 3000),
    "crypto3 many calls in one statement": ("TSQL-CRYPTO-003", lambda n: "SELECT\n" + "".join(f"  ENCRYPTBYPASSPHRASE(@k, c{i}),\n" for i in range(n)) + "  ENCRYPTBYPASSPHRASE(N'k1', c)\nFROM t;\nGO\n", 3000),
    "crypto3 long first arguments": ("TSQL-CRYPTO-003", lambda n: lines(n, lambda i: "SELECT ENCRYPTBYPASSPHRASE(" + " + ".join(["@k"] * 60) + ", c);\n"), 300),
    "crypto3 many passwords": ("TSQL-CRYPTO-003", lambda n: lines(n, lambda i: "OPEN SYMMETRIC KEY k DECRYPTION BY PASSWORD = 'x1';\n"), 3000),
    "crypto3 many placeholders then one": ("TSQL-CRYPTO-003", lambda n: "ALTER CERTIFICATE c WITH PRIVATE KEY (\n" + "  DECRYPTION BY PASSWORD = '$(P)',\n" * n + "  ENCRYPTION BY PASSWORD = 'x1');\nGO\n", 6000),
    "crypto3 many master keys": ("TSQL-CRYPTO-003", lambda n: lines(n, lambda i: "CREATE MASTER KEY ENCRYPTION BY PASSWORD = 'x1';\n") + "OPEN SYMMETRIC KEY k DECRYPTION BY PASSWORD = 'x1';\n", 3000),
    "crypto3 many executed": ("TSQL-CRYPTO-003", lambda n: lines(n, lambda i: ex("OPEN SYMMETRIC KEY k DECRYPTION BY PASSWORD = 'x1'")), 1500),
    "crypto3 one long mechanism list": ("TSQL-CRYPTO-003", lambda n: "CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY\n  " + ",\n  ".join(f"CERTIFICATE c{i}" for i in range(n)) + ",\n  PASSWORD = 'x1';\nGO\n", 6000),
    "crypto3 one long list of placeholders": ("TSQL-CRYPTO-003", lambda n: "ALTER SYMMETRIC KEY k ADD ENCRYPTION BY\n  " + ",\n  ".join("PASSWORD = '$(P)'" for i in range(n)) + ",\n  PASSWORD = 'x1';\nGO\n", 6000),
    "crypto3 many list statements": ("TSQL-CRYPTO-003", lambda n: lines(n, lambda i: "ALTER SYMMETRIC KEY k ADD ENCRYPTION BY CERTIFICATE c, PASSWORD = '$(P)', CERTIFICATE d;\n") + "ALTER SYMMETRIC KEY k ADD ENCRYPTION BY CERTIFICATE c, PASSWORD = 'x1';\n", 3000),
    "crypto3 many executed lists": ("TSQL-CRYPTO-003", lambda n: lines(n, lambda i: ex("CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY CERTIFICATE c, PASSWORD = 'x1'")), 1500),
    "crypto3 one executed long list": ("TSQL-CRYPTO-003", lambda n: "EXEC(N'CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY\n" + ",\n".join(f"CERTIFICATE c{i}" for i in range(n)) + ",\nPASSWORD = ''x1'';');\nGO\n", 4000),
    "cfg1 many partial names": ("TSQL-CFG-001", lambda n: lines(n, lambda i: "EXEC sp_configure 'cmdshell', 1;\n"), 3000),
    "cfg1 many executed partial names": ("TSQL-CFG-001", lambda n: lines(n, lambda i: ex("sp_configure 'strict', 0")), 2000),
    "crypto3 many encryption by clauses in one statement": ("TSQL-CRYPTO-003", lambda n: "ALTER CERTIFICATE c WITH PRIVATE KEY (\n" + "  ENCRYPTION BY CERTIFICATE a,\n  DECRYPTION BY SYMMETRIC KEY b,\n" * n + "  ENCRYPTION BY PASSWORD = 'x1');\nGO\n", 1500),
    "crypto3 many lists in one statement": ("TSQL-CRYPTO-003", lambda n: "CREATE CERTIFICATE c\n" + "ENCRYPTION BY CERTIFICATE a, PASSWORD = '$(P)', CERTIFICATE b\nWITH SUBJECT = 's'\n" * n + "ENCRYPTION BY CERTIFICATE a, PASSWORD = 'x1'\nGO\n", 1500),
    "crypto3 many lists in one run text": ("TSQL-CRYPTO-003", lambda n: "EXEC(N'" + "ALTER SYMMETRIC KEY k ADD ENCRYPTION BY CERTIFICATE a, PASSWORD = ''$(P)'', CERTIFICATE b;\n" * n + "ALTER SYMMETRIC KEY k ADD ENCRYPTION BY CERTIFICATE a, PASSWORD = ''x1'';');\nGO\n", 1500),
    "crypto3 one very long list of escaped names": ("TSQL-CRYPTO-003", lambda n: "CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY\n  " + ",\n  ".join("CERTIFICATE [a]]b" + str(i) + "]" for i in range(n)) + ",\n  PASSWORD = 'x1';\nGO\n", 6000),
    "crypto3 a list with an unknown operand in each item": ("TSQL-CRYPTO-003", lambda n: proc("  EXEC('CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY CERTIFICATE c' + @p + ',\n" * 1 + "  ' + @p + ', ".join(["CERTIFICATE d" + str(i) for i in range(min(n, 1))]) + "');\n") * n, 1200),
    "crypto3 many with passwords": ("TSQL-CRYPTO-003", lambda n: lines(n, lambda i: "CREATE LOGIN l WITH PASSWORD = 'p1';\n"), 3000),
    # -- CRYPTO-004 ---------------------------------------------------------------------------------------------------
    "crypto4 many calls": ("TSQL-CRYPTO-004", lambda n: lines(n, lambda i: "SELECT PWDENCRYPT(c) FROM t;\n"), 3000),
    "crypto4 many names": ("TSQL-CRYPTO-004", lambda n: lines(n, lambda i: "SELECT my_pwdencrypt(c), PWDENCRYPT_x(c), pwdencrypt FROM t;\n") + "SELECT PWDCOMPARE(c, d);\n", 3000),
    "crypto4 many executed": ("TSQL-CRYPTO-004", lambda n: lines(n, lambda i: ex("SELECT PWDENCRYPT(c)")), 2000),
    # -- an unknown operand inside a word or a name (fix round 3) --------------------------------------------------------
    "wild one name with many operands": ("TSQL-CRYPTO-003", lambda n: wproc("CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY CERTIFICATE c" + "x\x01" * n + ", PASSWORD = 'x1'"), 6000),
    "wild one word with many operands": ("TSQL-CFG-002", lambda n: wproc("ALTER DATABASE d SET TRUST" + "W\x01" * n + "ORTHY ON"), 6000),
    "wild one login name with many operands": ("TSQL-CFG-003", lambda n: wproc("ALTER LOGIN [s" + "x\x01" * n + "a] ENABLE"), 6000),
    "wild one algorithm with many operands": ("TSQL-CRYPTO-002", lambda n: wproc("CREATE SYMMETRIC KEY k WITH ALGORITHM = D" + "E\x01" * n + "S"), 6000),
    "wild one option literal with many operands": ("TSQL-CFG-001", lambda n: wproc("EXEC sp_configure 'xp_" + "c\x01" * n + "md', 1"), 6000),
    "wild one statement with many names": ("TSQL-CRYPTO-003", lambda n: wproc("CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY " + ", ".join("CERTIFICATE c\x01" + str(i) for i in range(n)) + ", PASSWORD = 'x1'"), 3000),
    "wild many statements with a name": ("TSQL-CFG-003", lambda n: proc(lines(n, lambda i: wexec("ALTER LOGIN s\x01a ENABLE"))), 500),
    "wild many statements with a word": ("TSQL-CFG-002", lambda n: proc(lines(n, lambda i: wexec("ALTER DATABASE d SET TRUST\x01WORTHY OFF"))), 500),
    "wild many statements with a state": ("TSQL-LOG-001", lambda n: proc(lines(n, lambda i: wexec("ALTER SERVER AUDIT a WITH (ST\x01TE = ON)"))), 500),
    "wild many statements with an algorithm": ("TSQL-CRYPTO-002", lambda n: proc(lines(n, lambda i: wexec("CREATE SYMMETRIC KEY k WITH ALGORITHM = D\x01S"))), 500),
    "wild many statements with a hash": ("TSQL-CRYPTO-001", lambda n: proc(lines(n, lambda i: wexec("SELECT HASHBYTES('M\x01D5', c)"))), 550),
    "wild many statements with an option": ("TSQL-CFG-001", lambda n: proc(lines(n, lambda i: wexec("EXEC sp_configure 'xp_\x01shell', 1"))), 550),
    "wild many statements with a password word": ("TSQL-CRYPTO-003", lambda n: proc(lines(n, lambda i: wexec("CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY CERTIFICATE c, PASS\x01WORD = 'x1'"))), 400),
    "wild one list with a name in every item": ("TSQL-CRYPTO-003", lambda n: wproc("CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY\n  " + ",\n  ".join("CERTIFICATE [c\x01" + str(i) + "]" for i in range(n)) + ",\n  PASSWORD = 'x1'"), 2000),
    "wild one run text with many statements with a name": ("TSQL-CFG-003", lambda n: wproc("".join("ALTER LOGIN s\x01a ENABLE;\n" for i in range(n))), 4000),
    "wild one run text with many statements with a word": ("TSQL-CRYPTO-003", lambda n: wproc("".join("ALTER SYMMETRIC KEY k ADD ENCRYPTION BY CERTIFICATE c, PASS\x01WORD = 'x1';\n" for i in range(n))), 2000),
    "wild one run text with many statements with an option": ("TSQL-CFG-001", lambda n: wproc("".join("EXEC sp_configure 'xp_\x01shell', 1;\n" for i in range(n))), 4000),
    "wild one run text with many safe statements then a name": ("TSQL-CFG-003", lambda n: wproc("ALTER LOGIN bob ENABLE;\n" * n + "ALTER LOGIN s\x01a ENABLE;"), 2000),
    "wild one run text with many safe statements then a word": ("TSQL-CFG-002", lambda n: wproc("ALTER DATABASE d SET TRUSTWORTHY OFF;\n" * n + "ALTER DATABASE d SET TRUST\x01WORTHY OFF;"), 2000),
    "wild one run text with many safe lists then a name": ("TSQL-CRYPTO-003", lambda n: wproc("ALTER SYMMETRIC KEY k ADD ENCRYPTION BY CERTIFICATE c;\n" * n + "ALTER SYMMETRIC KEY k ADD ENCRYPTION BY CERTIFICATE [c\x01d], PASSWORD = 'x1';"), 2000),
    # a chain is read to 4,000 characters, so one run text holds about 350 operands at most: the cost of a word or name with
    # that many has to stay small when it is repeated in many run texts
    "wild many names with hundreds of operands": ("TSQL-CFG-003", lambda n: proc(lines(n, lambda i: wexec("ALTER LOGIN [s" + "x\x01" * 300 + "a] ENABLE"))), 20),
    "wild many words with hundreds of operands": ("TSQL-CFG-002", lambda n: proc(lines(n, lambda i: wexec("ALTER DATABASE d SET TRUST" + "W\x01" * 300 + "ORTHY ON"))), 20),
    "wild many lists with a name of hundreds of operands": ("TSQL-CRYPTO-003", lambda n: proc(lines(n, lambda i: wexec("ALTER SYMMETRIC KEY k ADD ENCRYPTION BY CERTIFICATE c" + "x\x01" * 300 + ", PASSWORD = 'x1'"))), 20),
    "wild many algorithms with hundreds of operands": ("TSQL-CRYPTO-002", lambda n: proc(lines(n, lambda i: wexec("CREATE SYMMETRIC KEY k WITH ALGORITHM = D" + "E\x01" * 300 + "S"))), 20),
    "wild long words": ("TSQL-CFG-002", lambda n: proc(lines(n, lambda i: wexec("ALTER DATABASE d SET " + "T" * 1500 + "\x01" + "W" * 1500 + " ON"))), 30),
    "wild long names": ("TSQL-CFG-003", lambda n: proc(lines(n, lambda i: wexec("ALTER LOGIN [" + "s" * 1500 + "\x01" + "a" * 1500 + "] ENABLE"))), 30),
}


# the shapes whose small run was under 0.09 s are scaled up, so that a quadratic version clearly fails (see the report)
SCALE = {'crypto3 many encryption by clauses in one statement': 3, 'crypto3 many lists in one statement': 2, 'crypto3 one very long list of escaped names': 2, 'crypto3 one long mechanism list': 2, 'crypto3 one long list of placeholders': 2, 'crypto3 one executed long list': 2, 'cfg1 blanks after the call': 2, 'cfg1 many calls': 2, 'cfg1 one run text many calls': 3,
         'cfg1 one statement many calls': 2, 'cfg2 head in many literals': 2, 'cfg2 one long option list': 2,
         'cfg3 many disables': 2, 'cfg3 many logins': 2, 'cfg3 one long with list': 2, 'crypto1 deeply nested calls': 4,
         'crypto1 many calls in one statement': 2, 'crypto2 many other creates': 2, 'crypto2 one long option list': 2,
         'crypto3 many calls in one statement': 2, 'log1 many drops': 2, 'log1 one long with list': 2,
         'log2 many traces': 2}


LIMIT = 0.5


def timed(rid, text):
    t = time.process_time()
    scan_only(rid)(text)
    return time.process_time() - t


KEYWORD_TEXTS = {
    "TSQL-CFG-001": "sp_configure", "TSQL-CFG-002": "ALTER DATABASE", "TSQL-CFG-003": "ALTER LOGIN",
    "TSQL-LOG-001": "DROP SERVER AUDIT", "TSQL-LOG-002": "sp_trace_setstatus", "TSQL-CRYPTO-001": "HASHBYTES",
    "TSQL-CRYPTO-002": "CREATE SYMMETRIC KEY", "TSQL-CRYPTO-003": "ENCRYPTION BY PASSWORD",
    "TSQL-CRYPTO-004": "PWDENCRYPT",
}
