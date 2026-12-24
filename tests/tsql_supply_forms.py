"""The forms of the supply chain and integrity rules (Task 9): one statement, written in the ways code is written.

`forms(stmt)` gives the same statement as plain code, with other spellings (case, wrapped lines, comments between the
words, tabs, CRLF, no semicolon, a statement before it with no semicolon, inside IF, BEGIN or a module) and as text
that is run (EXEC( ), sp_executesql, a variable, a text split over two literals). `code_forms` are the ones that are code.
The expected answer is worked out from how the text is built, never from the scanner.
"""
from __future__ import annotations

import re


def _wrap(stmt: str) -> str:
    return re.sub(r" +", "\n  ", stmt)


def _comments(stmt: str) -> str:
    return re.sub(r" +", " /* c */ ", stmt)


def _line_comments(stmt: str) -> str:
    return re.sub(r" +", " -- c\n ", stmt)


def _quote(stmt: str) -> str:
    return stmt.replace("'", "''")


def code_forms(stmt: str) -> list[tuple[str, str]]:
    """(label, script) for a statement written as code, with no quote or comment marker of its own."""
    lower, upper = stmt.lower(), stmt.upper()
    return [
        ("plain", stmt + "\nGO\n"),
        ("semicolon", stmt + ";\nGO\n"),
        ("lower", lower + ";\nGO\n"),
        ("upper", upper + ";\nGO\n"),
        ("wrapped", _wrap(stmt) + ";\nGO\n"),
        ("block comments between words", _comments(stmt) + ";\nGO\n"),
        ("line comments between words", _line_comments(stmt) + "\nGO\n"),
        ("tabs", stmt.replace(" ", "\t") + ";\nGO\n"),
        ("crlf", (stmt + ";\nGO\n").replace("\n", "\r\n")),
        ("no GO", stmt + "\n"),
        ("after a statement with no semicolon", "SELECT 1\n" + stmt + "\nGO\n"),
        ("before a statement with no semicolon", stmt + "\nSELECT 1\nGO\n"),
        ("inside IF", "IF 1 = 1\n  " + stmt + "\nGO\n"),
        ("inside BEGIN", "BEGIN\n  " + stmt + ";\nEND\nGO\n"),
        ("inside a module", f"CREATE OR ALTER PROCEDURE dbo.p AS\nBEGIN\n  SET NOCOUNT ON;\n  {stmt};\nEND\nGO\n"),
        ("after a label", "lbl:\n" + stmt + "\nGO\n"),
    ]


def run_forms(stmt: str) -> list[tuple[str, str]]:
    """(label, script) for a statement that is run as text (it may hold quotes: they are doubled here)."""
    q = _quote(stmt)
    half = max(1, len(q) // 2)
    while half < len(q) and (q[half - 1] == "'" or q[half] == "'") and q[half - 1:half + 1] == "''":
        half += 1
    return [
        ("EXEC literal", f"EXEC('{q}');\nGO\n"),
        ("EXEC N literal", f"EXEC (N'{q}')\nGO\n"),
        ("sp_executesql", f"EXEC sp_executesql N'{q}';\nGO\n"),
        ("sp_executesql named", f"EXEC sys.sp_executesql @stmt = N'{q}';\nGO\n"),
        ("variable", f"DECLARE @s NVARCHAR(MAX) = N'{q}';\nEXEC(@s);\nGO\n"),
        ("variable SET", f"DECLARE @s NVARCHAR(MAX);\nSET @s = N'{q}';\nEXEC sp_executesql @s;\nGO\n"),
        ("split literal", f"EXEC('{q[:half]}' + '{q[half:]}');\nGO\n"),
        ("in a module", f"CREATE OR ALTER PROCEDURE dbo.p AS\nBEGIN\n  EXEC('{q}');\nEND\nGO\n"),
    ]


def maybe_forms(stmt: str) -> list[tuple[str, str]]:
    """(label, script) where the text is joined with a parameter: a keyword that is known stays a hit (REVIEW or not),
    never nothing."""
    q = _quote(stmt)
    return [
        ("operand after", f"CREATE PROC dbo.p @p NVARCHAR(50) AS\nBEGIN\n  EXEC('{q} ' + @p);\nEND\nGO\n"),
        ("operand before", f"CREATE PROC dbo.p @p NVARCHAR(50) AS\nBEGIN\n  EXEC(@p + ' {q}');\nEND\nGO\n"),
    ]


# -- the statements of each rule ---------------------------------------------------------------------------------
# (statement, confidence): the confidence a plain statement of code has; a statement that is run as text has the same,
# unless the rule says REVIEW. Each statement is written with no quote or comment marker of its own, so that every
# form above keeps it valid.
POSITIVE = {
    "TSQL-SC-001": [(s, "CONFIRM") for s in (
        "CREATE ASSEMBLY a FROM 'a.dll' WITH PERMISSION_SET = UNSAFE",
        "ALTER ASSEMBLY [a] WITH PERMISSION_SET = EXTERNAL_ACCESS",
        "create assembly a authorization dbo from 0x4d5a with permission_set=unsafe, visibility = on",
        "ALTER ASSEMBLY dbo_lib WITH PERMISSION_SET = UNSAFE, UNCHECKED DATA",
        "CREATE ASSEMBLY [my lib] AUTHORIZATION [dbo] FROM 0x4D5A5000 WITH PERMISSION_SET = EXTERNAL_ACCESS",
        'CREATE ASSEMBLY "Quoted" FROM \'C:/x/y.dll\' WITH PERMISSION_SET = UNSAFE',
        "CREATE ASSEMBLY a FROM 0x00 WITH PERMISSION_SET = Unsafe",
        "ALTER ASSEMBLY a WITH PERMISSION_SET=EXTERNAL_ACCESS, VISIBILITY = OFF",
        "CREATE ASSEMBLY a FROM 'x.dll' WITH VISIBILITY = ON, PERMISSION_SET = UNSAFE",
        "CREATE ASSEMBLY a FROM @bin WITH PERMISSION_SET = UNSAFE",
    )],
    "TSQL-SC-002": [(s, "REVIEW") for s in (
        "EXEC sys.sp_add_trusted_assembly @hash = 0x01",
        "EXEC sp_add_trusted_assembly 0x01, N'lib'",
        "EXECUTE [sys].[sp_add_trusted_assembly] @hash = 0x01, @description = N'x'",
        "EXEC master.sys.sp_add_trusted_assembly @hash = 0x01",
        "EXEC @rc = sys.sp_add_trusted_assembly @hash = 0x01",
        "exec SP_ADD_TRUSTED_ASSEMBLY 0x01",
        "EXEC sp_add_trusted_assembly @hash = @h, @description = @d",
        "EXEC dbo.sp_add_trusted_assembly 0x02",
        "EXEC [sp_add_trusted_assembly] 0x01",
        "EXEC sys.[sp_add_trusted_assembly] @hash = 0x0102030405",
    )],
    "TSQL-SC-003": [(s, "REVIEW") for s in (
        "EXEC sp_execute_external_script @language = N'R', @script = N'x <- 1'",
        "EXEC sys.sp_execute_external_script @language = N'Python', @script = N'print(1)'",
        "EXECUTE sp_execute_external_script N'R', N'x <- 1'",
        "EXEC sp_execute_external_script @language = N'R', @script = N'x <- 1', @input_data_1 = N'SELECT 1'",
        "EXEC [sp_execute_external_script] @language = N'R', @script = N'x'",
        "EXEC @rc = sp_execute_external_script @language = N'R', @script = N'x'",
        "EXEC sp_execute_external_script @language = N'R', @script = @s",
        "exec SP_EXECUTE_EXTERNAL_SCRIPT @language = N'R', @script = N'x <- 1'",
        "EXEC master.sys.sp_execute_external_script @language = N'R', @script = N'x'",
        "EXEC sp_execute_external_script @language = N'Java', @script = N'x', @params = N'@a INT', @a = 1",
    )],
    "TSQL-SC-004": [(s, "CONFIRM") for s in (
        "EXEC sp_addlogin 'app', 'x1'",
        "EXEC sys.sp_addlogin @loginame = 'app', @passwd = 'x1'",
        "EXECUTE master.dbo.sp_addlogin 'app'",
        "EXEC @rc = sp_addlogin 'app'",
        "EXEC sp_password NULL, 'new', 'app'",
        "EXEC sp_password @old = NULL, @new = 'n', @loginame = 'app'",
        "EXEC sp_grantlogin 'app'",
        "EXEC sp_change_users_login 'Auto_Fix', 'app'",
        "EXEC sp_change_users_login @Action = 'Update_One', @UserNamePattern = 'u', @LoginName = 'l'",
        "EXEC sp_makewebtask @outputfile = 'x.htm', @query = 'SELECT 1'",
        "EXEC [sp_addlogin] 'app'",
        "SETUSER 'app'",
        "SETUSER",
        "setuser N'app' WITH NORESET",
        "RAISERROR 50001 'failed'",
        "RAISERROR 50001 N'failed'",
        "raiserror 18000 'x'",
        "CREATE ENDPOINT e STATE = STARTED AS HTTP (PATH = '/x', PORTS = (CLEAR)) FOR SOAP (WEBMETHOD 'm' (NAME = 'db.dbo.p'))",
        "ALTER ENDPOINT e FOR SOAP (BATCHES = ENABLED)",
        "create endpoint e as http (path = '/x') for soap ()",
    )],
    "TSQL-INT-002": [(s, "REVIEW") for s in (
        "CREATE ASSEMBLY [Lib] FROM 0x4D5A",
        "CREATE ASSEMBLY lib FROM 'C:/x/lib.dll'",
        "create assembly lib authorization dbo from 0x00 with permission_set = safe",
        "CREATE ASSEMBLY lib FROM @bin",
        "CREATE ASSEMBLY lib FROM 0x4D5A WITH PERMISSION_SET = UNSAFE",
        "ALTER ASSEMBLY lib FROM 0x4D5A",
        "ALTER ASSEMBLY lib FROM 'x.dll' WITH UNCHECKED DATA",
        "ALTER ASSEMBLY lib ADD FILE FROM 0x00 AS 'f.pdb'",
        'CREATE ASSEMBLY "Lib" FROM 0x00',
        "CREATE ASSEMBLY lib FROM 0x4D5A5000",
    )],
    "TSQL-INT-003": [(s, "REVIEW") for s in (
        "DISABLE TRIGGER trg ON dbo.t",
        "DISABLE TRIGGER ALL ON DATABASE",
        "DISABLE TRIGGER [dbo].[trg] ON ALL SERVER",
        "ALTER TABLE t DISABLE TRIGGER trg",
        "ALTER TABLE dbo.t DISABLE TRIGGER ALL",
        "ALTER TABLE t NOCHECK CONSTRAINT ALL",
        "ALTER TABLE [dbo].[t] NOCHECK CONSTRAINT [fk_x]",
        "alter table t nocheck constraint fk",
        "EXEC sp_MSforeachtable 'ALTER TABLE ? NOCHECK CONSTRAINT ALL'",
        "EXEC sp_msforeachtable @command1 = N'ALTER TABLE ? DISABLE TRIGGER ALL'",
    )],
}

# (statement, where): "all" = every form, "code" = the code forms, "plain" = only the plain script and the module (a
# comment or a text that holds the name: it is nothing in code, and a text that is run holds it in a nested literal)
NEGATIVE = {
    "TSQL-SC-001": [(s, "all") for s in (
        "ALTER ASSEMBLY a WITH PERMISSION_SET = SAFE",
        "CREATE ASSEMBLY a FROM 'a.dll' WITH PERMISSION_SET = SAFE",
        "CREATE ASSEMBLY a FROM 0x4D5A",
        "ALTER ASSEMBLY a WITH VISIBILITY = ON",
        "DROP ASSEMBLY a",
        "ALTER ASSEMBLY a DROP FILE ALL",
        "CREATE ASSEMBLY a FROM 'x' WITH permission_set = safe",
        "ALTER TABLE t ADD c INT",
        "GRANT UNSAFE ASSEMBLY TO l",
        "CREATE ASYMMETRIC KEY k FROM ASSEMBLY a",
        "CREATE ASSEMBLY unsafe_lib FROM 0x00",
        "SELECT name FROM sys.assemblies WHERE permission_set_desc = 'UNSAFE_ACCESS'",
    )] + [("/* ALTER ASSEMBLY a WITH PERMISSION_SET = UNSAFE */", "plain"),
          ("PRINT 'ALTER ASSEMBLY a WITH PERMISSION_SET = UNSAFE'", "plain"),
          ("SELECT 'CREATE ASSEMBLY a FROM 0x00 WITH PERMISSION_SET = EXTERNAL_ACCESS' AS t", "plain")],
    "TSQL-SC-002": [(s, "all") for s in (
        "EXEC sys.sp_drop_trusted_assembly @hash = 0x01",
        "SELECT * FROM sys.trusted_assemblies",
        "GRANT EXECUTE ON sp_add_trusted_assembly TO u",
        "DENY EXECUTE ON sys.sp_add_trusted_assembly TO u",
        "REVOKE EXECUTE ON sp_add_trusted_assembly FROM u",
        "EXEC dbo.sp_add_trusted_assembly_log 1",
        "EXEC my_sp_add_trusted_assembly 1",
        "SELECT 1",
    )] + [("/* EXEC sp_add_trusted_assembly 0x01 */", "plain"),
          ("PRINT 'EXEC sp_add_trusted_assembly 0x01'", "plain"),
          ("SELECT 'sp_add_trusted_assembly' AS n", "plain")],
    "TSQL-SC-003": [(s, "all") for s in (
        "GRANT EXECUTE ANY EXTERNAL SCRIPT TO u",
        "GRANT EXECUTE ON sp_execute_external_script TO u",
        "DENY EXECUTE ON sys.sp_execute_external_script TO u",
        "REVOKE EXECUTE ON sp_execute_external_script FROM u",
        "EXEC sp_execute_external_scripts_log 1",
        "EXEC my_sp_execute_external_script 1",
        "SELECT 1",
        "EXEC sp_configure 'external scripts enabled', 0",
    )] + [("/* EXEC sp_execute_external_script @language = N'R', @script = N'x' */", "plain"),
          ("PRINT 'sp_execute_external_script'", "plain"),
          ("SELECT 'sp_execute_external_script' AS n", "plain")],
    "TSQL-SC-004": [(s, "all") for s in (
        "RAISERROR('failed', 16, 1)",
        "RAISERROR (50001, 16, 1)",
        "RAISERROR(50001, 16, 1) WITH LOG",
        "RAISERROR(@msg, 16, 1)",
        "THROW 50001, 'x', 1",
        "CREATE ENDPOINT e AS TCP (LISTENER_PORT = 4022) FOR DATABASE_MIRRORING (ROLE = ALL)",
        "CREATE ENDPOINT e AS TCP (LISTENER_PORT = 4022) FOR SERVICE_BROKER (AUTHENTICATION = WINDOWS)",
        "CREATE LOGIN app WITH PASSWORD = '$(P)'",
        "ALTER LOGIN app WITH PASSWORD = '$(P)'",
        "ALTER USER u WITH LOGIN = l",
        "EXECUTE AS USER = 'x'",
        "GRANT EXECUTE ON sp_addlogin TO u",
        "DENY EXECUTE ON sys.sp_password TO u",
        "REVOKE EXECUTE ON sp_grantlogin FROM u",
        "EXEC sp_addlogin_log 'a'",
        "EXEC my_sp_password 'a'",
        "SELECT [setuser] FROM t",
        "SELECT t.setuser FROM t",
        "RAISERROR 50001, 16, 1",
    )] + [("/* EXEC sp_addlogin 'a' */", "plain"),
          ("PRINT 'SETUSER x'", "plain"),
          ("SELECT 'RAISERROR 50001 ''x''' AS t", "plain")],
    "TSQL-INT-002": [(s, "all") for s in (
        "ALTER ASSEMBLY lib WITH PERMISSION_SET = SAFE",
        "DROP ASSEMBLY lib",
        "ALTER ASSEMBLY lib WITH VISIBILITY = ON",
        "ALTER ASSEMBLY lib DROP FILE ALL",
        "CREATE ASYMMETRIC KEY k FROM ASSEMBLY lib",
        "GRANT UNSAFE ASSEMBLY TO l",
        "SELECT * FROM sys.assemblies",
    )] + [("/* CREATE ASSEMBLY lib FROM 0x00 */", "plain"),
          ("PRINT 'CREATE ASSEMBLY lib FROM 0x00'", "plain")],
    "TSQL-INT-003": [(s, "all") for s in (
        "ENABLE TRIGGER trg ON dbo.t",
        "ENABLE TRIGGER ALL ON DATABASE",
        "ALTER TABLE t WITH CHECK CHECK CONSTRAINT ALL",
        "ALTER TABLE t CHECK CONSTRAINT fk",
        "ALTER TABLE t WITH NOCHECK ADD CONSTRAINT fk FOREIGN KEY (a) REFERENCES u (a)",
        "CREATE TRIGGER trg ON t AFTER INSERT AS SELECT 1",
        "DROP TRIGGER trg",
        "ALTER TABLE t ADD CONSTRAINT c CHECK (a > 0)",
        "EXEC dbo.disable_trigger_log 1",
        "EXEC sp_MSforeachtable 'ALTER TABLE ? WITH CHECK CHECK CONSTRAINT ALL'",
    )] + [("/* DISABLE TRIGGER trg ON t */", "plain"),
          ("PRINT 'DISABLE TRIGGER trg ON t'", "plain"),
          ("SELECT 'ALTER TABLE t NOCHECK CONSTRAINT ALL' AS t", "plain")],
}


def scripts_for(stmt: str, where: str) -> list[tuple[str, str]]:
    """The scripts to scan for a statement (see NEGATIVE)."""
    if where == "plain":
        return [("plain", stmt + "\nGO\n"),
                ("in a module", f"CREATE OR ALTER PROCEDURE dbo.p AS\nBEGIN\n  SET NOCOUNT ON;\n  {stmt};\nEND\nGO\n")]
    if where == "code":
        return code_forms(stmt)
    return code_forms(stmt) + run_forms(stmt)


# -- INT-001: module headers (one line each; the code forms of a statement) -------------------------------------
INT1_POSITIVE = (
    "CREATE PROCEDURE dbo.p WITH ENCRYPTION AS SELECT 1",
    "ALTER PROC p @a INT WITH RECOMPILE, ENCRYPTION AS SELECT 1",
    "CREATE FUNCTION dbo.f() RETURNS INT WITH ENCRYPTION AS BEGIN RETURN 1 END",
    "CREATE FUNCTION f() RETURNS TABLE WITH SCHEMABINDING, ENCRYPTION AS RETURN (SELECT 1 a)",
    "CREATE TRIGGER t ON dbo.x WITH ENCRYPTION AFTER INSERT AS SELECT 1",
    "CREATE VIEW v WITH ENCRYPTION AS SELECT 1 a",
    "CREATE OR ALTER PROCEDURE p WITH EXECUTE AS OWNER, ENCRYPTION AS SELECT 1",
    "CREATE VIEW v (a) WITH ENCRYPTION, SCHEMABINDING AS SELECT 1 a",
    "CREATE TRIGGER t ON DATABASE WITH ENCRYPTION FOR CREATE_TABLE AS SELECT 1",
    "create procedure p with encryption as select 1",
    "CREATE PROC [dbo].[p] @a NVARCHAR(10) = N'x', @b INT OUTPUT WITH ENCRYPTION, RECOMPILE AS SELECT 1",
    "ALTER FUNCTION dbo.f(@a INT) RETURNS @t TABLE (c INT) WITH ENCRYPTION AS BEGIN RETURN END",
)
INT1_NEGATIVE = (
    "BACKUP DATABASE d TO DISK = 'x' WITH ENCRYPTION (ALGORITHM = AES_256, SERVER CERTIFICATE = c)",
    "ALTER DATABASE d SET ENCRYPTION ON",
    "ALTER DATABASE d SET ENCRYPTION OFF",
    "CREATE DATABASE ENCRYPTION KEY WITH ALGORITHM = AES_256 ENCRYPTION BY SERVER CERTIFICATE c",
    "CREATE TABLE t (c VARBINARY(10) ENCRYPTED WITH (COLUMN_ENCRYPTION_KEY = k))",
    "OPEN SYMMETRIC KEY k DECRYPTION BY CERTIFICATE c",
    "CREATE PROCEDURE p WITH RECOMPILE AS SELECT 1",
    "CREATE PROCEDURE p AS SELECT encryption FROM t",
    "CREATE PROC p AS BEGIN SELECT 1 AS encryption END",
    "CREATE VIEW v AS SELECT encryption FROM t",
    "CREATE PROC p @encryption INT AS SELECT 1",
    "CREATE FUNCTION f() RETURNS INT AS BEGIN RETURN (SELECT COUNT(*) FROM t WITH (NOLOCK)) END",
    "CREATE PROCEDURE p WITH EXECUTE AS OWNER AS SELECT 1",
    "CREATE VIEW v (a, encryption) AS SELECT 1, 2",
)
INT1_PLAIN_NEGATIVE = (
    "-- CREATE PROC p WITH ENCRYPTION AS SELECT 1",
    "/* CREATE PROC p WITH ENCRYPTION AS SELECT 1 */",
    "PRINT 'CREATE PROC p WITH ENCRYPTION AS SELECT 1'",
    "SELECT 'WITH ENCRYPTION' AS t",
)


# -- SC-005: the modules around an sp_execute_external_script call --------------------------------------------
_D = "  DECLARE @s NVARCHAR(MAX) = N'x <- ' + @p;\n"
_D0 = "  DECLARE @s NVARCHAR(MAX) = N'x <- 1';\n"
_R = "EXEC sp_execute_external_script @language = N'R'"
SC5_POSITIVE = (
    _D + f"  {_R}, @script = @s;\n",
    f"  {_R}, @script = N'x <- ' + @p;\n",
    "  DECLARE @s NVARCHAR(MAX) = N'x <- ';\n  SET @s += @p;\n  EXEC sys.sp_execute_external_script @language = N'R', @script = @s;\n",
    _D + "  EXEC sp_execute_external_script N'R', @s;\n",
    _D + f"  {_R}, @script = CAST(@s AS NVARCHAR(MAX));\n",
    _D + "  EXEC sp_execute_external_script @script = (@s), @language = N'R';\n",
    _D + "  EXEC @rc = sp_execute_external_script @language = N'Python', @script = @s, @input_data_1 = N'SELECT 1';\n",
    f"  {_R}, @script = N'x <- ' + QUOTENAME(@p) + @p;\n",
    f"  {_R}, @script = CONCAT(N'x <- ', @p);\n",
    "  DECLARE @s NVARCHAR(MAX);\n  SELECT @s = N'x <- ' + @p;\n  EXEC [sys].[sp_execute_external_script] @language = N'R', @script = @s;\n",
    _D + "  EXECUTE master.sys.sp_execute_external_script @language = N'R', @script = ISNULL(@s, N'');\n",
    _D + "  EXEC sp_execute_external_script @language = N'R'\n    ,@script = @s\n    ,@params = N'@a INT', @a = 1;\n",
    "  DECLARE @s NVARCHAR(MAX);\n  SET @s = N'a'; SET @s = @s + @p;\n  exec sp_execute_external_script @language=N'R', @script=@s;\n",
    _D + f"  EXEC dbo.x; {_R}, @script = @s -- c\n",
    _D + f"  {_R}, @script = @s\n",
    _D + f"  {_R}, @script /* c */ = /* c */ @s;\n",
)
SC5_NEGATIVE = (
    _D0 + f"  {_R}, @script = @s;\n",
    f"  {_R}, @script = N'x <- 1';\n",
    f"  {_R}, @script = N'x <- p', @params = N'@p NVARCHAR(10)', @p = @p;\n",
    _D0 + f"  {_R}, @script = @s, @input_data_1 = N'SELECT 1';\n",
    "  DECLARE @s NVARCHAR(MAX) = N'x <- ' + QUOTENAME(@p);\n  " + f"{_R}, @script = @s;\n",
    "  DECLARE @t NVARCHAR(MAX) = N'a' + @p;\n  " + f"{_R}, @script = N'x <- 1';\n",
    "  DECLARE @s NVARCHAR(MAX) = N'x';\n  SET @s = N'y';\n  " + f"{_R}, @script = @s;\n",
    _D + f"  PRINT @s;\n  {_R}, @script = N'x <- 1';\n",
    "  GRANT EXECUTE ON sp_execute_external_script TO u;\n",
    "  PRINT 'sp_execute_external_script @script = ' + @p;\n",
    "  EXEC sp_execute_external_script_log @script = @p;\n",
    "  SELECT 1;\n",
    f"  {_R}, @script = N'x <- 1', @input_data_1 = N'SELECT 1' + N' FROM t';\n",
    f"  -- {_R}, @script = N'x' + @p\n",
    f"  /* {_R}, @script = N'x' + @p */\n",
)


def body_forms(body: str) -> list[tuple[str, str]]:
    """(label, script) for the lines of a module body: a clean module, the same in lower case, with CRLF, a batch
    with no module and no GO."""
    module = ("CREATE OR ALTER PROCEDURE dbo.p @p NVARCHAR(200)\nAS\nBEGIN\n  SET NOCOUNT ON;\n  SET XACT_ABORT ON;\n"
              + body + "END\nGO\n")
    return [
        ("module", module),
        ("lower", module.lower()),
        ("crlf", module.replace("\n", "\r\n")),
        ("batch", "DECLARE @p NVARCHAR(200);\n" + body + "GO\n"),
        ("batch no GO", "DECLARE @p NVARCHAR(200);\n" + body),
    ]
