"""T-SQL rule set: the Rule list, the post-checks they name, and scan_project.
The injection rules (TSQL-INJ-001..005) know EXEC( ), sp_executesql and the variables
that feed them; the table behind them is in tsql_index.py. TSQL-INT-004 reads the SQL text
for CREATE/ALTER of a module; TSQL-CMD-* and TSQL-PRIV-* read inside strings, and ask the
index what happens to the string (string_context: code, executed, maybe or inert). The
engine is in engine.py and the profile in tsql_dialect.py.

Patterns match only a short trigger (EXEC(, sp_executesql, a literal ending in FROM ...
joined with +); everything else is a post-check answering from the index with bisect.
"""
from __future__ import annotations

import bisect
import re
from dataclasses import dataclass
from pathlib import Path

from checks.sqlcode.common import PII_COLUMNS, FlowSpec, in_string, reaches_unvalidated_sink, unit_span
from checks.sqlcode import tsql_access, tsql_errors, tsql_network, tsql_settings, tsql_supply
from checks.sqlcode.dialect import classify_project
from checks.sqlcode.engine import (
    POST_CHECKS, FileView, ProjectFacts, Rule, ScanOutcome, SqlHit, build_file_view, scan_files, view_statement_spans,
)
from checks.sqlcode.files import read_sql_text
from checks.sqlcode.tsql_dialect import _OBJECT_TYPES, TSQL, tsql_tokens
from checks.sqlcode.tsql_index import (
    JOIN as _JOIN, RUNNERS, Assignment, Chain, Run, index, parse_chain, register_kind, split_word as _split_word,
)

UNRESOLVED_NOTE = "The concatenation could not be fully resolved; confirm what reaches this string."
JOB_STEP_NOTE = "This job step is passed by position; confirm which argument is @command."
_JOB_STEPS = frozenset(("sp_add_jobstep", "sp_update_jobstep"))
NUMERIC_NOTE = ("Only numeric or uniqueidentifier conversions are concatenated, which cannot carry a quote; "
                "confirm the declared types.")

MAYBE_NOTE = "The string is passed to a procedure that may execute it."
REFERENCE_NOTE = "The name appears here but not as a call the index can place; confirm whether it is run."
PARTIAL_NOTE = "The rest of this statement is added separately; confirm what it does."
NESTED_NOTE = "The keyword is inside a quoted literal in the run text; it may be data or nested dynamic SQL."
COMMENT_NOTE = ("The keyword is inside a comment in the run text; an unknown operand could end the comment, "
                "so confirm whether it runs.")
NOT_START_NOTE = "The keyword is not at the start of a statement in this string; confirm that it is run."
AFTER_CUT_NOTE = ("The text before this was not read (the chain is cut at the length limit), so nothing is "
                  "excused here (GRANT, DENY, REVOKE, sp_configure, a safe job-step value); confirm what this text is.")
EXCUSE_NOTE = ("A comment with an unknown operand sits between GRANT, DENY, REVOKE or sp_configure and the "
               "name, so it is not known that the name is only granted or configured; confirm whether it is called.")

_EXEC_TRIGGER = r"\bEXEC(?:UTE)?\s*\("
# every procedure that runs SQL text (RUNNERS in tsql_index.py)
_SP_TRIGGER = (r"\bsp_(?:executesql|prepare|prepexec|msforeachdb|msforeachtable"
               r"|add_jobstep|update_jobstep|sqlexec|cursoropen|cursorprepare|cursorprepexec)\b")

# Run-time text can be split over literals: 'DR' + 'OP TABLE ' is DROP TABLE. The engine only
# sees the source, so a trigger for a word in a string lets a join stand between any two
# letters: up to three literal boundaries (`' + N'`, `', '`, `' + N'' + N'`), each with up to
# 120 characters that are not quotes or letters (white space, masked comments, `+`, `,`,
# parentheses, digits) or the words N, CHAR, NCHAR, CONCAT and CONCAT_WS (`' + CHAR(79) + '`,
# `', CONCAT('`). It matches at the first letter, which is the source position of the keyword;
# the post-check then decides from the run text, so a join that is not one (separate call
# arguments, an operand the run text cannot join) rejects the trigger.
_BOUND = r"(?<![\w@$#])"


# What the engine looks for, as patterns on the source. The trigger for a keyword matches at its
# first letter (where the hit is reported). A keyword the trigger cannot see in the source
# (letters made with CHAR(n), a join over more than the bounds above)
# is found from the place where the text is run instead: EXEC( and the runners, which are also
# the triggers of TSQL-INT-004. That trigger only passes for a keyword that the one at the
# first letter cannot see, so a keyword that both can see is reported once, on its own line.
_T_XP = _BOUND + _split_word("xp_cmdshell")
_T_OA = _BOUND + _split_word("sp_OACreate")
_T_JOB = _BOUND + _split_word("sp_add_jobstep") + "|" + _BOUND + _split_word("sp_update_jobstep")
_T_PRIV1 = _BOUND + "(?:" + _split_word("GRANT") + "|" + _split_word("ALTER") + ")"
_T_PRIV2 = _BOUND + "(?:" + _split_word("DROP") + "|" + _split_word("TRUNCATE") + ")"
# TSQL-CRED-001: the words that introduce a secret (PASSWORD also ends OLD_PASSWORD, but the lookbehind of
# _BOUND stops a match after `_`), the sp_addlinkedsrvlogin that takes it by position, and @rmtpassword
_T_CRED = (_BOUND + "(?:" + "|".join(_split_word(w) for w in ("PASSWORD", "OLD_PASSWORD", "SECRET",
                                                               "sp_addlinkedsrvlogin"))
           + "|@" + _split_word("rmtpassword") + ")")
# sp_set_session_context in a string (the project facts)
_T_SSC = _BOUND + _split_word("sp_set_session_context")
_SP_NONJOB = (r"\bsp_(?:executesql|prepare|prepexec|msforeachdb|msforeachtable"
              r"|sqlexec|cursoropen|cursorprepare|cursorprepexec)\b")
# Task 8: the keywords of the settings, auditing and cryptography rules (the head of a statement, a procedure or a call)
_T_SPCFG = _BOUND + _split_word("sp_configure")
_T_TRACE = _BOUND + _split_word("sp_trace_setstatus")
_T_ALTER = _BOUND + _split_word("ALTER")
_T_DROP_ALTER = _BOUND + "(?:" + _split_word("DROP") + "|" + _split_word("ALTER") + ")"
_T_CREATE = _BOUND + _split_word("CREATE")
_T_HASH = _BOUND + _split_word("HASHBYTES")
_T_PWDFN = _BOUND + "(?:" + _split_word("PWDENCRYPT") + "|" + _split_word("PWDCOMPARE") + ")"
_T_PASSPHRASE = _BOUND + "(?:" + _split_word("ENCRYPTBYPASSPHRASE") + "|" + _split_word("DECRYPTBYPASSPHRASE") + ")"
_T_PASSWORD = _BOUND + _split_word("PASSWORD")
_T_ENCBY = _BOUND + "(?:" + _split_word("ENCRYPTION") + "|" + _split_word("DECRYPTION") + ")"
# Task 9: the keywords of the supply chain and code integrity rules
_T_CA = _BOUND + "(?:" + _split_word("CREATE") + "|" + _split_word("ALTER") + ")"
_T_DISABLE = _BOUND + "(?:" + _split_word("DISABLE") + "|" + _split_word("NOCHECK") + ")"
_T_TRUSTED = _BOUND + _split_word("sp_add_trusted_assembly")
_T_EXTSCRIPT = _BOUND + _split_word("sp_execute_external_script")
# the procedures of TSQL-SC-004 that are called by name (the other forms are statements: SETUSER, RAISERROR n 'text',
# CREATE ENDPOINT ... FOR SOAP)
_DEPRECATED_NAMES = ("sp_makewebtask", "sp_addlogin", "sp_password", "sp_grantlogin", "sp_change_users_login")
_T_DEPRECATED = _BOUND + "(?:" + "|".join(_split_word(n) for n in _DEPRECATED_NAMES) + ")"
_T_SETUSER = _BOUND + _split_word("SETUSER")
_T_RAISERROR = _BOUND + _split_word("RAISERROR")
# Task 10: the keywords of the network, mail and file rules (NET-001..003) and the plain names of the others
_NET_FILE_NAMES = ("xp_dirtree", "xp_fileexist", "xp_subdirs")
_T_REST = _BOUND + _split_word("sp_invoke_external_rest_endpoint")
_T_OAMETHOD = _BOUND + _split_word("sp_OAMethod")
_T_OPENDS = _BOUND + _split_word("OPENDATASOURCE")
_T_OPENROWSET = _BOUND + _split_word("OPENROWSET")
_T_OPENQUERY = _BOUND + _split_word("OPENQUERY")
_T_BULK = _BOUND + _split_word("BULK")
_T_FILEFN = _BOUND + "(?:" + "|".join(_split_word(n) for n in _NET_FILE_NAMES) + ")"
_NOT_WORD = r"(?<![\w@$#])"
_SITE =_EXEC_TRIGGER + "|" + _SP_TRIGGER
_SITE_NONJOB = _EXEC_TRIGGER + "|" + _SP_NONJOB


RULES: list[Rule] = [
    # -- Code integrity (before the injection rules: it wins the line) -----------------
    Rule("TSQL-INT-004", "Code Integrity", "HIGH",
         "Dynamic CREATE or ALTER of a procedure, function, trigger or assembly",
         "(?i)" + _EXEC_TRIGGER + "|" + _SP_TRIGGER,
         "Do not build the text of a module from input at run time; deploy modules from "
         + "source control. If a name must be dynamic, validate it against a list and wrap it "
         + "in QUOTENAME().",
         match_statement=True,
         post_check="tsql_dynamic_module",
         block_note="The SQL text run here creates or alters a module and joins a non-literal operand."),

    # -- SQL Injection ----------------------------------------------------------------
    Rule("TSQL-INJ-001", "SQL Injection", "HIGH",
         "EXEC( ) with a concatenated, non-literal string",
         "(?i)" + _EXEC_TRIGGER,
         "Build the SQL with sp_executesql and parameters instead of concatenating values "
         + "into EXEC( ); wrap any dynamic identifier in QUOTENAME().",
         match_statement=True,
         post_check="tsql_exec_chain_tainted",
         block_note="A non-literal operand is concatenated into the string run by EXEC( )."),

    Rule("TSQL-INJ-002", "SQL Injection", "HIGH",
         "sp_executesql statement built by concatenation",
         "(?i)" + _SP_TRIGGER,
         "The statement argument of sp_executesql (or another runner) is a concatenation with a non-literal "
         + "operand; pass the values as parameters and wrap identifiers in QUOTENAME(). "
         + "(sp_executesql cannot take an expression, so this only matches code that "
         + "would not compile; TSQL-INJ-003 covers the working two-statement form.)",
         match_statement=True,
         post_check="tsql_spexec_chain_tainted",
         block_note="A non-literal operand is concatenated into the statement text of "
                    + "sp_executesql."),

    Rule("TSQL-INJ-003", "SQL Injection", "HIGH",
         "Dynamic SQL variable built by concatenating a non-literal",
         "(?i)" + _EXEC_TRIGGER + "|" + _SP_TRIGGER,
         "The variable run by EXEC(@v) or sp_executesql is assigned, somewhere in this "
         + "unit, from a + chain with a non-literal operand (the two-statement form of "
         + "TSQL-INJ-001/002). Pass values as sp_executesql parameters and wrap dynamic "
         + "identifiers in QUOTENAME().",
         match_statement=True,
         post_check="tsql_executed_var_tainted",
         block_note="Assignment found in this unit that concatenates a non-literal into "
                    + "this variable."),

    Rule("TSQL-INJ-004", "SQL Injection", "MEDIUM",
         "EXEC or sp_executesql run a variable (verify taint)",
         r"(?i)\bEXEC(?:UTE)?\s*[(@]|" + _SP_TRIGGER,
         "The SQL text is a variable, not a literal; trace every assignment to it and "
         + "confirm no unsanitised input reaches it.",
         confidence="REVIEW",
         match_statement=True,
         post_check="tsql_runs_variable"),

    Rule("TSQL-INJ-005", "SQL Injection", "HIGH",
         "Dynamic identifier built with + and no QUOTENAME",
         # a literal ending in FROM / INTO / UPDATE / JOIN / TABLE (with an optional
         # `[`, `"` or `schema.`) followed by +; the post-check reads what is joined on
         r"(?i)\b(?:FROM|INTO|UPDATE|JOIN|TABLE)\s+(?:[\[\"]?\w+[\]\"]?\s*\.\s*)?[\[\"]?'\s*\+",
         "Table and column names inserted dynamically must go through QUOTENAME() (or be "
         + "checked against a list) to prevent identifier injection.",
         confidence="REVIEW",
         match_in_strings=True,
         match_statement=True,
         post_check="tsql_unquoted_identifier",
         block_note="No QUOTENAME call found in this unit -- the dynamic identifier "
                    + "appears unvalidated."),

    # -- Command execution ------------------------------------------------------------
    Rule("TSQL-CMD-001", "Command Execution", "HIGH",
         "xp_cmdshell runs an operating-system command",
         "(?i)" + _T_XP + "|" + _SITE,
         "Do not call xp_cmdshell from application code: it runs commands as the SQL Server "
         + "service account. Use a SQL Agent job step with a proxy, or do the work outside the database.",
         match_in_strings=True, match_statement=True,
         post_check="tsql_cmd_name",
         block_note="xp_cmdshell is called here, directly or in SQL text that is run."),

    Rule("TSQL-CMD-002", "Command Execution", "HIGH",
         "sp_OACreate, or a job step that runs CmdExec, PowerShell or ActiveScripting",
         "(?i)" + _T_OA + "|" + _T_JOB + "|" + _SITE_NONJOB,
         "OLE Automation procedures and CmdExec, PowerShell and ActiveScripting job steps run "
         + "code outside the database engine; remove them or restrict who can reach them.",
         confidence="REVIEW",
         match_in_strings=True, match_statement=True,
         post_check="tsql_cmd_002",
         block_note="Code outside the database engine is started here."),

    # -- Privilege escalation in dynamic SQL ------------------------------------------
    Rule("TSQL-PRIV-001", "Privilege Escalation", "HIGH",
         "Dynamic SQL grants permissions or changes role membership",
         "(?i)" + _T_PRIV1 + "|" + _SITE,
         "Do not run GRANT, ALTER ROLE or ALTER SERVER ROLE from dynamic SQL built from input; "
         + "grant permissions in deployment scripts.",
         match_in_strings=True, match_statement=True,
         post_check="tsql_priv_001",
         block_note="The SQL text run here changes permissions or role membership."),

    Rule("TSQL-PRIV-002", "Privilege Escalation", "HIGH",
         "Dynamic SQL drops an object or truncates a table",
         "(?i)" + _T_PRIV2 + "|" + _SITE,
         "Do not run DROP or TRUNCATE TABLE from dynamic SQL built from input; validate the "
         + "object name against a list and wrap it in QUOTENAME().",
         match_in_strings=True, match_statement=True,
         post_check="tsql_priv_002",
         block_note="The SQL text run here drops an object or truncates a table."),

    # -- Error handling and secrets in output (tsql_errors.py): the pattern is one short word and the
    # post-check answers from tables built once per file --------------------------------------------
    Rule("TSQL-EXC-001", "Exception Handling", "HIGH",
         "Empty CATCH block -- swallows every error",
         r"(?i)\bCATCH\b",
         "A CATCH block that does nothing hides failures and security events; re-raise with THROW, "
         + "or log the error and then re-raise.",
         post_check="tsql_catch_empty",
         block_note="The CATCH body is empty once comments, `;`, `SELECT NULL` and `RETURN` are removed."),

    Rule("TSQL-EXC-002", "Exception Handling", "HIGH",
         "CATCH block without THROW, RAISERROR or error logging",
         r"(?i)\bCATCH\b",
         "Catching an error without re-raising or logging it hides the failure; add THROW, a RAISERROR "
         + "with a severity of 11 or more, or a call that logs the error (a procedure with log, error, "
         + "audit or trace as a word in its name, xp_logevent, RAISERROR ... WITH LOG, or an INSERT into a "
         + "log table).",
         confidence="REVIEW",
         post_check="tsql_catch_unsafe",
         block_note="No THROW, effective RAISERROR or logging was found in this CATCH body."),

    Rule("TSQL-EXC-003", "Exception Handling", "MEDIUM",
         "Error text returned to the caller (SELECT, PRINT or an OUTPUT parameter)",
         r"(?i)(?<![\w@$#.])ERROR_(?:MESSAGE|PROCEDURE|LINE)(?![\w@$#])",
         "Return a generic message to the caller and log the detail (ERROR_MESSAGE(), ERROR_PROCEDURE(), "
         + "ERROR_LINE()) on the server; database error text discloses schema, object and query details.",
         post_check="tsql_error_text",
         block_note="ERROR_MESSAGE(), ERROR_PROCEDURE() or ERROR_LINE() reaches the caller here."),

    Rule("TSQL-EXC-004", "Exception Handling", "MEDIUM",
         "BEGIN TRAN in a unit with neither TRY/CATCH nor SET XACT_ABORT ON",
         r"(?i)\bBEGIN\b",
         "Without TRY/CATCH or SET XACT_ABORT ON, a run-time error can leave the transaction open with "
         + "its locks held; set XACT_ABORT ON before BEGIN TRAN, or wrap the transaction in TRY/CATCH.",
         confidence="REVIEW",
         post_check="tsql_begin_tran",
         block_note="No BEGIN TRY and no SET XACT_ABORT ON before it in this unit."),

    Rule("TSQL-LOG-003", "Audit & Logging", "MEDIUM",
         "Secret written to the output, a message or a log table",
         r"(?i)(?<![\w@$#.])(?:PRINT|RAISERROR|THROW|INSERT)(?![\w@$#])",
         "Passwords, tokens and keys end up readable in logs and output; log an identifier or a masked "
         + "value, never the secret.",
         post_check="tsql_secret_output",
         block_note="A secret-named operand is in the output of this statement."),

    # -- Access control and credentials (tsql_access.py; the executed-text half of CRED-001 and the
    # project facts are below): each pattern is one short word, the post-check answers from tables ---
    Rule("TSQL-AUTHZ-001", "Execution Context", "MEDIUM",
         "Module header runs as OWNER, SELF or a named user (EXECUTE AS)",
         r"(?i)\bEXEC(?:UTE)?\s+AS\b",
         "A module that runs EXECUTE AS OWNER, SELF or a named user gives every caller that user's "
         + "permissions inside the module; keep the module small, validate every parameter, and prefer "
         + "EXECUTE AS CALLER with a permission granted to a role.",
         confidence="REVIEW",
         match_statement=True,
         post_check="tsql_exec_as_header",
         block_note="EXECUTE AS in the header of a procedure, function, trigger or queue is not CALLER."),

    Rule("TSQL-AUTHZ-002", "Grants", "HIGH",
         "GRANT to public or guest -- exposed to every login or user",
         r"(?i)\bGRANT\b",
         "A permission granted to public is held by every login and database user, and guest is open to "
         + "any login; grant to a role or a named principal and revoke the grant from public.",
         match_statement=True,
         post_check="tsql_grant_public",
         block_note="public or guest is in the TO list of this GRANT."),

    Rule("TSQL-AUTHZ-003", "Grants", "HIGH",
         "Member added to a privileged role, or CONTROL SERVER, IMPERSONATE ANY LOGIN or ALTER ANY LOGIN granted",
         r"(?i)\b(?:GRANT|MEMBER|sp_addrolemember|sp_addsrvrolemember)\b",
         "sysadmin, securityadmin, db_owner and db_securityadmin can take over the server or the database, "
         + "and so can CONTROL SERVER, IMPERSONATE ANY LOGIN and ALTER ANY LOGIN; give an application account "
         + "only the object permissions it needs.",
         match_statement=True,
         post_check="tsql_privileged_grant",
         block_note="A privileged role gets a member, or a server-level permission is granted here."),

    Rule("TSQL-AUTHZ-004", "Client-Controlled Identity", "HIGH",
         "Access decision on a value the client controls (APP_NAME, HOST_NAME, CONTEXT_INFO, SESSION_CONTEXT)",
         r"(?i)\b(?:APP_NAME|HOST_NAME|CONTEXT_INFO|SESSION_CONTEXT)\b",
         "The client sets the application name, the host name, CONTEXT_INFO and SESSION_CONTEXT keys that are "
         + "not read-only; do not decide access from them. Use USER_NAME(), IS_MEMBER() or a SESSION_CONTEXT "
         + "key that only trusted code sets with @read_only = 1.",
         confidence="REVIEW",
         post_check="tsql_context_call",
         block_note="The call is in a condition (IF, WHILE, WHERE, HAVING, ON, CASE, IIF, NULLIF, CHECK)."),

    Rule("TSQL-AUTHZ-005", "Execution Context", "MEDIUM",
         "EXECUTE AS USER or LOGIN without a REVERT after it, or with WITH NO REVERT",
         r"(?i)\bEXEC(?:UTE)?\s+AS\b",
         "A session that stays impersonated keeps the other user's permissions; REVERT after the work, "
         + "or use a module with EXECUTE AS. WITH NO REVERT cannot be undone in the session.",
         confidence="REVIEW",
         match_statement=True,
         post_check="tsql_exec_as_statement",
         block_note="No REVERT statement after this EXECUTE AS in its unit, or WITH NO REVERT."),

    Rule("TSQL-CRED-001", "Hardcoded Credentials", "HIGH",
         "Hardcoded secret in DDL (login, user, credential, linked server, master key)",
         "(?i)" + _T_CRED + "|" + _SITE,
         "Do not write passwords in scripts: read them from a secrets store at deployment (a SQLCMD "
         + "variable such as $(AppPassword) is not a secret), and rotate any that were committed.",
         match_in_strings=True, match_statement=True,
         post_check="tsql_cred_secret",
         block_note="A literal secret is written in this DDL or in the SQL text that is run."),

    Rule("TSQL-CRED-002", "Hardcoded Credentials", "HIGH",
         "Secret-named variable, parameter default or argument set to a literal",
         r"(?i)@[\w$#@]{0,200}?(?:password|passwd|pwd|secret|token|api_?key)",
         "Do not give a password, token or key a literal value in code: read it from a secrets store "
         + "at run time, and rotate any that were committed.",
         post_check="tsql_secret_literal",
         block_note="A secret-named variable gets a non-empty literal here."),

    Rule("TSQL-CRED-003", "Password Policy", "MEDIUM",
         "Login with CHECK_POLICY or CHECK_EXPIRATION turned OFF",
         r"(?i)\bCHECK_(?:POLICY|EXPIRATION)\b",
         "Leave CHECK_POLICY and CHECK_EXPIRATION ON so that Windows password rules and expiry apply to "
         + "the SQL login.",
         match_statement=True,
         post_check="tsql_check_policy_off",
         block_note="CHECK_POLICY or CHECK_EXPIRATION is OFF in CREATE or ALTER LOGIN."),

    # -- Server settings, auditing and cryptography (tsql_settings.py; the drivers are below): every pattern is
    # one short keyword, and the condition is read from one masked statement, in code and in executed text -----
    Rule("TSQL-CFG-001", "Security Misconfiguration", "HIGH",
         "sp_configure turns on a dangerous server option, or turns off clr strict security",
         "(?i)" + _T_SPCFG + "|" + _SITE,
         "Leave xp_cmdshell, clr enabled, Ole Automation Procedures, Ad Hoc Distributed Queries, external "
         + "scripts enabled, cross db ownership chaining and remote admin connections off, and clr strict "
         + "security on; each one widens what a SQL injection or a stolen login can reach.",
         match_in_strings=True, match_statement=True,
         post_check="tsql_cfg_001",
         block_note="sp_configure sets a dangerous option to 1 (or clr strict security to 0)."),

    Rule("TSQL-CFG-002", "Security Misconfiguration", "HIGH",
         "ALTER DATABASE sets TRUSTWORTHY ON or DB_CHAINING ON",
         "(?i)" + _T_ALTER + "|" + _SITE,
         "A trustworthy database lets its owner's code reach the whole server, and database chaining skips "
         + "permission checks across databases; sign the modules that need server rights with a certificate "
         + "instead, and leave both off.",
         match_in_strings=True, match_statement=True,
         post_check="tsql_cfg_002",
         block_note="TRUSTWORTHY or DB_CHAINING is set ON in ALTER DATABASE."),

    Rule("TSQL-CFG-003", "Security Misconfiguration", "HIGH",
         "The sa login is enabled or its password is set",
         "(?i)" + _T_ALTER + "|" + _SITE,
         "Keep sa disabled and do not use it; use a named login with only the rights it needs.",
         match_in_strings=True, match_statement=True,
         post_check="tsql_cfg_003",
         block_note="ALTER LOGIN sa enables the login or sets its password."),

    Rule("TSQL-LOG-001", "Audit & Logging", "HIGH",
         "A server audit or an audit specification is dropped or turned off",
         "(?i)" + _T_DROP_ALTER + "|" + _SITE,
         "Do not drop an audit or turn it off from application or deployment code; changes to auditing should "
         + "be made by a separate, reviewed process, and the audit itself should record them.",
         match_in_strings=True, match_statement=True,
         post_check="tsql_log_001",
         block_note="A server audit or audit specification is dropped, or altered with STATE = OFF."),

    Rule("TSQL-LOG-002", "Audit & Logging", "HIGH",
         "A trace is stopped or deleted, or the default trace or C2 audit mode is turned off",
         "(?i)" + _T_TRACE + "|" + _T_SPCFG + "|" + _SITE,
         "Do not stop a trace or turn off the default trace or C2 audit mode from application code; the trace "
         + "is how changes to the server are recorded.",
         match_in_strings=True, match_statement=True,
         post_check="tsql_log_002",
         block_note="sp_trace_setstatus sets status 0 or 2, or sp_configure turns the default trace or C2 audit mode off."),

    Rule("TSQL-CRYPTO-001", "Cryptography", "HIGH",
         "HASHBYTES with a broken hash (MD2, MD4, MD5, SHA, SHA1)",
         "(?i)" + _T_HASH + "|" + _SITE,
         "MD2, MD4, MD5, SHA and SHA1 are broken for security use; use SHA2_256 or SHA2_512 (and a slow, "
         + "salted hash for passwords).",
         match_in_strings=True, match_statement=True,
         post_check="tsql_crypto_001",
         block_note="HASHBYTES is called with MD2, MD4, MD5, SHA or SHA1."),

    Rule("TSQL-CRYPTO-002", "Cryptography", "HIGH",
         "CREATE SYMMETRIC KEY with a weak algorithm (DES, DESX, TRIPLE_DES, RC2, RC4)",
         "(?i)" + _T_CREATE + "|" + _SITE,
         "DES, DESX, Triple DES, RC2 and RC4 are weak or deprecated; create the key with ALGORITHM = AES_256.",
         match_in_strings=True, match_statement=True,
         post_check="tsql_crypto_002",
         block_note="CREATE SYMMETRIC KEY uses a weak algorithm."),

    Rule("TSQL-CRYPTO-003", "Cryptography", "MEDIUM",
         "Passphrase or key password written in the code",
         "(?i)" + _T_PASSPHRASE + "|" + _T_ENCBY + "|" + _T_PASSWORD + "|" + _SITE,
         "Do not write the passphrase or the password of a key or certificate in the code: read it from a "
         + "secrets store at run time, or protect the key with a certificate or the master key.",
         match_in_strings=True, match_statement=True,
         post_check="tsql_crypto_003",
         block_note="A literal is the passphrase of ENCRYPTBYPASSPHRASE or DECRYPTBYPASSPHRASE, or the password of a key or certificate."),

    Rule("TSQL-CRYPTO-004", "Cryptography", "MEDIUM",
         "PWDENCRYPT or PWDCOMPARE (undocumented, weak password hash)",
         "(?i)" + _T_PWDFN + "|" + _SITE,
         "PWDENCRYPT and PWDCOMPARE are undocumented, use an old hash and can change between versions; hash "
         + "passwords in the application with a slow, salted algorithm.",
         match_in_strings=True, match_statement=True,
         post_check="tsql_crypto_004",
         block_note="PWDENCRYPT or PWDCOMPARE is called."),

    # -- Supply chain and code integrity (tsql_supply.py; the drivers are below). SC-005 is the dynamic case of
    # SC-003 (a rule has one severity): it comes first, and wins the line by its severity ------------------------
    Rule("TSQL-SC-005", "Supply Chain", "HIGH",
         "sp_execute_external_script runs a script built from input",
         r"(?i)(?<![\w@$#])sp_execute_external_script(?![\w@$#])",
         "Do not build the @script of sp_execute_external_script from input: the script runs R, Python or Java "
         + "code on the server. Pass the values as @params and keep the script text fixed.",
         match_statement=True,
         post_check="tsql_sc_005",
         block_note="A non-literal operand is joined into the @script of sp_execute_external_script."),

    Rule("TSQL-SC-001", "Supply Chain", "HIGH",
         "CREATE or ALTER ASSEMBLY with PERMISSION_SET = UNSAFE or EXTERNAL_ACCESS",
         "(?i)" + _T_CA + "|" + _SITE,
         "An UNSAFE or EXTERNAL_ACCESS assembly runs code with rights beyond the database (files, network, the "
         + "process itself); use SAFE, or sign the assembly and grant the permission to a login made from its "
         + "certificate or key instead of making the database TRUSTWORTHY.",
         match_in_strings=True, match_statement=True,
         post_check="tsql_sc_001",
         block_note="PERMISSION_SET is UNSAFE or EXTERNAL_ACCESS in this CREATE or ALTER ASSEMBLY."),

    Rule("TSQL-SC-002", "Supply Chain", "MEDIUM",
         "sp_add_trusted_assembly adds an assembly to the list of trusted assemblies",
         "(?i)" + _T_TRUSTED + "|" + _SITE,
         "An assembly on the trusted list is loaded without a signature or a TRUSTWORTHY database under "
         + "clr strict security; confirm who owns the hash, and prefer signing the assembly.",
         confidence="REVIEW",
         match_in_strings=True, match_statement=True,
         post_check="tsql_sc_002",
         block_note="sp_add_trusted_assembly is called here, directly or in SQL text that is run."),

    Rule("TSQL-SC-003", "Supply Chain", "MEDIUM",
         "sp_execute_external_script runs R, Python or Java code on the server",
         "(?i)" + _T_EXTSCRIPT + "|" + _SITE,
         "External scripts run outside the database engine under their own account and load packages "
         + "from outside; confirm that the script text is fixed, the packages are pinned and the permission "
         + "EXECUTE ANY EXTERNAL SCRIPT is held only by the accounts that need it.",
         confidence="REVIEW",
         match_in_strings=True, match_statement=True,
         post_check="tsql_sc_003",
         block_note="sp_execute_external_script is called here, directly or in SQL text that is run."),

    # Status of each feature of SC-004 (from memory of the SQL Server documentation, NOT re-checked online):
    #   CREATE ENDPOINT ... FOR SOAP   native SOAP/HTTP endpoints were removed in SQL Server 2012
    #   sp_makewebtask                 removed (the Web Assistant procedures, gone in later versions)
    #   RAISERROR <number> '<text>'    the form without parentheses was removed in SQL Server 2012
    #   SETUSER                        deprecated since SQL Server 2005; use EXECUTE AS
    #   sp_addlogin                    deprecated since SQL Server 2005; use CREATE LOGIN
    #   sp_password                    deprecated since SQL Server 2005; use ALTER LOGIN
    #   sp_grantlogin                  deprecated since SQL Server 2005; use CREATE LOGIN
    #   sp_change_users_login          deprecated; use ALTER USER
    Rule("TSQL-SC-004", "Supply Chain", "MEDIUM",
         "Removed or deprecated feature (SOAP endpoint, sp_makewebtask, SETUSER, sp_addlogin, sp_password, "
         + "sp_grantlogin, sp_change_users_login, RAISERROR <number> '<text>')",
         "(?i)" + _T_DEPRECATED + "|" + _T_CA + "|" + _T_SETUSER + "|" + _T_RAISERROR + "|" + _SITE,
         "Replace the feature: CREATE LOGIN, ALTER LOGIN, ALTER USER and EXECUTE AS replace the old security "
         + "procedures, RAISERROR ('text', 16, 1) or THROW replaces the old RAISERROR form, and SOAP endpoints "
         + "and sp_makewebtask no longer exist in current versions.",
         match_in_strings=True, match_statement=True,
         post_check="tsql_sc_004",
         block_note="A removed or deprecated feature is used here."),

    Rule("TSQL-INT-001", "Code Integrity", "MEDIUM",
         "Module header has the ENCRYPTION option (the source is hidden from review)",
         r"(?i)(?<![\w@$#.])ENCRYPTION(?![\w@$#])",
         "WITH ENCRYPTION only hides the text of the module (and is easy to undo): it does not protect data and "
         + "it keeps the code from review and from comparison with source control; keep the source in version "
         + "control and remove the option.",
         confidence="REVIEW",
         post_check="tsql_int_001",
         block_note="WITH ENCRYPTION is an option in the header of this procedure, function, trigger or view."),

    Rule("TSQL-INT-002", "Code Integrity", "MEDIUM",
         "CREATE ASSEMBLY loads a binary or a path that is not signed in this project",
         "(?i)" + _T_CA + "|" + _SITE,
         "An assembly loaded from 0x... or a file path can be swapped without notice; sign it (ADD SIGNATURE TO "
         + "ASSEMBLY, or a certificate or key made from the assembly with a login made from it) and keep the "
         + "hash on the trusted list.",
         confidence="REVIEW",
         match_in_strings=True, match_statement=True,
         post_check="tsql_int_002",
         block_note="CREATE ASSEMBLY (or ALTER ASSEMBLY ... FROM) loads an assembly that is not signed in this project."),

    Rule("TSQL-INT-003", "Code Integrity", "MEDIUM",
         "DISABLE TRIGGER or NOCHECK CONSTRAINT turns off an integrity check",
         "(?i)" + _T_DISABLE + "|" + _SITE,
         "A disabled trigger or constraint lets rows in without the checks (and audit) that the schema relies "
         + "on; enable it again in the same unit of work (ENABLE TRIGGER, WITH CHECK CHECK CONSTRAINT) and do "
         + "not leave it off.",
         confidence="REVIEW",
         match_in_strings=True, match_statement=True,
         post_check="tsql_int_003",
         block_note="A trigger is disabled or a constraint is set to NOCHECK here, in code or in SQL text that is run."),

    # -- Network, mail, data exposure and external responses (tsql_network.py; the drivers are below).
    # CONSUME-001 comes before NET-001: on a call written on one line it is the primary hit ---------------------
    Rule("TSQL-CONSUME-001", "Untrusted API Consumption", "MEDIUM",
         "The response of sp_invoke_external_rest_endpoint reaches EXEC, sp_executesql, INSERT, UPDATE or MERGE unvalidated",
         "(?i)" + _NOT_WORD + "@response(?![\\w@$#])|" + _NOT_WORD + "sp_invoke_external_rest_endpoint(?![\\w@$#])",
         "Treat the @response of an external call as untrusted input: check it (ISJSON, TRY_CAST, TRY_CONVERT, "
         + "TRY_PARSE or a validation function) before it is run as SQL or written to a table, and read it with "
         + "OPENJSON with a typed schema.",
         confidence="REVIEW",
         match_statement=True,
         post_check="tsql_consume_001",
         block_note="The variable that receives @response is used in EXEC, sp_executesql, INSERT, UPDATE or MERGE "
                    + "with no validation before it."),

    Rule("TSQL-NET-001", "File & Network Access", "MEDIUM",
         "Outbound HTTP call (sp_invoke_external_rest_endpoint, or an HTTP object made with sp_OACreate)",
         "(?i)" + _T_REST + "|" + _T_OAMETHOD + "|" + _SITE,
         "Outbound HTTP from the database bypasses the controls of the application tier; confirm that the URL is "
         + "fixed or checked against an allow-list (not built from input) and that the credential is minimal.",
         confidence="REVIEW",
         match_in_strings=True, match_statement=True,
         post_check="tsql_net_001",
         block_note="An outbound HTTP call is made here, directly or in SQL text that is run."),

    Rule("TSQL-NET-002", "File & Network Access", "MEDIUM",
         "OPENDATASOURCE, OPENROWSET (not BULK) or OPENQUERY in SQL text built from input reaches another server",
         "(?i)" + _T_OPENDS + "|" + _T_OPENROWSET + "|" + _T_OPENQUERY + "|" + _SITE,
         "Ad hoc connections and linked-server queries leave the database; confirm that the server, provider and "
         + "connection string are fixed, not built from input, and that ad hoc distributed queries are needed.",
         confidence="REVIEW",
         match_in_strings=True, match_statement=True,
         post_check="tsql_net_002",
         block_note="A connection to another server is made here, in code or in SQL text that is run."),

    Rule("TSQL-NET-003", "File & Network Access", "MEDIUM",
         "BULK INSERT, OPENROWSET(BULK ...) or xp_dirtree, xp_fileexist, xp_subdirs reads files",
         "(?i)" + _T_BULK + "|" + _T_OPENROWSET + "|" + _T_FILEFN + "|" + _SITE,
         "These read files or directories as the SQL Server service account; confirm that the path is fixed or "
         + "checked, and that the account can reach only the folder that is needed.",
         confidence="REVIEW",
         match_in_strings=True, match_statement=True,
         post_check="tsql_net_003",
         block_note="A file or a directory is read here, in code or in SQL text that is run."),

    Rule("TSQL-XSS-001", "Web Output", "MEDIUM",
         "sp_send_dbmail sends an HTML body built from input",
         "(?i)" + _NOT_WORD + "sp_send_dbmail(?![\\w@$#])",
         "The HTML body of a mail is output: HTML-encode every value that is joined into it (there is no built-in "
         + "encoder; REPLACE the five characters & < > \" '), or send the mail as TEXT.",
         confidence="REVIEW",
         match_statement=True,
         post_check="tsql_xss_001",
         block_note="@body_format is HTML and @body is built from a non-literal operand."),

    Rule("TSQL-DATA-001", "Data Exposure", "LOW",
         "SELECT * (every column, also the ones added later)",
         "(?i)" + _NOT_WORD + "SELECT(?![\\w@$#])",
         "SELECT * returns every column, including the ones that are added later; name the columns that are "
         + "needed so that a new sensitive column is not exposed by accident.",
         confidence="REVIEW",
         post_check="tsql_data_001",
         block_note="SELECT * (or SELECT alias.*) outside an EXISTS test."),

    Rule("TSQL-DATA-002", "Data Exposure", "MEDIUM",
         "A column that holds personal or financial data is used (SSN, card number, date of birth, account number ...)",
         "(?i)(?<![A-Za-z0-9])(?:" + PII_COLUMNS + ")(?![A-Za-z0-9])",
         "Sensitive personal and financial columns should be encrypted (Always Encrypted, column encryption) or "
         + "masked (dynamic data masking); confirm the column is protected and who can read it.",
         confidence="REVIEW",
         post_check="tsql_data_002",
         block_note="A name from the list of personal or financial columns is used."),
]


# -- Post checks (Rule.post_check) ---------------------------------------------
def _report(view: FileView, chain: Chain) -> bool:
    """Keep a tainted chain. A chain that could not be resolved, or whose type is not
    known, keeps the hit as REVIEW; a numeric chain cannot carry an injection."""
    if not chain.tainted:
        return False
    if chain.shape == "numeric" and chain.conclusive:
        return False
    if chain.numeric_only:
        view.review_note = NUMERIC_NOTE
    elif not chain.conclusive or chain.shape == "ambiguous":
        view.review_note = UNRESOLVED_NOTE
    return True


def _pos(match: re.Match, line_idx: int, view: FileView) -> int:
    return view.offsets[line_idx] + match.start()


def _post_exec_chain_tainted(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """TSQL-INJ-001: the EXEC( ) argument is a concatenation with a non-safe operand."""
    span = index(view).exec_parens(_pos(match, line_idx, view))
    if span is None:
        # `EXEC(` that the index did not take as a statement (nested in other text): the
        # argument cannot be read, so keep the hit for review instead of dropping it
        view.review_note = UNRESOLVED_NOTE
        return True
    return _report(view, parse_chain(view, span[0], span[1]))


def _own_call(idx, pos: int, match: re.Match):
    """The call the index has for the runner name `match` (no EXEC) at `pos`, only when that
    call's own name is at exactly that position; a call that starts earlier and runs over
    this name (`EXEC sp_pre` then a bare `sp_executesql` line) is not this runner's call."""
    call = idx.call_at(pos)
    if call is None or call.name != match.group().lower():
        return None
    end = pos + len(match.group())
    return call if end in (call.args_start, call.args_start - 1) else None   # `]` or `"` closes it


def _executed_ranges(match: re.Match, line_idx: int, view: FileView):
    """[(start, end, positional job step)] of the SQL text this trigger runs: the EXEC( )
    argument, or the statement arguments of the runner call; None when the index has no
    such statement."""
    idx = index(view)
    pos = _pos(match, line_idx, view)
    if match.group().upper().startswith("EXEC"):
        span = idx.exec_parens(pos)
        return [(span[0], span[1], False)] if span else None
    call = _own_call(idx, pos, match)
    if call is None or call.name not in RUNNERS:
        return None
    job = call.name in _JOB_STEPS
    return [(a.start, a.end, job and a.name is None) for a in idx.executed_args(call)]


def _keep(view: FileView, positional: bool) -> bool:
    """A finding from a job-step argument passed by position is always REVIEW."""
    if positional:
        view.review_note = JOB_STEP_NOTE
    return True


def _post_spexec_chain_tainted(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """TSQL-INJ-002: the statement argument of a runner is a tainted chain."""
    for start, end, positional in _executed_ranges(match, line_idx, view) or ():
        if _report(view, parse_chain(view, start, end)):
            return _keep(view, positional)
    return False


def _post_executed_var_tainted(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """TSQL-INJ-003: a variable run here (through parentheses, CAST / CONVERT / ISNULL /
    COALESCE / COLLATE) has a tainted assignment in the unit."""
    idx = index(view)
    lo = hi = None
    for start, end, positional in _executed_ranges(match, line_idx, view) or ():
        for var in idx.executed_vars(start, end):
            if lo is None:
                lo, hi = unit_span(view, line_idx)   # the whole file (marked) when the unit is a guess
            assignment = idx.tainted_assignment(var, lo, hi)
            if assignment is not None and _report(view, assignment.chain):
                return _keep(view, positional)
    return False


_LITERAL_TAGS = frozenset(("lit_s", "lit_n", "null", "concat"))
_GRANT_WORDS = frozenset(("GRANT", "DENY", "REVOKE"))


def _post_runs_variable(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """TSQL-INJ-004: EXEC @v (not EXEC @rc = proc), or the text run by EXEC( ) or a runner
    is one operand that is not a literal (a variable, a function call, a CASE, a subquery,
    or anything that cannot be parsed). A runner name with no call in the index (for
    example after a CASE with no END) is kept, unless it is in a GRANT, DENY or REVOKE."""
    idx = index(view)
    pos = _pos(match, line_idx, view)
    ranges = _executed_ranges(match, line_idx, view)
    if ranges is None:
        if match.group().upper().startswith("EXEC"):
            call = idx.call_at(pos)
            if call is not None:
                return call.name.startswith("@")
            return True            # an EXEC( or EXEC @ the index did not take as a statement
        if _own_call(idx, pos, match) is not None:
            return False           # the index has this runner's call and read its arguments
        return idx.statement_head(pos) not in _GRANT_WORDS
    for start, end, positional in ranges:
        tag = idx.sole_operand(start, end)
        if tag is not None and tag not in _LITERAL_TAGS:
            return _keep(view, positional)
    return False


def _post_unquoted_identifier(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """TSQL-INJ-005: the keyword sits inside a literal that is joined with + to a
    non-literal, and the unit has no QUOTENAME outside strings (a table of offsets)."""
    pos = _pos(match, line_idx, view)
    if not in_string(view, pos):
        return False
    idx = index(view)
    if idx.operand_after(pos + len(match.group())) == "literal":
        return False
    lo, hi = unit_span(view, line_idx)
    return not idx.has_quotename(lo, hi)


# -- Strings: what happens to the text a keyword sits in (string_context) -----------
# One run text per chain (Chain.run, built once per file on demand and masked once with
# mask_tsql). Every rule asks the same question of it: where does the keyword sit (code, a
# nested literal or a comment), is an unknown operand beside it, and does the text go on after
# it. The keyword hits of a run text are found once per family and kept in run.memo, keyed by
# the source position of their first character, which is where the engine's trigger matches.
@dataclass(frozen=True)
class _Hit:
    """A keyword in a run text: its offset and end there, and the state: "ok" (code, a whole
    word, nothing unknown beside it), "beside" (code, an unknown operand or the open end
    directly beside it), "partial" (the first part of a keyword pair, then an unknown operand
    or the open end), "nested" (in a literal of the run text) or "comment". `tail` is
    "unknown" or "end" when what follows is unknown, and "" when it is known text."""
    off: int
    end: int
    state: str
    tail: str


# words apart over any comment (raw text). Each alternative is unambiguous, so a text can be
# split in one way only: a block comment ends at its first `*/`, a line comment runs to the end
# of its line or of the text (the lookahead stops `[^\n]*` from giving back characters).
_LOOSE = r"(?:\s|/\*(?:(?!\*/).)*\*/|--[^\n]*(?=\n|\Z))+"
_BLANKS = re.compile(r"\s*")


class _Family:
    """The keywords of one rule. `whole` and `first` are patterns in which `~` is the gap
    between two words: a whole keyword or pair, and the first part of a pair. `more`: the
    keyword alone is not enough (GRANT), so what follows it decides."""

    def __init__(self, key: str, whole: str, trigger: str, first: str | None = None, more: str | None = None,
                 words: tuple = ()):
        flags = re.I | re.S
        self.key = key
        self.words = words             # every keyword as its upper-case words (see _cut_hits)
        self.more = re.compile(more, re.I) if more else None   # keywords that need what follows
        self.visible = re.compile(trigger, re.I)       # the rule's trigger at the first letter
        before, after = r"(?<![\w@$#])(?:", r")(?![\w@$#])"
        self.pair = re.compile(before + whole.replace("~", r"\s+") + after, flags)
        self.edge = re.compile("(?:" + whole.replace("~", r"\s+") + ")" + after[1:], flags)
        self.loose = re.compile(before + whole.replace("~", _LOOSE) + after, flags)
        self.first = self.first_loose = None
        if first:
            tail = r"(?:" + _LOOSE + r")?(?=\x00|\Z)"
            self.first = re.compile(before + first.replace("~", r"\s+") + after, flags)
            self.first_loose = re.compile(before + first.replace("~", _LOOSE) + after + tail, flags)


_MODULE_TYPES = "(?:PROCEDURE|PROC|FUNCTION|TRIGGER|ASSEMBLY)"
_DROP_TYPES = "(?:" + "|".join(sorted(_OBJECT_TYPES, key=lambda t: (-len(t), t))) + ")"
_MODULES = ("PROCEDURE", "PROC", "FUNCTION", "TRIGGER", "ASSEMBLY")
_PRIV_1 = _Family("priv1", "GRANT|ALTER~(?:SERVER~)?ROLE", _T_PRIV1, "ALTER(?:~SERVER)?", more="GRANT",
                  words=(("GRANT",), ("ALTER", "ROLE"), ("ALTER", "SERVER", "ROLE")))
_PRIV_2 = _Family("priv2", "DROP~" + _DROP_TYPES + "|TRUNCATE~TABLE", _T_PRIV2, "DROP|TRUNCATE",
                  words=tuple(("DROP", t) for t in sorted(_OBJECT_TYPES)) + (("TRUNCATE", "TABLE"),))
_INT_4 = _Family("int4", "CREATE~(?:OR~ALTER~)?" + _MODULE_TYPES + "|ALTER~" + _MODULE_TYPES,
                 _EXEC_TRIGGER, "CREATE(?:~OR(?:~ALTER)?)?|ALTER",
                 words=tuple(w for t in _MODULES for w in (("CREATE", t), ("CREATE", "OR", "ALTER", t), ("ALTER", t))))
_XP_CMDSHELL = _Family("xp_cmdshell", "xp_cmdshell", _T_XP, words=(("XP_CMDSHELL",),))
_SP_OACREATE = _Family("sp_oacreate", "sp_OACreate", _T_OA, words=(("SP_OACREATE",),))
_JOBSTEP = _Family("jobstep", "sp_(?:add|update)_jobstep", _T_JOB,
                   words=(("SP_ADD_JOBSTEP",), ("SP_UPDATE_JOBSTEP",)))


def _tail(run: Run, end: int) -> str:
    """What follows `end` in the masked text: "unknown" (only blanks and comments, then an
    unknown operand, or a comment that holds an unknown operand: the operand can end the
    comment and supply the rest of the statement), "end" (only blanks and comments, then the
    open end of the text) or "" (known text, or the closed end of the text)."""
    cm = run.cm
    stop = _BLANKS.match(cm, end).end()
    if stop < len(cm):
        if cm[stop] == "\x00":
            return "unknown"
    elif run.open_end:
        return "end"
    return "unknown" if run.comment_nul(end, stop) else ""


def _word_start(cm: str, i: int) -> int:
    """Where the run of word characters that ends at `i` starts."""
    while i > 0 and (cm[i - 1].isalnum() or cm[i - 1] in "_@$#"):
        i -= 1
    return i


def _cut_hits(run: Run, fam: _Family, c: int, out: dict[int, _Hit]) -> None:
    """See _cut_words: on the comment-masked text (code, also across a comment) and on the raw text
    (a keyword that is itself inside a comment)."""
    _cut_words(run, run.cm, fam, c, out)
    _cut_words(run, run.text, fam, c, out)


def _cut_words(run: Run, cm: str, fam: _Family, c: int, out: dict[int, _Hit]) -> None:
    """The text before `c` (the offset of an unknown piece that stands for text that was not read:
    the cut at the length limit, an operand nested too deep) may end half way through a keyword of
    the family: its last words, the last of them cut short, are the start of a keyword (`DR`, `DROP TA`,
    `ALTER SERVER R`, `xp_cmd`). What was not read can finish it, so that is a partial hit at the
    keyword's first character, where the trigger of the source matches. At most four words are read
    back from `c`, never past a character that is not a blank or a word character."""
    words: list[str] = []
    starts: list[int] = []
    k = c
    while len(words) < 4:
        j = _word_start(cm, k)
        if j == k:
            break
        words.insert(0, cm[j:k].upper())
        starts.insert(0, j)
        m = j
        while m > 0 and cm[m - 1].isspace():
            m -= 1
        if m == j:
            break
        k = m
    for s in range(len(words)):
        seq = words[s:]
        n = len(seq)
        head = tuple(seq[:-1])
        for kw in fam.words:
            if n > len(kw) or head != kw[:n - 1] or not kw[n - 1].startswith(seq[-1]):
                continue
            if n == len(kw) and seq[-1] == kw[-1]:
                continue                        # the whole keyword, not the start of one
            off = starts[s]
            pos = run.src[off]
            if pos >= 0 and pos not in out:
                out[pos] = _Hit(off, c, "partial", "unknown")
            break


def _find(run: Run, fam: _Family) -> dict[int, _Hit]:
    """The keywords of `fam` in the run text, by the source position of their first character.
    The pairs are matched on the comment-masked text (a comment between the words counts as a
    space, an unknown operand never does); a keyword inside a comment is found on the raw
    text, with comments allowed between its words. One pass of each pattern."""
    out: dict[int, _Hit] = {}
    src = run.src

    def add(m: re.Match, tail: str, force: str = "") -> None:
        off, end = m.start(), m.end()
        pos = src[off]
        if pos < 0 or pos in out:
            return
        region, beside = run.where(off, end)
        if region != "code":
            state = region
        elif force:
            state = force
        elif tail:
            state = "partial"
        elif beside or run.comment_nul(off, end):
            state = "beside"          # or a comment that holds an unknown operand between the words
        else:
            state = "ok"
        out[pos] = _Hit(off, end, state, tail)

    for m in fam.pair.finditer(run.cm):
        add(m, _tail(run, m.end()) if fam.more and fam.more.fullmatch(m.group()) else "")
    if run.loose:
        # literals no chain holds, joined as a guess: a keyword that starts a literal after a
        # word character may be the start of its own text (an argument), so it is not dropped
        for p in run.piece_starts:
            if p and (run.text[p - 1].isalnum() or run.text[p - 1] in "_@$#"):
                m = fam.edge.match(run.cm, p)
                if m is not None:
                    add(m, "", "beside")
    if fam.first is not None:
        for m in fam.first.finditer(run.cm):
            tail = _tail(run, m.end())
            if tail or run.comment_nul(m.start(), m.end()):
                add(m, tail)
    for rx in (fam.loose, fam.first_loose):
        if rx is None:
            continue
        for m in rx.finditer(run.text):
            if run.where(m.start(), m.end())[0] != "code":
                tail = _tail(run, m.end()) if rx is fam.first_loose else ""
                if rx is fam.first_loose and not tail:
                    continue
                add(m, tail)
    for c in run.cuts:
        _cut_hits(run, fam, c, out)
    return out


def _hits(run: Run, fam: _Family) -> dict[int, _Hit]:
    got = run.memo.get(fam.key)
    if got is None:
        got = run.memo[fam.key] = _find(run, fam)
    return got


def _context(match: re.Match, line_idx: int, view: FileView) -> str:
    """code, executed, maybe or inert for the trigger; the unit is only looked up when the
    answer needs the variables of the unit."""
    idx = index(view)
    pos = _pos(match, line_idx, view)
    route = idx.string_route(pos)
    if route != "unit":
        return route
    lo, hi = unit_span(view, line_idx)
    return idx.string_context(pos, lo, hi)


def _job_step_note(idx, pos: int, view: FileView) -> None:
    """A string that is a job-step command passed by position is REVIEW with JOB_STEP_NOTE."""
    call = idx.call_at(pos)
    if call is not None and call.name in _JOB_STEPS:
        arg = idx.arg_at(call, pos)
        if arg is not None and arg.name is None:
            view.review_note = JOB_STEP_NOTE


def _gate(match: re.Match, line_idx: int, view: FileView, live: bool) -> bool:
    """Keep a trigger that is in code (when `live`) or in executed text; a string that may
    be executed is kept as REVIEW with MAYBE_NOTE; an inert one is dropped."""
    ctx = _context(match, line_idx, view)
    if ctx == "inert" or (ctx == "code" and not live):
        return False
    if ctx == "maybe":
        view.review_note = MAYBE_NOTE
    elif ctx == "executed":
        _job_step_note(index(view), _pos(match, line_idx, view), view)
    return True


def _post_live(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """A trigger in code or in executed text (see _gate)."""
    return _gate(match, line_idx, view, True)


def _post_executed_string(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """A trigger in executed text only (see _gate)."""
    return _gate(match, line_idx, view, False)


def _find_hit(match: re.Match, line_idx: int, view: FileView, fam: _Family):
    """(run, hit) for the trigger: the keyword of `fam` that begins at the trigger's
    position in its run text. (None, None) when the string has no run text or the position
    cannot be placed in it (the caller keeps the trigger as REVIEW); (run, None) when no
    keyword of the family begins there (the caller drops the trigger)."""
    pos = _pos(match, line_idx, view)
    run = index(view).run_at(pos, line_idx)
    if run is None or pos not in run.by_src:
        return None, None
    hit = _hits(run, fam).get(pos)
    if hit is None and run.after_cut:
        # the trigger of the source matched in text after a cut, where what joins the letters (parentheses,
        # CHAR(n), CONCAT) was not read: it is not known that this is no keyword
        return None, None
    return run, hit


_SITE_WORD = re.compile(r"exec(?:ute)?|sp_(?:executesql|prepare|prepexec|msforeachdb|msforeachtable"
                        r"|add_jobstep|update_jobstep|sqlexec|cursoropen|cursorprepare|cursorprepexec)")


def _is_site(match: re.Match) -> bool:
    """The trigger is the place where text is run (EXEC( or a runner), not the keyword."""
    return _SITE_WORD.fullmatch(re.sub(r"[^a-z_]", "", match.group().lower())) is not None


def _site_hit(match: re.Match, line_idx: int, view: FileView, fam: _Family):
    """(run, hit, positional job step) for the first keyword of `fam` in the text that this
    EXEC( or runner runs directly, and that the rule's own trigger cannot see in the source
    (see _T_XP). None when there is none; the list is made once per run text."""
    for start, end, positional in _executed_ranges(match, line_idx, view) or ():
        chain = parse_chain(view, start, end)
        if not chain.segs:
            continue
        run = chain.run(False)
        key = ("unseen", fam.key)
        unseen = run.memo.get(key)
        if unseen is None:
            cm = view.joined_cm
            unseen = run.memo[key] = [h for pos, h in _hits(run, fam).items()
                                      if fam.visible.match(cm, pos) is None]
        if unseen:
            return run, unseen[0], positional
    return None


def _where_note(view: FileView, run: Run, hit: _Hit) -> bool:
    """Set the REVIEW note for where the keyword is; True when it is not a plain keyword in
    code (a nested literal, a comment, a part of a pair, an unknown operand beside it)."""
    if hit.state == "nested":
        view.review_note = NESTED_NOTE
    elif hit.state == "comment":
        view.review_note = COMMENT_NOTE
    elif hit.state in ("partial", "beside"):
        view.review_note = PARTIAL_NOTE
    else:
        if not run.conclusive and view.review_note is None:
            view.review_note = UNRESOLVED_NOTE
        return False
    return True


_QUAL = r"(?:[\[\"]?[\w$#@]*[\]\"]?\s*\.\s*){0,3}[\[\"]?"
_CALL_PREFIX = re.compile(r"\bEXEC(?:UTE)?\s+(?:@\w+\s*=\s*)?" + _QUAL + r"\Z", re.I)
_CALL_HEAD = re.compile(r"\s*(?:EXEC(?:UTE)?\s+(?:@\w+\s*=\s*)?)?" + _QUAL, re.I)
# sp_configure's first argument (or @configname) is what the name follows, nothing else between
_SPCFG_NAME = re.compile(r"\bsp_configure\s+(?:@configname\s*=\s*)?\Z", re.I)
_SPCFG_LITERAL = re.compile(r"\bsp_configure\s+(?:@configname\s*=\s*)?N?\Z", re.I)
_GDR_FIRST = re.compile(r"\s*(?:GRANT|DENY|REVOKE)\b", re.I)
_BLANK = re.compile(r"\s*")
_NEAR = 240              # characters of the masked text read before a keyword


def _sp_configure_option(idx, pos: int, name: str) -> bool:
    """The name in code is the first argument or @configname of sp_configure and nothing
    else."""
    call = idx.call_at(pos)
    if call is None or call.name != "sp_configure" or call.dots >= 3 or pos < call.args_start:
        return False
    arg = idx.arg_at(call, pos)
    if arg is None:
        return False
    args = idx.args(call)
    if not ((args and args[0] is arg and arg.name is None) or arg.name == "@configname"):
        return False
    return idx.view.joined_cm[arg.start:arg.end].strip().strip("[]\"").lower() == name.lower()


def _configure_option_in(run: Run, hit: _Hit, name: str) -> bool | None:
    """In run text: the name is the first argument or @configname of sp_configure, bare or as
    the whole content of one literal, with nothing else between them (True). None: it would be, but
    a comment between them holds an unknown operand, which can end the comment and put anything there."""
    if hit.state == "ok":
        m = _SPCFG_NAME.search(run.fm, max(0, hit.off - _NEAR), hit.off)
        if m is None:
            return False
        return None if run.comment_nul(m.start(), hit.off) else True
    if hit.state != "nested":
        return False
    q, close = run.literal_span(hit.off)
    if run.cm[q + 1:close].strip().strip("[]\"").lower() != name.lower():
        return False
    m = _SPCFG_LITERAL.search(run.fm, max(0, q - _NEAR), q)
    if m is None:
        return False
    return None if run.comment_nul(m.start(), q) else True


def _hit_name(run: Run, hit: _Hit, names: tuple) -> str:
    """Which of `names` the keyword `hit` of the run text is (the first when its text is none of them)."""
    got = run.cm[hit.off:hit.end].strip().strip("[]\"").lower()
    return got if got in names else names[0]


PREFIX_NOTE = ("The name has a prefix that is not sys, master or dbo; confirm it is the system procedure "
               "and not a procedure of that name in another schema or database.")
_SYSTEM_PREFIXES = frozenset(("sys", "master", "dbo"))
_PREFIX_WINDOW = 400


def _foreign_prefix(before: str, prefixes: frozenset) -> bool:
    """`before` is the text in front of a procedure name, in the same statement. True when the name has a
    schema or database prefix (`a.`, `a.b.`, `a..`, brackets or quotes allowed) with a part that is not in
    `prefixes`. Read backwards from the end over a bounded window; an empty part (`master..`) is the default
    schema and counts as allowed."""
    t = before[-_PREFIX_WINDOW:]
    if t[-1:] in ("[", '"'):
        t = t[:-1]                               # the position is inside the quoted name itself
    end = len(t)
    parts = []
    while True:
        j = end
        while j > 0 and t[j - 1].isspace():
            j -= 1
        if j == 0 or t[j - 1] != ".":
            break
        j -= 1                                   # the dot
        while j > 0 and t[j - 1].isspace():
            j -= 1
        if j > 0 and t[j - 1] in "]\"":
            q = "[" if t[j - 1] == "]" else '"'
            k = t.rfind(q, 0, j - 1)
            if k < 0:
                return True                      # unreadable prefix: keep it as REVIEW
            parts.append(t[k + 1:j - 1].strip().lower())
            end = k
        else:
            k = j
            while k > 0 and (t[k - 1].isalnum() or t[k - 1] in "_$#@"):
                k -= 1
            parts.append(t[k:j].lower())
            end = k
    return any(p and p not in prefixes for p in parts)


def _prefix_review(view: FileView, before: str, prefixes) -> None:
    """A prefix that is not one of `prefixes` makes the hit REVIEW (unless it already has a note)."""
    if prefixes is not None and view.review_note is None and _foreign_prefix(before, prefixes):
        view.review_note = PREFIX_NOTE


def _name_call(match: re.Match, line_idx: int, view: FileView, fam: _Family, name, prefixes=None) -> bool:
    """TSQL-CMD-001, the sp_OACreate half of TSQL-CMD-002 and the procedure rules of Task 9: `name` (or one of the
    names, when it is a tuple of lower-case names) is called, in code or in text that is run. A GRANT, DENY or
    REVOKE of it and an sp_configure option do not count; a reference that is not a call the index can place is
    kept as REVIEW. A name in a nested literal, in a comment or with an unknown operand beside it is never dropped.
    `prefixes` (a set of lower-case names, or None for no check): a call with another schema or database
    in front of the name is REVIEW with PREFIX_NOTE."""
    idx = index(view)
    names = (name.lower(),) if isinstance(name, str) else name
    if _is_site(match):
        found = _site_hit(match, line_idx, view, fam)
        if found is None:
            return False
        run, hit, positional = found
        return _judge_name(view, idx, run, hit, _hit_name(run, hit, names), "executed", None, positional,
                           prefixes)
    pos = _pos(match, line_idx, view)
    ctx = _context(match, line_idx, view)
    if ctx == "inert":
        return False
    if ctx == "code":
        tok = idx.token_at(pos)
        if tok is None:
            return False
        word = tok[1][1:-1] if tok[1][:1] in "[\"" and tok[1][-1:] in "]\"" and len(tok[1]) > 2 else tok[1]
        word = word.lower()
        if word not in names:
            return False
        if idx.statement_head(pos) in _GRANT_WORDS:
            return False
        call = idx.call_at(pos)
        if call is not None and call.name == word and call.pos <= pos < call.args_start:
            _prefix_review(view, view.joined_fm[max(0, pos - _PREFIX_WINDOW):pos], prefixes)
            return True
        if _sp_configure_option(idx, pos, word):
            return False
        view.review_note = REFERENCE_NOTE
        return True
    run, hit = _find_hit(match, line_idx, view, fam)
    if run is None:
        view.review_note = UNRESOLVED_NOTE
        return True
    if hit is None:
        return False
    return _judge_name(view, idx, run, hit, _hit_name(run, hit, names), ctx, pos, False, prefixes)


def _after_cut(view: FileView, run: Run) -> bool:
    """An excuse would drop this hit: keep it (REVIEW, with its note) when the run text starts after a
    cut, because what comes before it could change what the text is. False: the excuse applies."""
    if run.after_cut:
        view.review_note = AFTER_CUT_NOTE
        return True
    return False


def _judge_name(view: FileView, idx, run: Run, hit: _Hit, name: str, ctx: str, pos: int | None,
                positional: bool, prefixes=None) -> bool:
    """The name `hit` in the run text: nested, comment, or with an unknown operand beside it
    (REVIEW, never dropped); a GRANT, DENY or REVOKE of it, or an sp_configure option (dropped);
    a call (kept), otherwise a reference that may not be a call (REVIEW)."""
    blocked = False                  # an excuse that a comment with an unknown operand stops
    if hit.state == "nested":
        cfg = _configure_option_in(run, hit, name)
        if cfg:
            return _after_cut(view, run)
        blocked = cfg is None
    if _where_note(view, run, hit):
        return True
    start, _end = run.statement(hit.off)
    g = _GDR_FIRST.match(run.fm, start, hit.off)
    if g is not None:
        if not run.comment_nul(g.end(), hit.off):
            return _after_cut(view, run)
        blocked = True
    cfg = _configure_option_in(run, hit, name)
    if cfg:
        return _after_cut(view, run)
    if blocked or cfg is None:
        view.review_note = EXCUSE_NOTE      # kept: it is REVIEW even when the name looks like a call
        return True
    if ctx == "maybe":
        view.review_note = MAYBE_NOTE
    elif not (_CALL_PREFIX.search(run.fm, max(start, hit.off - _NEAR), hit.off)
              or _CALL_HEAD.fullmatch(run.fm, start, hit.off)):
        view.review_note = REFERENCE_NOTE
    elif positional:
        view.review_note = JOB_STEP_NOTE
    elif pos is not None:
        _job_step_note(idx, pos, view)
    _prefix_review(view, run.fm[start:hit.off], prefixes)
    return True


def _post_cmd_name(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """TSQL-CMD-001: xp_cmdshell is called."""
    return _name_call(match, line_idx, view, _XP_CMDSHELL, "xp_cmdshell")


_SUBSYSTEMS = frozenset(("cmdexec", "powershell", "activescripting"))
_ALL_SUBSYSTEMS = _SUBSYSTEMS | {"distribution", "snapshot", "logreader", "merge", "queuereader",
                                 "analysisquery", "analysiscommand", "ssis", "tsql"}
_LITERAL_RE = re.compile(r"N?'(?:[^']|'')*'", re.I | re.S)


def _all_literals(a: Assignment) -> bool:
    ops = a.chain.operands
    return bool(ops) and all(_LITERAL_RE.fullmatch(o) is not None for o in ops)


def _literal_assign(a: Assignment) -> bool:
    return _all_literals(a)


def _nonliteral_assign(a: Assignment) -> bool:
    return not _all_literals(a)


def _subsystem_assign(a: Assignment) -> bool:
    return _all_literals(a) and a.chain.joined.strip().lower() in _SUBSYSTEMS


register_kind("literal_assign", _literal_assign)
register_kind("nonliteral_assign", _nonliteral_assign)
register_kind("subsystem_assign", _subsystem_assign)


def _subsystem_verdict(view: FileView, line_idx: int, call) -> str:
    """"danger", "unknown" or "safe" for the @subsystem of a job step: named, or any
    unnamed argument at position 3 or 4. A variable is followed to its assignments in the
    unit: a dangerous literal, then anything that is not a literal, then only safe literals.
    It is safe only when every use of it in the unit is a declaration, a literal assignment
    or a job-step argument (a FETCH INTO, OUTPUT, EXEC @v =, a right side or a condition
    keeps the hit)."""
    idx = index(view)
    args = idx.args(call)
    named = idx.arg(call, "@subsystem", None)
    cands = [named] if named is not None else [a for i, a in enumerate(args) if i in (3, 4) and a.name is None]
    if named is None:
        # unnamed: a literal that is a subsystem name (at 3 or 4) is the subsystem, so the other
        # position holds the step name or the command
        for a in cands:
            m = _LITERAL_RE.fullmatch(view.joined_cm[a.start:a.end].strip())
            if m is not None:
                val = m.group()[m.group().index("'") + 1:-1].strip().lower()
                if val in _ALL_SUBSYSTEMS:
                    return "danger" if val in _SUBSYSTEMS else "safe"
    verdicts = []
    lo = hi = None
    for a in cands:
        text = view.joined_cm[a.start:a.end].strip()
        if _LITERAL_RE.fullmatch(text) is not None:
            verdicts.append("danger" if text[text.index("'") + 1:-1].strip().lower() in _SUBSYSTEMS else "safe")
        elif re.fullmatch(r"[\[\"]?\w+[\]\"]?", text) and not text.startswith("@"):
            verdicts.append("danger" if text.strip('[]"').lower() in _SUBSYSTEMS else "safe")
        elif re.fullmatch(r"@\w+", text):
            if lo is None:
                lo, hi = unit_span(view, line_idx)
            var = text.lower()
            if idx.other_use(var, lo, hi):
                verdicts.append("unknown")
            elif idx.assignment_matching(var, lo, hi, "subsystem_assign") is not None:
                verdicts.append("danger")
            elif idx.assignment_matching(var, lo, hi, "nonliteral_assign") is not None:
                verdicts.append("unknown")
            elif idx.assignment_matching(var, lo, hi, "literal_assign") is not None:
                verdicts.append("safe")
            else:
                verdicts.append("unknown")
        elif named is not None:
            verdicts.append("unknown")           # a computed @subsystem
        # an unnamed expression at position 3 or 4 is a command, not a subsystem name
    if "danger" in verdicts:
        return "danger"
    return "unknown" if "unknown" in verdicts else "safe"


# one way to split the blanks (the old `\s*N?'*\s*` could split a run of blanks in n ways: quadratic)
# a value that starts with `N'` and then has no word (an unknown operand, the end of the text) is no value: `(?!N?')`
# stops the N of `N'` from being read as the value
_SUBSYSTEM_TEXT = re.compile(r"@subsystem\s*=\s*(?:N?'+\s*[\[\"]?|(?!N?')[\[\"]?)(\w+)", re.I)


def _post_cmd_002(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """TSQL-CMD-002: sp_OACreate is called, or a job step runs CmdExec, PowerShell or
    ActiveScripting (a variable is followed; one that cannot be resolved stays)."""
    named = match.group()
    job = re.match(r"sp_(?:add|upd)", named, re.I) is not None
    if not job and "'" in named:                  # a name split over literals: read the run text
        job = _find_hit(match, line_idx, view, _JOBSTEP)[1] is not None
    if not job and _is_site(match):               # a run site: sp_OACreate, then a job step
        if _name_call(match, line_idx, view, _SP_OACREATE, "sp_OACreate"):
            return True
        found = _site_hit(match, line_idx, view, _JOBSTEP)
        if found is None:
            return False
        run, hit, positional = found
        if positional:
            view.review_note = JOB_STEP_NOTE
        return _judge_jobstep(view, run, hit, "executed")
    if not job:                                   # sp_OACreate
        return _name_call(match, line_idx, view, _SP_OACREATE, "sp_OACreate")
    idx = index(view)
    pos = _pos(match, line_idx, view)
    ctx = _context(match, line_idx, view)
    if ctx == "inert":
        return False
    if ctx == "code":
        if idx.statement_head(pos) in _GRANT_WORDS:
            return False
        call = _own_call(idx, pos, match)
        if call is None:
            view.review_note = REFERENCE_NOTE
            return True
        return _subsystem_verdict(view, line_idx, call) != "safe"
    run, hit = _find_hit(match, line_idx, view, _JOBSTEP)
    if run is None:
        view.review_note = UNRESOLVED_NOTE
        return True
    if hit is None:
        return False
    return _judge_jobstep(view, run, hit, ctx)


def _judge_jobstep(view: FileView, run: Run, hit: _Hit, ctx: str) -> bool:
    """A job step in the run text: where it is, then the @subsystem in its own statement."""
    if _where_note(view, run, hit):
        return True
    if ctx == "maybe":
        view.review_note = MAYBE_NOTE
    # the @subsystem of this job step: in its own statement of the run text, where the
    # literal that holds it is visible (a later statement does not excuse this one)
    _start, stmt_end = run.statement(hit.off)
    m = _SUBSYSTEM_TEXT.search(run.cm, hit.end, max(stmt_end, hit.end))
    if m is None or m.group(1).lower() in _SUBSYSTEMS:
        return True
    # a safe value only if nothing unknown can change it: no comment between `@subsystem`
    # and the value that holds an unknown operand (it can end the comment and add more), and
    # no unknown operand right after the word (`N'Cmd' + @p` is `Cmd` and more)
    nxt = run.cm[m.end():m.end() + 1]
    if run.comment_nul(m.start(), m.end()) or nxt == "\x00":
        return True
    return _after_cut(view, run)


def _keyword_gate(match: re.Match, line_idx: int, view: FileView, fam: _Family) -> bool:
    """A statement keyword in executed text. A keyword in a nested literal or a comment of
    the run text, one with an unknown operand beside it or the first part of a pair followed by
    something unknown, and one that does not start a statement of the masked run text
    (`tsql_statement_spans`) are kept as REVIEW with their note."""
    if _is_site(match):
        found = _site_hit(match, line_idx, view, fam)
        if found is None:
            return False
        run, hit, positional = found
        if positional:
            view.review_note = JOB_STEP_NOTE
        return _judge_keyword(view, run, hit)
    if not _gate(match, line_idx, view, False):
        return False
    run, hit = _find_hit(match, line_idx, view, fam)
    if run is None:
        view.review_note = UNRESOLVED_NOTE
        return True
    if hit is None:
        return False
    return _judge_keyword(view, run, hit)


def _judge_keyword(view: FileView, run: Run, hit: _Hit) -> bool:
    """Set the REVIEW note for a keyword that is not plain code or does not start a statement
    of the masked run text (`tsql_statement_spans`); always kept."""
    if not _where_note(view, run, hit) and view.review_note is None:
        start, _end = run.statement(hit.off)
        if _BLANK.fullmatch(run.fm, start, hit.off) is None:
            view.review_note = NOT_START_NOTE
    return True


def _post_priv_001(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """TSQL-PRIV-001: GRANT, ALTER ROLE or ALTER SERVER ROLE in executed text."""
    return _keyword_gate(match, line_idx, view, _PRIV_1)


def _post_priv_002(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """TSQL-PRIV-002: DROP <object type> or TRUNCATE TABLE in executed text."""
    return _keyword_gate(match, line_idx, view, _PRIV_2)


# -- TSQL-INT-004 ---------------------------------------------------------------------
def _ddl_state(chain: Chain, open_end: bool = False) -> str | None:
    """How the run text of the chain has CREATE [OR ALTER] or ALTER followed by PROC,
    PROCEDURE, FUNCTION, TRIGGER or ASSEMBLY (a comment between the words counts as a space,
    an unknown operand never does): "plain" (in code, nothing unknown beside it), "partial"
    (CREATE, CREATE OR or ALTER followed by an unknown operand or the open end, or a whole
    pair with an unknown operand beside it), "nested" (in a literal of the run text),
    "comment", or None. The first of these that applies in that order, on the run text of
    the chain (built once)."""
    run = chain.run(open_end)
    up = chain.runtext.upper()
    if "CREATE" not in up and "ALTER" not in up and not run.cuts and not chain.tail_kw:
        return None
    states = {h.state for h in _hits(run, _INT_4).values()}
    for want, name in (("ok", "plain"), ("partial", "partial"), ("beside", "partial"),
                       ("nested", "nested"), ("comment", "comment")):
        if want in states:
            return name
    # CREATE or ALTER written after the cut, where the text is not read: it may be a module
    return "partial" if chain.tail_kw else None


def _ends_partial(chain: Chain) -> bool:
    """The run text of the chain, with an open end, ends in CREATE, CREATE OR ALTER or ALTER
    (the rest is added by another assignment), or has an unknown operand (or a comment that
    holds one) right after it: the first part of a pair is followed by unknown text either
    way, and an operand that is no taint on its own (`QUOTENAME(@x)`) must not hide it."""
    up = chain.runtext.upper()
    if "CREATE" not in up and "ALTER" not in up:
        return False
    return any(h.tail for h in _hits(chain.run(True), _INT_4).values())


def _module_ddl(a: Assignment) -> bool:
    return _ddl_state(a.chain, True) in ("plain", "nested", "comment")


def _module_ddl_tainted(a: Assignment) -> bool:
    return a.chain.tainted and _ddl_state(a.chain, True) is not None


def _module_partial_end(a: Assignment) -> bool:
    return _ends_partial(a.chain)


register_kind("module_ddl", _module_ddl)
register_kind("module_ddl_tainted", _module_ddl_tainted)
register_kind("module_partial_end", _module_partial_end)


def _int_report(view: FileView, chain: Chain, state: str | None) -> bool:
    if not _report(view, chain):
        return False
    if state == "nested":
        view.review_note = NESTED_NOTE
    elif state == "comment":
        view.review_note = COMMENT_NOTE
    elif state == "partial":
        view.review_note = PARTIAL_NOTE
    return True


def _post_dynamic_module(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """TSQL-INT-004: the SQL text run here (EXEC( ) or any runner) is a tainted chain with a
    CREATE/ALTER of a module, directly or through a variable: one assignment that has both,
    or a CREATE literal (or a CREATE that ends the literal) in one assignment and a tainted
    one in another (`SET @s = N'CREATE PROC p AS '; SET @s += @body`), or `EXEC(@ddl + @body)`.
    CREATE or ALTER followed by an unknown operand, a keyword inside a quoted literal or a
    comment, and one with an unknown operand beside it are REVIEW."""
    idx = index(view)
    lo = hi = None
    for start, end, positional in _executed_ranges(match, line_idx, view) or ():
        chain = parse_chain(view, start, end)
        st = _ddl_state(chain)
        if chain.tainted and st and _int_report(view, chain, st):
            return _keep(view, positional)
        for var in idx.range_vars(start, end):
            if lo is None:
                lo, hi = unit_span(view, line_idx)
            a = idx.assignment_matching(var, lo, hi, "module_ddl_tainted")
            if a is not None:
                sa = _ddl_state(a.chain, idx.is_open(var, lo, hi))
                if sa and _int_report(view, a.chain, sa):
                    return _keep(view, positional)
            d = idx.assignment_matching(var, lo, hi, "module_ddl")
            # a text that ends in CREATE continues only when the variable is extended or is one of
            # several operands (the end is open): run alone, nothing follows it
            partial_end = None
            if d is None and idx.is_open(var, lo, hi):
                partial_end = idx.assignment_matching(var, lo, hi, "module_partial_end")
            if d is not None or partial_end is not None:
                t = idx.tainted_assignment(var, lo, hi)
                use = d if d is not None else partial_end
                sd = _ddl_state(use.chain, idx.is_open(var, lo, hi)) if d is not None else "partial"
                if sd is None:
                    sd = "partial"
                if t is not None and _int_report(view, t.chain, sd if sd != "plain" else None):
                    return _keep(view, positional)
                if chain.tainted and _int_report(view, chain, sd if sd != "plain" else None):
                    return _keep(view, positional)
    return False


# -- TSQL-CRED-001 in executed text ------------------------------------------------------------------
# The keywords (see _T_CRED) in the run text of a chain; the value after each is read from the same masked
# text and never past the end of its run-text statement (Run.statement).
_CRED = _Family("cred", "PASSWORD|OLD_PASSWORD|SECRET|@rmtpassword|sp_addlinkedsrvlogin", _T_CRED,
                words=(("PASSWORD",), ("OLD_PASSWORD",), ("SECRET",), ("@RMTPASSWORD",), ("SP_ADDLINKEDSRVLOGIN",)))
# CREATE or ALTER of a login, user, application role, credential or master key at the start of a statement
# (comments are blank in `fm`). One `\s*` and fixed words with single `\s+` between them: linear.
_CRED_HEAD = re.compile(r"\s*(?:CREATE|ALTER)\s+(?:LOGIN|USER|APPLICATION\s+ROLE|(?:DATABASE\s+SCOPED\s+)?CREDENTIAL"
                        r"|MASTER\s+KEY)\b", re.I)
_FIRST_WORD = re.compile(r"\s*([A-Za-z_@#][\w$#@]*)")
VALUE_NOTE = ("The value of the secret is not fully known (an unknown operand or the end of the text is in "
              "it, or it is a hash); confirm that it is not a literal secret.")
HEAD_NOTE = ("The statement that this keyword belongs to is not known here (an unknown operand or the text "
             "before it is missing); confirm that it is DDL for a login, user, credential or master key.")


def _statement_words() -> frozenset:
    from checks.sqlcode.tsql_dialect import _BLOCK, _STATEMENT_KEYWORDS
    return frozenset(_STATEMENT_KEYWORDS | _BLOCK)


_STMT_WORDS = _statement_words()


def _nul_offsets(run: Run) -> list[int]:
    got = run.memo.get("cred_nuls")
    if got is None:
        got = []
        i = run.text.find("\x00")
        while i >= 0:
            got.append(i)
            i = run.text.find("\x00", i + 1)
        run.memo["cred_nuls"] = got
    return got


def _has_nul(run: Run, lo: int, hi: int) -> bool:
    nuls = _nul_offsets(run)
    n = bisect.bisect_left(nuls, lo)
    return n < len(nuls) and nuls[n] < hi or run.comment_nul(lo, hi)


def _note(view: FileView, text: str) -> None:
    if view.review_note is None:
        view.review_note = text


def _cred_head(run: Run, hit: _Hit, kw: str, start: int) -> str:
    """"known" (the keyword belongs to DDL for a login, user, application role, credential or master key, or
    to a call of sp_addlinkedsrvlogin), "unknown" (an unknown operand, or text that was not read, could be
    its statement) or "other" (a statement that is something else: SELECT, UPDATE, DECLARE ...)."""
    off = hit.off
    if kw == "sp_addlinkedsrvlogin":
        if _CALL_HEAD.fullmatch(run.fm, start, off) or _CALL_PREFIX.search(run.fm, max(start, off - _NEAR), off):
            return "known"
        return "unknown" if _has_nul(run, start, off) else "other"
    if kw == "@rmtpassword":
        calls = run.memo.get("cred_calls")
        if calls is None:
            calls = run.memo["cred_calls"] = sorted(
                h.off for h in _hits(run, _CRED).values()
                if h.state in ("ok", "beside") and run.cm[h.off:h.end].lower() == "sp_addlinkedsrvlogin")
        n = bisect.bisect_left(calls, start)
        if n < len(calls) and calls[n] < off:
            return "known"
        return "unknown" if _has_nul(run, start, off) else "other"
    m = _CRED_HEAD.match(run.fm, start, off)
    if m is not None:
        return "unknown" if run.comment_nul(start, m.end()) else "known"
    if _has_nul(run, start, off):
        return "unknown"
    w = _FIRST_WORD.match(run.fm, start, off)
    if w is not None and w.group(1).upper() in _STMT_WORDS:
        return "other"
    return "unknown"


def _cred_value(run: Run, hit: _Hit, kw: str, stmt_end: int) -> str:
    """The verdict (tsql_access.value_verdict) of the value of the keyword in the run text, in code of the run
    text: after `=` (blanks and comments between are skipped), or the fifth argument of sp_addlinkedsrvlogin.
    An unknown operand between the keyword and its `=`, or a comment with one between `=` and the value,
    turns a known secret into "mixed"; an unknown piece that stands for text that was not read is "open"."""
    cm = run.cm
    last = run.memo.get("cred_last")
    if last is None:
        last = run.memo["cred_last"] = len(cm.rstrip())
    cuts = run.memo.get("cred_cuts")
    if cuts is None:
        cuts = run.memo["cred_cuts"] = frozenset(run.cuts)
    open_end = run.open_end and stmt_end >= last and cm[:stmt_end].rstrip()[-1:] != ";"
    if kw == "sp_addlinkedsrvlogin":
        args, complete = tsql_access.split_args(run.fm, cm, hit.end, stmt_end)
        plain = 0
        for name, a, e in args:
            if name == "@rmtpassword" or (name is None and plain == 4):
                v = tsql_access.value_verdict(cm, a, e, False, cuts, True)
                return "mixed" if v in ("secret", "hashed") and _has_nul(run, hit.end, a) else v
            if name is None:
                plain += 1
        return "none" if complete else "mixed"
    q = hit.end
    while q < stmt_end and cm[q] in " \t\r\n\x00":
        if cm[q] == "\x00" and q in cuts:
            return "open"
        q += 1
    if q >= stmt_end:
        return "open" if open_end and not _has_nul(run, hit.end, q) else "none"
    if cm[q] != "=" or cm[q + 1:q + 2] == "=":
        return "none"
    p = q + 1
    while p < stmt_end and cm[p] in " \t\r\n":
        p += 1
    v = tsql_access.value_verdict(cm, p, stmt_end, open_end, cuts, kw == "@rmtpassword")
    if v in ("secret", "hashed", "mixed", "open") and (_has_nul(run, hit.end, q) or run.comment_nul(q + 1, p)):
        return "mixed"
    return v


def _cred_value_in(seg: str) -> str:
    """The verdict of `= value` at the start of `seg`, the text after a keyword that is inside a nested literal
    or a comment of the run text (quotes un-doubled once there)."""
    m = re.match(r"\s*=(?!=)", seg)
    if m is None:
        return "none"
    return tsql_access.value_verdict(seg, m.end(), len(seg))


_COMMENT_END = re.compile(r"\n|\*/")


def _cred_nested(view: FileView, run: Run, hit: _Hit) -> bool:
    """The keyword is in a nested literal or a comment of the run text: REVIEW when a literal secret (or a
    value that could be one) follows it; sp_addlinkedsrvlogin there is always REVIEW (its arguments cannot
    be told apart in a literal)."""
    kw = run.text[hit.off:hit.end].lower()
    if kw == "sp_addlinkedsrvlogin":
        return _where_note(view, run, hit)
    if hit.state == "nested":
        _q, close = run.literal_span(hit.off)
        seg = run.cm[hit.end:min(close, hit.end + 700)].replace("''", "'")
    else:
        stop = _COMMENT_END.search(run.text, hit.end, hit.end + 700)
        seg = run.text[hit.end:stop.start() if stop else min(len(run.text), hit.end + 700)]
    if _cred_value_in(seg) in ("none", "empty", "placeholder"):
        return False
    return _where_note(view, run, hit)


def _judge_cred(view: FileView, run: Run, hit: _Hit, ctx: str) -> bool:
    """TSQL-CRED-001 for one keyword of the run text. No hit: a known empty value or `$(Name)` placeholder,
    a value made only of unknown operands, no `=` and value, a statement that is something else. In code of the
    run text with the statement known and nothing unknown beside the keyword: normal confidence. REVIEW: the
    keyword in a nested literal or a comment, an unknown operand beside it, the statement not known (a text
    that continues elsewhere), a value that mixes known text and unknown operands or is cut or open, a hash, a
    `maybe` string, an inconclusive chain."""
    if hit.state == "partial":
        return _where_note(view, run, hit)
    if hit.state in ("nested", "comment"):
        return _cred_nested(view, run, hit)
    kw = run.cm[hit.off:hit.end].lower()
    start, stmt_end = run.statement(hit.off)
    verdict = _cred_value(run, hit, kw, stmt_end)
    if verdict in ("none", "empty", "placeholder"):
        return False
    head = _cred_head(run, hit, kw, start)
    if head == "other":
        return _after_cut(view, run)
    _where_note(view, run, hit)
    if head == "unknown":
        _note(view, HEAD_NOTE)
    if verdict == "hashed":
        _note(view, tsql_access.HASHED_NOTE)
    elif verdict in ("mixed", "open"):
        _note(view, VALUE_NOTE)
    if ctx == "maybe":
        _note(view, MAYBE_NOTE)
    return True


def _site_hits(match: re.Match, line_idx: int, view: FileView, fam: _Family):
    """Every keyword of `fam` in the text that this EXEC( or runner runs directly that the rule's own trigger
    cannot see in the source (see _site_hit), as (run, hit, positional job step)."""
    for start, end, positional in _executed_ranges(match, line_idx, view) or ():
        chain = parse_chain(view, start, end)
        if not chain.segs:
            continue
        run = chain.run(False)
        key = ("unseen", fam.key)
        unseen = run.memo.get(key)
        if unseen is None:
            cm = view.joined_cm
            unseen = run.memo[key] = [h for pos, h in _hits(run, fam).items()
                                      if fam.visible.match(cm, pos) is None]
        for h in unseen:
            yield run, h, positional


def _post_cred_secret(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """TSQL-CRED-001: a literal secret in DDL, in code (tsql_access.cred_code) or in the SQL text that is run
    (_judge_cred), or at a run site for a keyword the source trigger cannot see."""
    if _is_site(match):
        for run, hit, positional in _site_hits(match, line_idx, view, _CRED):
            view.review_note = None
            if _judge_cred(view, run, hit, "executed"):
                return _keep(view, positional)
        return False
    pos = _pos(match, line_idx, view)
    ctx = _context(match, line_idx, view)
    if ctx == "inert":
        return False
    if ctx == "code":
        return tsql_access.cred_code(view, line_idx, pos)
    run, hit = _find_hit(match, line_idx, view, _CRED)
    if run is None:
        view.review_note = UNRESOLVED_NOTE
        return True
    if hit is None:
        return False
    if ctx == "executed":
        _job_step_note(index(view), pos, view)
    return _judge_cred(view, run, hit, ctx)


# -- Server settings, auditing and cryptography ------------------------------------------------------------
# Each rule has the families of its keywords (the head of the statement, the procedure or the function) and one
# judge per family (tsql_settings.py), which reads the masked statement that holds the keyword: the statement of
# the file (code) or the statement of the run text (executed text), so the two cannot disagree. Where the
# keyword sits (code, a nested literal, a comment, beside an unknown operand, after a cut) decides the
# confidence, as for the earlier executed-text rules; the judge decides whether the condition holds.
_SPCFG = _Family("spcfg", "sp_configure", _T_SPCFG, words=(("SP_CONFIGURE",),))
_TRACE = _Family("trace", "sp_trace_setstatus", _T_TRACE, words=(("SP_TRACE_SETSTATUS",),))
_ALTER_DB = _Family("alter_db", "ALTER~DATABASE", _T_ALTER, "ALTER", words=(("ALTER", "DATABASE"),))
_ALTER_LOGIN = _Family("alter_login", "ALTER~LOGIN", _T_ALTER, "ALTER", words=(("ALTER", "LOGIN"),))
_AUDIT = _Family("audit", "(?:DROP|ALTER)~(?:SERVER~AUDIT(?:~SPECIFICATION)?|DATABASE~AUDIT~SPECIFICATION)",
                 _T_DROP_ALTER, "(?:DROP|ALTER)(?:~(?:SERVER(?:~AUDIT)?|DATABASE(?:~AUDIT)?))?",
                 words=tuple((v, *w) for v in ("DROP", "ALTER")
                             for w in (("SERVER", "AUDIT"), ("SERVER", "AUDIT", "SPECIFICATION"),
                                       ("DATABASE", "AUDIT", "SPECIFICATION"))))
_SYMKEY = _Family("symkey", "CREATE~SYMMETRIC~KEY", _T_CREATE, "CREATE(?:~SYMMETRIC)?",
                  words=(("CREATE", "SYMMETRIC", "KEY"),))
_HASHBYTES = _Family("hashbytes", "HASHBYTES", _T_HASH, words=(("HASHBYTES",),))
_PWDFN = _Family("pwdfn", "PWDENCRYPT|PWDCOMPARE", _T_PWDFN, words=(("PWDENCRYPT",), ("PWDCOMPARE",)))
_PASSPHRASE = _Family("passphrase", "ENCRYPTBYPASSPHRASE|DECRYPTBYPASSPHRASE", _T_PASSPHRASE,
                      words=(("ENCRYPTBYPASSPHRASE",), ("DECRYPTBYPASSPHRASE",)))
_ENCBY = _Family("encby", "(?:EN|DE)CRYPTION~BY", _T_ENCBY, "(?:EN|DE)CRYPTION",
                 words=(("ENCRYPTION", "BY"), ("DECRYPTION", "BY")))
_PASSWORD = _Family("password", "PASSWORD", _T_PASSWORD, words=(("PASSWORD",),))
# Task 9 (tsql_supply.py): the statement keywords read like the ones above; the procedures called by name are read by
# _name_call like xp_cmdshell
_ASSEMBLY = _Family("assembly", "(?:CREATE|ALTER)~ASSEMBLY", _T_CA, "CREATE|ALTER",
                    words=(("CREATE", "ASSEMBLY"), ("ALTER", "ASSEMBLY")))
_DISABLE = _Family("disable", "DISABLE~TRIGGER|NOCHECK~CONSTRAINT", _T_DISABLE, "DISABLE|NOCHECK",
                   words=(("DISABLE", "TRIGGER"), ("NOCHECK", "CONSTRAINT")))
_ENDPOINT = _Family("endpoint", "(?:CREATE|ALTER)~ENDPOINT", _T_CA, "CREATE|ALTER",
                    words=(("CREATE", "ENDPOINT"), ("ALTER", "ENDPOINT")))
_SETUSER = _Family("setuser", "SETUSER", _T_SETUSER, words=(("SETUSER",),))
_RAISERROR = _Family("raiserror", "RAISERROR", _T_RAISERROR, words=(("RAISERROR",),))
_TRUSTED = _Family("trusted", "sp_add_trusted_assembly", _T_TRUSTED, words=(("SP_ADD_TRUSTED_ASSEMBLY",),))
_EXTSCRIPT = _Family("extscript", "sp_execute_external_script", _T_EXTSCRIPT,
                     words=(("SP_EXECUTE_EXTERNAL_SCRIPT",),))
_DEPRECATED = _Family("deprecated", "(?:" + "|".join(_DEPRECATED_NAMES) + ")", _T_DEPRECATED,
                      words=tuple((n.upper(),) for n in _DEPRECATED_NAMES))

# Task 10 (tsql_network.py): the procedures called by name are read by _name_call; the others like the keywords above
_REST = _Family("rest", "sp_invoke_external_rest_endpoint", _T_REST, words=(("SP_INVOKE_EXTERNAL_REST_ENDPOINT",),))
_FILEFN = _Family("filefn", "(?:" + "|".join(_NET_FILE_NAMES) + ")", _T_FILEFN,
                  words=tuple((n.upper(),) for n in _NET_FILE_NAMES))
_OAMETHOD = _Family("oamethod", "sp_OAMethod", _T_OAMETHOD, words=(("SP_OAMETHOD",),))
_OPENDS = _Family("opends", "OPENDATASOURCE", _T_OPENDS, words=(("OPENDATASOURCE",),))
_OPENROWSET = _Family("openrowset", "OPENROWSET", _T_OPENROWSET, words=(("OPENROWSET",),))
_OPENQUERY = _Family("openquery", "OPENQUERY", _T_OPENQUERY, words=(("OPENQUERY",),))
_BULKINS = _Family("bulkins", "BULK~INSERT", _T_BULK, "BULK", words=(("BULK", "INSERT"),))

_SPECS = {
    "net_001": ((_OAMETHOD, tsql_network.oamethod),),
    "net_002": ((_OPENDS, tsql_network.call_follows),
                (_OPENROWSET, lambda t, off, end: tsql_network.openrowset(t, off, end, False)),
                (_OPENQUERY, tsql_network.openquery)),
    "net_003": ((_BULKINS, tsql_network.bulk_insert),
                (_OPENROWSET, lambda t, off, end: tsql_network.openrowset(t, off, end, True))),
    "sc_001": ((_ASSEMBLY, lambda t, off, end: tsql_supply.assembly_permission(t, end)),),
    "sc_004": ((_SETUSER, tsql_supply.setuser), (_RAISERROR, tsql_supply.old_raiserror),
               (_ENDPOINT, tsql_supply.endpoint_soap)),
    "int_002": ((_ASSEMBLY, tsql_supply.assembly_load),),
    "int_003": ((_DISABLE, tsql_supply.disable_check),),
    "cfg_001": ((_SPCFG, lambda t, off, end: tsql_settings.configure(t, end, tsql_settings.CFG1_BAD)),),
    "cfg_002": ((_ALTER_DB, lambda t, off, end: tsql_settings.alter_database(t, end)),),
    "cfg_003": ((_ALTER_LOGIN, lambda t, off, end: tsql_settings.alter_login(t, end)),),
    "log_001": ((_AUDIT, tsql_settings.audit),),
    "log_002": ((_TRACE, lambda t, off, end: tsql_settings.trace_status(t, end)),
                (_SPCFG, lambda t, off, end: tsql_settings.configure(t, end, tsql_settings.LOG2_BAD))),
    "crypto_001": ((_HASHBYTES, tsql_settings.hashbytes),),
    "crypto_002": ((_SYMKEY, lambda t, off, end: tsql_settings.create_symmetric_key(t, end)),),
    "crypto_003": ((_PASSPHRASE, tsql_settings.passphrase), (_ENCBY, tsql_settings.encryption_by), (_PASSWORD, tsql_settings.with_password)),
    "crypto_004": ((_PWDFN, tsql_settings.pwd_call),),
}


def _ends_in_semicolon(cm: str, hi: int) -> bool:
    i = hi - 1
    while i >= 0 and cm[i] in " \t\r\n":
        i -= 1
    return i >= 0 and cm[i] == ";"


def _run_text(run: Run, off: int) -> tsql_settings.Text:
    """The statement of the run text that holds `off`, as a Text for the judges."""
    lo, hi = run.statement(off)
    last = run.memo.get("set_last")
    if last is None:
        last = run.memo["set_last"] = len(run.cm.rstrip())
    cuts = run.memo.get("set_cuts")
    if cuts is None:
        cuts = run.memo["set_cuts"] = frozenset(run.cuts)
    open_end = run.open_end and hi >= last and not _ends_in_semicolon(run.cm, hi)
    source = run.memo.get("chain", "unknown")        # a run text that no chain made (literals joined as a guess): unknown
    if source == "plain" and (not run.conclusive or run.cuts or run.open_end):
        source = "unknown"                           # text that was not read, or that more text can be added to
    return tsql_settings.Text(run.cm, run.fm, lo, hi, open_end, cuts, run.comment_nul, run.memo,
                              lambda: _run_table(run), source)


def _run_table(run: Run) -> tsql_settings.Table:
    """The tokens of the run text (tsql_tokens of its fully masked text, once), with `=` and the unknown operands
    merged in, also the ones inside comments (the NUL that `cm` shows as a blank)."""
    tb = run.memo.get("set_table")
    if tb is None:
        text, cm = run.text, run.cm
        nuls = []
        i = text.find("\x00")
        while i >= 0:
            if cm[i] != "\x00" and run.fm[i] != "\x00":
                nuls.append(i)
            i = text.find("\x00", i + 1)
        tb = run.memo["set_table"] = tsql_settings.build_table(run.fm, cm, list(tsql_tokens(run.fm)), nuls)
    return tb


def _code_table(view: FileView) -> tsql_settings.Table:
    """The tokens of the file (the index's table, once), with `=` and the unknown operands merged in."""
    tb = view.cache.get("tsql_set_table")
    if tb is None:
        tb = view.cache["tsql_set_table"] = tsql_settings.build_table(view.joined_fm, view.joined_cm, index(view).toks)
    return tb


def _code_text(view: FileView, pos: int) -> tsql_settings.Text:
    """The statement of the file that holds `pos` (the engine's statement spans, found with bisect)."""
    spans = view_statement_spans(view)
    starts = view.cache.get("tsql_set_starts")
    if starts is None:
        starts = view.cache["tsql_set_starts"] = [a for a, _b in spans]
    i = bisect.bisect_right(starts, pos) - 1
    lo, hi = spans[i] if i >= 0 and pos < spans[i][1] else (pos, pos)
    return tsql_settings.Text(view.joined_cm, view.joined_fm, lo, hi, cache=view.cache, table_fn=lambda: _code_table(view))


# A REVIEW hit looks at no more than this many other matches of the rule's trigger (in its statement, on its line): the
# engine itself keeps the next match after 200 that failed, so a statement or a line with more has no better answer than
# REVIEW anyway, and the look ahead stays linear. Past the limit the hit stays REVIEW (never nothing).
LOOK_AHEAD = 24


def _confirmed_later_in_code(t: tsql_settings.Text, end: int, specs) -> bool:
    """A keyword of the rule after `end` in the same statement of the file whose judge says HIT. The engine keeps
    the first candidate that passes, so a REVIEW hit must not hide a CONFIRM one that follows it (one look
    ahead for each statement that has a REVIEW hit: the engine stops there). The keywords are looked for in the
    fully masked text, so a word in a literal or a comment is not one."""
    for fam, judge in specs:
        for k, m in enumerate(fam.pair.finditer(t.fm, end, t.hi)):
            if k >= LOOK_AHEAD:
                break
            if judge(t, m.start(), m.end()) == tsql_settings.HIT:
                return True
    return False


def _settings_code(view: FileView, pos: int, specs) -> bool:
    """The keyword at `pos` in code: the first family whose keyword is there decides."""
    for fam, judge in specs:
        m = fam.pair.match(view.joined_cm, pos)
        if m is None:
            continue
        t = _code_text(view, pos)
        verdict = judge(t, pos, m.end())
        if verdict is None:
            return False
        if verdict[0] and not _confirmed_later_in_code(t, m.end(), specs):
            view.review_note = verdict[1]
        return True
    return False


def _ok_hits(run: Run, fam: _Family):
    """(sorted offsets, hits) of the keywords of `fam` in code of the run text with nothing unknown beside them."""
    got = run.memo.get(("set_ok", fam.key))
    if got is None:
        hs = sorted((h.off, h) for h in _hits(run, fam).values() if h.state == "ok")
        got = run.memo[("set_ok", fam.key)] = ([o for o, _h in hs], [h for _o, h in hs])
    return got


def _confirmed_later_in_run(run: Run, t: tsql_settings.Text, hit: _Hit, specs):
    """The keyword of the rule after `hit` in the same statement of the run text whose judge says HIT, or None
    (see _confirmed_later_in_code)."""
    for fam, judge in specs:
        offs, hs = _ok_hits(run, fam)
        i = bisect.bisect_right(offs, hit.off)
        stop = min(len(offs), i + LOOK_AHEAD)
        while i < stop and offs[i] < t.hi:
            if judge(t, hs[i].off, hs[i].end) == tsql_settings.HIT:
                return hs[i]
            i += 1
    return None


def _settings_run(view: FileView, run: Run, hit: _Hit, ctx: str, judge, specs=()) -> bool:
    """The keyword `hit` of the run text. In a nested literal, a comment or as the first part of a pair it is kept
    as REVIEW without reading further; otherwise the judge reads its statement. No finding from a run text that
    starts after a cut (what comes before it was not read). A REVIEW hit gives way to a CONFIRM one that follows
    it in the same statement."""
    if hit.state in ("partial", "nested", "comment"):
        return _where_note(view, run, hit)
    t = _run_text(run, hit.off)
    verdict = judge(t, hit.off, hit.end)
    if verdict is not None and verdict[0]:
        later = _confirmed_later_in_run(run, t, hit, specs)
        if later is not None:
            hit, verdict = later, tsql_settings.HIT
    if verdict is None:
        return _after_cut(view, run)
    _where_note(view, run, hit)
    if verdict[0]:
        _note(view, verdict[1])
    if ctx == "maybe":
        _note(view, MAYBE_NOTE)
    return True


def _lead(fam: _Family) -> re.Pattern:
    """A pattern for the first word of each keyword of `fam`. Every hit of the family in a run text that has no cut
    holds one of them (a pair, the first part of a pair, a keyword split over literals: the run text joins the
    literals), so a text without one has no hit and the family is not searched in it."""
    return re.compile("|".join(sorted({re.escape(w[0]) for w in fam.words})), re.I)


_SETTINGS_FAMILIES = (_SPCFG, _TRACE, _ALTER_DB, _ALTER_LOGIN, _AUDIT, _SYMKEY, _HASHBYTES, _PWDFN, _PASSPHRASE,
                      _ENCBY, _PASSWORD, _ASSEMBLY, _DISABLE, _ENDPOINT, _SETUSER, _RAISERROR,
                      _OAMETHOD, _OPENDS, _OPENROWSET, _OPENQUERY, _BULKINS)
_LEADS = {fam.key: _lead(fam) for fam in _SETTINGS_FAMILIES}


def _site_table(match: re.Match, line_idx: int, view: FileView) -> dict:
    """What this EXEC( or runner runs, for the nine rules together: {family key: [(run, hit, positional job step)]}, the
    hits of each family that the rule's own trigger cannot see in the source (see _site_hits), made once for each
    place. A family that cannot be in the run text (no cut, and none of its first words) is not searched."""
    pos = _pos(match, line_idx, view)
    cache = view.cache.setdefault("tsql_set_sites", {})
    got = cache.get(pos)
    if got is None:
        got = cache[pos] = {}
        cm = view.joined_cm
        for start, end, positional in _executed_ranges(match, line_idx, view) or ():
            chain = parse_chain(view, start, end)
            if not chain.segs:
                continue
            run = chain.run(False)
            for fam in _SETTINGS_FAMILIES:
                if not run.cuts and _LEADS[fam.key].search(run.text) is None:
                    continue
                key = ("unseen", fam.key)
                unseen = run.memo.get(key)
                if unseen is None:
                    unseen = run.memo[key] = [h for p, h in _hits(run, fam).items() if fam.visible.match(cm, p) is None]
                if unseen:
                    got.setdefault(fam.key, []).extend((run, h, positional) for h in unseen)
    return got


_PATTERNS: dict = {}


def _line_confirms(match: re.Match, line_idx: int, view: FileView, specs, core=None) -> bool:
    """Another match of the rule's trigger on this line, in this statement or in another one, is a CONFIRM hit. The engine
    reports the first match of a statement that passes, and `dedup` keeps one hit for each line, so a REVIEW hit that comes
    first (a partial option name, an unknown operand, a value that is neither 0 nor 1 ...) would take the place of a
    CONFIRM one on the same line: it becomes that CONFIRM. The matches of the line are judged once for each rule and line
    (the result is kept in view.cache), not once for each REVIEW hit."""
    key = ("tsql_set_line", id(specs), line_idx)
    confirms = view.cache.get(key)
    if confirms is None:
        confirms = view.cache[key] = []
        rx = _PATTERNS.get(id(specs))
        if rx is None:
            (name,) = [k for k, v in _SPECS.items() if v is specs]
            (rule,) = [r for r in RULES if r.post_check == "tsql_" + name]
            rx = _PATTERNS[id(specs)] = re.compile(rule.pattern, re.I)
        saved = view.review_note
        for k, m in enumerate(rx.finditer(view.comment_masked[line_idx])):
            if k >= LOOK_AHEAD:
                break
            view.review_note = None
            if (core or _settings_core)(m, line_idx, view, specs) and view.review_note is None:
                confirms.append(m.start())
        view.review_note = saved
    return any(c != match.start() for c in confirms)


def _settings_post(match: re.Match, line_idx: int, view: FileView, specs, core=None) -> bool:
    """`core` is the rule's own judge of one match (it defaults to _settings_core: a rule whose triggers are also
    procedure names, like TSQL-SC-004, passes one that reads those first)."""
    kept = (core or _settings_core)(match, line_idx, view, specs)
    if kept and view.review_note is not None and _line_confirms(match, line_idx, view, specs, core):
        view.review_note = None
    return kept


def _settings_core(match: re.Match, line_idx: int, view: FileView, specs) -> bool:
    if _is_site(match):
        table = _site_table(match, line_idx, view)
        for fam, judge in specs:
            for run, hit, positional in table.get(fam.key, ()):
                view.review_note = None
                if _settings_run(view, run, hit, "executed", judge, specs):
                    return _keep(view, positional)
        return False
    pos = _pos(match, line_idx, view)
    ctx = _context(match, line_idx, view)
    if ctx == "inert":
        return False
    if ctx == "code":
        return _settings_code(view, pos, specs)
    for fam, judge in specs:
        run, hit = _find_hit(match, line_idx, view, fam)
        if run is None:
            view.review_note = UNRESOLVED_NOTE
            return True
        if hit is None:
            continue
        if ctx == "executed":
            _job_step_note(index(view), pos, view)
        return _settings_run(view, run, hit, ctx, judge, specs)
    return False


def _post_cfg_001(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    return _settings_post(match, line_idx, view, _SPECS["cfg_001"])


def _post_cfg_002(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    return _settings_post(match, line_idx, view, _SPECS["cfg_002"])


def _post_cfg_003(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    return _settings_post(match, line_idx, view, _SPECS["cfg_003"])


def _post_log_001(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    return _settings_post(match, line_idx, view, _SPECS["log_001"])


def _post_log_002(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    return _settings_post(match, line_idx, view, _SPECS["log_002"])


def _post_crypto_001(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    return _settings_post(match, line_idx, view, _SPECS["crypto_001"])


def _post_crypto_002(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    return _settings_post(match, line_idx, view, _SPECS["crypto_002"])


def _post_crypto_003(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    return _settings_post(match, line_idx, view, _SPECS["crypto_003"])


def _post_crypto_004(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    return _settings_post(match, line_idx, view, _SPECS["crypto_004"])


# -- Task 9: supply chain and code integrity (tsql_supply.py) --------------------------------------------------
def _post_sc_001(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    return _settings_post(match, line_idx, view, _SPECS["sc_001"])


def _post_sc_002(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """sp_add_trusted_assembly is called, in code or in text that is run."""
    return _name_call(match, line_idx, view, _TRUSTED, "sp_add_trusted_assembly")


def _post_sc_003(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """sp_execute_external_script is called, in code or in text that is run. TSQL-SC-005 is the same call with a
    script built from input; it has the higher severity, so it takes the line and this rule is listed under it."""
    return _name_call(match, line_idx, view, _EXTSCRIPT, "sp_execute_external_script")


def _sc4_core(match: re.Match, line_idx: int, view: FileView, specs) -> bool:
    """TSQL-SC-004: a procedure called by name (the five of _DEPRECATED_NAMES), then the statement forms
    (SETUSER, RAISERROR <number> '<text>', CREATE ENDPOINT ... FOR SOAP)."""
    if _name_call(match, line_idx, view, _DEPRECATED, _DEPRECATED_NAMES, _SYSTEM_PREFIXES):
        return True
    return _settings_core(match, line_idx, view, specs)


def _post_sc_004(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    return _settings_post(match, line_idx, view, _SPECS["sc_004"], _sc4_core)


def _post_sc_005(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """TSQL-SC-005: the @script argument (named, or the second argument by position) of sp_execute_external_script
    is a chain with a non-literal operand, or a variable that has a tainted assignment in the unit (the same
    reading as TSQL-INJ-002 and TSQL-INJ-003 have of their statement argument)."""
    idx = index(view)
    call = _own_call(idx, _pos(match, line_idx, view), match)
    if call is None:
        return False
    arg = idx.arg(call, "@script", 1)
    if arg is None:
        return False
    return _tainted_arg(view, line_idx, arg)


def _tainted_arg(view: FileView, line_idx: int, arg) -> bool:
    """The argument is a chain with a non-literal operand, or holds a variable that has a tainted assignment in the
    unit (the reading of TSQL-SC-005, and of @body in TSQL-XSS-001)."""
    idx = index(view)
    if _report(view, parse_chain(view, arg.start, arg.end)):
        return True
    lo = hi = None
    for var in idx.executed_vars(arg.start, arg.end):
        if lo is None:
            lo, hi = unit_span(view, line_idx)
        assignment = idx.tainted_assignment(var, lo, hi)
        if assignment is not None and _report(view, assignment.chain):
            return True
    return False


def _post_int_001(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    return tsql_supply.encryption_option(view, _pos(match, line_idx, view))


def _post_int_002(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """The names in values["signed_assemblies"] hide the hit, and only when every file of the project was read
    (values["incomplete"] is not set); the judge reads them from tsql_supply while this post-check runs."""
    signed = None if facts.values.get("incomplete") else frozenset(facts.values.get("signed_assemblies") or ())
    tsql_supply.use_signed(signed)
    try:
        return _settings_post(match, line_idx, view, _SPECS["int_002"])
    finally:
        tsql_supply.use_signed(None)


def _post_int_003(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    return _settings_post(match, line_idx, view, _SPECS["int_003"])


# -- Task 10: network, mail, data exposure and external responses (tsql_network.py) -----------------------------
def _net1_core(match: re.Match, line_idx: int, view: FileView, specs) -> bool:
    """TSQL-NET-001: sp_invoke_external_rest_endpoint is called (read like xp_cmdshell), or sp_OAMethod calls open or
    send in a unit that makes an HTTP object (the judge of tsql_network)."""
    if _name_call(match, line_idx, view, _REST, "sp_invoke_external_rest_endpoint"):
        return True
    return _settings_core(match, line_idx, view, specs)


def _net3_core(match: re.Match, line_idx: int, view: FileView, specs) -> bool:
    """TSQL-NET-003: xp_dirtree, xp_fileexist or xp_subdirs is called, then BULK INSERT and OPENROWSET(BULK."""
    if _name_call(match, line_idx, view, _FILEFN, _NET_FILE_NAMES):
        return True
    return _settings_core(match, line_idx, view, specs)


def _post_net_001(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """The state of the unit (does it make an HTTP object) is asked by the judge of sp_OAMethod only, and made from a
    table that is built once for each file."""
    tsql_network.use_unit(lambda: tsql_network.unit_state(view, line_idx))
    try:
        return _settings_post(match, line_idx, view, _SPECS["net_001"], _net1_core)
    finally:
        tsql_network.use_unit(None)


def _post_net_002(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    return _settings_post(match, line_idx, view, _SPECS["net_002"])


def _post_net_003(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    return _settings_post(match, line_idx, view, _SPECS["net_003"], _net3_core)


FORMAT_NOTE = "@body_format is not a literal; confirm that the mail is not sent as HTML."
POSITIONAL_NOTE = ("@body and @body_format are passed by position; the order of the parameters of sp_send_dbmail "
                   "differs between versions, so confirm which argument is the body and which is the format.")
_DBMAIL_BODY = (5, 7)           # the position of @body: after @subject, with or without @from_address and @reply_to
_DBMAIL_FORMAT = (6, 8)


def _literal_value(view: FileView, arg) -> str | None:
    """The text of an argument that is one literal (N'' too), or None."""
    text = view.joined_cm[arg.start:arg.end].strip()
    return tsql_network._unquote(text) if tsql_network._LITERAL.fullmatch(text) else None


def _post_xss_001(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """TSQL-XSS-001: the @body_format of this sp_send_dbmail call is HTML (the named argument, any case, N'' too; a
    value that is not a literal is not known, so it is kept as REVIEW) and its @body is a chain with a non-literal
    operand or a variable that has a tainted assignment in the unit (the reading of TSQL-SC-005). Arguments written
    by position are read for both orders of the parameters, and the hit is REVIEW."""
    idx = index(view)
    call = _own_call(idx, _pos(match, line_idx, view), match)
    if call is None:
        return False
    args = idx.args(call)
    fmt = idx.arg(call, "@body_format", None)
    body = idx.arg(call, "@body", None)
    formats = [fmt] if fmt is not None else [args[i] for i in _DBMAIL_FORMAT if i < len(args) and args[i].name is None]
    bodies = [body] if body is not None else [args[i] for i in _DBMAIL_BODY if i < len(args) and args[i].name is None]
    positional = (fmt is None and bool(formats)) or (body is None and bool(bodies))
    unknown = False
    html = False
    for f in formats:
        value = _literal_value(view, f)
        if value is None:
            unknown = True
        elif value.strip().upper() == "HTML":
            html = True
    if not (html or unknown):
        return False
    for b in bodies:
        if _tainted_arg(view, line_idx, b):
            if positional:
                view.review_note = POSITIONAL_NOTE
            elif unknown and not html and view.review_note is None:
                view.review_note = FORMAT_NOTE
            return True
    return False


def _post_data_001(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """TSQL-DATA-001: SELECT * (or alias.*), with ALL, DISTINCT or TOP, outside EXISTS (SELECT * ...)."""
    return tsql_network.select_star(view, _pos(match, line_idx, view))


def _post_data_002(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """TSQL-DATA-002: a name from the list of personal or financial columns (in code; strings and comments are masked)."""
    return True


# CONSUME-001: the sinks, the validators and the guards of the response (the index is in common.py)
_CONSUME_SINK_RE = re.compile(r"(?i)(?<![\w@$#])(?:EXEC(?:UTE)?\s*\(|sp_executesql(?![\w@$#])"
                              r"|(?:INSERT|UPDATE|MERGE)(?![\w@$#]))")
_CONSUME_VALIDATOR_RE = re.compile(r"(?i)(?<![\w@$#])(?:ISJSON|TRY_CAST|TRY_CONVERT|TRY_PARSE"
                                   r"|(?:(?:\[[^\]\n]{1,128}\]|[\w$#]{1,128})\s*\.\s*)?\[?(?:VALIDATE_\w*|IS_VALID\w*)\]?)\s*\(")
_CONSUME_IDENT_RE = re.compile(r"[@\w$#]+")
_NO_GUARD_AFTER_RE = re.compile(r"(?!)")          # T-SQL has no `IS JSON` predicate that validates a variable
_CONSUME_LEAD_RE = re.compile(r"(?i)[\s;]*WITH(?![\w@$#])")     # `WITH c AS (...) INSERT ...`, `;WITH`: the head comes later
_CONSUME_SPEC = FlowSpec("tsql-consume", _CONSUME_SINK_RE, _CONSUME_VALIDATOR_RE, _NO_GUARD_AFTER_RE,
                         _CONSUME_IDENT_RE, _CONSUME_LEAD_RE)
_RESPONSE_NAME = re.compile(r"@response\s*=\s*", re.I)
_REST_NAME = "sp_invoke_external_rest_endpoint"
_RESPONSE_POSITION = 6        # sp_invoke_external_rest_endpoint @url, @payload, @headers, @method, @timeout, @credential, @response
_VARIABLE = re.compile(r"@[\w$#@]+")


def _post_consume_001(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """TSQL-CONSUME-001: the variable that gets the @response (named, or the seventh argument by position) of
    sp_invoke_external_rest_endpoint is used by a later sink statement in the same unit (EXEC( ), sp_executesql,
    INSERT, UPDATE, MERGE) without being validated; the search starts at the end of the call
    (common.reaches_unvalidated_sink: a validator inside the sink covers that use; a validator call outside a sink, between
    the call and the use, covers it too, wherever it sits in the branches). The hit is on the line of `@response`."""
    idx = index(view)
    pos = _pos(match, line_idx, view)
    cm = view.joined_cm
    if match.group()[:1] == "@":
        call = idx.call_at(pos)
        if call is None or call.name != _REST_NAME or pos < call.args_start:
            return False
        arg = idx.arg(call, "@response", None)
        if arg is None or pos >= arg.start or _RESPONSE_NAME.fullmatch(cm, pos, arg.start) is None:
            return False
    else:
        call = _own_call(idx, pos, match)
        if call is None or idx.arg(call, "@response", None) is not None:
            return False
        args = idx.args(call)
        if len(args) <= _RESPONSE_POSITION or args[_RESPONSE_POSITION].name is not None:
            return False
        arg = args[_RESPONSE_POSITION]
    var = cm[arg.start:arg.end].strip()
    if _VARIABLE.fullmatch(var) is None:
        return False
    return reaches_unvalidated_sink(view, line_idx, call.end, var, _CONSUME_SPEC)


POST_CHECKS.update({
    "tsql_exec_as_header":       tsql_access.post_exec_as_header,
    "tsql_exec_as_statement":    tsql_access.post_exec_as_statement,
    "tsql_grant_public":         tsql_access.post_grant_public,
    "tsql_privileged_grant":     tsql_access.post_privileged_grant,
    "tsql_context_call":         tsql_access.post_context_call,
    "tsql_cred_secret":          _post_cred_secret,
    "tsql_secret_literal":       tsql_access.post_secret_literal,
    "tsql_check_policy_off":     tsql_access.post_check_policy_off,
    "tsql_live":                 _post_live,
    "tsql_executed_string":      _post_executed_string,
    "tsql_cmd_name":             _post_cmd_name,
    "tsql_cmd_002":              _post_cmd_002,
    "tsql_priv_001":             _post_priv_001,
    "tsql_priv_002":             _post_priv_002,
    "tsql_dynamic_module":       _post_dynamic_module,
    "tsql_exec_chain_tainted":   _post_exec_chain_tainted,
    "tsql_spexec_chain_tainted": _post_spexec_chain_tainted,
    "tsql_executed_var_tainted": _post_executed_var_tainted,
    "tsql_runs_variable":        _post_runs_variable,
    "tsql_unquoted_identifier":  _post_unquoted_identifier,
    "tsql_catch_empty":          tsql_errors.post_catch_empty,
    "tsql_catch_unsafe":         tsql_errors.post_catch_unsafe,
    "tsql_error_text":           tsql_errors.post_error_text,
    "tsql_begin_tran":           tsql_errors.post_begin_tran,
    "tsql_secret_output":        tsql_errors.post_secret_output,
    "tsql_cfg_001":              _post_cfg_001,
    "tsql_cfg_002":              _post_cfg_002,
    "tsql_cfg_003":              _post_cfg_003,
    "tsql_log_001":              _post_log_001,
    "tsql_log_002":              _post_log_002,
    "tsql_crypto_001":           _post_crypto_001,
    "tsql_crypto_002":           _post_crypto_002,
    "tsql_crypto_003":           _post_crypto_003,
    "tsql_crypto_004":           _post_crypto_004,
    "tsql_sc_001":               _post_sc_001,
    "tsql_sc_002":               _post_sc_002,
    "tsql_sc_003":               _post_sc_003,
    "tsql_sc_004":               _post_sc_004,
    "tsql_sc_005":               _post_sc_005,
    "tsql_int_001":              _post_int_001,
    "tsql_int_002":              _post_int_002,
    "tsql_int_003":              _post_int_003,
    "tsql_net_001":              _post_net_001,
    "tsql_net_002":              _post_net_002,
    "tsql_net_003":              _post_net_003,
    "tsql_xss_001":              _post_xss_001,
    "tsql_data_001":             _post_data_001,
    "tsql_data_002":             _post_data_002,
    "tsql_consume_001":          _post_consume_001,
})


# -- Project facts ---------------------------------------------------------------------------------------
# values["readonly_context_keys"]: each SESSION_CONTEXT key (spelled exactly) that every call of
# sp_set_session_context in the project that could set it sets with a literal key and @read_only = 1.
# values["incomplete"] = {"1"}: a file could not be read, has a line the scan does not read, or ends inside a
# string or comment, so a call could be hidden; nothing is suppressed project-wide then (the rules check it).
# Every file is read and masked once, by engine.load_file_view (the code the scan uses), and read through the
# same index. The calls are found in four places:
#   1. in code: the name as a token (tsql_access.session_calls): the key must be one literal and @read_only
#      exactly 1 (named, or the third argument); a mention that is not a call removes every key;
#   2. EXEC @proc: a variable that is not assigned only literals without `session_context` removes every key;
#   3. in a string that is executed, or may be (string_context): the call is read from the run text and the
#      key it sets is removed (a call in text that is run cannot be trusted, whatever @read_only says); a call
#      that cannot be read (no literal key, an unknown operand beside the name, a name in a doubly nested
#      literal) removes every key. A name only in a comment or an inert string does not count;
#   4. a name the source trigger cannot see in an EXEC( or a runner (built with CHAR(n) or over more joins
#      than the trigger reads) removes every key.
# A name built from an unknown operand (N'sp_set_' + @x) is not found: a limit.
_SSC = _Family("ssc", "sp_set_session_context", _T_SSC, words=(("SP_SET_SESSION_CONTEXT",),))
_SSC_RE = re.compile(_T_SSC, re.I)
_IGNORABLE = re.compile(r"\s*(?:GRANT|DENY|REVOKE)\b", re.I)


class _Keys:
    """The keys of the project. A call with a literal key and @read_only = 1 gives the key (spelled exactly, in
    `ro`); a call that sets a key some other way, or that runs in text, removes it. Removal compares the keys
    with casefold() and without the blanks around them (an `N'ROLE '` removes `role`): we cannot confirm how SQL
    Server compares keys, so we take the safe side. The lookup of a key in the rules stays exact."""

    def __init__(self):
        self.ro: dict[str, set[str]] = {}          # removal form -> the spellings that were set read-only
        self.removed: set[str] = set()
        self.all_gone = False

    @staticmethod
    def form(key: str) -> str:
        return key.strip().casefold()

    def add(self, key: str | None, read_only: bool) -> None:
        if key is None:
            self.all_gone = True
        elif read_only:
            self.ro.setdefault(self.form(key), set()).add(key)
        else:
            self.removed.add(self.form(key))

    def remove(self, key: str) -> None:
        self.removed.add(self.form(key))

    def result(self) -> set[str]:
        if self.all_gone:
            return set()
        return {k for f, ks in self.ro.items() if f not in self.removed for k in ks}


def _context_pos(view: FileView, pos: int, line_idx: int) -> str:
    """string_context of the string that holds `pos` (see _context, which takes a match)."""
    idx = index(view)
    route = idx.string_route(pos)
    if route != "unit":
        return route
    lo, hi = unit_span(view, line_idx)
    return idx.string_context(pos, lo, hi)


def _run_call_key(run: Run, hit: _Hit) -> str | None:
    """The literal key of the sp_set_session_context call that begins at `hit` in the run text: the argument
    @key or the first one written without a name, when it is one literal with nothing unknown in it."""
    _start, stmt_end = run.statement(hit.off)
    args, _complete = tsql_access.split_args(run.fm, run.cm, hit.end, stmt_end)
    plain = 0
    for name, a, e in args:
        if name == "@key" or (name is None and plain == 0 and not any(n == "@key" for n, _a, _e in args)):
            seg = run.cm[a:e]
            if "\x00" in seg:
                return None
            return tsql_access.literal_key(seg)
        if name is None:
            plain += 1
    return None


def _note_call(run: Run, hit: _Hit, acc: _Keys) -> None:
    """One mention of sp_set_session_context in a run text (`hit`, from _hits): a call in text that is run is
    never trusted, so the key it sets is removed (every key when it cannot be read: no literal key, a name
    beside an unknown operand, in a nested literal or after a cut). A name in a comment is nothing, unless an
    unknown operand can end the comment; a GRANT, DENY or REVOKE of the procedure is not a call."""
    if hit.state == "comment":
        if run.comment_nul(0, len(run.text)):
            acc.all_gone = True
        return
    if hit.state != "ok":
        acc.all_gone = True
        return
    start, _end = run.statement(hit.off)
    if _IGNORABLE.match(run.fm, start, hit.off) and not run.comment_nul(start, hit.off) and not run.after_cut:
        return
    key = _run_call_key(run, hit)
    if key is None:
        acc.all_gone = True
    else:
        acc.remove(key)


def _string_mentions(view: FileView, idx, acc: _Keys) -> None:
    """Step 3, for a string that may be run (`maybe`: an argument of a procedure the scanner does not know, a value
    that a cursor or another variable can feed into text that is run): only text that may call sp_set_session_context
    counts. The source trigger finds the name, also split over literals."""
    cm = view.joined_cm
    for m in _SSC_RE.finditer(cm):
        pos = m.start()
        if not in_string(view, pos):
            continue
        line_idx = bisect.bisect_right(view.offsets, pos) - 1
        if _context_pos(view, pos, line_idx) != "maybe":
            continue                           # inert: nothing; executed: step 4 reads the whole text
        run = idx.run_at(pos, line_idx)
        if run is None or pos not in run.by_src:
            acc.all_gone = True
            continue
        hit = _hits(run, _SSC).get(pos)
        if hit is None:
            if run.after_cut:
                acc.all_gone = True
            continue
        _note_call(run, hit, acc)


def _executed_texts(view: FileView, idx, acc: _Keys, signed=None) -> None:
    """Step 4: every text that is run must be fully known (tsql_access.known_chain), or every key is removed: an
    unknown text could set any key. The places: EXEC( ) (also `EXEC (...) AT srv`), every runner of RUNNERS
    (sp_executesql, sp_prepare, sp_prepexec, sp_MSforeachdb and sp_MSforeachtable, the job-step command), and
    EXEC @proc (all its values must be literals). The `?` of sp_MSforeachdb and sp_MSforeachtable is replaced by
    a name when they run, so a text with one is not known. A fully known text removes the keys its own calls set,
    read with the same Run as the rules (a name made with CHAR(n) or a split literal is found there)."""
    if view.degraded or tsql_access.stray_exec(view) or tsql_access.unread_runner(view):
        acc.all_gone = True                    # a string or comment that never closes: the text is not read in full
        if signed is not None:
            signed.unknown_text()
        return
    ranges = [(a, b, False) for a, b in idx._ex_span]
    for call in idx.calls:
        if call.name in RUNNERS:
            placeholder = call.name in ("sp_msforeachdb", "sp_msforeachtable")
            ranges.extend((x.start, x.end, placeholder) for x in idx.executed_args(call))
    seen: set[int] = set()
    for s, e, placeholder in ranges:
        chain = tsql_access.known_chain(view, s, e)
        if chain is None or (placeholder and "?" in chain.runtext):
            acc.all_gone = True
            if signed is not None:
                signed.unknown_text()          # the text could drop a signature, a key or a login
            return
        if id(chain) in seen:
            continue
        seen.add(id(chain))
        if signed is not None:
            signed.add_text(view, s, chain.runtext)
        run = chain.run(False)
        for hit in _hits(run, _SSC).values():
            _note_call(run, hit, acc)


def _file_facts(view: FileView, acc: _Keys, signed=None) -> None:
    idx = index(view)
    for key, read_only in tsql_access.session_calls(view):
        acc.add(key, read_only)
    for var in tsql_access.procedure_variables(view):
        texts = tsql_access.variable_texts(view, var)
        if texts is None or any("session_context" in t.lower() for t in texts):
            acc.all_gone = True                # EXEC @proc may run sp_set_session_context
    _string_mentions(view, idx, acc)
    _executed_texts(view, idx, acc, signed)


# The views of the files that build_facts has loaded are kept for the scan (ProjectFacts.views), so that a file is
# read, masked and indexed once instead of twice. A view with its index takes about 80 bytes for each character of
# source, so what is kept is bounded: the first view is always kept (the scan needs a view of that size anyway),
# and later ones only while all kept views together stay within this many characters of source text (about
# 160 MB); a file past the bound is loaded again by the scan. The scan takes a view out of the dict when it
# scans the file, so a kept view is used once.
KEEP_VIEWS_CHARS = 2_000_000


def build_facts(paths: list[Path]) -> ProjectFacts:
    """Project facts for the T-SQL rules: see the comment above. Linear in the size of the files."""
    facts = ProjectFacts()
    acc = _Keys()
    signed = tsql_supply.Signed()
    incomplete = False
    kept = 0
    for path in paths:
        try:
            text = read_sql_text(path)
        except Exception:
            incomplete = True                  # unreadable: a call could be in it
            continue
        # any other error (masking, the index, the analysis) is raised, as the scan raises it
        view, lines, long_idx = build_file_view(text, TSQL)
        if not facts.views or kept + len(view.joined_cm) <= KEEP_VIEWS_CHARS:
            kept += len(view.joined_cm)
            facts.views[str(path)] = (view, lines, long_idx)
        if long_idx or view.degraded or "\ufffd" in text:
            incomplete = True                  # a line the scan skips, an open string or comment, bad bytes
        _file_facts(view, acc, signed)
        signed.add_file(view)
    facts.values["readonly_context_keys"] = acc.result()
    facts.values["signed_assemblies"] = signed.result()
    if incomplete:
        facts.values["incomplete"] = {"1"}
    return facts


def scan_paths(paths: list[Path]) -> ScanOutcome:
    return scan_files(paths, RULES, TSQL, build_facts)


def scan_project(root: Path) -> list[SqlHit]:
    return scan_paths(classify_project(root).files_for("tsql")).hits
