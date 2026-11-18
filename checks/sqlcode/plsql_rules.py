"""Oracle PL/SQL rule set: the Rule list, the post-checks they name, and
scan_project. Oracle-specific: the injection rules know EXECUTE IMMEDIATE /
DBMS_SQL / OPEN ... FOR, not T-SQL's sp_executesql or PL/pgSQL's EXECUTE.
The engine itself is in engine.py; the Oracle masker/extractors are in
dialect.py.
"""
from __future__ import annotations

import bisect
import re
from pathlib import Path

from checks.sqlcode.dialect import PLSQL, classify_project
from checks.sqlcode.engine import (
    POST_CHECKS, FileView, ProjectFacts, Rule, SqlHit, scan_files,
)

# ── User-configurable "this counts as error logging" identifiers ────────────
# Add any project-specific error-logging procedure/package names here so PLSQL-EXC-002
# (WHEN OTHERS THEN without RAISE or logging) stops flagging handlers that
# call an in-house logger it doesn't already recognise. Matched case-
# insensitively as a whole word/qualified call -- a raw name like "msg_log"
# matches any MSG_LOG.<anything> call; a qualified entry like "etl_log.fail"
# only matches that specific call. Regex-special characters must be escaped.
CUSTOM_LOG_CALLS: list[str] = [
    r"etl_log\.fail",
    r"msg_log",
]

_EXC2_LOG_CALLS = (
    r"log_error|log\.error|p_log|pkg_log|log_pkg|ins_error"
    + ("|" + "|".join(CUSTOM_LOG_CALLS) if CUSTOM_LOG_CALLS else "")
)

# A secret-named operand (password, token, ...), excluding derived values whose name
# also has a whole underscore-delimited segment hash, mask or length (v_pwd_hash,
# token_len; v_selenium_token still counts). Shared by PLSQL-LOG-004
# and SECRET_NAME_RE.
_SECRET_OPERAND = (r"\b(?!(?:\w*_)?(?:hash|hashed|mask|masked|len|length)(?:_\w*)?\b)\w*"
                   r"(?:password|passwd|pwd|secret|token|api_?key)\w*\b")

RULES: list[Rule] = [
    # ── SQL Injection ──────────────────────────────────────────────────────
    # Placed before PLSQL-INJ-001 so that, both being HIGH, dedup keeps this as
    # the primary hit for a dynamically built CREATE of stored code.
    Rule("PLSQL-INT-003", "Code Integrity", "HIGH",
         "Stored code created at run time from a built string",
         r"(?i)(?:\bEXECUTE\s+IMMEDIATE|\bDBMS_SQL\s*\.\s*PARSE\s*\([^,;]{0,200},)\s*[^;]{0,500}'[^']*\bCREATE\s+"
         r"(?:OR\s+REPLACE\s+)?(?:(?:NON)?EDITIONABLE\s+)?(?:PROCEDURE|FUNCTION|PACKAGE|TRIGGER|TYPE|JAVA)\b",
         "Code that creates other stored code from a concatenated string lets an "
         + "attacker-influenced value become a new program unit, bypassing review and "
         + "version control; create the unit from a reviewed script instead.",
         match_in_strings=True,
         literal_concat_suppress=True,
         match_statement=True,
         chain_anchor_pattern=r'(?i)(?:\bEXECUTE\s+IMMEDIATE\s+|\bDBMS_SQL\s*\.\s*PARSE\s*\([^,;]{0,200},\s*)'),

    Rule("PLSQL-INJ-001", "SQL Injection", "HIGH",
         "EXECUTE IMMEDIATE with string concatenation",
         r'(?i)\bEXECUTE\s+IMMEDIATE\b[^;]{0,2000}\|\|',
         "Build the SQL string with bind-variable placeholders (:var) and pass values "
         + "via the USING clause; never concatenate user-supplied input into a "
         + "dynamic SQL string.",
         literal_concat_suppress=True,
         chain_anchor_pattern=r'(?i)\bEXECUTE\s+IMMEDIATE\s+'),

    Rule("PLSQL-INJ-002", "SQL Injection", "HIGH",
         "DBMS_SQL.PARSE with string concatenation",
         r'(?i)\bDBMS_SQL\s*\.\s*PARSE\s*\([^;]{0,2000}\|\|',
         "Use DBMS_SQL.BIND_VARIABLE instead of concatenating input into the SQL text "
         + "passed to DBMS_SQL.PARSE.",
         literal_concat_suppress=True,
         chain_anchor_pattern=r'(?i)\bDBMS_SQL\s*\.\s*PARSE\s*\('),

    Rule("PLSQL-INJ-003", "SQL Injection", "HIGH",
         "REF CURSOR opened FOR with string concatenation",
         r'(?i)\bOPEN\s+\w+\s+FOR\s+[^;]{0,2000}\|\|',
         "Use OPEN cursor FOR query USING bind_var instead of concatenating user input "
         + "into the cursor query string.",
         literal_concat_suppress=True,
         chain_anchor_pattern=r'(?i)\bOPEN\s+\w+\s+FOR\s+'),

    Rule("PLSQL-INJ-004", "SQL Injection", "MEDIUM",
         "EXECUTE IMMEDIATE with a variable first argument (verify taint)",
         # [nNqQ]? covers N'...' and q'[...]' literals. Matched against fully
         # masked text, which keeps a literal's quotes, so a parameterized
         # EXECUTE IMMEDIATE '...' USING x never reaches USING as the "variable".
         r"(?i)\bEXECUTE\s+IMMEDIATE\s+(?![nNqQ]?')[A-Za-z_]\w*",
         "The SQL string starts with a variable, not a literal; trace every assignment "
         + "to that variable and confirm no unsanitised input reaches it.",
         confidence="REVIEW"),

    Rule("PLSQL-INJ-006", "SQL Injection", "HIGH",
         "Dynamic SQL variable built by concatenating a non-literal",
         r"(?i)(?:\bEXECUTE\s+IMMEDIATE\s+|\bOPEN\s+\w+\s+FOR\s+"
         r"|\bDBMS_SQL\s*\.\s*PARSE\s*\(\s*\w+\s*,\s*)"
         r"(?![nNqQ]?')(?!(?:SELECT|WITH)\b)(?P<var>[A-Za-z_][\w$#]*)\b(?!\s*[(.])",
         "The variable executed here is assigned, somewhere in this unit, from a || "
         + "chain that includes a non-literal operand -- the two-statement form of "
         + "PLSQL-INJ-001/002/003. Rebuild it with bind placeholders and pass the values via USING "
         + "(or DBMS_SQL.BIND_VARIABLE); wrap any dynamic identifier in DBMS_ASSERT.",
         post_check="var_built_by_concat",
         block_note="Assignment found in this unit that concatenates a non-literal into "
                    + "this variable."),

    Rule("PLSQL-INJ-005", "SQL Injection", "HIGH",
         "Dynamic identifier built via || without DBMS_ASSERT validation",
         r'(?i)\bEXECUTE\s+IMMEDIATE\b[^;]{0,1000}\b(?:FROM|INTO|UPDATE|TABLE)\b[^;]{0,1000}\|\|',
         "Table and column names inserted dynamically must be validated with "
         + "DBMS_ASSERT.SQL_OBJECT_NAME() or DBMS_ASSERT.ENQUOTE_NAME() to prevent "
         + "identifier injection.",
         block_suppress=r'(?i)\bDBMS_ASSERT\b',
         block_note="No DBMS_ASSERT call found near this EXECUTE IMMEDIATE -- "
                    + "dynamic identifiers appear unvalidated.",
         confidence="REVIEW"),

    # Before PLSQL-EXC-003 / PLSQL-AUTHZ-002 so that, all being MEDIUM, a wrapped
    # header line keeps this as its primary hit.
    Rule("PLSQL-INT-001", "Code Integrity", "MEDIUM",
         "Wrapped (obfuscated) PL/SQL source",
         r'(?im)^[ \t]*CREATE\b[^\n]*\bWRAPPED[ \t]*\r?$',
         "Wrapped source cannot be reviewed or diffed and is only obfuscated, not "
         + "encrypted; keep the readable source under version control and review that.",
         confidence="REVIEW"),

    # ── Exception Handling ─────────────────────────────────────────────────
    Rule("PLSQL-EXC-001", "Exception Handling", "HIGH",
         "WHEN OTHERS THEN NULL -- silently swallows all exceptions",
         r'(?i)\bWHEN\s+OTHERS\s+THEN\s+NULL\s*;',
         "Silently discarding all exceptions hides bugs and security events; "
         + "at minimum log the error via DBMS_OUTPUT, an audit table, or "
         + "RAISE_APPLICATION_ERROR before continuing."),

    Rule("PLSQL-EXC-002", "Exception Handling", "HIGH",
         "WHEN OTHERS THEN without RAISE or error logging",
         r'(?i)\bWHEN\s+OTHERS\s+THEN\b',
         "Catching OTHERS without re-raising or logging hides failures; "
         + "add RAISE, RAISE_APPLICATION_ERROR, or structured error logging "
         + "after the THEN.",
         block_suppress=(
             r'(?i)\b(?:RAISE(?:_APPLICATION_ERROR)?\b'
             r'|DBMS_OUTPUT\.PUT_LINE\b'
             rf'|{_EXC2_LOG_CALLS})\b'
         ),
         block_note="No RAISE or error-logging call found in the handler block -- "
                    + "exception may be silently swallowed.",
         confidence="REVIEW",
         block_scope="handler"),

    Rule("PLSQL-EXC-003", "Exception Handling", "MEDIUM",
         "Stored program unit without an EXCEPTION block",
         r'(?i)\bCREATE\s+(?:OR\s+REPLACE\s+)?(?:PROCEDURE|FUNCTION)\b',
         "Every stored program unit that may encounter run-time errors should have "
         + "an EXCEPTION block so failures are caught, logged, and surfaced rather "
         + "than propagating as raw ORA- errors.",
         block_suppress=r'(?i)\bEXCEPTION\b',
         block_note="No EXCEPTION block found in this CREATE PROCEDURE/FUNCTION -- "
                    + "unhandled errors will surface as uncontrolled ORA- exceptions.",
         confidence="REVIEW"),

    # ── Invoker / Definer Rights ───────────────────────────────────────────
    Rule("PLSQL-AUTHZ-001", "Invoker & Definer Rights", "MEDIUM",
         "AUTHID DEFINER -- unit runs with schema-owner privileges",
         r'(?i)\bAUTHID\s+DEFINER\b',
         "DEFINER rights means the unit executes as the owning schema; if "
         + "user-controlled input influences the code path the caller effectively "
         + "inherits the owner's privileges. Prefer AUTHID CURRENT_USER unless "
         + "elevation is intentional and all inputs are strictly validated.",
         confidence="REVIEW"),

    Rule("PLSQL-AUTHZ-002", "Invoker & Definer Rights", "MEDIUM",
         "CREATE PROCEDURE/FUNCTION/PACKAGE without explicit AUTHID clause",
         # Not PACKAGE BODY: AUTHID is only legal in the package spec, so a body
         # can never carry it and used to be flagged unconditionally.
         r'(?i)\bCREATE\s+(?:OR\s+REPLACE\s+)?(?:PROCEDURE|FUNCTION|PACKAGE\b(?!\s+BODY\b))',
         "Without an explicit AUTHID clause the unit runs with DEFINER "
         + "(schema-owner) rights by default; document and review whether this "
         + "privilege elevation is intentional for each program unit.",
         post_check="header_lacks_authid",
         block_note="No AUTHID clause in the unit header -- "
                    + "unit defaults to DEFINER (owner) rights.",
         confidence="REVIEW"),

    Rule("PLSQL-AUTHZ-003", "Invoker & Definer Rights", "HIGH",
         "GRANT TO PUBLIC -- privilege exposed to every database user",
         r'(?i)\bGRANT\b[^;]{1,2000}\bTO\s+PUBLIC\b',
         "Granting any privilege to PUBLIC exposes it to every current and future "
         + "schema including untrusted application accounts; grant only to specific "
         + "roles or named accounts that genuinely require the access."),

    Rule("PLSQL-AUTHZ-004", "Invoker & Definer Rights", "HIGH",
         "DBA or highly privileged system role / ANY privilege granted",
         r'(?i)\bGRANT\s+(?:DBA|SYSDBA|SYSOPER|RESOURCE|CONNECT'
         r'|EXECUTE\s+ANY|SELECT\s+ANY|DROP\s+ANY|CREATE\s+ANY'
         r'|ALTER\s+ANY|INSERT\s+ANY|UPDATE\s+ANY|DELETE\s+ANY)\b',
         "Highly privileged roles and ANY-level system privileges should almost "
         + "never be granted to application accounts; use fine-grained object "
         + "privileges scoped to the exact objects the account needs."),

    Rule("PLSQL-AUTHZ-005", "Invoker & Definer Rights", "HIGH",
         "Access decision based on a client-supplied USERENV attribute",
         r"(?i)\bSYS_CONTEXT\s*\(\s*'USERENV'\s*,\s*'(?:CLIENT_IDENTIFIER|CLIENT_INFO"
         r"|MODULE|ACTION|OS_USER|HOST|TERMINAL)'\s*\)",
         "CLIENT_IDENTIFIER, CLIENT_INFO, MODULE and ACTION are set by the client "
         + "(DBMS_SESSION / DBMS_APPLICATION_INFO, or connection attributes), and "
         + "OS_USER/HOST/TERMINAL are whatever the client machine reports; any session "
         + "can spoof them. Base the decision on SESSION_USER, an enabled role, or an "
         + "application context that only a trusted package can set.",
         match_in_strings=True,
         post_check="in_condition",
         block_note="Compared or tested in a condition on this line -- looks like it "
                    + "drives a decision, not just logging.",
         confidence="REVIEW"),

    # ── Hardcoded Credentials ──────────────────────────────────────────────
    Rule("PLSQL-CRED-001", "Hardcoded Credentials", "HIGH",
         "Hardcoded password / secret in variable assignment or named parameter call",
         r"(?i)(?:password|passwd|pwd|secret|api_key|apikey|credential|token)"
         r"\b[^;]{0,2000}(?::=|=>)\s*'[^']{4,}'",
         "Move credentials out of source code into Oracle Wallet, a Vault, "
         + "environment variables, or a secured config table; "
         + "never commit plaintext secrets.",
         match_in_strings=True),

    Rule("PLSQL-CRED-002", "Hardcoded Credentials", "HIGH",
         "IDENTIFIED BY in DDL -- hardcoded password for user/DB link creation",
         r'(?i)\bIDENTIFIED\s+BY\s+\S',
         "IDENTIFIED BY stores the password in the DDL statement itself; passwords "
         + "set this way appear in audit trails and can be extracted from SYS.LINK$ "
         + "(DB links) or DBA_USERS history. Use Oracle Wallet or External Password "
         + "Store for DB links; for user creation, rotate passwords immediately via "
         + "a privileged provisioning process rather than embedding them in scripts."),

    Rule("PLSQL-CRED-003", "Hardcoded Credentials", "MEDIUM",
         "UTL_HTTP / DBMS_LDAP / UTL_SMTP call with multiple string literals "
         + "(possible inline credentials)",
         r"(?i)\b(?:UTL_HTTP|DBMS_LDAP|UTL_SMTP)\b[^;]{0,1000}'[^']{4,}'[^;]{0,1000}'[^']{4,}'",
         "Credentials passed as string literals to UTL_ packages appear in V$SQL, "
         + "AWR snapshots, and trace files; read them from a secured configuration "
         + "table or Oracle Wallet at runtime instead.",
         match_in_strings=True),

    # ── File & Network Access ──────────────────────────────────────────────
    Rule("PLSQL-NET-001", "File & Network Access", "MEDIUM",
         "UTL_HTTP outbound call -- verify ACL restriction and URL source",
         r'(?i)\bUTL_HTTP\s*\.\s*(?:BEGIN_REQUEST|REQUEST|GET)\s*\(',
         "Outbound HTTP from the database bypasses application-tier controls; "
         + "confirm the target URL comes from a trusted config source (not user "
         + "input) and that an ACL restricts reachable hosts.",
         block_suppress=r'(?i)\bACL\b|DBMS_NETWORK_ACL',
         block_note="No ACL / DBMS_NETWORK_ACL reference nearby -- "
                    + "confirm the outbound target is allowlisted.",
         confidence="REVIEW"),

    Rule("PLSQL-NET-002", "File & Network Access", "MEDIUM",
         "UTL_FILE filesystem read/write",
         r'(?i)\bUTL_FILE\s*\.\s*(?:FOPEN|GET_LINE|PUT_LINE|FCOPY|FREMOVE|FRENAME)\s*\(',
         "UTL_FILE can read and write OS-level files as the Oracle OS user; "
         + "confirm the DIRECTORY object points to a restricted path and that "
         + "EXECUTE on UTL_FILE is not granted broadly (especially not to PUBLIC).",
         confidence="REVIEW"),

    Rule("PLSQL-NET-003", "File & Network Access", "HIGH",
         "DBMS_SCHEDULER EXTERNAL job -- OS command execution",
         r'(?i)\bDBMS_SCHEDULER\s*\.\s*(?:CREATE_JOB|CREATE_PROGRAM)\b[^;]{1,2000}\bEXTERNAL',
         "DBMS_SCHEDULER EXTERNAL jobs run OS commands as the Oracle OS user; "
         + "confirm the command path and all arguments are static constants, "
         + "not influenced by any user-supplied input.",
         confidence="REVIEW"),

    Rule("PLSQL-NET-004", "File & Network Access", "LOW",
         "DBMS_PIPE inter-session communication (unencrypted channel)",
         r'(?i)\bDBMS_PIPE\s*\.\s*\w+\s*\(',
         "DBMS_PIPE messages are readable by any session that has EXECUTE on "
         + "DBMS_PIPE; do not pass sensitive data through pipes without encryption.",
         confidence="REVIEW"),

    # ── Cryptography ──────────────────────────────────────────────────────
    Rule("PLSQL-CRYPTO-001", "Cryptography", "HIGH",
         "Weak cipher used via DBMS_CRYPTO (DES, 3DES, RC4)",
         r'(?i)\bDBMS_CRYPTO\s*\.\s*(?:ENCRYPT|DECRYPT)\b[^;]{1,2000}'
         r'DBMS_CRYPTO\s*\.\s*(?:DES_CBC_PKCS5|DES3_CBC_PKCS5|RC4)\b',
         "DES, 3DES, and RC4 are broken algorithms; use "
         + "DBMS_CRYPTO.ENCRYPT_AES256 with CBC or GCM padding and a randomly "
         + "generated IV stored separately from the ciphertext."),

    Rule("PLSQL-CRYPTO-002", "Cryptography", "HIGH",
         "DBMS_OBFUSCATION_TOOLKIT usage (deprecated -- weak DES/MD5)",
         r'(?i)\bDBMS_OBFUSCATION_TOOLKIT\b',
         "DBMS_OBFUSCATION_TOOLKIT is deprecated and implements weak DES encryption "
         + "and MD5 hashing; replace with DBMS_CRYPTO using AES-256."),

    Rule("PLSQL-CRYPTO-003", "Cryptography", "HIGH",
         "MD5 hash via DBMS_CRYPTO",
         r'(?i)\bDBMS_CRYPTO\s*\.\s*(?:HASH|MAC)\b[^;]{1,2000}\bDBMS_CRYPTO\s*\.\s*HASH_MD5\b',
         "MD5 is cryptographically broken for integrity; use "
         + "DBMS_CRYPTO.HASH_SH256 or stronger (HASH_SH384, HASH_SH512)."),

    Rule("PLSQL-CRYPTO-004", "Cryptography", "MEDIUM",
         "Hardcoded key or IV literal in DBMS_CRYPTO call",
         r"(?i)\bDBMS_CRYPTO\s*\.\s*(?:ENCRYPT|DECRYPT)\b[^;]{0,2000}'[^']{8,}'",
         "A hardcoded key or IV means every ciphertext can be decrypted by anyone "
         + "who reads the source; derive and rotate keys via Oracle Key Vault or "
         + "a KMS.",
         confidence="REVIEW",
         match_in_strings=True),

    # ── Transaction Control ────────────────────────────────────────────────
    Rule("PLSQL-TXN-001", "Transaction Control", "MEDIUM",
         "PRAGMA AUTONOMOUS_TRANSACTION -- bypasses calling transaction",
         r'(?i)\bPRAGMA\s+AUTONOMOUS_TRANSACTION\b',
         "Autonomous transactions commit independently of the caller's transaction, "
         + "which can cause data inconsistency (partial writes survive rollback) and "
         + "makes audit trails unreliable; restrict use to genuine audit/error-log "
         + "tables only, never for business logic.",
         confidence="REVIEW"),

    # ── Privilege Escalation ───────────────────────────────────────────────
    Rule("PLSQL-PRIV-001", "Privilege Escalation", "HIGH",
         "Dynamic GRANT statement via EXECUTE IMMEDIATE",
         r'(?i)\bEXECUTE\s+IMMEDIATE\b[^;]{0,2000}\bGRANT\b',
         "Generating GRANT statements dynamically is very high risk; if any part of "
         + "the grantee or privilege name comes from user input, an attacker can "
         + "grant themselves DBA. Allowlist every grantee and privilege name explicitly."),

    Rule("PLSQL-PRIV-002", "Privilege Escalation", "HIGH",
         "Dynamic DROP or TRUNCATE via EXECUTE IMMEDIATE",
         r'(?i)\bEXECUTE\s+IMMEDIATE\b[^;]{0,2000}\b(?:DROP|TRUNCATE)\b',
         "Dynamically dropping or truncating objects is destructive and irreversible; "
         + "confirm the object name comes only from a static allowlist, not from any "
         + "user-controlled input."),

    Rule("PLSQL-PRIV-003", "Privilege Escalation", "MEDIUM",
         "DBMS_SESSION.SET_CONTEXT -- application context manipulation",
         r'(?i)\bDBMS_SESSION\s*\.\s*SET_CONTEXT\s*\(',
         "Application contexts used for row-level security can be abused if the "
         + "context-setter is callable with insufficient privilege; verify the "
         + "namespace is protected and only the intended trusted package sets it.",
         confidence="REVIEW"),

    # ── Web Output (PL/SQL Web Toolkit / APEX) ─────────────────────────────
    Rule("PLSQL-XSS-001", "Web Output", "HIGH",
         "HTP output concatenating an unescaped non-literal",
         r'(?i)\bHTP\s*\.\s*(?:P|PRINT|PRN)\s*\(',
         "HTP.P/PRINT/PRN write straight into the HTML response. Wrap every "
         + "non-literal operand in HTF.ESCAPE_SC() or APEX_ESCAPE.HTML() (or use "
         + "HTP.PRINTS / HTP.PS, which escape), or it's reflected/stored XSS "
         + "whenever that value can come from a user.",
         post_check="htp_concat_unescaped",
         block_note="At least one || operand is neither a literal nor wrapped in an "
                    + "escaping function."),

    Rule("PLSQL-XSS-002", "Web Output", "MEDIUM",
         "HTP output of a single unescaped value (verify it's pre-escaped HTML)",
         r'(?i)\bHTP\s*\.\s*(?:P|PRINT|PRN)\s*\(',
         "The argument is one non-literal value passed straight through. Fine if "
         + "it's HTML this code built and escaped itself; XSS if it holds user "
         + "input. Trace where it's assigned.",
         post_check="htp_single_unescaped",
         confidence="REVIEW"),

    # ── Public Synonyms ────────────────────────────────────────────────────
    Rule("PLSQL-SYN-001", "Object Exposure", "MEDIUM",
         "CREATE PUBLIC SYNONYM -- object resolvable by every database user",
         r'(?i)\bCREATE\s+(?:OR\s+REPLACE\s+)?PUBLIC\s+SYNONYM\b',
         "Public synonyms make the target object resolvable from any schema including "
         + "untrusted application accounts; prefer private synonyms or schema-qualified "
         + "references to avoid unintended access paths.",
         confidence="REVIEW"),

    # ── Data Exposure ──────────────────────────────────────────────────────
    Rule("PLSQL-DATA-001", "Data Exposure", "LOW",
         "SELECT * -- wildcard column fetch may expose sensitive or future columns",
         r'(?i)\bSELECT\s+\*\s+FROM\b',
         "SELECT * fetches every column including ones added by future schema changes; "
         + "enumerate only the columns the code actually needs to minimise accidental "
         + "data exposure.",
         confidence="REVIEW"),

    Rule("PLSQL-DATA-002", "Data Exposure", "MEDIUM",
         "Sensitive PII / financial column referenced without apparent encryption",
         r'(?i)\b(?:SSN|SOCIAL_SECURITY_NUM|CREDIT_CARD_NUM|CARD_NUMBER|CVV2?|CCV'
         r'|DATE_OF_BIRTH|DOB|BANK_ACCOUNT|ACCOUNT_NUMBER|TAX_ID'
         r'|NI_NUMBER|PASSPORT_NUM)\b',
         "Sensitive PII/financial columns should be stored encrypted or tokenised; "
         + "confirm the column has appropriate access controls and masking policies "
         + "for non-privileged queries (e.g. Oracle Data Masking or VPD).",
         confidence="REVIEW"),

    # ── Error disclosure ───────────────────────────────────────────────────
    Rule("PLSQL-EXC-004", "Exception Handling", "MEDIUM",
         "SQLERRM / error stack returned to the caller (HTP output, RETURN or OUT parameter)",
         r'(?i)\bHTP\s*\.\s*(?:P|PRINT|PRN)\s*\([^;]{0,2000}\b(?:SQLERRM|DBMS_UTILITY\s*\.\s*FORMAT_ERROR_(?:STACK|BACKTRACE))\b'
         r'|\bRETURN\b[^;]{0,2000}\b(?:SQLERRM|DBMS_UTILITY\s*\.\s*FORMAT_ERROR_(?:STACK|BACKTRACE))\b'
         r'|(?P<assign>\b(?P<target>\w+)\s*:=[^;]{0,2000}\b(?:SQLERRM|DBMS_UTILITY\s*\.\s*FORMAT_ERROR_(?:STACK|BACKTRACE))\b)',
         "Return a generic message to the caller and log the detail (SQLERRM, "
         + "FORMAT_ERROR_BACKTRACE) server-side; database error text discloses schema, "
         + "object and query details.",
         post_check="assigned_to_out_param"),

    # ── Row-level security removal ─────────────────────────────────────────
    Rule("PLSQL-AUTHZ-006", "Invoker & Definer Rights", "HIGH",
         "DBMS_RLS policy dropped or disabled",
         r'(?i)\bDBMS_RLS\s*\.\s*(?P<fn>DROP_POLICY|DISABLE_POLICY|ENABLE_POLICY)\s*\(',
         "Removing or disabling a VPD policy exposes every row the policy filtered; "
         + "confirm this is a controlled maintenance script and not reachable by "
         + "application users.",
         post_check="rls_disabled",
         confidence="REVIEW"),

    # ── Weak password profiles ─────────────────────────────────────────────
    Rule("PLSQL-CRED-004", "Hardcoded Credentials", "MEDIUM",
         "Password profile with unlimited attempts/lifetime or no verify function",
         r'(?i)\b(?:FAILED_LOGIN_ATTEMPTS\s+UNLIMITED|PASSWORD_LIFE_TIME\s+UNLIMITED'
         r'|PASSWORD_VERIFY_FUNCTION\s+NULL)\b',
         "Unlimited failed logins or password lifetime, or no verify function, "
         + "disable brute-force lockout and password-quality controls; set finite "
         + "limits and a verify function on the profile.",
         post_check="in_profile_statement"),

    # ── Security misconfiguration ──────────────────────────────────────────
    Rule("PLSQL-CFG-001", "Security Misconfiguration", "HIGH",
         "Network ACL granted to every host ('*')",
         r'(?i)\bDBMS_NETWORK_ACL_ADMIN\s*\.\s*(?:APPEND_HOST_ACE|ASSIGN_ACL|CREATE_ACL)\b',
         "A wildcard host ACL lets the principal reach any network destination "
         + "from the database, which defeats the allow-list; grant access to the "
         + "specific hosts and ports the application needs.",
         post_check="acl_wildcard_host"),

    Rule("PLSQL-CFG-002", "Security Misconfiguration", "HIGH",
         "ALTER SYSTEM weakens an authentication or file-access setting",
         r'(?i)\bALTER\s+SYSTEM\s+SET\s+[^;]{0,200}?\b(?:remote_os_authent\s*=\s*TRUE'
         r'|remote_os_roles\s*=\s*TRUE|O7_DICTIONARY_ACCESSIBILITY\s*=\s*TRUE'
         r'|sec_case_sensitive_logon\s*=\s*FALSE|sql92_security\s*=\s*FALSE'
         r"|utl_file_dir\s*=\s*'\*'|\"?_trace_files_public\"?\s*=\s*TRUE)",
         "These parameters trust the client OS, expose data dictionary or trace "
         + "files, or relax password and privilege checks; leave them at the "
         + "secure defaults.",
         match_in_strings=True,
         match_statement=True,
         post_check="executed_or_statement"),

    Rule("PLSQL-CFG-003", "Security Misconfiguration", "MEDIUM",
         "Default / sample account unlocked",
         r'(?i)\bALTER\s+USER\s+"?(?:SCOTT|HR|OE|SH|PM|IX|BI|OUTLN|DBSNMP|MDSYS|CTXSYS|XDB'
         r'|ANONYMOUS|ORDSYS|OLAPSYS|WMSYS|LBACSYS|DIP|MDDATA|SPATIAL_CSW_ADMIN_USR'
         r'|SPATIAL_WFS_ADMIN_USR)"?\b[^;]{0,300}\bACCOUNT\s+UNLOCK\b',
         "Oracle default and sample accounts have well-known names and often "
         + "known passwords; keep them locked and expired, or drop them.",
         match_statement=True),

    # ── Software supply chain ──────────────────────────────────────────────
    Rule("PLSQL-SC-001", "Supply Chain", "HIGH",
         "CREATE LIBRARY exposes native code to PL/SQL (extproc)",
         r'(?i)\bCREATE\s+(?:OR\s+REPLACE\s+)?(?:(?:NON)?EDITIONABLE\s+)?LIBRARY\s+[\w$#."]+\s+(?:AS|IS)\b',
         "A library routes PL/SQL calls to native code in the database host's "
         + "extproc, with no review in this repo; confirm where the shared object "
         + "comes from and who can replace it.",
         match_statement=True,
         confidence="REVIEW"),

    Rule("PLSQL-SC-002", "Supply Chain", "MEDIUM",
         "Java loaded into the database from outside version control",
         r'(?i)\bCREATE\s+(?:OR\s+REPLACE\s+)?(?:AND\s+(?:RESOLVE|COMPILE)\s+)?(?:NOFORCE\s+)?JAVA\s+(?:CLASS|RESOURCE|SOURCE)\b'
         r'|(?P<loadjava>\bDBMS_JAVA\s*\.\s*LOADJAVA\b)',
         "The Java is loaded from a file or LOB outside version control; review "
         + "the source and where it came from before it runs in the database.",
         post_check="java_from_external",
         confidence="REVIEW"),

    # Status per Oracle's deprecation/desupport notes (recalled from the Oracle
    # Database PL/SQL Packages and Types Reference and Upgrade Guide, not
    # re-checked online when written):
    #   DBMS_JOB: superseded by DBMS_SCHEDULER (10g; kept only for compatibility,
    #     and Oracle 12.2+ docs say to use the Scheduler).
    #   DBMS_XMLQUERY / DBMS_XMLSAVE: deprecated since 11g in favour of DBMS_XMLGEN
    #     / XMLTABLE and DBMS_XMLSTORE.
    #   DBMS_OBFUSCATION_TOOLKIT: deprecated since 10g, replaced by DBMS_CRYPTO.
    Rule("PLSQL-SC-003", "Supply Chain", "MEDIUM",
         "Deprecated or desupported Oracle package",
         r'(?i)\b(?:SYS\s*\.\s*)?(?:DBMS_JOB|DBMS_XMLQUERY|DBMS_XMLSAVE|DBMS_OBFUSCATION_TOOLKIT)\s*\.',
         "This package is deprecated or desupported; "
         + "move to its replacement (DBMS_JOB to DBMS_SCHEDULER, DBMS_XMLQUERY to "
         + "DBMS_XMLGEN/XMLTABLE, DBMS_XMLSAVE to DBMS_XMLSTORE, "
         + "DBMS_OBFUSCATION_TOOLKIT to DBMS_CRYPTO)."),

    # ── Code and data integrity ────────────────────────────────────────────
    Rule("PLSQL-INT-002", "Code Integrity", "HIGH",
         "Source wrapped at run time with DBMS_DDL",
         r'(?i)\bDBMS_DDL\s*\.\s*(?:CREATE_WRAPPED|WRAP)\b',
         "Wrapping at run time hides the code that actually gets created from "
         + "review; confirm what is being wrapped and where the text comes from.",
         confidence="REVIEW"),

    Rule("PLSQL-INT-004", "Code Integrity", "MEDIUM",
         "Trigger or constraint disabled",
         r'(?i)\bALTER\s+TRIGGER\s+[\w$#."]+\s+DISABLE\b'
         r'|\bALTER\s+TABLE\s+[\w$#."]+\s+(?:DISABLE\s+(?:ALL\s+TRIGGERS|CONSTRAINT|VALIDATE|NOVALIDATE'
         r'|PRIMARY\s+KEY|UNIQUE)\b'
         r'|MODIFY\s+(?:CONSTRAINT\s+[\w$#."]+|PRIMARY\s+KEY|UNIQUE\s*\([^)]{0,200}\))\s+DISABLE\b)',
         "Disabling a trigger or constraint switches off audit and integrity "
         + "checks; confirm it is re-enabled and not part of a deployed path.",
         match_in_strings=True,
         post_check="executed_or_statement",
         confidence="REVIEW"),

    # ── Logging and auditing ───────────────────────────────────────────────
    Rule("PLSQL-LOG-001", "Audit & Logging", "HIGH",
         "Auditing switched off (NOAUDIT or audit_trail / audit_sys_operations disabled)",
         r"(?i)\bNOAUDIT\b"
         r"|\bALTER\s+SYSTEM\s+SET\s+(?:audit_trail\s*=\s*'?(?:NONE|FALSE)'?"
         r"|audit_sys_operations\s*=\s*FALSE)",
         "Turning auditing off removes the record of who did what; keep the audit "
         + "options and audit_trail enabled, and change them only through a reviewed "
         + "change.",
         match_in_strings=True,
         match_statement=True,
         post_check="executed_or_statement"),

    Rule("PLSQL-LOG-002", "Audit & Logging", "HIGH",
         "Direct DELETE or TRUNCATE on the audit trail",
         r'(?i)(?:\bDELETE\s+(?:FROM\s+)?|\bTRUNCATE\s+TABLE\s+)(?:"?SYS"?\s*\.\s*)?'
         r'"?(?:AUD\$|FGA_LOG\$|UNIFIED_AUDIT_TRAIL)"?(?![\w$#])',
         "Deleting audit rows directly erases evidence; archive and purge through "
         + "DBMS_AUDIT_MGMT under change control instead.",
         match_in_strings=True,
         post_check="executed_or_statement"),

    Rule("PLSQL-LOG-003", "Audit & Logging", "MEDIUM",
         "Fine-grained auditing policy dropped or disabled",
         r"(?i)\bDBMS_FGA\s*\.\s*(?:DROP_POLICY|DISABLE_POLICY)\b",
         "Dropping or disabling a fine-grained audit policy stops auditing of the "
         + "columns it covered; confirm it is intended and re-enabled or replaced.",
         confidence="REVIEW"),

    Rule("PLSQL-LOG-004", "Audit & Logging", "MEDIUM",
         "Secret written to the output, the page or a log table",
         r"(?i)(?:\bDBMS_OUTPUT\s*\.\s*PUT_LINE|\bHTP\s*\.\s*(?:P|PRINT|PRN))\s*\([^;\n]{0,300}?"
         + _SECRET_OPERAND
         + r"|(?P<ins>\bINSERT\s+INTO\b)",
         "Passwords, tokens and keys end up readable in logs and output; log an "
         + "identifier or a masked value, never the secret.",
         post_check="secret_into_log_table"),

    # Split out of the spec's PLSQL-LOG-002 (a Rule carries one confidence).
    Rule("PLSQL-LOG-005", "Audit & Logging", "HIGH",
         "Audit trail purged with DBMS_AUDIT_MGMT.CLEAN_AUDIT_TRAIL",
         r"(?i)\bDBMS_AUDIT_MGMT\s*\.\s*CLEAN_AUDIT_TRAIL\b",
         "A purge is legitimate after archiving but destroys evidence otherwise; "
         + "confirm the trail is archived first and who may run it.",
         confidence="REVIEW"),

    Rule("PLSQL-CONSUME-001", "Untrusted API Consumption", "MEDIUM",
         "External HTTP response reaching SQL, HTML or a table unvalidated",
         r"(?i)\bUTL_HTTP\s*\.\s*READ_(?:TEXT|LINE|RAW)\s*\(\s*\w+\s*,\s*(?P<var>[A-Za-z_][\w$#]*)"
         + r"|(?P<var2>[A-Za-z_][\w$#]*)\s*:=\s*(?:UTL_HTTP\s*\.\s*REQUEST"
         + r"|APEX_WEB_SERVICE\s*\.\s*MAKE_REST_REQUEST)\s*\(",
         "Response data from an external service reaches dynamic SQL, HTML output or "
         + "a table without validation; treat it as untrusted input.",
         confidence="REVIEW",
         post_check="response_reaches_sink"),
]


# -- Post checks (Rule.post_check) ---------------------------------------------
def top_level_operands(view: FileView, start: int, max_scan: int = 4000) -> list[str] | None:
    """
    Split the expression starting at `start` into its top-level || operands,
    stopping at the first depth-0 ';', ',' or unmatched ')' -- i.e. the end of
    an assignment's right-hand side or of a call's first argument. Parens
    are depth-tracked, so `HTF.ESCAPE_SC(a || b)` stays one operand.
    Returns None when the end isn't found within max_scan (inconclusive).
    """
    fm, cm = view.joined_fm, view.joined_cm
    end = min(len(fm), start + max_scan)
    parts: list[str] = []
    depth = 0
    in_str = False
    seg = start
    i = start
    while i < end:
        ch = fm[i]
        if ch == "'":
            in_str = not in_str
        elif in_str:
            pass
        elif ch == '(':
            depth += 1
        elif ch == ')' and depth > 0:
            depth -= 1
        elif depth == 0 and (ch in ');,'):
            parts.append(cm[seg:i])
            return parts
        elif depth == 0 and fm.startswith('||', i):
            parts.append(cm[seg:i])
            i += 2
            seg = i
            continue
        i += 1
    return None


# A whole operand that's a literal: '...' / N'...' / q'[...]', a number,
# CHR(n), or NULL.
_LITERAL_OPERAND_RE = re.compile(
    r"(?is)^\s*(?:[nN]?'.*'|[qQ]'.*'|\d+(?:\.\d+)?|CHR\s*\(\s*\d+\s*\)|NULL)\s*$"
)
_ASSERT_OPERAND_RE = re.compile(r"(?is)^\s*(?:SYS\s*\.\s*)?DBMS_ASSERT\s*\.\s*\w+\s*\(")
_ESCAPED_OPERAND_RE = re.compile(
    r"(?is)^\s*(?:SYS\s*\.\s*)?(?:HTF\s*\.\s*ESCAPE_(?:SC|URL)|APEX_ESCAPE\s*\.\s*\w+"
    r"|UTL_URL\s*\.\s*ESCAPE)\s*\("
)


def _is_literal(operand: str) -> bool:
    return bool(_LITERAL_OPERAND_RE.match(operand))


def _post_var_built_by_concat(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """PLSQL-INJ-006: keep when the executed variable is assigned anywhere in the
    enclosing unit from a || chain with at least one operand that's not a
    literal, not the variable itself (`v := v || ' AND ...'`), and not
    wrapped in DBMS_ASSERT."""
    var = match.group("var")
    first, last, ok = view.dialect.block_bounds(view.fully_masked, line_idx)
    if not ok:
        # Guessed unit: search the whole file instead (a superset, so nothing
        # is dropped that the real unit would have kept) and mark the hit.
        view.unsound_lines.add(line_idx)
        first, last = 0, len(view.fully_masked) - 1
    unit_start = view.offsets[first]
    unit_end = view.offsets[last] + len(view.fully_masked[last])
    # `v :=` or a declaration `v [CONSTANT] TYPE[(n)] [NOT NULL] :=`.
    assign_re = re.compile(
        rf"(?i)\b{re.escape(var)}\b"
        r"(?:\s+(?:CONSTANT\s+)?[\w.%]+(?:\s*\(\s*[\w\s,]*\))?(?:\s+NOT\s+NULL)?)?\s*:="
    )
    self_re = re.compile(rf"(?i)^\s*{re.escape(var)}\s*$")
    for m in assign_re.finditer(view.joined_fm, unit_start, unit_end):
        operands = top_level_operands(view, m.end())
        if operands is None or len(operands) < 2:
            continue
        if any(
            not (_is_literal(op) or self_re.match(op) or _ASSERT_OPERAND_RE.match(op))
            for op in operands
        ):
            return True
    return False


def _htp_unsafe_operands(match: re.Match, line_idx: int, view: FileView) -> tuple[int, int] | None:
    """(operand count, unsafe count) for an HTP.P(...) argument, or None."""
    operands = top_level_operands(view, view.offsets[line_idx] + match.end())
    if operands is None:
        return None
    unsafe = sum(
        1 for op in operands
        if op.strip() and not (_is_literal(op) or _ESCAPED_OPERAND_RE.match(op))
    )
    return len(operands), unsafe


def _post_htp_concat_unescaped(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    counts = _htp_unsafe_operands(match, line_idx, view)
    return counts is not None and counts[0] >= 2 and counts[1] > 0


def _post_htp_single_unescaped(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    counts = _htp_unsafe_operands(match, line_idx, view)
    return counts is not None and counts == (1, 1)


def _post_header_lacks_authid(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """PLSQL-AUTHZ-002: AUTHID can only appear in the header, between CREATE and the
    IS/AS that starts the body -- which may wrap onto later lines."""
    start = view.offsets[line_idx] + match.start()
    header_end = re.compile(r"(?i)\b(?:IS|AS)\b").search(view.joined_fm, start, start + 3000)
    header = view.joined_fm[start:header_end.start() if header_end else start + 3000]
    return not re.search(r"(?i)\bAUTHID\b", header)


_CONDITION_BEFORE_RE = re.compile(r"(?i)\b(?:IF|ELSIF|WHEN|WHERE|AND|OR|CASE)\b")
_COMPARISON_AFTER_RE = re.compile(r"(?i)^\s*(?:=|!=|<>|\^=|~=|\bIN\b|\bLIKE\b|\bNOT\s+IN\b)")


def _post_in_condition(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """PLSQL-AUTHZ-005: keep only when the SYS_CONTEXT call sits in a condition on
    its own line -- after IF/ELSIF/WHEN/WHERE/AND/OR/CASE, or directly
    compared. A plain assignment (usually logging) isn't flagged. Known gap:
    reading it into a variable and comparing that later isn't followed."""
    line = view.fully_masked[line_idx]
    return bool(
        _CONDITION_BEFORE_RE.search(line[:match.start()])
        or _COMPARISON_AFTER_RE.match(line[match.end():])
    )


_SLASH_LINE_RE = re.compile(r"(?m)^[ \t]*/[ \t]*$")


def statement_text(view: FileView, line_idx: int, max_scan: int = 4000,
                   *, col: int | None = None) -> tuple[int, str]:
    """
    The statement containing offset `view.offsets[line_idx] + col` (the start of
    line `line_idx` when `col` is None; pass `match.start()` to pick the statement
    holding the match, not the first one touching the line):
    returns (start offset in view.joined_fm, fully-masked statement text), from
    just after the previous ';' (or a line that is only '/', or the file start)
    to the next ';' inclusive (or a '/' line, exclusive, or the end of file),
    scanning at most max_scan characters each way. Strings and comments are
    blanked, so a ';' inside either never splits a statement.
    """
    fm = view.joined_fm
    pos = view.offsets[line_idx] + (col or 0)
    lo = max(0, pos - max_scan)
    back = fm[lo:pos]
    start = lo
    semi = back.rfind(";")
    if semi >= 0:
        start = lo + semi + 1
    slash = None
    for slash in _SLASH_LINE_RE.finditer(back):
        pass
    if slash is not None:
        start = max(start, lo + slash.end())
    hi = min(len(fm), pos + max_scan)
    end = hi
    semi = fm.find(";", pos, hi)
    if semi >= 0:
        end = semi + 1
    m = _SLASH_LINE_RE.search(fm, pos, end)
    if m is not None:
        end = m.start()
    return start, fm[start:end]


_PROFILE_STMT_RE = re.compile(r"(?i)\b(?:CREATE|ALTER)\s+PROFILE\b")


def _post_in_profile_statement(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """PLSQL-CRED-004: the setting only matters inside CREATE/ALTER PROFILE."""
    return bool(_PROFILE_STMT_RE.search(statement_text(view, line_idx, col=match.start())[1]))


def _post_rls_disabled(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """PLSQL-AUTHZ-006: DROP/DISABLE always keep; ENABLE_POLICY only when the call
    passes FALSE (the argument that turns the policy off)."""
    if match.group("fn").upper() != "ENABLE_POLICY":
        return True
    start, text = statement_text(view, line_idx, col=match.start())
    call = text[view.offsets[line_idx] + match.start() - start:]
    return bool(re.search(r"(?i)\bFALSE\b", call))


def _post_assigned_to_out_param(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """PLSQL-EXC-004: the HTP and RETURN branches always keep. The assignment
    branch keeps only when the target is declared OUT / IN OUT in the enclosing
    unit (searched over the whole unit, a superset of its header)."""
    if not match.groupdict().get("assign"):
        return True
    var = match.group("target")
    if view.fully_masked[line_idx][:match.start("target")].rstrip().endswith((".", ":")):
        return False       # record field g.o or bind :o, not the OUT parameter o
    first, last, ok = view.dialect.block_bounds(view.fully_masked, line_idx)
    if not ok:
        view.unsound_lines.add(line_idx)
        first, last = 0, len(view.fully_masked) - 1
    unit_start = view.offsets[first]
    unit_end = view.offsets[last] + len(view.fully_masked[last])
    decl = re.compile(rf"(?i)\b{re.escape(var)}\s+(?:IN\s+)?OUT\b")
    return decl.search(view.joined_fm, unit_start, unit_end) is not None


_ACL_WILDCARD_RE = re.compile(r"(?i)\bhost\s*=>\s*'\*'|[(,]\s*'\*'\s*[,)]")


def _post_acl_wildcard_host(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """PLSQL-CFG-001: the ACL call grants a wildcard host (named `host => '*'` or a
    positional '*' argument). Strings are blanked in the fully-masked text, so the
    comment-masked text is read over the span statement_text returns, from the call."""
    start, text = statement_text(view, line_idx, col=match.start())
    call_from = view.offsets[line_idx] + match.start()
    return bool(_ACL_WILDCARD_RE.search(view.joined_cm, call_from, start + len(text)))


_JAVA_EXTERNAL_RE = re.compile(r"(?i)\bUSING\s+(?:BFILE|BLOB|CLOB)\b")


def _post_java_from_external(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """PLSQL-SC-002: DBMS_JAVA.LOADJAVA always keeps. CREATE JAVA keeps only when
    the statement loads from outside the file (USING BFILE/BLOB/CLOB); inline
    Java source is in the repo and not flagged."""
    if match.group("loadjava"):
        return True
    return bool(_JAVA_EXTERNAL_RE.search(statement_text(view, line_idx, col=match.start())[1]))


def _string_prefix(view: FileView, line_idx: int, col: int) -> tuple[bool, str]:
    """(inside a string literal?, fully-masked statement text before the match).
    Strings are blanked but their quotes kept in the fully-masked text, so the
    quote count from the statement start gives the parity at the match."""
    start, text = statement_text(view, line_idx, col=col)
    before = text[:view.offsets[line_idx] + col - start]
    return before.count("'") % 2 == 1, before


_EXEC_STRING_RE = re.compile(r"(?i)\b(?:EXECUTE\s+IMMEDIATE|DBMS_SQL\s*\.\s*PARSE)\b")


_ASSIGN_TARGET_RE = re.compile(r"([\w$#]+)\s*:=")


def _post_executed_or_statement(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """Keep a match_in_strings hit when it lies outside any string literal (a real
    statement), or inside a string on the same statement as EXECUTE IMMEDIATE /
    DBMS_SQL.PARSE. A keyword in a message string (DBMS_OUTPUT, an assignment)
    is not executed and is dropped. A string assigned to a variable
    and run in the same unit (`v := 'NOAUDIT ALL'; EXECUTE IMMEDIATE v;`) is
    followed one hop; a further hop (copied into another variable) is not."""
    in_string, before = _string_prefix(view, line_idx, match.start())
    if not in_string or _EXEC_STRING_RE.search(before):
        return True
    # Two-statement form: `v := '<sql>'; ... EXECUTE IMMEDIATE v;` (one hop).
    assign = _ASSIGN_TARGET_RE.search(before)
    if not assign:
        return False
    first, last, ok = view.dialect.block_bounds(view.fully_masked, line_idx)
    if not ok:
        view.unsound_lines.add(line_idx)
        first, last = 0, len(view.fully_masked) - 1
    unit_start = view.offsets[first]
    unit_end = view.offsets[last] + len(view.fully_masked[last])
    var = re.escape(assign.group(1))
    run_re = re.compile(
        rf"(?i)\bEXECUTE\s+IMMEDIATE\s+{var}\b"
        rf"|\bDBMS_SQL\s*\.\s*PARSE\s*\(\s*[^,;]{{1,300}},\s*{var}\b"
        rf"|\bOPEN\s+[\w$#.]+\s+FOR\s+{var}\b"
    )
    return run_re.search(view.joined_fm, unit_start, unit_end) is not None


SECRET_NAME_RE = re.compile("(?i)" + _SECRET_OPERAND)
_INSERT_TABLE_RE = re.compile(r'(?is)INSERT\s+INTO\s+([\w$#."]+)')
_LOG_TABLE_SEGMENTS = {"LOG", "LOGS", "AUDIT", "TRACE"}


def _is_log_table(name: str) -> bool:
    """LOG, LOGS, AUDIT or TRACE as a whole segment of the table name (segments
    split on anything but letters and digits: app.error_logs, audit_trail, log$;
    not user_logins or catalog_items)."""
    return any(seg in _LOG_TABLE_SEGMENTS for seg in re.split(r"[^A-Za-z0-9]+", name.upper()))
_VALUES_RE = re.compile(r"(?i)\b(?:VALUES|SELECT)\b")


def _post_secret_into_log_table(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """PLSQL-LOG-004: the output-call branch always keeps. The INSERT branch keeps
    only for a table with LOG, LOGS, AUDIT or TRACE as a name segment, with a secret-named
    operand after VALUES/SELECT (column names in the target list don't count).
    The statement text is fully masked, so words inside string literals don't count."""
    if not match.groupdict().get("ins"):
        return True
    start, text = statement_text(view, line_idx, col=match.start())
    pos = view.offsets[line_idx] + match.start() - start
    head = _INSERT_TABLE_RE.match(text, pos)   # the INSERT may follow BEGIN or other statements' text
    if not head or not _is_log_table(head.group(1)):
        return False
    operands = _VALUES_RE.search(text, head.end())
    return bool(operands and SECRET_NAME_RE.search(text, operands.end()))


_RESPONSE_SINK_RE = re.compile(
    r"(?i)\bEXECUTE\s+IMMEDIATE\b|\bDBMS_SQL\s*\.\s*PARSE\b|\bOPEN\s+[\w$#.]+\s+FOR\b"
    r"|\bHTP\s*\.\s*(?:P|PRINT|PRN)\s*\(|\b(?:INSERT|UPDATE|MERGE)\b"
)
_VALIDATOR_CALL_RE = re.compile(
    r"(?i)\b(?:DBMS_ASSERT\s*\.\s*\w+|APEX_ESCAPE\s*\.\s*\w+|HTF\s*\.\s*ESCAPE_\w+"
    r"|REGEXP_LIKE|VALIDATE_\w*|IS_VALID\w*|JSON_EXISTS)\s*\("
)


def _call_args_end(fm: str, open_end: int, limit: int) -> int:
    """Offset of the ')' closing a call whose '(' ends at open_end (strings are
    blanked in fm, so their parens never count); `limit` when it is not found."""
    depth = 1
    for i in range(open_end, limit):
        ch = fm[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
    return limit


_IDENT_RE = re.compile(r"[\w$#]+")
_JSON_AFTER_RE = re.compile(r"(?i)\s+IS\s+JSON\b")


class _UnitIndex:
    """Per-unit tables for PLSQL-CONSUME-001, built once and shared by every hit in
    the unit: whole-word identifier -> occurrence offsets, each validator call with
    the identifiers inside its balanced argument parentheses, and a memo of which
    positions sit inside a sink statement."""

    def __init__(self, view: FileView, unit_start: int, unit_end: int):
        fm = view.joined_fm
        self.view = view
        self.occ: dict[str, list[int]] = {}
        for m in _IDENT_RE.finditer(fm, unit_start, unit_end):
            self.occ.setdefault(m.group().lower(), []).append(m.start())
        # per file, not per unit: overlapping fallback windows share the answers
        self._sink: dict[int, bool] = view.cache.setdefault("sink_memo", {})
        self.vars: dict[str, _VarIndex] = {}
        # ident -> [(token offset, validator start, args start, args end, is_guard)]
        self.in_args: dict[str, list[tuple[int, int, int, int, bool]]] = {}
        for vm in _VALIDATOR_CALL_RE.finditer(fm, unit_start, unit_end):
            args_end = _call_args_end(fm, vm.end(), unit_end)
            guard = not self.in_sink(vm.start())
            for t in _IDENT_RE.finditer(fm, vm.end(), args_end):
                self.in_args.setdefault(t.group().lower(), []).append(
                    (t.start(), vm.start(), vm.end(), args_end, guard))
        for lst in self.in_args.values():
            lst.sort()

    def in_sink(self, pos: int) -> bool:
        hit = self._sink.get(pos)
        if hit is None:
            view = self.view
            ln = bisect.bisect_right(view.offsets, pos) - 1
            start, text = statement_text(view, ln, col=pos - view.offsets[ln])
            hit = self._sink[pos] = _RESPONSE_SINK_RE.search(text, 0, pos - start) is not None
        return hit


class _VarIndex:
    """Per (unit, variable): sorted sink-use offsets, the latest start of any
    validator call covering each sink use (-1 when none), the sorted guard
    offsets (validator calls outside a sink, `IS JSON` checks) and a sparse table
    for range minima, so a hit is a few binary searches."""

    def __init__(self, index: _UnitIndex, key: str, var_len: int, fm: str):
        uses = index.occ.get(key, [])
        cover: dict[int, int] = {}
        guards: set[int] = set()
        for tok, vstart, _a, _b, guard in index.in_args.get(key, []):
            if vstart > cover.get(tok, -1):
                cover[tok] = vstart
            if guard:
                guards.add(vstart)
        for o in uses:
            if _JSON_AFTER_RE.match(fm, o + var_len):
                guards.add(o)
        self.guards = sorted(guards)
        self.sinks = [o for o in uses if index.in_sink(o)]
        row = [cover.get(o, -1) for o in self.sinks]
        self.table = [row]
        step = 1
        while 2 * step <= len(row):
            prev = self.table[-1]
            self.table.append([min(prev[i], prev[i + step]) for i in range(len(prev) - step)])
            step *= 2

    def range_min(self, lo: int, hi: int) -> int:
        k = (hi - lo).bit_length() - 1
        t = self.table[k]
        return min(t[lo], t[hi - (1 << k)])


def _var_index(index: _UnitIndex, key: str, var_len: int, fm: str) -> _VarIndex:
    vi = index.vars.get(key)
    if vi is None:
        vi = index.vars[key] = _VarIndex(index, key, var_len, fm)
    return vi


def _unit_index(view: FileView, unit_start: int, unit_end: int) -> _UnitIndex:
    key = ("consume001", unit_start, unit_end)
    idx = view.cache.get(key)
    if idx is None:
        idx = view.cache[key] = _UnitIndex(view, unit_start, unit_end)
    return idx


def _post_response_reaches_sink(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool:
    """PLSQL-CONSUME-001: keep when the variable receiving an external response is
    used by a later sink statement in the same unit (EXECUTE IMMEDIATE,
    DBMS_SQL.PARSE, OPEN .. FOR, HTP output, INSERT/UPDATE/MERGE) without being
    validated. Per-unit and per-variable indexes are built once and cached on
    the view, so a hit is a few binary searches (the scaling tests cover the
    shapes they time, not a proof of linearity). Every sink
    use is evaluated; the hit is kept if any one is unvalidated. A use is validated
    when it sits inside the balanced argument parentheses of a validator call
    (DBMS_ASSERT, APEX_ESCAPE, HTF.ESCAPE_*, REGEXP_LIKE, VALIDATE_*, IS_VALID*,
    JSON_EXISTS) or when an earlier guard validated the variable -- a validator call
    that is not itself inside a sink (an IF header, or a reassignment such as
    v := DBMS_ASSERT...(v)), or `v IS JSON`. A guard anywhere between the read and
    the sink counts, even when the sink sits in a branch the guard does not protect
    (dominance is not checked). A validator wrapped around the variable inside one
    sink (HTP.P(HTF.ESCAPE_SC(v))) covers only that use."""
    var = match.group("var") or match.group("var2")
    if not var:
        return False
    first, last, ok = view.dialect.block_bounds(view.fully_masked, line_idx)
    if not ok:
        view.unsound_lines.add(line_idx)
        first, last = 0, len(view.fully_masked) - 1
    unit_start = view.offsets[first]
    unit_end = view.offsets[last] + len(view.fully_masked[last])
    hit_end = view.offsets[line_idx] + match.end()
    index = _unit_index(view, unit_start, unit_end)
    vi = _var_index(index, var.lower(), len(var), view.joined_fm)
    # Sink uses after the hit that no validator starting after the hit covers and
    # that no guard in [hit, use) precedes. The nearest guard at or after the hit
    # bounds the candidate uses from above (a use at or before it has no earlier
    # guard); a range-minimum over each use's latest covering validator start says
    # whether one of them is uncovered for this hit.
    i0 = bisect.bisect_left(vi.sinks, hit_end)
    g = bisect.bisect_left(vi.guards, hit_end)
    i1 = len(vi.sinks) if g == len(vi.guards) else bisect.bisect_right(vi.sinks, vi.guards[g])
    return i0 < i1 and vi.range_min(i0, i1) < hit_end


POST_CHECKS.update({
    "var_built_by_concat":   _post_var_built_by_concat,
    "htp_concat_unescaped":  _post_htp_concat_unescaped,
    "htp_single_unescaped":  _post_htp_single_unescaped,
    "header_lacks_authid":   _post_header_lacks_authid,
    "in_condition":          _post_in_condition,
    "in_profile_statement":  _post_in_profile_statement,
    "rls_disabled":          _post_rls_disabled,
    "assigned_to_out_param": _post_assigned_to_out_param,
    "acl_wildcard_host":     _post_acl_wildcard_host,
    "java_from_external":    _post_java_from_external,
    "executed_or_statement": _post_executed_or_statement,
    "secret_into_log_table": _post_secret_into_log_table,
    "response_reaches_sink": _post_response_reaches_sink,
})


def scan_project(root: Path) -> list[SqlHit]:
    return scan_files(classify_project(root).files_for("plsql"), RULES, PLSQL).hits
