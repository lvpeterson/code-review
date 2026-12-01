# SQL: plsql (Oracle)

No route extraction -- stored code has no routes of its own; it's reached
through whatever calls it (an app's JDBC/ORM call, a scheduler job, a DB
link, another package). Every finding is project-wide (`route=None`), so
it all lands in the HTML report's **Findings** tab, in `--sarif`, and in
`--fail-on`.

The rules and engine live in `checks/sqlcode/`. `plsql_analyzer.py` is only
the adapter from `SqlHit` to `core.models.Finding`. To scan only the
PL/SQL in a mixed repo, use `--language sql`.

## Detection

`detector.py`: the language is "sql" if any `.sql .pls .pkb .pks .pck .fnc
.prc .trg .typ` file exists (case-insensitive), or a `.txt` file whose
contents look like SQL. Code often arrives as `.txt` (pasted from a ticket,
emailed, exported from a DB client), but a `.txt` is only scanned if a line
*starts* with a real statement shape: `CREATE [OR REPLACE] PROCEDURE|
FUNCTION|PACKAGE|TRIGGER|TYPE <name>` followed by `(`/`IS`/`AS`/`AUTHID`/
`RETURN`/trigger timing, a line that's only `BEGIN` or `DECLARE`,
`EXECUTE IMMEDIATE`, or `GRANT ... TO ...;`. So `requirements.txt`,
licenses and prose READMEs are skipped
(`checks/sqlcode/files.py:looks_like_sql()`). Snippets from `.txt` files are still
highlighted as SQL in the HTML report.

The dialect is classified **per file** (`checks/sqlcode/dialect.py`,
`classify_project`), not per repo. Markers are matched on text with `--` and
`/* */` comments blanked, so a word in a comment never classifies a file:

- **Oracle markers**: an Oracle-only extension (`.pls .pkb .pks .pck .fnc
  .prc .trg .typ`), or `EXECUTE IMMEDIATE`, `AUTHID`, `CREATE PACKAGE`,
  `DBMS_*.`, `UTL_*.`, `PRAGMA AUTONOMOUS_TRANSACTION`,
  `RAISE_APPLICATION_ERROR`, `ALTER SYSTEM`, `NOAUDIT`,
  `DBMS_NETWORK_ACL_ADMIN`, `CREATE LIBRARY`, `CREATE JAVA`, a `CREATE ...
  WRAPPED` header, `CREATE|ALTER PROFILE`, `ACCOUNT UNLOCK`, `IDENTIFIED BY`,
  `DBMS_FGA.`, `DBMS_RLS.`.
- **T-SQL markers**: `sp_executesql`, `DECLARE @`, `SET @`, a `GO` line,
  `BEGIN TRY`/`BEGIN CATCH`, `[dbo].`, `sp_configure`, `WITH ENCRYPTION`,
  `CREATE OR ALTER`, `xp_*`, `NVARCHAR(MAX)`, `CREATE|ALTER LOGIN`,
  `SERVER AUDIT`, `SET TRUSTWORTHY`, `sp_addrolemember`/`sp_addsrvrolemember`,
  `ADD MEMBER` (but not Oracle's `ADD MEMBER FUNCTION|PROCEDURE|CONSTRUCTOR|
  MAP|ORDER`), `EXECUTE AS`.
- A file with markers of both dialects is classified as both (mixed).
- **Inheritance**: a file with no markers takes the dialect of the rest of
  the repo when the marked files agree on exactly one; when they disagree it
  is treated as both (inferred and mixed). The Oracle analyzer notes every
  inferred or mixed file it scans.
- The Oracle rules run only on files classified as Oracle. A T-SQL file is
  never run through them: the injection rules don't know `sp_executesql`,
  `EXEC(@sql)` or PL/pgSQL's `EXECUTE`, and running them anyway would look
  like a clean bill of health.

Files no analyzer fully covers are reported as one `SQL-COV-001` finding
(medium, `REVIEW`) listing up to 50 of them, with a hint where the content
suggests MySQL (`DELIMITER`, `DEFINER=`, `ENGINE=`), T-SQL or PL/pgSQL:

- unmarked files in a repo with no known dialect;
- T-SQL files (recognised, but no analyzer yet);
- mixed-marker files, and inferred files in a repo with both dialects: these
  are still scanned by the Oracle rules and listed as "partially analyzed:
  T-SQL not analyzed yet".

A `.txt` counts only if it looks like SQL; any other SQL file counts if
anything but whitespace is left after comments are removed (so a
`CREATE TABLE`, `TRUNCATE` or `WITH ... SELECT` script is reported, and empty
or comment-only files are not). The `unsupported` framework carries the
finding; an Oracle-only repo never gets it.

## How matching works

- **Masking**: comments are always blanked before matching. String
  contents are blanked too (the quotes themselves are kept, so `'abc'`
  becomes `'   '`), except for rules that have to see inside a literal
  (`PLSQL-CRED-001`, `PLSQL-CRED-003`, `PLSQL-CRYPTO-004`, `PLSQL-AUTHZ-005`) and the `||`-chain rules. So
  `'EXECUTE IMMEDIATE ...'` inside a log message can't fire `PLSQL-INJ-*`, but
  rules can still tell a literal was there.
- **First surviving match**: for each rule the engine tries every match on a
  line (or, for `match_statement` rules, in a statement) in order, each search
  restarting one character after the previous match start, and reports the
  first one that passes every gate (the literal-chain check, the post-check and
  the block check). So `HTP.P('a' || 'b'); HTP.P('a' || x);` reports the second
  call. There is still at most one hit per rule and line (or statement).
  **Candidate cap**: after 200 rejected matches on one line or statement
  (`engine.MAX_CANDIDATES`) the next one is kept as `REVIEW` without running its
  gates, with the note "Too many similar matches here to check each one; review
  this line by hand." Nothing is dropped because of the cap. A rejected
  candidate leaves no mark on the line's unit status, though a unit that could
  not be parsed still lists the file as degraded.
- **Shared helpers**: the dialect-neutral helpers live in
  `checks/sqlcode/common.py` (statement lookup, string parity, unit spans,
  operand splitting, secret-name and log-table helpers, `CUSTOM_LOG_CALLS`, the
  response-to-sink index behind `PLSQL-CONSUME-001`); the Oracle rules and
  post-checks stay in `plsql_rules.py`. Block-check answers are cached per unit
  and pattern, so many hits in one unit cost one search.
- **Post checks** (`Rule.post_check`): for rules a one-line regex can't
  decide, a function sees the whole file (names are prefixed with the dialect,
  e.g. `plsql_htp_concat_unescaped`). `top_level_operands()` splits an
  expression into its depth-0 `||` operands, parens and literals aware. A post-check
  can set `view.review_note` to keep its hit as `REVIEW` with that note.
  PLSQL-INJ-006, PLSQL-XSS-001/002, PLSQL-AUTHZ-002 and PLSQL-AUTHZ-005 use this.
- **Literal-only `||` chains are suppressed** (`PLSQL-INJ-001/002/003`): a chain built
  only from string or number literals isn't injectable. The chain walker
  follows `||` across wrapped lines.
- **Block checks**: some rules are dropped if a pattern appears in the
  surrounding code. For most rules that's the enclosing
  PROCEDURE/FUNCTION/TRIGGER/PACKAGE BODY, found by BEGIN/END depth
  counting that skips nested local subprograms as opaque units. **PLSQL-EXC-002
  only looks at its own handler**: from `WHEN OTHERS THEN` to the next
  sibling `WHEN` or the closing `END`. Nested BEGIN, CASE and LOOP blocks
  are depth-tracked, so a CASE's `WHEN` or an `EXIT WHEN` doesn't end the
  handler early.
- **Degraded structure**: when a file's masking ends inside an unterminated
  comment or literal, or a unit/handler lookup cannot find a matching END,
  the unit is a guess. `block_suppress` is then not applied, `block_require`
  is checked against the whole file's comment-masked text, and any hit that
  survives is `REVIEW`. The note is "Unit structure could not be parsed;
  checked at file scope." for an unclosed unit, or "An unterminated string
  literal or comment was found; text after it may not have been fully
  scanned, and hits there are marked REVIEW. Checked at file scope." when
  masking ended unterminated. The
  file is also listed in the scan notes. Header lines that end in `;` before
  `IS`/`AS` (forward declarations, package-spec members) are not units. A package spec
  (`PACKAGE`, not `PACKAGE BODY`) has no `BEGIN` and ends at its first `END`.
  Search caps: the enclosing-unit lookup reads up to 5000 lines past the hit
  and walks back up to 2500 lines for the unit header; a unit that starts
  further back or ends further on counts as not found.
- **Dedup**: when several rules fire on one line, the highest-severity one
  is kept and the rest appear in its title as `[also matched: ...]`. For
  example, `PLSQL-EXC-003` and `PLSQL-AUTHZ-002` both fire on a bare `CREATE PROCEDURE`.
- **Confidence**: `REVIEW` rules (shown with a "review" badge in the HTML
  report, `[REVIEW]` in the console, `properties.confidence` in SARIF) are
  ones the rule itself can't decide. The rest are `CONFIRM`.
- `CUSTOM_LOG_CALLS` at the top of `checks/sqlcode/common.py`: add a project's own
  error-logging procedure names there so PLSQL-EXC-002 and TSQL-EXC-002 stop flagging
  handlers that call them (T-SQL matches the name of the called procedure).

## Rules

| ID | Sev | What |
|---|---|---|
| PLSQL-INJ-001 | high | `EXECUTE IMMEDIATE` with `\|\|` concatenation of a non-literal |
| PLSQL-INJ-002 | high | `DBMS_SQL.PARSE` with `\|\|` concatenation |
| PLSQL-INJ-003 | high | `OPEN c FOR` with `\|\|` concatenation |
| PLSQL-INJ-004 | medium (review) | `EXECUTE IMMEDIATE <variable>`: trace the variable |
| PLSQL-INJ-005 | high (review) | dynamic identifier (`FROM`/`INTO`/`TABLE` + `\|\|`) with no `DBMS_ASSERT` in the unit |
| PLSQL-INJ-006 | high | `EXECUTE IMMEDIATE v` / `OPEN c FOR v` / `DBMS_SQL.PARSE(c, v)` where `v` is assigned in the same unit from a `\|\|` chain with an operand that isn't a literal, `v` itself, or `DBMS_ASSERT.*(...)` |
| PLSQL-EXC-001 | high | `WHEN OTHERS THEN NULL;` |
| PLSQL-EXC-002 | high (review) | `WHEN OTHERS` handler with no RAISE or logging call in that handler |
| PLSQL-EXC-003 | medium (review) | `CREATE PROCEDURE/FUNCTION` with no `EXCEPTION` section |
| PLSQL-EXC-004 | medium | `SQLERRM` / `DBMS_UTILITY.FORMAT_ERROR_STACK`/`BACKTRACE` inside `HTP.P/PRINT/PRN(...)`, after `RETURN`, or assigned to an `OUT`/`IN OUT` parameter of the enclosing unit |
| PLSQL-AUTHZ-001 | medium (review) | `AUTHID DEFINER` |
| PLSQL-AUTHZ-002 | medium (review) | no `AUTHID` clause in the unit header (so it defaults to definer rights). Specs and standalone units only; a `PACKAGE BODY` can't carry AUTHID |
| PLSQL-AUTHZ-003 | high | `GRANT ... TO PUBLIC` |
| PLSQL-AUTHZ-004 | high | DBA / SYSDBA / RESOURCE / CONNECT / `* ANY` grants |
| PLSQL-AUTHZ-005 | high (review) | `SYS_CONTEXT('USERENV', 'CLIENT_IDENTIFIER'\|'CLIENT_INFO'\|'MODULE'\|'ACTION'\|'OS_USER'\|'HOST'\|'TERMINAL')` in a condition on the same line (after IF/ELSIF/WHEN/WHERE/AND/OR/CASE, or directly compared). These values are client-controlled |
| PLSQL-AUTHZ-006 | high (review) | `DBMS_RLS.DROP_POLICY`/`DISABLE_POLICY`, or `ENABLE_POLICY` passing `FALSE` (a VPD policy removed or switched off) |
| PLSQL-XSS-001 | high | `HTP.P/PRINT/PRN(...)` with a `\|\|` chain containing an operand not wrapped in `HTF.ESCAPE_SC`/`ESCAPE_URL`, `APEX_ESCAPE.*` or `UTL_URL.ESCAPE` |
| PLSQL-XSS-002 | medium (review) | `HTP.P/PRINT/PRN(v)` with a single unescaped non-literal value |
| PLSQL-CRED-001 | high | `password := 'literal'` / `=> 'literal'` |
| PLSQL-CRED-002 | high | `IDENTIFIED BY` in DDL |
| PLSQL-CRED-003 | medium | `UTL_HTTP`/`DBMS_LDAP`/`UTL_SMTP` call with two or more string literals |
| PLSQL-CRED-004 | medium | `FAILED_LOGIN_ATTEMPTS UNLIMITED`, `PASSWORD_LIFE_TIME UNLIMITED` or `PASSWORD_VERIFY_FUNCTION NULL` inside a `CREATE`/`ALTER PROFILE` statement |
| PLSQL-CFG-001 | high | `DBMS_NETWORK_ACL_ADMIN.APPEND_HOST_ACE`/`ASSIGN_ACL`/`CREATE_ACL` with a wildcard host (`host => '*'` or a positional `'*'`) |
| PLSQL-CFG-002 | high | `ALTER SYSTEM SET` of `remote_os_authent`/`remote_os_roles`/`O7_DICTIONARY_ACCESSIBILITY` = `TRUE`, `sec_case_sensitive_logon`/`sql92_security` = `FALSE`, `utl_file_dir = '*'` or `_trace_files_public` = `TRUE` (inside `EXECUTE IMMEDIATE '...'` or `DBMS_SQL.PARSE`, but not in a message string) |
| PLSQL-CFG-003 | medium | `ALTER USER <default or sample account> ... ACCOUNT UNLOCK` (SCOTT, HR, OE, SH, OUTLN, DBSNMP, MDSYS, XDB, ...) |
| PLSQL-SC-001 | high (review) | `CREATE [OR REPLACE] LIBRARY ... AS\|IS` -- native code run by extproc; confirm the library's origin |
| PLSQL-SC-002 | medium (review) | `CREATE JAVA CLASS\|RESOURCE\|SOURCE ... USING BFILE\|BLOB\|CLOB` or `DBMS_JAVA.LOADJAVA` -- Java loaded from outside version control |
| PLSQL-SC-003 | medium | `DBMS_JOB`, `DBMS_XMLQUERY`, `DBMS_XMLSAVE`, `DBMS_OBFUSCATION_TOOLKIT` -- deprecated or desupported packages (use `DBMS_SCHEDULER`, `DBMS_XMLGEN`/`XMLTABLE`, `DBMS_XMLSTORE`, `DBMS_CRYPTO`) |
| PLSQL-INT-001 | medium (review) | `CREATE ... WRAPPED` as the last token on the CREATE line -- obfuscated source that cannot be reviewed |
| PLSQL-INT-002 | high (review) | `DBMS_DDL.CREATE_WRAPPED`/`WRAP` -- source wrapped at run time |
| PLSQL-INT-003 | high | `EXECUTE IMMEDIATE` or `DBMS_SQL.PARSE` building `CREATE PROCEDURE\|FUNCTION\|PACKAGE\|TRIGGER\|TYPE\|JAVA` from a concatenated string (wins dedup over PLSQL-INJ-001) |
| PLSQL-INT-004 | medium (review) | `ALTER TRIGGER ... DISABLE`, `ALTER TABLE ... DISABLE ALL TRIGGERS\|CONSTRAINT\|VALIDATE\|NOVALIDATE\|PRIMARY KEY\|UNIQUE`, or `ALTER TABLE ... MODIFY CONSTRAINT c\|PRIMARY KEY\|UNIQUE (...) DISABLE` (inside `EXECUTE IMMEDIATE '...'` or `DBMS_SQL.PARSE`, but not in a message string) |
| PLSQL-LOG-001 | high | `NOAUDIT`, or `ALTER SYSTEM SET audit_trail = NONE\|FALSE` / `audit_sys_operations = FALSE` (inside `EXECUTE IMMEDIATE '...'` or `DBMS_SQL.PARSE`, but not in a message string) |
| PLSQL-LOG-002 | high | `DELETE [FROM]` / `TRUNCATE TABLE` (optionally `"SYS"."AUD$"`-quoted) on `AUD$`, `FGA_LOG$` or `UNIFIED_AUDIT_TRAIL` (same string rule as LOG-001) |
| PLSQL-LOG-003 | medium (review) | `DBMS_FGA.DROP_POLICY`/`DISABLE_POLICY` |
| PLSQL-LOG-004 | medium | `DBMS_OUTPUT.PUT_LINE` or `HTP.P/PRINT/PRN` with a password/token/secret/api key operand on the line, or `INSERT INTO` a table with LOG, LOGS, AUDIT or TRACE as a whole name segment (`app_log`, `audit_trail`; not `user_logins`) with such an operand after `VALUES`/`SELECT` (words inside string literals don't count) |
| PLSQL-LOG-005 | high (review) | `DBMS_AUDIT_MGMT.CLEAN_AUDIT_TRAIL` -- split out of the spec's PLSQL-LOG-002 because a rule carries one confidence (direct DML on the audit trail is a confirmed finding, a managed purge needs review) |
| PLSQL-CONSUME-001 | medium (review) | `UTL_HTTP.READ_TEXT/LINE/RAW` into a variable, or `v := UTL_HTTP.REQUEST(` / `APEX_WEB_SERVICE.MAKE_REST_REQUEST(`, when that variable later reaches `EXECUTE IMMEDIATE`, `DBMS_SQL.PARSE`, `OPEN .. FOR`, `HTP.P/PRINT/PRN` or an `INSERT`/`UPDATE`/`MERGE` in the same unit with no validator around that use or guarding it earlier (the variable must be inside the validator call's own parentheses; every sink is checked, one unvalidated use keeps the hit) (`DBMS_ASSERT`, `APEX_ESCAPE`, `HTF.ESCAPE_*`, `REGEXP_LIKE`, `VALIDATE_*`, `IS_VALID*`, `JSON_EXISTS`, `IS JSON`) |
| PLSQL-NET-001 | medium (review) | `UTL_HTTP` request with no ACL reference in the unit |
| PLSQL-NET-002 | medium (review) | `UTL_FILE` read or write |
| PLSQL-NET-003 | high (review) | `DBMS_SCHEDULER` EXTERNAL job (OS command) |
| PLSQL-NET-004 | low (review) | `DBMS_PIPE` |
| PLSQL-CRYPTO-001 | high | DES/3DES/RC4 through `DBMS_CRYPTO` |
| PLSQL-CRYPTO-002 | high | `DBMS_OBFUSCATION_TOOLKIT` |
| PLSQL-CRYPTO-003 | high | `HASH_MD5` |
| PLSQL-CRYPTO-004 | medium (review) | hardcoded key or IV literal in `DBMS_CRYPTO.ENCRYPT/DECRYPT` |
| PLSQL-TXN-001 | medium (review) | `PRAGMA AUTONOMOUS_TRANSACTION` |
| PLSQL-PRIV-001 | high | dynamic `GRANT` through `EXECUTE IMMEDIATE` |
| PLSQL-PRIV-002 | high | dynamic `DROP`/`TRUNCATE` through `EXECUTE IMMEDIATE` |
| PLSQL-PRIV-003 | medium (review) | `DBMS_SESSION.SET_CONTEXT` |
| PLSQL-SYN-001 | medium (review) | `CREATE PUBLIC SYNONYM` |
| PLSQL-DATA-001 | low (review) | `SELECT * FROM` |
| PLSQL-DATA-002 | medium (review) | PII/financial column names (SSN, CARD_NUMBER, DOB, ...) |

## T-SQL rules

Run by `checks/sqlcode/tsql_rules.py` over the table in `checks/sqlcode/tsql_index.py`
(built once per file; assignments, `+` chains, `EXEC` calls and the SQL text they run).
These rules are not reported yet: T-SQL is not an analysed dialect until the analyzer
is wired in. A chain counts as tainted when it joins a non-literal operand; only a
literal, the variable itself and exactly one balanced `QUOTENAME(...)` call are safe
(`QUOTENAME(@a) + @b`, `QUOTENAME(@a) COLLATE x` and `dbo.QUOTENAME(...)` are not). A chain
the index cannot fully resolve, or whose type is unknown (`@a + @b` with neither
declared), keeps the hit as REVIEW with the note "The concatenation could not be fully
resolved; confirm what reaches this string."; a numeric chain is dropped. A chain whose only non-safe operands are `CAST`/`CONVERT` (or `TRY_`) of a single variable declared everywhere in its unit as a whole number, `BIT`, `DECIMAL`, `NUMERIC`, `FLOAT`, `REAL`, `MONEY`, `SMALLMONEY` or `UNIQUEIDENTIFIER` (`Chain.numeric_only`) stays as REVIEW with the note "Only numeric or uniqueidentifier conversions are concatenated, which cannot carry a quote; confirm the declared types." It is never dropped, and a variable that also has another tainted assignment stays CONFIRM.

| ID | Sev | What |
|---|---|---|
| TSQL-INJ-001 | high | `EXEC( ... )` whose argument is a `+` / `CONCAT` chain with a non-safe operand |
| TSQL-INJ-002 | high | the statement argument of a runner (`sp_executesql`, `sp_prepare`, `sp_prepexec`, `sp_MSforeachdb`, `sp_MSforeachtable`, `@command` of `sp_add_jobstep`/`sp_update_jobstep`) is such a chain (`sp_executesql` cannot take an expression, so this only matches code that would not compile, such as snippets; INJ-003 covers the working form) |
| TSQL-INJ-003 | high | a variable run by `EXEC(...)` or a runner has a tainted assignment in the same unit (`SET`, `+=`, `SELECT @v = ...`, `UPDATE ... SET @v = ...`, `DECLARE @v T = ...`). Any number of parentheses and `CAST`, `TRY_CAST`, `CONVERT`, `TRY_CONVERT`, `ISNULL`, `COALESCE` or `COLLATE` around the variable are seen through |
| TSQL-INJ-004 | medium (review) | `EXEC @v` (not `EXEC @rc = proc`), or the text run by `EXEC(...)` or a runner is a single operand that is not a literal: a variable, a function call (including `QUOTENAME`), a `CASE`, a subquery, or anything that cannot be parsed |
| TSQL-INJ-005 | high (review) | a literal ending in `FROM`, `INTO`, `UPDATE`, `JOIN` or `TABLE` (optionally followed by `[`, `"` or `schema.`) joined with `+` to a non-literal, in a unit with no `QUOTENAME` outside strings |
| TSQL-INT-004 | high | the SQL text run by `EXEC( )` or any runner, directly or through a variable, is a `+` / `CONCAT` chain with a non-safe operand whose literals hold `CREATE`, `CREATE OR ALTER` or `ALTER`, then `PROC`, `PROCEDURE`, `FUNCTION`, `TRIGGER` or `ASSEMBLY` (comments and line breaks between the words are seen through). Listed before INJ-001, so it is the primary hit on a line both report |
| TSQL-CMD-001 | high | `xp_cmdshell` is called: with or without `EXEC` or `EXEC @rc =`, with any name form (`master..xp_cmdshell`, `[master].[dbo].[xp_cmdshell]`, `"xp_cmdshell"`), in text that is run, or through a variable. Not in `GRANT`, `DENY` or `REVOKE`, not as an `sp_configure` option, and not `my_xp_cmdshell`, `xp_cmdshell2` or `@xp_cmdshell` |
| TSQL-CMD-002 | high (review) | `sp_OACreate` is called (same forms as CMD-001), or `sp_add_jobstep` / `sp_update_jobstep` has `@subsystem` set to `CmdExec`, `PowerShell` or `ActiveScripting`: by name, or at argument 3 or 4 (the documentation does not say which), in any case, with or without `N`. A variable is followed to its assignments in the unit; one with no assignment, or a computed one, stays |
| TSQL-PRIV-001 | high | text that is run contains `GRANT`, `ALTER ROLE` or `ALTER SERVER ROLE` (reported where the string is) |
| TSQL-PRIV-002 | high | text that is run contains `DROP <object type>` or `TRUNCATE TABLE` (reported where the string is) |
| TSQL-EXC-001 | high | a `BEGIN CATCH` body is empty once comments, `;`, `SELECT NULL` and `RETURN [n]` (also `RETURN (0)`, `RETURN -1`) are removed |
| TSQL-EXC-002 | high (review) | a `CATCH` body has no `THROW`, no effective `RAISERROR` and no logging that can run (see "Error handling" below) |
| TSQL-EXC-003 | medium | `ERROR_MESSAGE()`, `ERROR_PROCEDURE()` or `ERROR_LINE()` is returned to the caller: in a `SELECT` result column (through `CONCAT`, `CAST`, `CASE`, parentheses or a scalar subquery), in `PRINT`, or assigned to an `OUT` / `OUTPUT` parameter of the procedure. Not an assignment to a local variable, `INSERT ... SELECT`, `SELECT ... INTO`, a `WHERE` or `ON` clause, a `CASE` condition or `LEN(...)`. Anywhere in the file, not only in a `CATCH` |
| TSQL-EXC-004 | medium (review) | `BEGIN TRAN[SACTION]` (named, marked, `DISTRIBUTED`) in a unit with no `BEGIN TRY` and without `SET XACT_ABORT ON` before it |
| TSQL-LOG-003 | medium | a secret-named operand (`SECRET_NAME_RE`: `password`, `passwd`, `pwd`, `secret`, `token`, `api_key` as part of a name, but not `@password_hash`, `@token_len`, `@pwd_mask`) is in the output of `PRINT`, `RAISERROR` (any argument, format arguments too) or `THROW`, or is a value (after `VALUES`, or in the select list of `INSERT ... SELECT`) of an `INSERT` into a log table |

**What a string does (`string_context`).** TSQL-CMD, TSQL-PRIV and the `sp_OACreate` half of CMD-002 read inside strings, so each match is placed first: *code* (not in a string), *executed* (in the text of `EXEC( )`, in the statement argument of a runner, or in a value assigned to a variable that the unit executes), *maybe* or *inert*. Code and executed text are reported as normal (PRIV rules report executed text only). A *maybe* string is kept as REVIEW with the note "The string is passed to a procedure that may execute it."; an *inert* one is dropped. Maybe: an argument of any other procedure (`EXEC dbo.run_ddl N'DROP TABLE t'`) or a variable passed to one; an argument of a linked-server call (`EXEC srv.db.dbo.p ...`); a string inside a function, subquery or `CASE` in run text (`EXEC(REPLACE(N'DROP TABLE t', ...))`), or assigned to a variable through one; a variable copied to another one that is run; a value in a `SELECT` list, `VALUES` row, `SET` list or a cursor when the unit runs or passes a variable (a cursor or table can feed it); a string in a statement the index cannot place (an unclosed parenthesis or `CASE`, a string that never closes, a statement that starts with a name that is not a keyword). Inert: `PRINT`, `RAISERROR` and `THROW` messages, conditions (`WHERE c = 'DROP TABLE'`, `IF`), a value never run or passed, the arguments of `sp_configure`, `sp_addextendedproperty`, `sp_addmessage`, `sp_send_dbmail`, `xp_logevent` and `sp_set_session_context`, the declaration and parameter values of `sp_executesql`, `sp_prepare` and `sp_prepexec`, and named job-step arguments other than `@command`. A job-step command passed by position is executed text but always REVIEW (note "This job step is passed by position; confirm which argument is @command."). In run text, a keyword that does not start a statement inside the string (`... WHERE state_desc = ''GRANT''`) is kept as REVIEW with the note "The keyword is not at the start of a statement in this string; confirm that it is run.". A name that is not a call the index can place (`xp_cmdshell` after a statement with no `;`, as an argument of another procedure, or in the middle of run text) is kept as REVIEW with the note "The name appears here but not as a call the index can place; confirm whether it is run."

**Run text.** An operand in plain parentheses, at any depth up to 10 levels and in any position, is read as its contents when they are a `+` chain with at least one string literal or a single string literal (`('x')`, with or without the `N` prefix) (`N'DR' + (N'OP TABLE t')` is `DROP TABLE t`, with no taint; `N'x' + (@p + N'y')` is tainted), both for the run text and for taint; arithmetic (`(1 + 2)`, `(@a + @b)`), subqueries, `CASE`, function calls, wrappers and a parenthesis followed by `COLLATE` stay one unknown operand, and a group deeper than the limit stays one unsafe operand with an inconclusive chain (REVIEW). Every chain that is run or may be run (the argument of `EXEC( )`, one argument of a call, or the value assigned to a variable) has one run text, built once per file when a rule first asks for it (`Chain.run(open_end)`, kept on the chain; `TsqlIndex.run_at(pos)` finds the chain with `bisect`). It is the operands joined in order: literals unescaped (`''` becomes `'`), `CONCAT` arguments, `CONCAT_WS` arguments with its literal separator between them, `CHAR(n)` and `NCHAR(n)` with a literal number as that character (`CHAR(10)` ends a `--` comment), `NULL` as nothing, and `"\x00"` for every other operand and for a separator that is not a literal. The arguments of one call are separate texts and are never joined. The text is masked **once** with `mask_tsql` (`Run.cm` with comments blanked, `Run.fm` with comments and the contents of literals blanked), and every rule uses those two masks for quotes, comments and word boundaries: there is no other quote count, comment stripper or own-literal check. An unknown operand is assumed not to open or close a literal or a comment. `Run.src[i]` is the source position of character i, and `Run.where(off, end)` (used by `TsqlIndex.place(pos, length)` and by every rule that reads run text) says where a source position sits: *code*, a *nested* literal (data, or nested dynamic SQL) or a *comment*, and whether an unknown operand is directly beside it. A literal that is in no chain (inside a function, a subquery, a `CASE`, a list) is joined with the literals around it that only `+` or a comma separates (up to 4,000 characters) as a guess, and a keyword that starts a literal after a word character there is kept as REVIEW instead of dropped. `Chain.joined` is the run text with a space for each unknown operand and `Chain.literals` keeps a space between literals.

**Where the keyword is.** In *code* the hit has the rule's confidence; the keyword is a whole word (`xDROP`, `DROPPED`, `@DROP` and `TABLEx` do not count), and an unknown operand directly beside it makes the hit REVIEW (`@p + N'DROP TABLE t'`, `N'DROP TABLE' + @p`). In a nested literal or a comment (`--`, `/* */`, nested comments) the hit is REVIEW and never dropped, also when the literal or comment never closes, because nested dynamic SQL looks the same and an unknown operand could end a comment. An inconclusive chain, or one longer than 4,000 characters, is REVIEW. Keyword pairs (`DROP TABLE`, `ALTER ROLE`, `CREATE OR ALTER PROC`) are matched on the masked text, so a comment between the words is a space and an unknown operand never is.

**Open end and split keywords.** The end of a run text is *open* when more text can be added after it: its variable also has a `+=` or an assignment that uses the variable itself, or the variable is one of several operands of a concatenation (`EXEC(@a + @b)`). A variable assigned once and run alone is closed. The first part of a pair (`DROP`, `TRUNCATE`, `ALTER` and `ALTER SERVER` for PRIV-001, `CREATE`, `CREATE OR`, `CREATE OR ALTER` and `ALTER` for INT-004) and `GRANT` alone, followed by only spaces and comments and then an unknown operand or the open end, is kept as REVIEW with the note "The rest of this statement is added separately; confirm what it does." (`N'CREATE ' + @x + N' PROC q AS SELECT 1'`, `N'GRANT ' + @p`, `SET @s = N'DROP '; SET @s += N'TABLE ' + @p; EXEC(@s)`); `GRANT` followed by known text is normal. A comment (`--` or `/* */`, nested, closed or not) in that gap that holds an unknown operand also counts as unknown text, because the operand can end the comment and supply the rest of the statement: `N'DROP -- c' + @p`, `N'DROP /* c' + @p`, `N'GRANT -- c' + @p` and `N'CREATE ' + (N'-- c' + @p)` are REVIEW, and so is a text that ends inside such a comment when its end is open (`SET @s = N'DROP -- c'; SET @s += @p`). The same holds between the words of a pair: `N'DROP /* ' + @p + N' */ TABLE t'` is REVIEW, not CONFIRM, because the operand can put any text between the words (it is never dropped). A comment with no unknown operand is a space, so `N'DROP -- c' + CHAR(10) + N'TABLE t'` is CONFIRM and a closed `N'DROP -- c'` is not reported. The same rule keeps the exclusions of CMD-001 honest: an `sp_configure` option, or a `GRANT`, `DENY` or `REVOKE` of `xp_cmdshell`, is only excused when no such comment lies between `sp_configure` (or the statement keyword) and the name, and a job step's `@subsystem` value is only read as safe when no such comment lies between `@subsystem` and the value and no unknown operand follows the value word directly (`@subsystem = N'Cmd' + @p`) or stands in the place of the value. When such a comment stops one of these excuses, the hit is REVIEW with a note even if the name follows an `EXEC` (`REVOKE EXEC /* ' + @p + ' */ xp_cmdshell TO u`); `EXEC /* @p */ xp_cmdshell` with no excuse stays CONFIRM. A comment with an unknown operand before the keyword, or after a whole pair, changes nothing. A closed `EXEC(N'DROP ')` or a lone `N'DROP '` assigned once is not reported. A procedure name split over assignments is not followed. The statement keyword must be able to start a statement of the masked run text (`tsql_statement_spans`); otherwise the hit is REVIEW with the "not at the start of a statement" note.

**A chain cut at the length limit.** A chain is read up to 4,000 characters from where it starts (`MAX_CHAIN_CHARS`); a single literal that starts before the limit is read in full. The text does not end where the reading stops, so a cut chain's run text ends in one more unknown piece (`Chain.cut`, `"\x00"` at the end), and the chain is inconclusive: every hit in it is REVIEW. A keyword or pair that crosses the cut is kept: when the text before an unknown piece that stands for text that was not read ends in the start of a keyword (a proper prefix: `DR`, `DROP TA`, `ALTER SERVER R`, `xp_cmd`, `CREATE OR AL`), that is a partial hit at the keyword's first character, with the note "The rest of this statement is added separately; confirm what it does." (`N'DROP' + N'<3,990 blanks>' + N'TABLE t'`, `N'<3,995 blanks>DR' + N'OP TABLE t'`, `N'CREATE' + N'<blanks>' + N'PROC p AS SELECT 1' + @p`). This covers a keyword written in one literal or in several, directly in `EXEC( )`, through a variable, with `+=`, in `sp_executesql @s`, in `CONCAT` and in parentheses (a parenthesis or `CONCAT(` that the limit leaves open is read as far as it goes, and a bare `N`, `CHAR` or call that the limit leaves half written counts as text that was not read). The same rule covers a group of neighbouring literals that no chain holds, which ends at 4,000 characters (`Run.cuts`), and an operand nested deeper than the limit (10 levels of `CONCAT` or parentheses, 8 wrappers). A keyword that is wholly after the cut is read from its own literals when they are written in the source (the group of literals that only `+` or a comma separates), and is REVIEW because the chain is cut. Nothing that the cut could change excuses a hit: a name cut in two (`sp_configure 'xp_cmd` | `shell'`, `GRANT ... xp_cmd` | `shell`) is a partial hit, a name that ends right at the cut has an unknown piece beside it (REVIEW), a job step's `@subsystem` value that is cut, or is only an unknown operand after its opening quote, keeps the hit. An excuse in the text after the cut (a `GRANT`, `DENY`, `REVOKE` or `sp_configure` of `xp_cmdshell`, or a safe job-step `@subsystem`) is not applied: what comes before those literals was not read and could open a quote or a comment, so the hit is REVIEW with the note "The text before this was not read (the chain is cut at the length limit), so nothing is excused here ...". The same holds for a group of neighbouring literals that starts where the group before it ended at the size limit (`Run.after_cut`); such a group is never conclusive. For INT-004, a cut, tainted chain that has `CREATE` or `ALTER` in a string after the cut (written in one piece or split over up to four literals as in the source trigger) is kept as REVIEW: one table of those positions is made per file and read with `bisect`. *Limits:* INT-004 does not find a keyword that is split over more literals than that after the cut, and a keyword that has a letter spelled with `CHAR(n)` (or through `CAST`) wholly after the cut is not read at all (the injection rules still report that chain); a trigger of the source that matches in the part after the cut and finds no keyword in its group of literals is kept as REVIEW; the same holds for a keyword split over assignments, which is not followed.

**Finding keywords in the source.** The engine only sees the source, so the trigger of CMD, PRIV and `sp_OACreate` lets a join sit between any two letters: up to three literal boundaries, each with up to 120 characters that are not quotes or letters (spaces, masked comments, `+`, `,`, parentheses, digits) or the words `N`, `CHAR`, `NCHAR`, `CONCAT` and `CONCAT_WS` (`'DR' + 'OP'`, `N'DR' /* c */ + N'OP'`, `CONCAT(N'DR', CONCAT(N'OP', ...))`, `' + CHAR(32) + '`). It matches at the first letter, which is where the hit is reported; the run text decides. A keyword the trigger cannot see (letters made with `CHAR(n)`, a gap longer than that) is found from the place where the text is run: those rules also have `EXEC(` and the runners as triggers, which pass only for a keyword that the trigger at the first letter cannot see, so a keyword both can see is reported once, on its own line; the hit then is on the line of the `EXEC(`. This only covers text that `EXEC(` or a runner runs directly, not text assigned to a variable (a keyword spelled with `CHAR(n)` letters in an assignment is not found).

**`sp_configure` and `EXEC @v`.** `sp_configure` only excuses `xp_cmdshell` as its first argument or its `@configname`, with nothing else between them (bare or as the whole content of one literal), in code and in executed strings (`EXEC sp_configure 'x', 1 RECONFIGURE EXEC xp_cmdshell 'dir'` is still reported). `EXEC @v` passes `@v` to a procedure, so the text assigned to it is maybe; `EXEC @rc = proc` does not pass `@rc`.

**`@subsystem` in a variable.** A job step whose `@subsystem` is a variable is safe only when every use of the variable in the unit is a declaration, a literal assignment, or a job-step argument; `FETCH ... INTO @v`, `OUTPUT`, `EXEC @v =`, a right side, a condition or another procedure keep the hit.

**Double-quoted strings.** With `QUOTED_IDENTIFIER OFF`, `"text"` is a string; this scanner treats it as a name (as the T-SQL profile does), so such text is only reported by INJ-004.

**Error handling, logging and secrets in output (`tsql_errors.py`).** The patterns match one word (`CATCH`, `BEGIN`, `ERROR_MESSAGE`, `PRINT`) and the post-checks read tables built once per file from the fully-masked text, so a word in a string or comment never counts.

- **CATCH bodies (EXC-001, EXC-002).** The hit is on the line of the `CATCH` of `BEGIN CATCH` (a comment and a line break may stand between the two words). A token belongs to the innermost block only: a nested `CATCH` is judged on its own, and a `THROW` in an inner `CATCH` does not make the outer one safe. A `THROW` or effective `RAISERROR` inside a nested `TRY` of the body is caught by the nested `CATCH`, so it does not count either; logging there still does. A conditional `THROW` (`IF @x = 1 THROW`) counts. A `THROW` is the statement, not a column or alias called `throw`. A body that is not closed (cut off by `GO` or the end of the file) cannot be read: both rules keep the hit as REVIEW, the line is marked and the file is listed as degraded.
- **Nothing (EXC-001).** Comments, `;`, `SELECT NULL` and `RETURN`, `RETURN 0`, `RETURN (0)`, `RETURN -1` are removed; anything else left (`BEGIN END`, `SELECT NULL AS x`, `RETURN @rc`, `RETURN 1 + 2`) makes the body not empty. An empty body also has no `THROW`, so EXC-002 reports it too (as an also-matched rule on the same line).
- **Effective `RAISERROR` (EXC-002).** The severity (second argument) is read through parentheses and `CAST` / `CONVERT`: a whole-number literal from 0 to 10 (also negative, which SQL Server reads as 0) is not effective; 11 and over is. A variable, a function (`ERROR_SEVERITY()`) or an expression is effective (`5 + 5` is too, although it is 10). An argument that cannot be read (no parentheses, never closed, no severity) is not effective. `WITH LOG` counts as logging whatever the severity; `WITH NOWAIT` and `WITH SETERROR` do not.
- **Logging (EXC-002).** `xp_logevent`, `RAISERROR ... WITH LOG`, a `CUSTOM_LOG_CALLS` match on the called name (read when the scan runs), an `INSERT` into a log table, or a called procedure (`EXEC`, `EXEC @rc =`, any name form of up to four parts, also after `INSERT ... EXEC`) with `log`, `error`, `audit` or `trace` as a whole word in its own name (not its schema). Words are split at anything that is not a letter or digit and at a capital letter: `usp_LogError`, `sp_ErrorLog`, `LOGError` and `[Log Error]` count; `catalog_sync`, `login`, `dialog_insert`, `auditorium`, `backlog`, `errorhandler`, `LOGERROR` and `usp_logerror` do not; a digit stays with the word before it (`usp_Log2` does not count). `EXEC @proc`, `EXEC(@sql)` and the text of a string are never read. A log table is one with `LOG`, `LOGS`, `AUDIT` or `TRACE` as a segment of its name (`is_log_table`: `error_log`, `audit_trail`) or as a CamelCase word (`ErrorLog`, `AuditTrail`; not `UserLogins` or `Catalog`); a temporary table or a table variable (`#log`, `##audit_log`, `tempdb..#log`, `@log`) is not logging here, because it does not outlive the session (LOG-003 does treat it as a log table).
- **Dead code.** A `RETURN` at the top level of the body that is not the body of an `IF`, `ELSE` or `WHILE` makes everything after it in the body unreachable, so a `THROW` there does not count. `IF @x = 1 RETURN; THROW;` is not dead. `IF ... RETURN; ELSE RETURN; THROW;` is read as reachable.
- **Error text (EXC-003).** Each statement that holds such a call is read once by a small machine of frames (parentheses, `CASE`, the clause of a `SELECT`). A value reaches the output when it is in the select list, in `PRINT`, or in the right side of an assignment to an `OUT` / `OUTPUT` parameter of the module that holds the line (`OUT`, `OUTPUT`, any case, with or without a default; a local variable with the same name in another module is not it). It does not when it is in a `WHERE`, `ON`, `HAVING`, `GROUP BY` or `ORDER BY` clause, a `CASE` condition or input, the argument of `IN` or `EXISTS`, `LEN`, `DATALENGTH`, `CHARINDEX` and the like, or when the statement is an `INSERT`, a `SELECT ... INTO`, a `DECLARE` or a local assignment. It passes through `CONCAT`, `CAST`, `CONVERT`, `ISNULL`, `COALESCE`, `REPLACE`, `LEFT`, `UPPER` and the like. A value that passes through another function (a user function may mask it), a derived table (`FROM (SELECT ERROR_MESSAGE()) d`, `CROSS APPLY`), a CTE or an `OUTPUT` clause is kept as REVIEW. When the unit cannot be read, an assignment to a parameter of any module is kept as REVIEW. `ERROR_NUMBER()`, `ERROR_SEVERITY()` and `ERROR_STATE()` are not looked at.
- **BEGIN TRAN (EXC-004).** The unit is the module, or the part of its batch that no module covers; a `GO` ends it, so a `SET XACT_ABORT ON` in an earlier batch does not count. A `BEGIN TRY` anywhere in the unit counts. `SET XACT_ABORT ON` counts when it comes before the `BEGIN TRAN` in the unit and is the last setting before it: `SET NOCOUNT, XACT_ABORT ON` and `SET XACT_ABORT, NOCOUNT ON` count; a setting after the `BEGIN TRAN`, `OFF`, a comment, a string and another module do not. A unit that cannot be read keeps the hit as REVIEW and marks the line.
- **Secrets in output (LOG-003).** The operand has to reach the output: any argument of `PRINT`, `RAISERROR` and `THROW`, through the same wrappers as above; after `VALUES` (all rows) or in the select list of `INSERT ... SELECT` for a log table. The column list, the table name, a `FROM`, `WHERE` or `ON` clause, a `CASE` condition, an alias (`AS token`) and `LEN(...)` are not operands. A secret in a derived table or CTE of the `INSERT`, in an argument of a function the scanner does not know (`dbo.fn_mask(@password)`), or as the name of a function that is called (`dbo.get_password()`) is kept as REVIEW. The `INSERT` may follow a CTE (`WITH c AS (...) INSERT INTO audit_log SELECT @token FROM c`), `TOP (n)`, a table hint or an `OUTPUT` clause. Temporary log tables and table variables (`#audit_log`, `##audit_log`, `tempdb..#log`, `@log`) count as log tables here. Not covered, and not reported: a secret in an `OUTPUT` clause, `MERGE ... WHEN NOT MATCHED THEN INSERT (m) VALUES (@token)`, and a CTE used as the target of the `INSERT`.

**Access control and credentials (`tsql_access.py`, `tsql_rules.py`).** Eight rules, each with a pattern that matches one short word. Everything is read from tables built once per file from the fully-masked tokens (`tsql_errors._base`: the tokens and statements of the one index) and read with `bisect`, so a word in a string or comment never counts, and nothing reads a statement or a unit per hit. Only CRED-001 also reads executed text (as PRIV-001 and CMD-001 do: the run text, `Run.statement`, `_Family`, `_hits`); the other seven read code only (PRIV-001 already covers `GRANT` and `ALTER ROLE` in executed text).

| ID | Sev | What |
|---|---|---|
| TSQL-AUTHZ-001 | medium (review) | the header of a procedure, function, trigger (DML, DDL, logon) or queue (`ACTIVATION (...)`) has `EXECUTE AS` or `EXEC AS` with `OWNER`, `SELF`, a literal (`'svc'`, `N'svc'`) or a bracketed name, in `CREATE`, `ALTER` or `CREATE OR ALTER`, with the `WITH` options in any order and on any lines. `CALLER` never fires. Only a header counts: a statement `EXECUTE AS USER = ...` in the body is AUTHZ-005, and a comment or a string is nothing |
| TSQL-AUTHZ-002 | high | a `GRANT` whose `TO` list names `public` or `guest` (any case, `[public]`, `"guest"`, one of several, after `WITH GRANT OPTION`'s list, with a column list or any `ON` class such as `SCHEMA::dbo` or `OBJECT::dbo.[public]`). Not `AS public` (that names the grantor), not `public_reader`, not `ON public.t`, not `DENY`, `REVOKE` or `CREATE ROLE`. A `GRANT` after another statement with no `;` counts |
| TSQL-AUTHZ-003 | high | `ALTER [SERVER] ROLE r ADD MEMBER` with `r` one of `sysadmin`, `securityadmin`, `db_owner`, `db_securityadmin` (case, brackets, blanks ignored); `sp_addrolemember (role, member)` and `sp_addsrvrolemember (login, role)` in the documented order, by position or by name in any order, with `N''`, brackets or a bare name, with a schema or database prefix, with `EXEC @rc =`, with no `EXEC` first in a batch; or a `GRANT` whose permission list holds `CONTROL SERVER`, `IMPERSONATE ANY LOGIN` or `ALTER ANY LOGIN`. `DROP MEMBER`, `DENY`, `REVOKE`, a privileged name as the member or login, `CREATE ROLE` and other permissions never fire |
| TSQL-AUTHZ-004 | high (review) | `APP_NAME()`, `HOST_NAME()`, `CONTEXT_INFO()` or `SESSION_CONTEXT(...)` in a condition: `IF`, `WHILE` (the whole statement), `WHERE`, `HAVING`, `JOIN ... ON`, `MERGE ... ON`, `CASE WHEN` and the tested value of a simple `CASE`, `IIF` (first argument), `NULLIF`, `CHECK (...)` and a security policy; also when wrapped (`CAST`, `ISNULL`, `UPPER`), in a subquery, or on the other side of the comparison. Not in a select list, `INSERT` value, `SET`, `DECLARE`, `DEFAULT`, a `THEN` or `ELSE` value or `IIF`'s other arguments. It must be a call: `dbo.APP_NAME()`, `@app_name`, a column `host_name` and `SET CONTEXT_INFO` do not fire. A `SESSION_CONTEXT` call with exactly one literal key, spelled exactly like a key in `facts.values["readonly_context_keys"]`, is not reported (unless `incomplete` is set); another call in the same condition is looked at on its own |
| TSQL-AUTHZ-005 | medium (review) | the statement `EXECUTE AS USER` or `EXECUTE AS LOGIN` with `WITH NO REVERT`, or with no `REVERT` statement after it in its unit (module, or part of a batch). "After it" means later in the unit: one `REVERT` after two `EXECUTE AS` statements counts for both (no pairing, no paths); a `REVERT` before it, in a string, in a comment, as `[revert]`, or in another unit does not. `REVERT WITH COOKIE = @c` is a `REVERT`. A unit the index cannot find keeps the hit |
| TSQL-CRED-001 | high | a literal secret in DDL: `PASSWORD =` or `OLD_PASSWORD =` of `CREATE` / `ALTER` `LOGIN`, `USER`, `APPLICATION ROLE`; `SECRET =` of `CREATE` / `ALTER` `[DATABASE SCOPED] CREDENTIAL`; `ENCRYPTION BY PASSWORD =` of `CREATE` / `ALTER MASTER KEY` (also `ADD`, `DROP`, `REGENERATE`); `@rmtpassword` of `sp_addlinkedsrvlogin`, named or the fifth argument (the documented order is `@rmtsrvname`, `@useself`, `@locallogin`, `@rmtuser`, `@rmtpassword`), also unquoted. `N'...'` counts, an empty literal fires in code, `'$(Name)'` (the whole value, exactly) does not (`'$(Name)x'` does), a variable does not, one statement with several secrets is one hit. A hash (`0x... [HASHED]`, a literal followed by `HASHED`) is kept as REVIEW. Symmetric keys, asymmetric keys and certificates are TSQL-CRYPTO-003. In executed text the same condition is read from the run text: a known empty value, a placeholder or a value made only of unknown operands gives no hit; a value that mixes known text and an unknown operand, a value at the open end of the text or at a cut, an unknown operand beside the keyword, or a statement head that is not known (an unknown operand starts it, or the text before it was not read) is REVIEW; the keyword in a nested literal or a comment is REVIEW when a secret follows; a `maybe` string is REVIEW, an `inert` one gives nothing; a statement that is known to be something else (`SELECT`, `UPDATE`) gives nothing |
| TSQL-CRED-002 | high | a secret-named `@variable` (`SECRET_NAME_RE`) gets a non-empty literal that is not a `$(Name)` placeholder: `DECLARE`, `SET`, `+=`, `SELECT @v =`, `UPDATE t SET @v =`, a parameter default, or a named argument (`EXEC p @password = N'x'`). A literal in `CAST`, `CONVERT`, `COLLATE`, parentheses, `N''` or a literal-only `+` / `CONCAT` counts. Comparisons (`IF`, `WHILE`, `WHERE`, `CASE`, `ON`, `HAVING`), `OUTPUT` arguments, chains with a variable and `NULL` do not. An unquoted word as a named argument (`@password = hunter2`) is REVIEW (it may be a flag); a literal that never closes (cut-off code) is REVIEW |
| TSQL-CRED-003 | medium | `CHECK_POLICY = OFF` or `CHECK_EXPIRATION = OFF` in `CREATE LOGIN` or `ALTER LOGIN`, in any position and case, over wrapped lines and comments; the other option being `ON` does not hide it |

- **Statement heads.** The first word of a statement is not always its head: `IF ... GRANT`, `BEGIN GRANT`, a label, `SELECT 1 GRANT ...` with no `;` all start the statement at the keyword (the splitter's rule), so the rules ask for the first token of the statement and not for the first word of a line. A rejected or safe match never hides a later one in the same statement or on the same line (the engine tries every match).
- **A role in a variable (AUTHZ-003).** A value passed through a variable is followed in the unit of the call: one literal assignment is known (privileged: CONFIRM, otherwise nothing); several literal assignments with a privileged one among them, a parameter, a `FETCH ... INTO`, an `OUTPUT` argument, an assignment that is not a literal or no assignment at all is REVIEW with a note; several literals none of which is privileged gives nothing. One table of the assignments of each variable with prefix counts is made per file, so a call is two `bisect`s.
- **`PASSWORD = 0x... HASHED`.** A hash in the code is not a plain-text password, but it can be used to create the same login, so it is kept as REVIEW (decision, the brief is silent). In one statement a hash before a real secret does not hide it: the hit is CONFIRM when any keyword of the statement has a literal secret.
- **Project facts (`build_facts`).** Each file is read by `read_sql_text`, masked once with the same code as the scan (`engine.build_file_view`) and read through the same index. `values["readonly_context_keys"]` is each key, spelled exactly, that every `sp_set_session_context` call in the project that could set it sets with a literal key and `@read_only = 1` (named, in any order, or the third argument), with any name form (`sys.`, `master.sys.`, brackets, four parts, `EXEC @rc =`, no `EXEC`). A call with `@read_only` as a variable, as 0 or left out removes its key; a call with a key that is not one literal removes every key. Removal compares keys with `casefold()` and without the blanks around them (also after `N''` and `''` are read), so a writable `N'ROLE '` or `N' role'` removes a read-only `N'role'`; the lookup in AUTHZ-004 stays exact. We cannot confirm how SQL Server compares keys, so we take the safe side. **Executed text must be fully known, or every key is removed**, because unknown text could set any key. The places are `EXEC( )` (also `EXEC (...) AT srv`), every runner (`sp_executesql`, `sp_prepare`, `sp_prepexec`, `sp_MSforeachdb`, `sp_MSforeachtable`, the `@command` of `sp_add_jobstep` and `sp_update_jobstep`, by name or by position) and `EXEC @proc` (all its values must be literals without `session_context`, as before). A text is fully known when it is one conclusive chain of literals that is not cut at the length limit (`CHAR(n)`, `NCHAR(n)` and literal `CONCAT` arguments count), run directly or through one variable whose only assignment in the unit is such a chain, with nothing else able to change it: no second assignment (`+=`, `SET`, `SELECT @v = col`, `UPDATE ... SET @v`, a loop), no parameter of the module (with or without a default), no `OUTPUT` argument, `FETCH INTO` or `EXEC @v =`, and no assignment in another unit; a declaration with no value is not known. The `?` of `sp_MSforeachdb` and `sp_MSforeachtable` is replaced by a name when they run, so a text with one is not known. A file that ends inside a string or comment, and an `EXEC` that the index did not read as a statement, are not known. **The variable must be declared with a type that holds the whole text**: `DECLARE` once in the unit with `NVARCHAR` or `NCHAR` of `MAX` or a length at least as long as the text (counted in UTF-16 units, so a character outside the BMP counts twice), `SYSNAME` (128), or `VARCHAR`/`CHAR` of a length at least as long for plain ASCII text only (other characters can change); a type without a length is 1 character; a user-defined type, `XML`, `TEXT`, `NTEXT`, an unknown type, no `DECLARE` in the unit or two are not known (the variable cuts the text at its length, which could remove the end of a call and so its `@read_only`). A concatenation of two or more operands over 4,000 characters is not known either (SQL Server cuts one that is not `MAX` there). **A text with a line end that is not LF is not known**: a CR that no LF follows (from `CHAR(13)`, `NCHAR(13)` or the source; CR at the end of one literal and LF at the start of the next is a CRLF and is fine), and VT, FF, FS, GS, RS, NEL, LS and PS (`CHAR(11)`, `CHAR(12)`, `CHAR(28)` to `CHAR(30)`, `NCHAR(133)`, `NCHAR(8232)`, `NCHAR(8233)`). A run text is split at LF only, so a `--` comment in it goes on past these characters, and we cannot confirm where SQL Server ends it: a call could hide after one. In the source the scan splits lines at all of them (Python's `splitlines`), so a comment ends there at the latest and nothing can hide: such a call is found and removes its key. (A Task 5 rule cannot lose a hit this way: a keyword that follows `-- x` and a CR in a run text is read as inside a comment, which is kept as REVIEW.) A fully known text removes only the keys its own calls can set: it is read with the same run text as the other rules (a name made with `CHAR(n)` or split over literals is found there), a call with a literal key removes that key (whatever `@read_only` says), a call that cannot be read removes every key. A name only in a comment or an inert string does not count. **A runner or `sp_set_session_context` that the index does not read as a call removes every key**: the name of any runner (`sp_executesql`, `sp_prepare`, `sp_prepexec`, `sp_MSforeachdb`, `sp_MSforeachtable`, `sp_add_jobstep`, `sp_update_jobstep`) or of `sp_set_session_context` that is a token of the code and not the name of a call in the index, for example `CREATE PROC p @q NVARCHAR(MAX) AS sp_executesql @q` (no `EXEC` after `AS`), after `IF`, `ELSE`, a label or `BEGIN`, in an unclosed parenthesis or `CASE`, bracketed (`[sp_executesql]`), quoted or qualified. A name in a string or comment is not a token. A `GRANT`, `DENY` or `REVOKE` is exempt only when the name is the securable (`ON name`, `ON OBJECT::name`), not a principal. A column, alias or table that has the name of a runner counts as a call too, which is safe. **A key is a literal only if it is one plain literal of at most 128 characters** (`N'k'` or `'k'`); a concatenation, `CAST`, `CONVERT`, `COLLATE`, parentheses, a longer literal or anything else removes every key, in code and in executed text. A string that only *may* be run (`maybe`: an argument of a procedure the scanner does not know) is not a text that is run: only text that may call `sp_set_session_context` counts there, found with the source trigger (also split over literals), as before. `values["incomplete"] = {"1"}` is set when a file cannot be read, has a line over `MAX_LINE_CHARS`, ends inside a string or comment, or has bytes that did not decode (U+FFFD): a call could be hidden in it, so AUTHZ-004 suppresses nothing. Any other error (in masking or in the index) is raised, as in the scan. Facts are linear in the size and number of files.
- **Kept views.** `build_facts` keeps the view it built (with its index) in `ProjectFacts.views` and the scan takes it from there once, so each file is masked and indexed once. A kept view takes about 80 bytes per character of source, so the first view is always kept and later ones only while all together stay within `KEEP_VIEWS_CHARS` (2,000,000 characters, about 160 MB); a file past the bound, a path listed twice (the second time) and a path the scan does not scan are loaded fresh or not at all. A kept view scans exactly like a fresh one (random-file test); Oracle never builds facts, so its scan is unchanged.
- **Limits.** `GRANT ALL`, `CONTROL ON DATABASE::`, `ALTER ANY ROLE`, `ALTER ANY USER` and other permissions are not looked at (AUTHZ-003 lists three); `sp_addlogin`, `sp_password`, `sp_addapprole`, `OPEN`, `BACKUP` and `RESTORE MASTER KEY`, connection strings and `OPENROWSET` passwords are not CRED-001; a numeric or hex value is not a CRED-002 secret; a value copied to a variable and tested later is not followed (AUTHZ-004); in executed text the first keyword of a statement that passes sets the confidence; a name built from an unknown operand (`N'sp_set_' + @x`) makes the text not fully known, so every key is removed; a name split over more literals than the source trigger reads is found in a fully known text (the run text), and in a `maybe` string only when the trigger reads it; `[APP_NAME]()` (a bracketed built-in) is treated as the call; `EXECUTE AS` followed by anything but `CALLER` is AUTHZ-001, also when the value is missing (cut-off code).

## Still manual

- **Taint**: every rule here only detects that a pattern is present. PLSQL-INJ-001
  says a non-literal was concatenated in, not that the value came from a
  caller. Trace the procedure's parameters back to whoever calls it,
  including app-side code that SQLI-001 may or may not have flagged.
- **Concatenation in an earlier statement**: PLSQL-INJ-006 follows `v_sql` back to
  its `:=` assignments in the same unit, but no further: a package-level
  variable, a value built in another procedure and passed in, or one
  filled via `SELECT ... INTO` still only shows as PLSQL-INJ-004 (review).
- **USERENV through a variable**: PLSQL-AUTHZ-005 only fires when the
  `SYS_CONTEXT` call is in the condition itself. `v := SYS_CONTEXT(...)`
  then `IF v = 'admin'` isn't followed.
- **Other HTP output**: PLSQL-XSS-001/002 cover `HTP.P/PRINT/PRN`. Tag helpers
  (`HTP.TABLEDATA(v)`, `HTP.ANCHOR(...)`) and APEX region source
  aren't checked.
- **Definer-rights exposure**: PLSQL-AUTHZ-001/002 flag the clause. Who holds
  `EXECUTE` on the unit, and what the owning schema can reach, comes from
  the grants (often in a separate schema/DBA repo), not from this code.
- **Multi-line statements**: PLSQL-CFG-002, PLSQL-CFG-003, PLSQL-LOG-001,
  PLSQL-INT-003 and PLSQL-SC-001 match a whole statement, so a statement wrapped
  over several lines still fires (reported at the line where it starts). Every
  other rule matches single-line statements only: a construct split across lines
  can be missed by them.
- **Guard dominance**: PLSQL-CONSUME-001 treats a validator call anywhere between
  the read and a sink as validating that sink; it does not check that the sink
  sits in the branch the validator guards. `IF REGEXP_LIKE(v_resp, ...) THEN
  NULL; ELSE EXECUTE IMMEDIATE 'x' || v_resp; END IF;` is not flagged although
  the unvalidated value reaches the sink in the `ELSE`. Read the control flow
  around any validator that sits between the response and its use.
- **Very long lines**: a line over 20,000 characters is not pattern-matched. The
  file is listed as degraded and the scan notes name it; read it by hand.
- **Error text passed to `RAISE_APPLICATION_ERROR`**: PLSQL-EXC-004 covers HTP
  output, `RETURN` and OUT-parameter assignment. `RAISE_APPLICATION_ERROR(..., SQLERRM)`
  hands the same text to the caller and is not flagged.
- **External response through another variable**: PLSQL-CONSUME-001 follows the
  variable that receives the response, not a copy of it. Reassignment or
  concatenation into another variable (`v2 := 'x' || v_resp`) is not followed.
- **Statement string held as a package constant**: a SQL string defined as a
  constant in a package spec and executed in the body is not followed (the
  one-hop rule only follows an assignment inside the same unit).
- **T-SQL: values copied through a second variable**: `SET @sql = @t` after `@t` was
  built from user input, or `@cols` filled by `STRING_AGG(QUOTENAME(...))` and then
  concatenated (reported by INJ-003, since `@cols` is a non-literal), are not followed.
- **T-SQL: size limits**: a `+` chain longer than 4,000 characters is reported as REVIEW ("could not be fully resolved"), and its text is read to the limit and then treated as unknown (see "A chain cut at the length limit"; a keyword spelled with `CHAR(n)` letters wholly after the cut is not found by the keyword rules). A string concatenation inside `CAST`, `TRY_CAST`, `CONVERT`, `TRY_CONVERT`, `ISNULL` or `COALESCE` (with at most a `COLLATE` after it) is unpacked into the chain, looking through at most 8 nested wrappers; deeper than that the operand counts as unsafe and the chain as unresolved (REVIEW). Arithmetic inside a wrapper (`CAST(@i + 1 AS NVARCHAR(10))`) is not a concatenation and is left alone when the types are known; with unknown types it is REVIEW. `CAST`, `TRY_CAST`, `CONVERT` and `TRY_CONVERT` are only unpacked when the target is a character type (`CAST(N'a' + @p AS INT)` is reported by INJ-004 only). `ISNULL` and `COALESCE` values are alternatives: when one of them is a string concatenation, every other value stays in the chain as an operand, and when only those alternatives are unsafe the chain is not conclusive (REVIEW). An unsafe operand inside the concatenation stays CONFIRM. A `CONCAT(...)` inside a wrapper is not unpacked: only INJ-004 reports it. A finding from a job-step command passed by position (arguments 4 and 5 of `sp_add_jobstep` / `sp_update_jobstep`) is always REVIEW with the note "This job step is passed by position; confirm which argument is @command."; a named `@command` can be CONFIRM. INJ-004 also fires on a runner's name when the index has no call whose own name is at that exact position (for example a bare `sp_executesql` line after another call, or after a `CASE` that is cut off before a bare name); a name in a string, a comment, or a `GRANT`, `DENY` or `REVOKE` statement does not fire. A `CASE` with no `END` ends at the next keyword that cannot be part of an expression (`EXEC`, `DECLARE`, `IF`, `BEGIN`, `SET @v`, and the other statement keywords of the splitter, but not `SELECT` or `UPDATE`), so the statements after it are split and checked on their own; a cut-off `CASE` with only a bare runner name or `SELECT`/`UPDATE` after it still keeps those inside one statement, where the engine reports one hit per rule. A `COLLATE <name>` after an operand keeps the operand's shape and never makes it safer.
- **T-SQL: unclosed parentheses**: a `(` that no `)` closes before the next `;` or `GO` line does not hold the next statement in, so an unclosed `EXEC(` ends with its own statement and later `EXEC(` and runner calls are checked normally. Job-step commands are read at `@command` or positional arguments 4 and 5 of `sp_add_jobstep` / `sp_update_jobstep` (either `@job_id` or `@job_name` may come first).
- **T-SQL: limits of the wrapper rules**: INJ-003 sees through the listed wrappers only; a variable passed through `REPLACE(@sql, ...)`, a user function or a `CASE` is reported by INJ-004 (review) but its assignments are not followed. For `sp_prepare` and `sp_prepexec` only `@stmt` or position 2 is SQL text (position 0 is the output handle). In truncated code (an `EXEC(` that never closes) the later statements stay inside its parenthesis; they are reported as REVIEW, and an `EXEC(` or runner name there still gets its own check. A `sp_executesql` call with no `@stmt` takes its first argument as the statement.
- **T-SQL: strings built by a function**: `SET @sql = REPLACE(@template, '{t}', @p)` is not a
  `+` chain, so only TSQL-INJ-004 (review) reports the `EXEC(@sql)`.
- **T-SQL: a `CASE` whose results are all literals** inside a chain (`N'... ' + CASE WHEN ... THEN N'A' ELSE N'B' END`)
  is still reported; so is `CAST(@int AS NVARCHAR)`. Read the operand.
- **T-SQL: what a string does**: the context is worked out from the index, not by parsing the text again. A string stored in a table and run later, text built in another procedure and passed in, and a variable that reaches `EXEC` through a table, a cursor `FETCH` or an `OUTPUT` parameter are not followed (the list-value rule above keeps the strings that may feed them as REVIEW when the unit runs a variable, but a string in a unit that runs only literals is inert). A variable assigned twice counts both assignments as run when the unit runs it. A variable copied to a run one (`SET @t = @s`) keeps the string as REVIEW, not CONFIRM. `CASE` branches and functions in run text are REVIEW (`EXEC(CASE WHEN ... THEN N'DROP TABLE t' END)`), even though the branch is run.
- **T-SQL: keywords in run text**: see "Finding keywords in the source" above. A split over a gap of more than 120 characters or more than three literal boundaries between two letters, a letter made with `CHAR(...)` in a variable's text, or one piece held in a variable is not matched. A keyword inside a `--` or `/* */` comment that is part of the string is reported as REVIEW. One hit per rule per statement: a mid-statement keyword (REVIEW) found first in a statement can stand in for a later CONFIRM one in the same statement.
- **T-SQL: job steps**: `@subsystem` is read in a job step in code and, in run text, as `@subsystem = N'...'` in the same statement of the masked run text (a comment or a later statement does not count); a positional subsystem inside run text is not read, so such a job step is kept as REVIEW. An unnamed value at argument 3 or 4 that is an expression, not a literal or a variable, is taken as the step name or command.
- **T-SQL: text added elsewhere**: run text is not rebuilt across assignments. `SET @s = N'DROP '; SET @s += N'TABLE '` is kept as REVIEW at the first literal (the rest is unknown), not read as DROP TABLE; a word split over two assignments, a procedure name split over assignments, and text added by a `FETCH`, an `OUTPUT` parameter or a table are not followed. The open end is a table of the variable's uses in the unit (extended, or one operand of a concatenation); a variable that is copied (`SET @t = @s`) and run is kept as REVIEW by the flow rule, not by the open end. `QUOTENAME(...)`, `CAST(...)`, any function, subquery, `CASE` and arithmetic in parentheses are unknown operands (an operand in plain parentheses is not: see "Run text"); only `CHAR(n)` and `NCHAR(n)` with a literal number (CHAR up to 127) are read.
- **T-SQL: error text copied and returned later**: `SELECT @m = ERROR_MESSAGE()` then `SELECT @m` (or `SET @out = @m`, or a copy in a temporary table) is not followed: EXC-003 only reads the statement that holds the call. `RAISERROR(ERROR_MESSAGE(), ...)` and `THROW 50000, ERROR_MESSAGE(), 1` hand the same text to the caller and are not flagged (as for `RAISE_APPLICATION_ERROR` above); text inside a string run with `EXEC(...)` is not read.
- **T-SQL: what counts as logging and as output**: EXC-002 does not follow a logging call that is itself in dynamic SQL, a function call such as `SELECT dbo.fn_log(...)`, or an `UPDATE` or `MERGE` of a log table; `RETURN` makes later code dead only at the top level of the body (a branch that returns in both arms is not seen, nor a `GOTO` label); a `RAISERROR` severity that is an expression is taken as effective. LOG-003 does not look at a secret passed to a logging procedure (`EXEC usp_Log @password`), written by `UPDATE` or `MERGE`, selected to the client, or copied to a variable that is printed later. EXC-004 is by unit and by position, not by control flow: a `SET XACT_ABORT ON` inside an `IF` counts, and the setting of an earlier batch of a script does not, although the session keeps it.
- **Other dialects**: T-SQL and PL/pgSQL have no analyzer yet (see Detection).

## Rule id migration

Oracle rule ids now carry a `PLSQL-` prefix and a three-digit number.

| Old | New |
|---|---|
| `INJ-1`..`INJ-6` | `PLSQL-INJ-001`..`PLSQL-INJ-006` |
| `EXC-1`..`EXC-3` | `PLSQL-EXC-001`..`PLSQL-EXC-003` |
| `AUTHZ-1`..`AUTHZ-5` | `PLSQL-AUTHZ-001`..`PLSQL-AUTHZ-005` |
| `CRED-1`..`CRED-3` | `PLSQL-CRED-001`..`PLSQL-CRED-003` |
| `NET-1`..`NET-4` | `PLSQL-NET-001`..`PLSQL-NET-004` |
| `CRYPTO-1`..`CRYPTO-4` | `PLSQL-CRYPTO-001`..`PLSQL-CRYPTO-004` |
| `PRAGMA-1` | `PLSQL-TXN-001` |
| `PRIV-1`..`PRIV-3` | `PLSQL-PRIV-001`..`PLSQL-PRIV-003` |
| `XSS-1`, `XSS-2` | `PLSQL-XSS-001`, `PLSQL-XSS-002` |
| `SYN-1` | `PLSQL-SYN-001` |
| `DATA-1`, `DATA-2` | `PLSQL-DATA-001`, `PLSQL-DATA-002` |

Hard rename: update baselines, allowlists and `--fail-on` filters that name the old ids.
