# SQL: full OWASP coverage for Oracle PL/SQL and T-SQL

## Intent

The `sql` family today is one Oracle PL/SQL regex engine (`checks/plsql.py`,
34 rules). It covers Web 2025 A01 A04 A05 A06 A07 A10 and nothing in A02, A03,
A08, A09 or API 2023. A repo of SQL Server stored procedures is detected as
`sql` with no framework and gets no deep-dive at all -- deliberately, so the
report does not look clean when nothing was checked.

Stored code is where a lot of the real risk of a database-backed app lives
(dynamic SQL, definer rights, grants, audit settings, native code loaded into
the server), and much of the A02/A09 evidence lives in deployment and DBA
scripts that sit next to it. The goal is a report on an Oracle or SQL Server
codebase that says something for every OWASP Web 2025 category, tags every
finding with Web 2025, Web 2021 and API 2023 like the rest of the scanner, and
never says "clean" about code it did not understand.

This is the last of the per-language gap-filling projects (order agreed:
ASP.NET Core, Ruby, Go, JavaScript, Java, Python, SQL).

## Goals

- Two dialects with deep-dives: **Oracle PL/SQL** (existing, extended) and
  **T-SQL** (new). Dialect is decided per file, so a mixed repo runs both rule
  sets, each on its own files.
- **Oracle REST Data Services (ORDS)** definitions are recognised: handlers are
  extracted as routes marked as an API surface, their embedded source is
  scanned, and a small ORDS rule set runs. The user does not expect to see ORDS
  often; it is built for future targets and costs nothing when absent.
- **Deployment and DBA scripts are first-class input**: `sp_configure`,
  `ALTER SYSTEM`, audit DDL, grants, logins, ACLs.
- Every Web 2025 category (A01-A10) is reachable by at least one `sql` rule,
  and every API 2023 category is either reachable or listed as not applicable
  with a reason, enforced by a test.
- Every rule maps to Web 2025 + Web 2021 + API 2023 (API possibly none) in
  `core/owasp_web.py`.
- Files in an unknown or unsupported dialect, and units whose structure could
  not be parsed, are reported, never silently skipped.
- Runs on Linux and Windows with no new dependency.

## Non-goals

- PL/pgSQL, MySQL/MariaDB routines, DB2 SQL PL, Snowflake scripting. They stay
  detected-but-not-analyzed, now with an explicit coverage finding.
- Inter-procedural taint across units or files (the existing one-unit
  `var_built_by_concat` follow-back is extended to T-SQL, no further).
- Linking a finding in a package to the ORDS handler that calls it (only
  findings inside a handler's own embedded source get the handler's route).
- APEX application export analysis (`f*.sql` page/region source) beyond what
  the generic PL/SQL rules already see.
- Live database inspection. Everything is static, from files.

## Anti-goals (a failure even if it "works")

- **A false "safe".** A dialect or unit that was not understood must produce a
  REVIEW finding or note, never an empty result. Unbalanced `BEGIN`/`END`
  falls back to file scope, it does not suppress.
- Regressing Oracle: after the refactor, every existing Oracle test passes
  with only the id rename applied.
- Two masking or block-bounds implementations that can drift.
- Anything in the repo naming a client, engagement, target app, local path or
  person. All fixtures are synthetic.

## Constraints

- Public repo: generic fixtures, tests, docs and commit messages only.
- Rule ids must be quoted literals (`tests/owasp_inventory.py` reads source).
- No new runtime dependency (the engine stays regex + masking).
- Existing test suite stays green; the venv is used.
- Other sessions are changing `checks/dnl/`, `languages/dotnet*`, and other
  languages' packages in parallel. This project touches only `checks/plsql.py`
  (replaced), a new `checks/sqlcode/`, `languages/sql/`, the SQL section of
  `core/owasp_web.py`, `tests/owasp_inventory.py`, the README coverage section
  and SQL tests. The not-applicable mechanism (below) is shared and is
  announced to the sibling sessions through the shared notes folder.

## Approaches

1. **Generalise the existing engine (chosen).** Split `checks/plsql.py` into a
   package with one shared core (masking, concatenation-chain walking, block
   bounds, handler scope, post-checks, dedup) parameterised by a dialect
   profile, plus per-dialect rule modules. Keeps one set of false-positive
   defences, and the existing Oracle tests pin behaviour during the refactor.
   Cost: refactoring a working 1,100-line module first.
2. A real SQL parser (sqlglot, tree-sitter grammars). Proper ASTs for DML/DDL,
   but procedural bodies parse poorly, it adds a dependency, and a parse
   failure tends to drop a file silently, which conflicts with the main
   anti-goal. Ruled out.
3. Fork the engine for T-SQL. Fastest first finding, but two engines drift and
   every masking fix lands twice. Ruled out.

The user picked option 1.

## Decisions taken with the user

- Dialects in scope: Oracle PL/SQL and T-SQL.
- Rule ids are prefixed per dialect (`PLSQL-*`, `TSQL-*`, `ORDS-*`); the
  existing Oracle ids are renamed once, with a migration table.
- ORDS is in scope, kept lean.
- DBA and deployment scripts are first-class input.
- Per-file dialect classification; unknown dialects produce a coverage
  finding; unparseable structure degrades to file scope with a REVIEW note.

## Design

### Package layout

`checks/plsql.py` is replaced by `checks/sqlcode/`:

| Module | Contents |
|---|---|
| `engine.py` | `Rule`, `SqlHit` (was `PlsqlHit`), `FileView`, `ProjectFacts`, `scan_file(path, rules, dialect, facts)`, `scan_files(paths, rules, dialect)`, block checks, post-check registry, dedup. Everything dialect-specific comes from the profile. |
| `dialect.py` | `DialectProfile` dataclass and the `PLSQL` / `TSQL` profiles; `classify_file(path) -> set[str]` |
| `files.py` | `iter_sql_files(root)`, `looks_like_sql(path)` (moved, extended) |
| `plsql_rules.py` | Oracle rules (existing 34, renamed, plus new ones) |
| `tsql_rules.py` | T-SQL rules |
| `ords.py` | ORDS definition parser (modules, templates, handlers, privileges), route extraction, embedded-source scanning, ORDS rules |
| `coverage.py` | unknown-dialect and degraded-structure reporting |

**Project facts** (builder's call). Rules that depend on something elsewhere
in the project (`TSQL-AUTHZ-004` read-only session keys, `TSQL-INT-002`
assembly signatures, `ORDS-AUTH-001` privileges) read a `ProjectFacts` object
built by one pre-pass over every SQL file before any rule runs.
`scan_files` builds it; post-checks receive it as an extra argument. In the
step 1 refactor it exists but is empty, so the post-check signature changes
once, up front.

**Inventory visibility** (builder's call). `tests/owasp_inventory.py`
identifies a `checks/` module by its file stem, so literals in
`checks/sqlcode/*.py` would belong to no family. The inventory is taught that
a file under a `checks/<package>/` directory is the module `<package>` (which
is what its import parsing already records for `from checks.sqlcode...`
imports). `checks/dnl/` stays excluded as today. Step 1 includes this change
and asserts the `sql` row still counts the renamed rules.

`languages/sql/` gets `plsql_analyzer.py` (adapter, updated), `tsql_analyzer.py`,
`ords_analyzer.py`, `coverage_analyzer.py`, and a rewritten `detector.py`.
Frameworks reported for `sql`: `plsql`, `tsql`, `ords`, `unsupported`.

### Dialect profile

What the engine takes from the profile:

- **Masking**: comment syntax (`--`, `/* */`; T-SQL block comments nest),
  string literal forms (Oracle `'...'`, `q'[...]'`, `N'...'`; T-SQL `'...'`,
  `N'...'`), quoted identifiers (Oracle `"..."`; T-SQL `[...]` and `"..."`),
  which must be kept visible as identifiers, not blanked as strings.
- **Concatenation operator**: `||` (Oracle), `+` (T-SQL; also `CONCAT(...)`
  and `CONCAT_WS(...)` arguments count as operands). The T-SQL `+` walker must
  not treat arithmetic between numeric literals or `@int + 1` as a string
  chain: an operand chain is "string-shaped" when at least one operand is a
  string literal, a `N'...'`, a `CAST/CONVERT(... AS [N]VARCHAR...)`, or a
  variable declared `[N]VARCHAR/[N]CHAR/SYSNAME` in the same batch.
  Ambiguous chains are REVIEW, not dropped.
- **Variable shape**: identifiers (Oracle) vs `@name` (T-SQL).
- **Units**: Oracle `CREATE [OR REPLACE] PROCEDURE|FUNCTION|PACKAGE [BODY]|
  TRIGGER|TYPE BODY` with BEGIN/END depth counting (existing). T-SQL
  `CREATE [OR ALTER] PROCEDURE|PROC|FUNCTION|TRIGGER|VIEW`; a unit ends at its
  balanced `END` if the body opens with `BEGIN`, otherwise at the next `GO`
  line or the next `CREATE` at depth 0. `GO` always ends a batch.
- **Handlers**: Oracle `WHEN OTHERS THEN` to next sibling `WHEN` / `END`
  (existing). T-SQL `BEGIN CATCH` to its matching `END CATCH`.
- **Literal-only chain suppression** and `DBMS_ASSERT` / `QUOTENAME` as the
  identifier sanitisers.

**Degraded structure.** When block bounds cannot be found (unbalanced
`BEGIN`/`END`, truncated paste, unterminated literal), unit- or
handler-scoped suppression is not applied: the hit is kept, its confidence
becomes REVIEW, and its note says "unit structure could not be parsed; checked
at file scope". One `ScanResult.notes` line per affected file lists them.
`block_require` rules (which drop a hit when something is *absent*) keep
working at file scope because file scope is a superset.

### Detection and per-file dialect

- `iter_sql_files` keeps today's extensions and `.txt` sniffing.
  `looks_like_sql` also accepts statement shapes from DBA scripts and T-SQL:
  a line starting `EXEC[UTE] sp_configure`, `ALTER SYSTEM SET`, `[NO]AUDIT `,
  `CREATE|ALTER LOGIN`, `CREATE|ALTER SERVER AUDIT`, `ALTER DATABASE ... SET`,
  `CREATE [OR ALTER] PROC[EDURE]`, a line that is only `GO`, and `BEGIN TRY`.
- `classify_file` returns a set:
  - `plsql` if Oracle-only extension or an Oracle marker (existing list plus
    `ALTER SYSTEM`, `NOAUDIT`, `DBMS_NETWORK_ACL_ADMIN`, `CREATE LIBRARY`,
    `CREATE [OR REPLACE] JAVA`, `WRAPPED` header).
  - `tsql` if a T-SQL marker: `sp_executesql`, `DECLARE @`, `SET @`, a line
    that is only `GO`, `BEGIN TRY`, `BEGIN CATCH`, `[dbo].`, `sp_configure`,
    `WITH ENCRYPTION`, `CREATE OR ALTER`, `xp_\w+`, `NVARCHAR(MAX)`.
  - `ords` (in addition to `plsql`) if `ORDS.DEFINE_`, `ORDS.ENABLE_`,
    `ORDS.CREATE_ROLE` or `ORDS_SERVICES.` appears.
  - both `plsql` and `tsql` if markers of both appear: both rule sets run on
    it and the file is listed in a note ("mixed dialect markers").
  - empty set -> unmarked.
- The marker lists also include every statement a rule targets that is
  dialect-specific: Oracle `CREATE|ALTER PROFILE`, `ACCOUNT UNLOCK`,
  `IDENTIFIED BY`, `DBMS_FGA`, `DBMS_RLS`; T-SQL `CREATE|ALTER LOGIN`,
  `SERVER AUDIT`, `SET TRUSTWORTHY`, `sp_addrolemember`, `sp_addsrvrolemember`,
  `ADD MEMBER`, `EXECUTE AS`. A DBA script made only of these is classified.
- **Unmarked files** (plain DDL such as `CREATE TABLE`, `GRANT ... TO PUBLIC`,
  `CREATE USER`) inherit the repo's dialects (builder's call, recorded here so
  the existing Oracle behaviour does not regress):
  - repo has marked files of exactly one dialect -> the file gets that
    dialect (today's Oracle repos keep scanning every `.sql` file with the
    Oracle rules);
  - repo has both dialects -> the file gets both rule sets, hits are deduped
    on (file, line, rule family, e.g. `AUTHZ`), and the file is listed in a
    "dialect inferred" note;
  - repo has no marked file at all -> the file is `unknown`.
- `unknown` files go to `SQL-COV-001`, but only when they contain SQL-shaped
  content (at least one line `looks_like_sql` would accept, or any
  `CREATE|ALTER|DROP|GRANT|SELECT|INSERT|UPDATE|DELETE` statement), so a stray
  empty or comment-only `.sql` is not reported as unanalysed code.
- `detect_frameworks` returns every framework with at least one file, plus
  `unsupported` if any file is `unknown`.
- Each analyzer scans only its own files. The per-file classification is
  computed once per scan (cached on the target path) and shared by the
  detector and all four analyzers.

### Coverage finding

`coverage_analyzer.py` (framework `unsupported`) emits one project-level
finding, `SQL-COV-001` (medium, REVIEW): "N SQL files were not analyzed:
dialect unknown or unsupported (PL/pgSQL, MySQL, ...)". The description lists
up to 50 files and any dialect hints spotted (`$$ ... LANGUAGE plpgsql`,
`DELIMITER //`, `DEFINER=`). It is mapped A06/A04/no API (builder's call: a
coverage gap is not a risk category; A06 is the least wrong home). The
coverage test below excludes `*-COV-*` ids, so this finding never counts as
covering a category.

### Rule id migration

All Oracle ids are renamed; numbering becomes three digits. The table goes in
`languages/sql/README.md`:

| Old | New |
|---|---|
| `INJ-1` .. `INJ-6` | `PLSQL-INJ-001` .. `PLSQL-INJ-006` |
| `EXC-1` .. `EXC-3` | `PLSQL-EXC-001` .. `PLSQL-EXC-003` |
| `AUTHZ-1` .. `AUTHZ-5` | `PLSQL-AUTHZ-001` .. `PLSQL-AUTHZ-005` |
| `CRED-1` .. `CRED-3` | `PLSQL-CRED-001` .. `PLSQL-CRED-003` |
| `NET-1` .. `NET-4` | `PLSQL-NET-001` .. `PLSQL-NET-004` |
| `CRYPTO-1` .. `CRYPTO-4` | `PLSQL-CRYPTO-001` .. `PLSQL-CRYPTO-004` |
| `PRAGMA-1` | `PLSQL-TXN-001` |
| `PRIV-1` .. `PRIV-3` | `PLSQL-PRIV-001` .. `PLSQL-PRIV-003` |
| `XSS-1`, `XSS-2` | `PLSQL-XSS-001`, `PLSQL-XSS-002` |
| `SYN-1` | `PLSQL-SYN-001` |
| `DATA-1`, `DATA-2` | `PLSQL-DATA-001`, `PLSQL-DATA-002` |

The README's "Rules" table and `CUSTOM_LOG_CALLS` guidance move to the new ids
and module. The refactor-plus-rename lands first as its own step with no other
behaviour change. It is a hard rename (the user accepted the break): no alias
ids, no SARIF rule-id continuity. The old `_add` calls for the bare ids in the
SQL section of `core/owasp_web.py` are replaced, not kept. The bare ids are
not used by any other family (the inventory confirms this), and
`core/allowlist.py` does not reference them.

Step 1 keeps the detector behaviour too: `detect_frameworks` still returns
`[]` for a plain T-SQL repo until step 3, where
`test_detector_does_not_claim_plain_tsql_as_plsql` is rewritten to expect
`["tsql"]`. The existing tests keep calling `scan_project` and
`looks_like_sql`; `scan_project(root)` stays available in
`checks/sqlcode/plsql_rules.py` (Oracle files only) so they move with an
import change.

### Oracle rules: changes to existing mappings

Existing categories stay as they are. API tags are added where a shared rule
for the same risk already carries one, so one risk reads the same in every
language. `api_surface` tags only ever reach ORDS handler findings.

| Ids | 2025 | 2021 | API | Mode | Why |
|---|---|---|---|---|---|
| `PLSQL-INJ-001..006` | A05 | A03 | API8 | api_surface | as SQLI-001 |
| `PLSQL-AUTHZ-001..005` | A01 | A01 | API5 | api_surface | function-level, as AUTH-001 |
| `PLSQL-CRED-001..003` | A07 | A07 | API2 | api_surface | as SECRET-* |
| `PLSQL-NET-001` (UTL_HTTP) | A01 | A10 | API7 | always | SSRF, as SSRF-001 |
| `PLSQL-DATA-001` (`SELECT *`) | A06 | A04 | API3 | api_surface | excessive data exposure |
| all others | unchanged | | none | | |

### New Oracle rules

| Id | Sev | Conf | What | 2025/2021/API |
|---|---|---|---|---|
| `PLSQL-EXC-004` | medium | CONFIRM | `SQLERRM` / `DBMS_UTILITY.FORMAT_ERROR_*` written to `HTP.*` or returned through an `OUT` parameter / function return | A10 / A05 / API8 (as DNL-ERR-002) |
| `PLSQL-AUTHZ-006` | high | REVIEW | `DBMS_RLS.DROP_POLICY`, `DBMS_RLS.ENABLE_POLICY(..., FALSE)`, `DISABLE_POLICY`: row-level security removed | A01 / A01 / API1 |
| `PLSQL-CRED-004` | medium | CONFIRM | `CREATE|ALTER PROFILE` with `FAILED_LOGIN_ATTEMPTS UNLIMITED`, `PASSWORD_LIFE_TIME UNLIMITED`, `PASSWORD_VERIFY_FUNCTION NULL` | A07 / A07 / API2 |
| `PLSQL-CFG-001` | high | CONFIRM | network ACL granting a wildcard host: `DBMS_NETWORK_ACL_ADMIN.APPEND_HOST_ACE|ASSIGN_ACL|CREATE_ACL` with `host => '*'` | A02 / A05 / API8 |
| `PLSQL-CFG-002` | high | CONFIRM | `ALTER SYSTEM SET` an insecure parameter: `remote_os_authent=TRUE`, `remote_os_roles=TRUE`, `O7_DICTIONARY_ACCESSIBILITY=TRUE`, `sec_case_sensitive_logon=FALSE`, `sql92_security=FALSE`, `utl_file_dir='*'`, `"_trace_files_public"=TRUE` | A02 / A05 / API8 |
| `PLSQL-CFG-003` | medium | CONFIRM | `ALTER USER <default account> ACCOUNT UNLOCK` (curated list: SCOTT, HR, OE, SH, OUTLN, DBSNMP, MDSYS, CTXSYS, XDB, ANONYMOUS, ...) | A02 / A05 / API8 |
| `PLSQL-SC-001` | high | REVIEW | `CREATE [OR REPLACE] LIBRARY ... AS|IS '<path>'`: native code loaded as an external procedure | A03 / A08 / none |
| `PLSQL-SC-002` | medium | REVIEW | Java loaded from outside the repo: `CREATE JAVA CLASS|RESOURCE|SOURCE ... USING BFILE|BLOB|CLOB`, `DBMS_JAVA.LOADJAVA` | A03 / A08 / none |
| `PLSQL-SC-003` | medium | CONFIRM | desupported or deprecated package in use (initial list `DBMS_JOB`, `DBMS_XMLQUERY`, `DBMS_XMLSAVE`, `DBMS_OBFUSCATION_TOOLKIT`; the builder verifies each against Oracle's desupport notes) | A03 / A06 / API9 always (as CONFIG-003) |
| `PLSQL-INT-001` | medium | REVIEW | wrapped (obfuscated) source: `CREATE ... WRAPPED` header. The code cannot be reviewed; get the clear source | A08 / A08 / none |
| `PLSQL-INT-002` | high | REVIEW | `DBMS_DDL.CREATE_WRAPPED` / `DBMS_DDL.WRAP`: code generated and obfuscated at runtime | A08 / A08 / none |
| `PLSQL-INT-003` | high | CONFIRM | dynamic code creation: the `EXECUTE IMMEDIATE` / `DBMS_SQL.PARSE` string (literal part) contains `CREATE [OR REPLACE] PROCEDURE|FUNCTION|PACKAGE|TRIGGER|TYPE|JAVA` and a non-literal operand | A08 / A08 / none |
| `PLSQL-INT-004` | medium | REVIEW | `ALTER TRIGGER ... DISABLE`, `ALTER TABLE ... DISABLE ALL TRIGGERS|CONSTRAINT|VALIDATE`: integrity control turned off | A08 / A08 / none |
| `PLSQL-LOG-001` | high | CONFIRM | audit turned off: `NOAUDIT ...`, `NOAUDIT POLICY`, `ALTER SYSTEM SET audit_trail=NONE|FALSE`, `audit_sys_operations=FALSE` | A09 / A09 / none |
| `PLSQL-LOG-002` | high | CONFIRM (direct DML) / REVIEW (`DBMS_AUDIT_MGMT`) | audit trail purged: `DELETE FROM|TRUNCATE TABLE [SYS.]AUD$|FGA_LOG$`, `DBMS_AUDIT_MGMT.CLEAN_AUDIT_TRAIL` | A09 / A09 / none |
| `PLSQL-LOG-003` | medium | REVIEW | fine-grained audit removed: `DBMS_FGA.DROP_POLICY|DISABLE_POLICY` | A09 / A09 / none |
| `PLSQL-LOG-004` | medium | CONFIRM | secret written to output or a log: `DBMS_OUTPUT.PUT_LINE`, `HTP.*`, `INSERT INTO <name containing log|audit|trace>` with an operand whose name matches password/pwd/passwd/secret/token/api_key | A09 / A09 / none |
| `PLSQL-CONSUME-001` | medium | REVIEW | response from `UTL_HTTP.READ_TEXT|READ_LINE|REQUEST` (or `APEX_WEB_SERVICE.MAKE_REST_REQUEST`) flows, in the same unit, into dynamic SQL, `HTP.*` or a DML statement with no validation call in between | A08 / A08 / API10 always (as DNL-CONSUME-*) |

### T-SQL rules

Mirrors of the Oracle families where the risk is the same, plus T-SQL-only
risks. "Same unit" means the enclosing module, or the enclosing `GO` batch for
loose scripts.

| Id | Sev | Conf | What | 2025/2021/API |
|---|---|---|---|---|
| `TSQL-INJ-001` | high | CONFIRM | `EXEC(` / `EXECUTE(` with a string-shaped `+` chain containing a non-literal operand | A05 / A03 / API8 |
| `TSQL-INJ-002` | high | CONFIRM | `sp_executesql` whose statement argument is a string-shaped chain with a non-literal operand | A05 / A03 / API8 |
| `TSQL-INJ-003` | high | CONFIRM | `EXEC(@v)` / `sp_executesql @v` where `@v` is `SET`/`SELECT`-assigned in the same unit from such a chain (two-statement form; operands that are `@v` itself, literals or `QUOTENAME(...)` do not count) | A05 / A03 / API8 |
| `TSQL-INJ-004` | medium | REVIEW | `EXEC(@v)` / `EXEC @v` / `sp_executesql @v` with a variable statement not resolved by INJ-003 | A05 / A03 / API8 |
| `TSQL-INJ-005` | high | REVIEW | dynamic identifier (`FROM|INTO|UPDATE|JOIN|TABLE` followed by `+` concatenation) with no `QUOTENAME` in the unit | A05 / A03 / API8 |
| `TSQL-CMD-001` | high | CONFIRM | `xp_cmdshell` call (any argument) | A05 / A03 / API8 |
| `TSQL-CMD-002` | high | REVIEW | OS execution through other routes: `sp_OACreate` (OLE automation), Agent job step with `@subsystem = 'CmdExec'|'PowerShell'|'ActiveScripting'` | A05 / A03 / none (as PLSQL-NET-003) |
| `TSQL-EXC-001` | high | CONFIRM | empty `BEGIN CATCH ... END CATCH` (only whitespace, comments, `SELECT NULL` or `RETURN`) | A10 / A04 / none |
| `TSQL-EXC-002` | high | REVIEW | `CATCH` block with no `THROW`, `RAISERROR` or logging call (shares `CUSTOM_LOG_CALLS`) | A10 / A04 / none |
| `TSQL-EXC-003` | medium | CONFIRM | `ERROR_MESSAGE()` / `ERROR_PROCEDURE()` / `ERROR_LINE()` returned to the caller via `SELECT` result set, `PRINT` or an `OUTPUT` parameter | A10 / A05 / API8 |
| `TSQL-EXC-004` | medium | REVIEW | `BEGIN TRAN` in a unit with neither `TRY/CATCH` nor `SET XACT_ABORT ON` | A10 / A04 / none |
| `TSQL-AUTHZ-001` | medium | REVIEW | module `WITH EXECUTE AS OWNER|SELF|'<user>'` (definer-rights equivalent) | A01 / A01 / API5 |
| `TSQL-AUTHZ-002` | high | CONFIRM | `GRANT ... TO public` or `TO guest`; `GRANT CONNECT TO guest` | A01 / A01 / API5 |
| `TSQL-AUTHZ-003` | high | CONFIRM | high-privilege grants: `sysadmin`, `securityadmin`, `db_owner`, `db_securityadmin` membership (`ALTER SERVER|DATABASE ROLE ... ADD MEMBER`, `sp_addsrvrolemember`, `sp_addrolemember`), `CONTROL SERVER`, `IMPERSONATE ANY LOGIN`, `ALTER ANY LOGIN` | A01 / A01 / API5 |
| `TSQL-AUTHZ-004` | high | REVIEW | client-controlled value in a condition: `APP_NAME()`, `HOST_NAME()`, `CONTEXT_INFO()`, `SESSION_CONTEXT(...)` (unless the key is set `@read_only = 1` in the project) after `IF/WHEN/WHERE/AND/OR` or compared | A01 / A01 / API5 |
| `TSQL-AUTHZ-005` | medium | REVIEW | `EXECUTE AS LOGIN|USER` statement in a body with no `REVERT` in the unit | A01 / A01 / API5 |
| `TSQL-PRIV-001` | high | CONFIRM | dynamic `GRANT` / `ALTER ROLE` / `ALTER SERVER ROLE` through `EXEC` or `sp_executesql` | A05 / A03 / none |
| `TSQL-PRIV-002` | high | CONFIRM | dynamic `DROP` / `TRUNCATE` through `EXEC` or `sp_executesql` | A05 / A03 / none |
| `TSQL-CRED-001` | high | CONFIRM | literal password or secret in DDL: `CREATE|ALTER LOGIN|USER ... PASSWORD = '...'`, `CREATE CREDENTIAL ... SECRET = '...'`, `sp_addlinkedsrvlogin ... @rmtpassword = '...'`, `CREATE MASTER KEY ENCRYPTION BY PASSWORD = '...'` | A07 / A07 / API2 |
| `TSQL-CRED-002` | high | CONFIRM | `@password|@pwd|@secret... = N'literal'` assignment or parameter default | A07 / A07 / API2 |
| `TSQL-CRED-003` | medium | CONFIRM | `CHECK_POLICY = OFF` or `CHECK_EXPIRATION = OFF` on a login | A07 / A07 / API2 |
| `TSQL-NET-001` | medium | REVIEW | outbound HTTP: `sp_invoke_external_rest_endpoint`, `sp_OAMethod` on `MSXML2.ServerXMLHTTP`/`WinHttp` | A01 / A10 / API7 always |
| `TSQL-NET-002` | medium | REVIEW | remote data access: `OPENROWSET('<provider>', ...)`, `OPENDATASOURCE`, `OPENQUERY` with a dynamic string | A01 / A10 / API7 always |
| `TSQL-NET-003` | medium | REVIEW | file system access: `BULK INSERT ... FROM`, `OPENROWSET(BULK ...)`, `xp_dirtree`, `xp_fileexist`, `xp_subdirs` (UNC paths also leak the service account's credentials) | A01 / A01 / none |
| `TSQL-CRYPTO-001` | high | CONFIRM | `HASHBYTES('MD2|MD4|MD5|SHA|SHA1', ...)` | A04 / A02 / none |
| `TSQL-CRYPTO-002` | high | CONFIRM | `CREATE SYMMETRIC KEY ... ALGORITHM = DES|DESX|TRIPLE_DES|TRIPLE_DES_3KEY|RC2|RC4|RC4_128` | A04 / A02 / none |
| `TSQL-CRYPTO-003` | medium | CONFIRM | hardcoded key material: `ENCRYPTBYPASSPHRASE|DECRYPTBYPASSPHRASE('literal', ...)`, `ENCRYPTION BY PASSWORD = '...'` on a key or certificate | A04 / A02 / none |
| `TSQL-CRYPTO-004` | medium | CONFIRM | `PWDENCRYPT` / `PWDCOMPARE` (legacy password hashing) | A04 / A02 / none |
| `TSQL-XSS-001` | medium | REVIEW | `sp_send_dbmail` with `@body_format = 'HTML'` and a `@body` built by concatenating a non-literal | A05 / A03 / none |
| `TSQL-DATA-001` | low | REVIEW | `SELECT *` | A06 / A04 / API3 |
| `TSQL-DATA-002` | medium | REVIEW | PII / financial column names (shared name list with PLSQL-DATA-002) | A04 / A02 / none |
| `TSQL-CFG-001` | high | CONFIRM | `sp_configure` enabling `xp_cmdshell`, `clr enabled`, `Ole Automation Procedures`, `Ad Hoc Distributed Queries`, `external scripts enabled`, `cross db ownership chaining`, `remote admin connections`, or setting `clr strict security` to 0 | A02 / A05 / API8 |
| `TSQL-CFG-002` | high | CONFIRM | `ALTER DATABASE ... SET TRUSTWORTHY ON` or `SET DB_CHAINING ON` | A02 / A05 / API8 |
| `TSQL-CFG-003` | high | CONFIRM | `ALTER LOGIN sa ENABLE`, `ALTER LOGIN sa WITH PASSWORD` in a script (built-in admin account in use) | A02 / A05 / API8 |
| `TSQL-SC-001` | high | CONFIRM | `CREATE|ALTER ASSEMBLY ... PERMISSION_SET = UNSAFE|EXTERNAL_ACCESS` | A03 / A08 / none |
| `TSQL-SC-002` | medium | REVIEW | `sp_add_trusted_assembly` (bypasses CLR strict security by hash) | A03 / A08 / none |
| `TSQL-SC-003` | medium | REVIEW | `sp_execute_external_script` (runs R/Python with whatever packages the server has); high and CONFIRM when `@script` is a non-literal chain | A03 / A08 / none |
| `TSQL-SC-004` | medium | CONFIRM | removed or deprecated feature: `CREATE ENDPOINT ... FOR SOAP`, `sp_makewebtask`, `SETUSER`, `sp_addlogin`, `sp_password`, `sp_grantlogin`, `sp_change_users_login`, `RAISERROR <int> '<text>'` old form | A03 / A06 / API9 always |
| `TSQL-INT-001` | medium | REVIEW | module `WITH ENCRYPTION` (obfuscated, cannot be reviewed) | A08 / A08 / none |
| `TSQL-INT-002` | medium | REVIEW | `CREATE ASSEMBLY ... FROM 0x...` or from a file path with no `ADD SIGNATURE` / certificate login for it in the project | A08 / A08 / none |
| `TSQL-INT-003` | medium | REVIEW | `DISABLE TRIGGER`, `ALTER TABLE ... NOCHECK CONSTRAINT` | A08 / A08 / none |
| `TSQL-INT-004` | high | CONFIRM | dynamic code creation: the `EXEC` / `sp_executesql` string contains `CREATE|ALTER PROC|FUNCTION|TRIGGER|ASSEMBLY` and a non-literal operand | A08 / A08 / none |
| `TSQL-LOG-001` | high | CONFIRM | audit turned off or removed: `ALTER SERVER AUDIT ... STATE = OFF`, `ALTER SERVER|DATABASE AUDIT SPECIFICATION ... STATE = OFF`, `DROP SERVER AUDIT [SPECIFICATION]`, `DROP DATABASE AUDIT SPECIFICATION` | A09 / A09 / none |
| `TSQL-LOG-002` | high | CONFIRM | tracing turned off: `sp_trace_setstatus <id>, 0|2`, `sp_configure 'default trace enabled', 0`, `sp_configure 'c2 audit mode', 0` | A09 / A09 / none |
| `TSQL-LOG-003` | medium | CONFIRM | secret written to output or a log: `PRINT`, `RAISERROR`, `THROW`, `INSERT INTO <log/audit/trace table>` with a password-named operand | A09 / A09 / none |
| `TSQL-CONSUME-001` | medium | REVIEW | `@response` of `sp_invoke_external_rest_endpoint` (or `OPENJSON` over it) flows, in the same unit, into dynamic SQL or DML with no validation | A08 / A08 / API10 always |

T-SQL has no equivalent of `PLSQL-TXN-001` (autonomous transactions) or
`PLSQL-SYN-001` (public synonyms); none is added.

### ORDS

`ords.py` parses `ORDS.DEFINE_MODULE`, `DEFINE_TEMPLATE`, `DEFINE_HANDLER`,
`DEFINE_SERVICE`, `DEFINE_PRIVILEGE`, `CREATE_ROLE`, `ENABLE_SCHEMA`,
`ENABLE_OBJECT` calls (named-argument and positional forms, in anonymous
blocks or installation scripts; also the older `ORDS_SERVICES.*` names where
they map one to one).

- **Routes**: one `Route` per handler. `path` = module base path + template
  pattern; `methods` = `p_method`; `handler_name` = `module/template`;
  `auth_decorators` = privileges whose `p_patterns` or `p_modules` cover the
  route; `raw_snippet` = the handler definition; `meta["api_surface"] = True`
  and `meta["ords_source_type"]`. The route appears in the report like any
  web framework's route.
- **Embedded source**: `p_source` is a string literal (often `q'[...]'`). It
  is unescaped (`''` -> `'`), scanned with the PL/SQL rules as an anonymous
  block, and hit line numbers are mapped back to the file. Those findings
  carry the handler's route, so `api_surface` tags apply. Rules that see
  inside strings can produce the same hit from both sides; the **ORDS copy
  wins** (it carries the route and the API tag). To do this without shared
  state between analyzers, the PL/SQL analyzer skips hits that fall inside an
  ORDS `p_source` literal span, which it gets from the same cached ORDS parse
  (builder's call).
- **Messy definitions** (builder's call): a handler whose `p_pattern`,
  `p_base_path` or `p_source` is not a plain literal (a variable or a `||`
  chain) is still emitted as a route, with the unresolved part shown as
  `<dynamic>`, and gets a REVIEW note on the route and in `ScanResult.notes`.
  Its source is not scanned as embedded code (the PL/SQL rules already see
  the concatenation). A privilege whose name or patterns are dynamic counts as
  "unknown", which makes `ORDS-AUTH-001` REVIEW rather than CONFIRM. Nothing
  is skipped silently.
- **Rules**:

| Id | Sev | Conf | What | 2025/2021/API |
|---|---|---|---|---|
| `ORDS-AUTH-001` | high | CONFIRM when privileges exist in the project but none covers the route; REVIEW when no privilege is defined anywhere | handler with no privilege protecting it | A01 / A01 / API5 |
| `ORDS-AUTHZ-001` | medium | REVIEW | path bind (`:id`) used in a `WHERE` with no predicate on a caller identity (`:current_user`, `SYS_CONTEXT('APEX$SESSION','APP_USER')`, `OWA_UTIL`) in the same source | A01 / A01 / API1 |
| `ORDS-CFG-001` | high | CONFIRM | `ORDS.ENABLE_SCHEMA` / `ENABLE_OBJECT` with `p_auto_rest_auth => FALSE` | A02 / A05 / API8 |
| `ORDS-EXPOSE-001` | medium | REVIEW | `ORDS.ENABLE_OBJECT` on a table or view: AutoREST exposes every column and full CRUD | A01 / A01 / API3 |
| `ORDS-RES-001` | medium | CONFIRM | collection handler (`p_source_type => ORDS.source_type_collection_feed|query`) with `p_items_per_page => 0` | A06 / A04 / API4 |

`ORDS-AUTH-001` is added to `core/allowlist.MISSING_AUTH_IDS` so the existing
"intentionally public" allowlist works for it.

**API mode.** Every API tag in this document is `api_surface` unless the table
says "always". In particular `PLSQL-AUTHZ-006`, `ORDS-AUTHZ-001` (API1),
`ORDS-EXPOSE-001` (API3) and `ORDS-RES-001` (API4) are `api_surface`. The
`always` rules are exactly: `PLSQL-NET-001`, `TSQL-NET-001`, `TSQL-NET-002`
(API7); `PLSQL-SC-003`, `TSQL-SC-004` (API9); `PLSQL-CONSUME-001`,
`TSQL-CONSUME-001` (API10).

### OWASP coverage and the not-applicable list

Resulting `sql` coverage:

- **Web 2025**: A01-A10 all reachable. None is not applicable.
- **API 2023**: API1 (PLSQL-AUTHZ-006, ORDS-AUTHZ-001), API2 (CRED on an ORDS
  surface), API3 (DATA-001, ORDS-EXPOSE-001), API4 (ORDS-RES-001), API5
  (AUTHZ, ORDS-AUTH-001), API7 (NET always), API8 (INJ, CFG, ORDS-CFG-001),
  API9 (SC-003/SC-004 always), API10 (CONSUME always).
- **API6 Unrestricted Access to Sensitive Business Flows: not applicable.**
  Abuse of a business flow (scripted purchasing, booking, sign-up) is
  controlled at the application or edge (rate limits, bot detection, flow
  design). Neither stored code nor an ORDS handler definition carries a
  signal a static rule could use without guessing which procedures are
  "sensitive flows".

Mechanism (shared; other families can adopt it):

- `core/owasp_web.py` gains `NOT_APPLICABLE: dict[str, dict[str, str]]`,
  family -> {category code -> reason}, initially `{"sql": {"API6": "..."}}`.
- `tests/owasp_inventory.py`: `"sql"` joins `API_CAPABLE` (ORDS routes set
  `api_surface`); `coverage_rows` drops not-applicable codes from the gaps
  columns; a new generated table, `| Family | List | Category | Why not
  applicable |`, sits under the coverage table between its own
  `<!-- owasp-na:start/end -->` markers. The main table's header does not
  change, to keep merges with the sibling sessions trivial.
- `FULL_COVERAGE_FAMILIES = {"sql"}` in `tests/owasp_inventory.py` (other
  families add themselves when they get there).
- New tests (`tests/test_owasp_family_coverage.py`):
  - for each family in `FULL_COVERAGE_FAMILIES`, every Web 2025 and API 2023
    code is either covered by a rule that family emits (excluding `*-COV-*`
    ids, using the same emit rules as `coverage_rows`) or listed in
    `NOT_APPLICABLE[family]`, with a message naming each missing code;
  - no code is both covered and not applicable for the same family;
  - every reason is non-empty and every family and code key is valid;
  - a mutation test: removing every `sql` A09 rule makes the coverage test
    name `2025 A09`;
  - the not-applicable README table matches `NOT_APPLICABLE`.

### Reports

No report code changes are expected: findings are ordinary `Finding`s, ORDS
routes are ordinary `Route`s, and coverage notes use `ScanResult.notes`. The
HTML lexer mapping already highlights `sql`; T-SQL files use the same lexer
(Pygments `tsql` is used when the file is classified `tsql`; builder's call).

### Tests and fixtures

- All 28 existing tests in `tests/test_plsql_analyzer.py` move to the new
  module paths and ids with no other change; they run before any new rule is
  added.
- Per rule: a firing case and a near-miss case (in a comment, in a string, a
  parameterised form, a sanitised form). T-SQL-specific masking tests:
  nested block comments, `[bracket]` identifiers containing keywords,
  `N'...'` with embedded `''`, `+` arithmetic not treated as a chain.
- Dialect classification: Oracle-only, T-SQL-only, mixed, PL/pgSQL (`unknown`
  -> `SQL-COV-001`), empty file (not reported), DBA-only `.txt`.
- Degraded structure: an unbalanced unit keeps its hits as REVIEW with the
  note.
- ORDS: route extraction (named and positional args, `q'[...]'` source),
  embedded injection gets the route and the API8 tag, privilege coverage
  CONFIRM/REVIEW split.
- End-to-end through `enumerate_target` on a synthetic mixed repo under
  `tests/fixtures/sql/` (Oracle package, T-SQL procedures, DBA scripts, an
  ORDS install script, a PL/pgSQL file), asserting framework list, finding
  ids, OWASP tags and the coverage finding.

### Documentation

- `languages/sql/README.md`: rewritten for both dialects and ORDS (detection,
  per-file dialect, masking per dialect, degraded structure, full rule tables,
  id migration table, "still manual" list updated).
- Root README: coverage table regenerated, not-applicable table added, and a
  short paragraph explaining `NOT_APPLICABLE`.

## Suggested delivery order (for the plans)

1. Refactor `checks/plsql.py` into `checks/sqlcode/` with the dialect profile,
   the empty `ProjectFacts`, the inventory package fix and the id rename; no
   behaviour change; existing tests green.
2. Not-applicable mechanism, coverage test (initially expected to fail for
   `sql`, marked xfail until step 6), README tables.
3. Per-file dialect detection, `SQL-COV-001`, degraded-structure handling.
4. New Oracle rules and mapping updates.
5. T-SQL profile and rules.
6. ORDS routes, embedded scanning and rules; `sql` joins `API_CAPABLE`; xfail
   removed.

## Left to the builder

- Exact regexes, post-check names and the split of helpers inside
  `checks/sqlcode/`.
- The curated lists (default Oracle accounts, desupported packages, deprecated
  T-SQL features, PII names) beyond the initial entries named here, verified
  against vendor documentation.
- Whether T-SQL files use Pygments `tsql` in the HTML report.
- Severity of individual new rules may move one step if fixtures show noise,
  with the change recorded in the README.
