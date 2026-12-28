# SQL Plan 2: Oracle Rules Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give the Oracle PL/SQL rule set reach into Web 2025 A02, A03, A08 and A09, add the remaining new Oracle rules, re-tag existing rules with their API 2023 categories, and clear the two items parked by Plan 1.

**Architecture:** Every new rule is a `Rule` in `checks/sqlcode/plsql_rules.py`, matched by the existing engine (`checks/sqlcode/engine.py`). Rules a single-line regex cannot decide use post-checks registered in `engine.POST_CHECKS`; a shared `statement_text` helper gives post-checks the whole SQL statement around a hit. Mappings live in the SQL section of `core/owasp_web.py`, pinned by one table-driven test. This is Plan 2 of 4 (Plan 3: T-SQL, Plan 4: ORDS).

**Tech Stack:** Python 3.10+, pytest, stdlib `re`. No new dependency.

**Spec:** `docs/superpowers/specs/2026-11-17-sql-design.md` (sections "Oracle rules: changes to existing mappings", "New Oracle rules", "API mode")

## Global Constraints

- Public repo: nothing committed may name a client, engagement, target app, local path or person. All fixtures are synthetic.
- Prose in docs and comments uses `--`, never em-dashes.
- Rule ids are quoted literals in `checks/sqlcode/plsql_rules.py`; never built with an f-string there.
- No new runtime dependency. Do not touch `checks/dnl/` or `languages/dotnet*`; in `core/owasp_web.py` touch only the SQL section.
- Every API tag is `api_surface` unless this plan says `always`. The `always` rules in this plan are exactly `PLSQL-NET-001` (API7), `PLSQL-SC-003` (API9), `PLSQL-CONSUME-001` (API10).
- Each task that adds or remaps a rule regenerates the root README coverage table (print `tests/owasp_inventory.coverage_rows(RULES)` from a scratch script outside the repo) and adds its rows to the Rules table in `languages/sql/README.md` (columns `ID | Sev | What`, `(review)` after the severity for REVIEW rules).
- Tests run with the project venv from the worktree root: `python -m pytest ...`; at the end of every task run `tests/test_plsql_rules.py tests/test_plsql_analyzer.py tests/test_sql_dialect.py tests/test_sql_engine.py tests/test_owasp_all_rules.py tests/test_owasp_readme.py tests/test_owasp_family_coverage.py` (the controller runs the full suite).
- Commit messages end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. No push, merge or PR.
- A false "safe" is the worst outcome. A well-formed file must not lose a hit an existing rule produced before this plan (except where Task 1 fixes a degraded false alarm).

## Review Focus

1. A keyword inside a string that is only a message (`DBMS_OUTPUT.PUT_LINE('run NOAUDIT later')`) firing a `match_in_strings` rule -- the A09 rules that read strings must only fire when the string is executed (`EXECUTE IMMEDIATE`) or the keyword is a statement (Task 7 test `test_noaudit_in_a_message_string_is_not_flagged`).
2. A clause split over several lines (`CREATE PROFILE app LIMIT` / `FAILED_LOGIN_ATTEMPTS UNLIMITED;`) -- expect the hit on the clause line (Task 3 test case `PLSQL-CRED-004` multi-line).
3. Dedup hiding the new category: `EXECUTE IMMEDIATE 'CREATE OR REPLACE PROCEDURE ' || v` must surface `PLSQL-INT-003` (A08) as the primary hit with `PLSQL-INJ-001` in `also_matched` (Task 6 test `test_dynamic_code_creation_wins_dedup_over_injection`).
4. A package spec with no body after Task 1 -- block-checked hits in it keep normal behaviour and the file is not degraded (Task 1 test `test_package_spec_without_body_is_not_degraded`).
5. A response variable that is validated before use (`IF REGEXP_LIKE(v_resp, ...)`) -- `PLSQL-CONSUME-001` must not fire (Task 8 near-miss case).

---

## File Structure

| Path | Change |
|---|---|
| `checks/sqlcode/dialect.py` | Task 1: package spec units close at their `END` |
| `checks/sqlcode/engine.py` | Task 1: `UNTERMINATED_NOTE` wording |
| `languages/sql/plsql_analyzer.py` | Task 1: unterminated note wording |
| `checks/sqlcode/plsql_rules.py` | Tasks 3-8: new rules, `statement_text`, new post-checks |
| `core/owasp_web.py` | Tasks 2-8: SQL section mappings |
| `tests/test_plsql_rules.py` | new: `EXPECTED_MAPPINGS` test and the parametrised rule `CASES` |
| `tests/test_owasp_family_coverage.py` | Task 7: mutation test switches to A09 |
| `languages/sql/README.md`, `README.md` | every rule task |

## Shared test scaffold (created in Task 2, extended by Tasks 3-8)

`tests/test_plsql_rules.py`:

```python
import pytest
from checks.sqlcode import plsql_rules
from checks.sqlcode.dialect import classify_project
from core.owasp_web import RULES

@pytest.fixture(autouse=True)
def _clear():
    classify_project.cache_clear(); yield; classify_project.cache_clear()

def unit(body: str) -> str:
    """A clean Oracle procedure (AUTHID set, handler re-raises) around `body`."""
    return ("CREATE OR REPLACE PROCEDURE p(p_in VARCHAR2) AUTHID CURRENT_USER IS\n"
            "  v VARCHAR2(4000);\n  v_resp VARCHAR2(32767);\nBEGIN\n" + body +
            "EXCEPTION\n  WHEN OTHERS THEN RAISE;\nEND;\n")

def hits(tmp_path, text, name="x.sql"):
    (tmp_path / "anchor.pkb").write_text("CREATE PACKAGE BODY a AS END;\n", encoding="utf-8")
    (tmp_path / name).write_text(text, encoding="utf-8")
    return [h for h in plsql_rules.scan_project(tmp_path) if h.file.endswith(name)]

def ids(tmp_path, text, name="x.sql"):
    out = set()
    for h in hits(tmp_path, text, name):
        out.add(h.rule.id); out.update(h.also_matched)
    return out

EXPECTED_MAPPINGS: dict[str, tuple] = {}   # filled task by task

def test_expected_mappings():
    for rid, want in EXPECTED_MAPPINGS.items():
        assert RULES[rid] == want, rid

CASES: list[tuple[str, str, bool]] = []    # (rule id, file text, should fire), filled task by task

@pytest.mark.parametrize("rid,text,fires", CASES)
def test_rule_case(tmp_path, rid, text, fires):
    assert (rid in ids(tmp_path, text)) is fires
```

(The `anchor.pkb` makes the repo Oracle so a `.sql` fixture inherits `plsql`.) Each task appends its rows to `EXPECTED_MAPPINGS` and `CASES` and may add named tests.

---

### Task 1: Clear Plan 1's parked items

**Files:** Modify `checks/sqlcode/dialect.py`, `checks/sqlcode/engine.py`, `languages/sql/plsql_analyzer.py`, `languages/sql/README.md`. Test: `tests/test_sql_dialect.py`.

**Interfaces:** Produces: `engine.UNTERMINATED_NOTE` (new text below); `plsql_block_bounds` unchanged signature.

- [ ] **Step 1: Write the failing tests** (append to `tests/test_sql_dialect.py`)

```python
def test_package_spec_without_body_is_not_degraded(tmp_path):
    p = w(tmp_path, "spec.pks",
          "CREATE OR REPLACE PACKAGE p AUTHID CURRENT_USER AS\n"
          "  PROCEDURE a(x NUMBER);\n"
          "  c_url CONSTANT VARCHAR2(100) := 'http://x';\n"
          "  FUNCTION f RETURN VARCHAR2;\n"
          "END p;\n/\n"
          "BEGIN\n  v := UTL_HTTP.REQUEST(u);\nEND;\n")
    out = engine.scan_files([p], plsql_rules.RULES, PLSQL)
    assert out.degraded_files == []
    net = [h for h in out.hits if h.rule.id == "PLSQL-NET-001"]
    assert net and engine.DEGRADED_NOTE not in (net[0].block_note or "")

def test_unterminated_note_says_text_may_not_be_fully_scanned():
    assert engine.UNTERMINATED_NOTE == (
        "An unterminated string literal or comment was found; text after it may not "
        "have been fully scanned, and hits there are marked REVIEW. Checked at file scope.")
```

Also change any existing test asserting the old unterminated wording to the new text.
- [ ] **Step 2: Run** `python -m pytest tests/test_sql_dialect.py -q` -- the two new tests FAIL.
- [ ] **Step 3: Implement.** In `_find_matching_end`, when the start line's header is `PACKAGE` (not `PACKAGE BODY`), the unit closes at the first depth-0 `END` (bare or `END <name>`) after the header, without requiring a `BEGIN`; nested `PROCEDURE`/`FUNCTION` declarations inside it are already not headers (they end in `;`). Set `UNTERMINATED_NOTE` to the exact text above and make the analyzer's unterminated note say "text after it may not have been fully scanned; unit-scoped checks ran at file scope and hits there are marked REVIEW".
- [ ] **Step 4: Docs.** `languages/sql/README.md` "Degraded structure": package specs end at their `END`; unterminated-literal wording.
- [ ] **Step 5: Run** the Global Constraints test set -- PASS.
- [ ] **Step 6: Commit** -- `git commit -m "Close package specs at their END and correct the unterminated-literal note"`

---

### Task 2: API tags on existing Oracle rules and the mapping test

**Files:** Modify `core/owasp_web.py`, `README.md`. Create `tests/test_plsql_rules.py` (the scaffold above).

**Interfaces:** Produces the scaffold (`unit`, `hits`, `ids`, `EXPECTED_MAPPINGS`, `CASES`) used by Tasks 3-8.

Mappings after this task (spec "changes to existing mappings"; all others unchanged with API `None`):

| Ids | Tuple in `RULES` |
|---|---|
| `PLSQL-INJ-001`..`006` | `("A05", "A03", "API8", "api_surface")` |
| `PLSQL-AUTHZ-001`..`005` | `("A01", "A01", "API5", "api_surface")` |
| `PLSQL-CRED-001`..`003` | `("A07", "A07", "API2", "api_surface")` |
| `PLSQL-NET-001` | `("A01", "A10", "API7", "always")` |
| `PLSQL-DATA-001` | `("A06", "A04", "API3", "api_surface")` |

- [ ] **Step 1: Write the failing test** -- create `tests/test_plsql_rules.py` with the scaffold and `EXPECTED_MAPPINGS` holding all 16 ids above with their tuples.
- [ ] **Step 2: Run** `python -m pytest tests/test_plsql_rules.py -q` -- FAIL.
- [ ] **Step 3: Implement** the `_add` changes in the SQL section; update its header comment ("API tags only reach findings on an API surface (ORDS, Plan 4) unless marked always").
- [ ] **Step 4: README.** Regenerate the coverage table (`sql` API covered gains `API7`).
- [ ] **Step 5: Run** the test set -- PASS.
- [ ] **Step 6: Commit** -- `git commit -m "Tag Oracle rules with API 2023 categories (SSRF always, the rest on API surfaces)"`

---

### Task 3: Error disclosure, RLS removal and weak profiles (A10, A01, A07)

**Files:** Modify `checks/sqlcode/plsql_rules.py`, `core/owasp_web.py`, `tests/test_plsql_rules.py`, both READMEs.

**Interfaces:**
- Produces `statement_text(view: FileView, line_idx: int) -> tuple[int, str]` in `plsql_rules.py`: start offset in `view.joined_fm` and the fully-masked text of the statement containing the line -- from just after the previous `;` (or a line that is only `/`, or file start) to the next `;` inclusive, at most 4000 characters each way. Later tasks reuse it.
- Post-checks (register in `engine.POST_CHECKS`): `in_profile_statement` (statement text matches `(?i)\b(?:CREATE|ALTER)\s+PROFILE\b`), `rls_disabled` (DROP/DISABLE always keep; `ENABLE_POLICY` keeps only when the statement contains `\bFALSE\b`), `assigned_to_out_param` (the assignment target is declared `OUT` or `IN OUT` in the enclosing unit header).

| Id | Category | Sev | Conf | Match | Tuple |
|---|---|---|---|---|---|
| `PLSQL-EXC-004` | Exception Handling | MEDIUM | CONFIRM | `SQLERRM` or `DBMS_UTILITY.FORMAT_ERROR_(STACK|BACKTRACE)` inside `HTP.P/PRINT/PRN(...)`, after `RETURN`, or assigned (`:=`) to an OUT parameter (post-check `assigned_to_out_param` for the assignment form only; split into two rules is not allowed -- use one pattern whose assignment branch is checked, e.g. a named group `assign`) | `("A10","A05","API8","api_surface")` |
| `PLSQL-AUTHZ-006` | Invoker & Definer Rights | HIGH | REVIEW | `DBMS_RLS\s*\.\s*(DROP_POLICY|DISABLE_POLICY|ENABLE_POLICY)\s*\(` + `rls_disabled` | `("A01","A01","API1","api_surface")` |
| `PLSQL-CRED-004` | Hardcoded Credentials | MEDIUM | CONFIRM | `FAILED_LOGIN_ATTEMPTS\s+UNLIMITED|PASSWORD_LIFE_TIME\s+UNLIMITED|PASSWORD_VERIFY_FUNCTION\s+NULL` + `in_profile_statement` | `("A07","A07","API2","api_surface")` |

Notes (rule `note` text, one or two sentences each): EXC-004 -- return a generic message and log the detail server-side; AUTHZ-006 -- removing or disabling a VPD policy exposes every row the policy filtered, confirm it is a controlled maintenance script; CRED-004 -- unlimited attempts or lifetime and no verify function disable brute-force and password-quality controls.

- [ ] **Step 1: Write the failing tests** -- append to `EXPECTED_MAPPINGS` the three tuples, and to `CASES`:

```python
("PLSQL-EXC-004", unit("  HTP.P('Error: ' || SQLERRM);\n"), True),
("PLSQL-EXC-004", "CREATE OR REPLACE FUNCTION f RETURN VARCHAR2 AUTHID CURRENT_USER IS\nBEGIN\n  RETURN 1;\nEXCEPTION WHEN OTHERS THEN RETURN SQLERRM;\nEND;\n", True),
("PLSQL-EXC-004", "CREATE OR REPLACE PROCEDURE p(o_err OUT VARCHAR2) AUTHID CURRENT_USER IS\nBEGIN\n  NULL;\nEXCEPTION WHEN OTHERS THEN o_err := SQLERRM;\nEND;\n", True),
("PLSQL-EXC-004", unit("  log_error(SQLERRM);\n"), False),
("PLSQL-EXC-004", "CREATE OR REPLACE PROCEDURE p(i_x IN VARCHAR2) AUTHID CURRENT_USER IS\n  v_msg VARCHAR2(400);\nBEGIN\n  NULL;\nEXCEPTION WHEN OTHERS THEN v_msg := SQLERRM; RAISE;\nEND;\n", False),
("PLSQL-AUTHZ-006", "BEGIN\n  DBMS_RLS.DROP_POLICY('HR', 'EMP', 'EMP_POL');\nEND;\n/\n", True),
("PLSQL-AUTHZ-006", "BEGIN\n  DBMS_RLS.ENABLE_POLICY('HR', 'EMP', 'EMP_POL', FALSE);\nEND;\n/\n", True),
("PLSQL-AUTHZ-006", "BEGIN\n  DBMS_RLS.ENABLE_POLICY('HR', 'EMP', 'EMP_POL', TRUE);\nEND;\n/\n", False),
("PLSQL-CRED-004", "CREATE PROFILE app LIMIT\n  FAILED_LOGIN_ATTEMPTS UNLIMITED\n  PASSWORD_LIFE_TIME 90;\n", True),
("PLSQL-CRED-004", "ALTER PROFILE DEFAULT LIMIT PASSWORD_VERIFY_FUNCTION NULL;\n", True),
("PLSQL-CRED-004", "CREATE PROFILE app LIMIT FAILED_LOGIN_ATTEMPTS 5 PASSWORD_LIFE_TIME 90;\n", False),
("PLSQL-CRED-004", "-- FAILED_LOGIN_ATTEMPTS UNLIMITED was the old setting\nSELECT 1 FROM dual;\n", False),
```

- [ ] **Step 2: Run** `python -m pytest tests/test_plsql_rules.py -q` -- new cases FAIL.
- [ ] **Step 3: Implement** `statement_text`, the three post-checks and the three rules; add the three `_add` lines.
- [ ] **Step 4: Docs** -- README rule rows and regenerated coverage table.
- [ ] **Step 5: Run** the test set -- PASS.
- [ ] **Step 6: Commit** -- `git commit -m "Add Oracle rules for error disclosure, RLS policy removal and weak password profiles"`

---

### Task 4: Security misconfiguration (A02)

**Files:** as Task 3.

**Interfaces:** Consumes `statement_text`. Produces post-check `acl_wildcard_host` (statement comment-masked text, i.e. strings visible, contains `host\s*=>\s*'\*'` or a positional `'*'` argument).

| Id | Category | Sev | Conf | Match | Tuple |
|---|---|---|---|---|---|
| `PLSQL-CFG-001` | Security Misconfiguration | HIGH | CONFIRM | `DBMS_NETWORK_ACL_ADMIN\s*\.\s*(APPEND_HOST_ACE|ASSIGN_ACL|CREATE_ACL)\b` + `acl_wildcard_host` | `("A02","A05","API8","api_surface")` |
| `PLSQL-CFG-002` | Security Misconfiguration | HIGH | CONFIRM | `ALTER\s+SYSTEM\s+SET\s+` followed on the same statement by one of: `remote_os_authent\s*=\s*TRUE`, `remote_os_roles\s*=\s*TRUE`, `O7_DICTIONARY_ACCESSIBILITY\s*=\s*TRUE`, `sec_case_sensitive_logon\s*=\s*FALSE`, `sql92_security\s*=\s*FALSE`, `utl_file_dir\s*=\s*'\*'`, `"?_trace_files_public"?\s*=\s*TRUE` (`match_in_strings=True` so it also fires inside `EXECUTE IMMEDIATE '...'`) | same |
| `PLSQL-CFG-003` | Security Misconfiguration | MEDIUM | CONFIRM | `ALTER\s+USER\s+"?(SCOTT|HR|OE|SH|PM|IX|BI|OUTLN|DBSNMP|MDSYS|CTXSYS|XDB|ANONYMOUS|ORDSYS|OLAPSYS|WMSYS|LBACSYS|DIP|MDDATA|SPATIAL_CSW_ADMIN_USR|SPATIAL_WFS_ADMIN_USR)"?\b[^;]*\bACCOUNT\s+UNLOCK\b` | same |

- [ ] **Step 1: Write the failing tests** -- mappings plus:

```python
("PLSQL-CFG-001", "BEGIN\n  DBMS_NETWORK_ACL_ADMIN.APPEND_HOST_ACE(\n    host => '*',\n    ace  => xs$ace_type(privilege_list => xs$name_list('connect'), principal_name => 'APP', principal_type => xs_acl.ptype_db));\nEND;\n/\n", True),
("PLSQL-CFG-001", "BEGIN\n  DBMS_NETWORK_ACL_ADMIN.APPEND_HOST_ACE(host => 'api.example.com', ace => a);\nEND;\n/\n", False),
("PLSQL-CFG-002", "ALTER SYSTEM SET remote_os_authent = TRUE SCOPE = SPFILE;\n", True),
("PLSQL-CFG-002", unit("  EXECUTE IMMEDIATE 'ALTER SYSTEM SET sec_case_sensitive_logon = FALSE';\n"), True),
("PLSQL-CFG-002", "ALTER SYSTEM SET remote_os_authent = FALSE SCOPE = SPFILE;\n", False),
("PLSQL-CFG-002", "ALTER SYSTEM SET processes = 300 SCOPE = SPFILE;\n", False),
("PLSQL-CFG-003", "ALTER USER scott ACCOUNT UNLOCK;\n", True),
("PLSQL-CFG-003", "ALTER USER app_owner ACCOUNT UNLOCK;\n", False),
("PLSQL-CFG-003", "ALTER USER scott ACCOUNT LOCK;\n", False),
```

- [ ] **Step 2-6:** run (FAIL), implement, docs, run (PASS), commit `"Add Oracle misconfiguration rules: wildcard network ACLs, insecure ALTER SYSTEM settings, unlocked default accounts"`.

---

### Task 5: Software supply chain (A03)

**Files:** as Task 3.

**Interfaces:** Consumes `statement_text`. Produces post-check `java_from_external` (statement fully-masked text contains `\bUSING\s+(?:BFILE|BLOB|CLOB)\b`).

| Id | Category | Sev | Conf | Match | Tuple |
|---|---|---|---|---|---|
| `PLSQL-SC-001` | Supply Chain | HIGH | REVIEW | `CREATE\s+(?:OR\s+REPLACE\s+)?(?:(?:NON)?EDITIONABLE\s+)?LIBRARY\s+[\w$#."]+\s+(?:AS|IS)\b` | `("A03","A08",None,"api_surface")` |
| `PLSQL-SC-002` | Supply Chain | MEDIUM | REVIEW | `CREATE\s+(?:OR\s+REPLACE\s+)?(?:AND\s+(?:RESOLVE|COMPILE)\s+)?(?:NOFORCE\s+)?JAVA\s+(?:CLASS|RESOURCE|SOURCE)\b` + `java_from_external`, or `DBMS_JAVA\s*\.\s*LOADJAVA\b` (one pattern, the post-check keeps the LOADJAVA branch unconditionally) | same |
| `PLSQL-SC-003` | Supply Chain | MEDIUM | CONFIRM | `\b(?:SYS\s*\.\s*)?(?:DBMS_JOB|DBMS_XMLQUERY|DBMS_XMLSAVE|DBMS_OBFUSCATION_TOOLKIT)\s*\.` | `("A03","A06","API9","always")` |

Notes: SC-001 -- native code runs inside the database host's extproc with no review in this repo; confirm where the library comes from and who can replace it. SC-002 -- the Java is loaded from outside version control; review the source and its origin. SC-003 -- desupported or deprecated package; name the replacement (`DBMS_SCHEDULER`, `DBMS_XMLGEN`/`XMLTABLE`, `DBMS_XMLSTORE`, `DBMS_CRYPTO`). The builder verifies each package's status against Oracle's desupport notes and records the source in a comment beside the regex.

- [ ] **Step 1: Write the failing tests** -- mappings plus:

```python
("PLSQL-SC-001", "CREATE OR REPLACE LIBRARY ext_lib AS '/opt/app/lib/libext.so';\n/\n", True),
("PLSQL-SC-001", "-- CREATE LIBRARY was removed\nSELECT 1 FROM dual;\n", False),
("PLSQL-SC-002", "CREATE OR REPLACE AND RESOLVE JAVA CLASS\n  USING BFILE (java_dir, 'Helper.class');\n/\n", True),
("PLSQL-SC-002", unit("  DBMS_JAVA.LOADJAVA('-resolve /tmp/x.jar');\n"), True),
("PLSQL-SC-002", "CREATE OR REPLACE AND COMPILE JAVA SOURCE NAMED \"Hello\" AS\npublic class Hello { }\n/\n", False),
("PLSQL-SC-003", unit("  DBMS_JOB.SUBMIT(v_job, 'p;', SYSDATE, 'SYSDATE+1');\n"), True),
("PLSQL-SC-003", unit("  DBMS_SCHEDULER.CREATE_JOB(job_name => 'J', job_type => 'PLSQL_BLOCK', job_action => 'p;');\n"), False),
```

- [ ] **Step 2-6:** run (FAIL), implement, docs, run (PASS), commit `"Add Oracle supply-chain rules: external libraries, externally loaded Java, desupported packages"`.

---

### Task 6: Software and data integrity (A08)

**Files:** as Task 3.

**Interfaces:** none new beyond rules. `PLSQL-INT-003` is placed in `RULES` **before** `PLSQL-INJ-001` so that, both being HIGH, dedup keeps it as the primary hit (dedup sorts stably by severity in rule order).

| Id | Category | Sev | Conf | Match | Tuple |
|---|---|---|---|---|---|
| `PLSQL-INT-001` | Code Integrity | MEDIUM | REVIEW | `^[ \t]*CREATE\b[^\n]*\bWRAPPED\b` on the fully masked line | `("A08","A08",None,"api_surface")` |
| `PLSQL-INT-002` | Code Integrity | HIGH | REVIEW | `DBMS_DDL\s*\.\s*(?:CREATE_WRAPPED|WRAP)\b` | same |
| `PLSQL-INT-003` | Code Integrity | HIGH | CONFIRM | `(?:EXECUTE\s+IMMEDIATE|DBMS_SQL\s*\.\s*PARSE\s*\([^,;]*,)\s*[^;]*'[^']*\bCREATE\s+(?:OR\s+REPLACE\s+)?(?:(?:NON)?EDITIONABLE\s+)?(?:PROCEDURE|FUNCTION|PACKAGE|TRIGGER|TYPE|JAVA)\b`, `match_in_strings=True`, `literal_concat_suppress=True`, `chain_anchor_pattern` = the `EXECUTE IMMEDIATE`/`PARSE(` anchor | same |
| `PLSQL-INT-004` | Code Integrity | MEDIUM | REVIEW | `ALTER\s+TRIGGER\s+[\w$#."]+\s+DISABLE\b` or `ALTER\s+TABLE\s+[\w$#."]+\s+DISABLE\s+(?:ALL\s+TRIGGERS|CONSTRAINT|VALIDATE|NOVALIDATE)\b`, `match_in_strings=True` | same |

- [ ] **Step 1: Write the failing tests** -- mappings plus:

```python
("PLSQL-INT-001", "CREATE OR REPLACE PACKAGE BODY secret_pkg wrapped\na000000\nb2\nabcd\n/\n", True),
("PLSQL-INT-001", "CREATE OR REPLACE PACKAGE BODY p AS\n  -- the old version was wrapped\nEND;\n/\n", False),
("PLSQL-INT-002", unit("  DBMS_DDL.CREATE_WRAPPED(v);\n"), True),
("PLSQL-INT-003", unit("  EXECUTE IMMEDIATE 'CREATE OR REPLACE PROCEDURE ' || p_in || ' AS BEGIN NULL; END;';\n"), True),
("PLSQL-INT-003", unit("  EXECUTE IMMEDIATE 'CREATE OR REPLACE VIEW v AS SELECT 1 x FROM dual';\n"), False),
("PLSQL-INT-003", unit("  EXECUTE IMMEDIATE 'CREATE OR REPLACE PROCEDURE fixed AS BEGIN NULL; END;';\n"), False),
("PLSQL-INT-004", "ALTER TRIGGER audit_emp DISABLE;\n", True),
("PLSQL-INT-004", unit("  EXECUTE IMMEDIATE 'ALTER TABLE emp DISABLE CONSTRAINT emp_fk';\n"), True),
("PLSQL-INT-004", "ALTER TRIGGER audit_emp ENABLE;\n", False),
```

and a named test:

```python
def test_dynamic_code_creation_wins_dedup_over_injection(tmp_path):
    (h,) = [h for h in hits(tmp_path, unit("  EXECUTE IMMEDIATE 'CREATE OR REPLACE PROCEDURE ' || p_in || ' AS BEGIN NULL; END;';\n"))
            if h.line_no == 5]
    assert h.rule.id == "PLSQL-INT-003" and "PLSQL-INJ-001" in h.also_matched
```

- [ ] **Step 2-6:** run (FAIL), implement, docs, run (PASS), commit `"Add Oracle integrity rules: wrapped source, runtime wrapping, dynamic code creation, disabled triggers and constraints"`.

---

### Task 7: Logging and auditing (A09)

**Files:** as Task 3, plus `tests/test_owasp_family_coverage.py`.

**Interfaces:** Consumes `statement_text`. Produces post-checks `executed_or_statement` (keeps a `match_in_strings` hit only when the match lies outside any string literal, or inside the string argument of `EXECUTE IMMEDIATE` / `DBMS_SQL.PARSE` on the same statement) and `secret_into_log_table` (statement is `INSERT INTO <name containing LOG|AUDIT|TRACE>` and an operand name matches the secret pattern below).

Secret operand name pattern (shared, `SECRET_NAME_RE`): `(?i)\b\w*(?:password|passwd|pwd|secret|token|api_?key)\w*\b`, matched on fully masked text (so words inside string literals do not count).

Deviation from the spec, recorded: the spec gives `PLSQL-LOG-002` two confidences (CONFIRM for direct DML on the audit trail, REVIEW for `DBMS_AUDIT_MGMT`). A `Rule` carries one confidence, so the `DBMS_AUDIT_MGMT` case becomes its own id, `PLSQL-LOG-005`.

| Id | Category | Sev | Conf | Match | Tuple |
|---|---|---|---|---|---|
| `PLSQL-LOG-001` | Audit & Logging | HIGH | CONFIRM | `\bNOAUDIT\b` or `ALTER\s+SYSTEM\s+SET\s+(?:audit_trail\s*=\s*'?(?:NONE|FALSE)'?|audit_sys_operations\s*=\s*FALSE)`, `match_in_strings=True` + `executed_or_statement` | `("A09","A09",None,"api_surface")` |
| `PLSQL-LOG-002` | Audit & Logging | HIGH | CONFIRM | `(?:DELETE\s+FROM|TRUNCATE\s+TABLE)\s+(?:SYS\s*\.\s*)?(?:AUD\$|FGA_LOG\$|UNIFIED_AUDIT_TRAIL)\b`, `match_in_strings=True` + `executed_or_statement` | same |
| `PLSQL-LOG-003` | Audit & Logging | MEDIUM | REVIEW | `DBMS_FGA\s*\.\s*(?:DROP_POLICY|DISABLE_POLICY)\b` | same |
| `PLSQL-LOG-004` | Audit & Logging | MEDIUM | CONFIRM | `(?:DBMS_OUTPUT\s*\.\s*PUT_LINE|HTP\s*\.\s*(?:P|PRINT|PRN))\s*\([^;]*` followed by a `SECRET_NAME_RE` operand on the same line, or `INSERT\s+INTO` + `secret_into_log_table` | same |
| `PLSQL-LOG-005` | Audit & Logging | HIGH | REVIEW | `DBMS_AUDIT_MGMT\s*\.\s*CLEAN_AUDIT_TRAIL\b` | same |

- [ ] **Step 1: Write the failing tests** -- mappings plus:

```python
("PLSQL-LOG-001", "NOAUDIT SELECT ON hr.emp;\n", True),
("PLSQL-LOG-001", "ALTER SYSTEM SET audit_trail = NONE SCOPE = SPFILE;\n", True),
("PLSQL-LOG-001", unit("  EXECUTE IMMEDIATE 'NOAUDIT ALL';\n"), True),
("PLSQL-LOG-001", "ALTER SYSTEM SET audit_trail = DB, EXTENDED SCOPE = SPFILE;\n", False),
("PLSQL-LOG-002", "DELETE FROM sys.aud$ WHERE ntimestamp# < SYSDATE - 1;\n", True),
("PLSQL-LOG-002", "TRUNCATE TABLE fga_log$;\n", True),
("PLSQL-LOG-002", "DELETE FROM app_audit WHERE created < SYSDATE - 365;\n", False),
("PLSQL-LOG-003", "BEGIN\n  DBMS_FGA.DROP_POLICY('HR', 'EMP', 'SAL_POL');\nEND;\n/\n", True),
("PLSQL-LOG-004", unit("  DBMS_OUTPUT.PUT_LINE('pw=' || p_password);\n"), True),
("PLSQL-LOG-004", unit("  INSERT INTO app_log (msg) VALUES ('token ' || v_api_token);\n"), True),
("PLSQL-LOG-004", unit("  DBMS_OUTPUT.PUT_LINE('Password reset sent');\n"), False),
("PLSQL-LOG-004", unit("  INSERT INTO orders (pwd_hash) VALUES (v_hash);\n"), False),
("PLSQL-LOG-005", "BEGIN\n  DBMS_AUDIT_MGMT.CLEAN_AUDIT_TRAIL(audit_trail_type => DBMS_AUDIT_MGMT.AUDIT_TRAIL_UNIFIED);\nEND;\n/\n", True),
```

and

```python
def test_noaudit_in_a_message_string_is_not_flagged(tmp_path):
    assert "PLSQL-LOG-001" not in ids(tmp_path, unit("  DBMS_OUTPUT.PUT_LINE('run NOAUDIT later');\n"))
```

In `tests/test_owasp_family_coverage.py` switch `test_coverage_check_names_a_dropped_category` from A05 to A09 (variable `sql_a09`, assertion `"2025 A09"`), as the spec asks.
- [ ] **Step 2-6:** run (FAIL), implement, docs (README also notes the LOG-002/LOG-005 split), run (PASS), commit `"Add Oracle audit and logging rules (A09) and switch the coverage mutation test to A09"`.

---

### Task 8: Unsafe consumption of external responses (A08, API10)

**Files:** as Task 3.

**Interfaces:** Produces post-check `response_reaches_sink`.

`PLSQL-CONSUME-001` | Untrusted API Consumption | MEDIUM | REVIEW | tuple `("A08","A08","API10","always")`.

Match (on fully masked text; the hit is reported on this line): `UTL_HTTP\s*\.\s*READ_(?:TEXT|LINE|RAW)\s*\(\s*\w+\s*,\s*(?P<var>[A-Za-z_][\w$#]*)` or `(?P<var2>[A-Za-z_][\w$#]*)\s*:=\s*(?:UTL_HTTP\s*\.\s*REQUEST|APEX_WEB_SERVICE\s*\.\s*MAKE_REST_REQUEST)\s*\(`.

`response_reaches_sink(match, line_idx, view, facts)`: take the captured variable `v`; within the enclosing unit (`view.dialect.block_bounds`; whole file when not ok, marking the line unsound like `_post_var_built_by_concat`) look at the text after the hit for the first sink that mentions `\bv\b`: `EXECUTE IMMEDIATE`, `DBMS_SQL.PARSE`, `OPEN x FOR`, `HTP.P/PRINT/PRN(`, or an `INSERT`/`UPDATE`/`MERGE` statement (use `statement_text`). Keep the hit when a sink is found and no line between the hit and that sink passes `v` to a validator: `(?i)\b(?:DBMS_ASSERT\s*\.\s*\w+|APEX_ESCAPE\s*\.\s*\w+|HTF\s*\.\s*ESCAPE_\w+|REGEXP_LIKE|VALIDATE_\w*|IS_VALID\w*|JSON_EXISTS)\s*\([^;]*\bv\b` or `\bv\b\s+IS\s+JSON\b`. Note text: response data from an external service reaches dynamic SQL, HTML output or a table without validation; treat it as untrusted input.

- [ ] **Step 1: Write the failing tests** -- mapping plus:

```python
("PLSQL-CONSUME-001", unit("  UTL_HTTP.READ_TEXT(resp, v_resp);\n  EXECUTE IMMEDIATE 'INSERT INTO t VALUES (''' || v_resp || ''')';\n"), True),
("PLSQL-CONSUME-001", unit("  v_resp := APEX_WEB_SERVICE.MAKE_REST_REQUEST(p_url => u, p_http_method => 'GET');\n  HTP.P(v_resp);\n"), True),
("PLSQL-CONSUME-001", unit("  UTL_HTTP.READ_TEXT(resp, v_resp);\n  IF REGEXP_LIKE(v_resp, '^[0-9]+$') THEN\n    INSERT INTO t (n) VALUES (v_resp);\n  END IF;\n"), False),
("PLSQL-CONSUME-001", unit("  UTL_HTTP.READ_TEXT(resp, v_resp);\n  DBMS_OUTPUT.PUT_LINE(LENGTH(v_resp));\n"), False),
```

- [ ] **Step 2-6:** run (FAIL), implement, docs, run (PASS), commit `"Add PLSQL-CONSUME-001: external HTTP responses reaching SQL, HTML or tables unvalidated"`.

---

## Self-review notes

- Spec coverage: all 18 new Oracle rules (EXC-004, AUTHZ-006, CRED-004, CFG-001..003, SC-001..003, INT-001..004, LOG-001..004, CONSUME-001) plus the LOG-005 split; the five "changes to existing mappings" rows (Task 2); the mutation test switch to A09 (Task 7); Plan 1's parked items (Task 1).
- After this plan the `sql` row covers Web 2025 A01-A10; API covered rises to API7, API9, API10 (the `api_surface` tags only count once Plan 4 makes `sql` API-capable). The family coverage test stays `xfail` until Plan 4.
- Deviation recorded: `PLSQL-LOG-005` split out of `PLSQL-LOG-002` (one confidence per rule).
- Ruling recorded: `PLSQL-INT-003` is ordered before `PLSQL-INJ-001` so the A08 finding is the primary one on a shared line.
