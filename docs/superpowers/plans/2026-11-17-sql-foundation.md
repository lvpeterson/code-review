# SQL Plan 1: Foundation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Move the PL/SQL engine into a dialect-aware `checks/sqlcode/` package with prefixed rule ids, add the shared OWASP not-applicable mechanism and coverage test, classify SQL files per dialect, and report unanalysed files and unparseable structure instead of staying silent.

**Architecture:** `checks/plsql.py` splits into `engine.py` (dialect-agnostic scanning driven by a `DialectProfile`), `files.py`, `dialect.py` and `plsql_rules.py`; behaviour is unchanged except the ids. Detection becomes per file with repo-level inheritance; files in dialects without an analyzer go to a new `unsupported` framework that emits `SQL-COV-001`. This is Plan 1 of 4 (later: Oracle rules, T-SQL, ORDS).

**Tech Stack:** Python 3.10+, pytest, stdlib `re`. No new dependency.

**Spec:** `docs/superpowers/specs/2026-11-17-sql-design.md`

## Global Constraints

- Public repo: nothing committed may name a client, engagement, target app, local path or person. All fixtures are synthetic.
- Prose in docs and comments uses `--`, never em-dashes.
- Rule ids are quoted literals in source (`tests/owasp_inventory.py` reads them); never build an id with an f-string.
- No new runtime dependency.
- Do not touch `checks/dnl/` or `languages/dotnet*`; in `core/owasp_web.py` touch only the SQL section and the new `NOT_APPLICABLE` block.
- Run tests with the project venv from the repo root: `python -m pytest ...`; the whole suite stays green at the end of every task (except the one `xfail(strict=True)` named in Task 3).
- Commit messages end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. No push, merge or PR.
- A false "safe" is the worst outcome: when in doubt keep the hit as REVIEW.

## Review Focus

1. A repo of plain unmarked `.sql` files (only `CREATE TABLE`, `GRANT ... TO PUBLIC`) with no Oracle markers -- expect `SQL-COV-001`, not silence and not Oracle rules (Task 4 test `test_unmarked_only_repo_is_reported_unsupported`).
2. An Oracle repo that also holds unmarked `.sql` files -- expect those files still scanned by the Oracle rules, as today (Task 4 test `test_unmarked_file_inherits_single_repo_dialect`).
3. A T-SQL repo before Plan 3 lands -- expect `SQL-COV-001` naming T-SQL as recognised but not analysed, not "no framework matched" and not Oracle rules (Task 4 test `test_tsql_files_are_reported_until_analyzed`).
4. A truncated paste (unit header, no closing `END`) with `WHEN OTHERS THEN` and a `RAISE` somewhere later -- expect EXC-2 kept as REVIEW with the degraded note rather than suppressed (Task 5 test `test_unbalanced_unit_keeps_suppressible_hits_as_review`).
5. A file ending inside an unterminated string literal -- expect the file marked degraded and its suppressible hits kept (Task 5 test `test_unterminated_literal_marks_file_degraded`).

---

## File Structure

| Path | Responsibility |
|---|---|
| `checks/sqlcode/__init__.py` | package docstring only |
| `checks/sqlcode/engine.py` | `Rule`, `SqlHit`, `FileView`, `ProjectFacts`, `ScanOutcome`, `DialectProfile`, masking, block bounds, handler extraction, chain walker, operand splitting, post-check registry, dedup, `scan_file`, `scan_files` |
| `checks/sqlcode/dialect.py` | the `PLSQL` profile instance, marker regexes, `classify_file`, `classify_project`, `ANALYZED_DIALECTS` |
| `checks/sqlcode/files.py` | `IGNORE_DIRS`, `SQL_EXTENSIONS`, `SNIFFED_EXTENSIONS`, `looks_like_sql`, `iter_sql_files` |
| `checks/sqlcode/plsql_rules.py` | `CUSTOM_LOG_CALLS`, Oracle `RULES`, `scan_project` |
| `checks/sqlcode/coverage.py` | `coverage_findings(root) -> list[Finding]` emitting `SQL-COV-001` |
| `checks/plsql.py` | deleted |
| `languages/sql/detector.py` | rewritten on `classify_project` |
| `languages/sql/plsql_analyzer.py` | scans only plsql-classified files, adds degraded notes |
| `languages/sql/coverage_analyzer.py` | `@register("sql", "unsupported")` |
| `languages/sql/__init__.py` | imports the new analyzer |
| `core/owasp_web.py` | SQL section re-keyed to new ids, `SQL-COV-001`, `NOT_APPLICABLE` |
| `tests/owasp_inventory.py` | package-aware module identity, N/A-aware gaps, `na_rows`, `FULL_COVERAGE_FAMILIES` |
| `tests/test_owasp_family_coverage.py` | new |
| `tests/test_plsql_analyzer.py` | import paths and ids updated; one detector test rewritten in Task 4 |
| `tests/test_sql_dialect.py` | new (Tasks 4-5) |
| `pyproject.toml` | add `"checks.sqlcode"` to `packages` |
| `README.md`, `languages/sql/README.md` | docs and generated tables |

---

### Task 1: Move the engine into `checks/sqlcode/` (no behaviour change)

**Files:**
- Create: `checks/sqlcode/__init__.py`, `checks/sqlcode/engine.py`, `checks/sqlcode/dialect.py`, `checks/sqlcode/files.py`, `checks/sqlcode/plsql_rules.py`
- Delete: `checks/plsql.py`
- Modify: `languages/sql/detector.py`, `languages/sql/plsql_analyzer.py`, `tests/owasp_inventory.py` (`_module_families`, `families_of`), `tests/test_plsql_analyzer.py` (imports only), `pyproject.toml`
- Test: `tests/test_plsql_analyzer.py`, `tests/test_owasp_all_rules.py`, `tests/test_owasp_readme.py`, new `tests/test_sql_engine.py`

**Interfaces:**
- Produces (engine.py):
  - `Rule` -- same fields as today.
  - `SqlHit` -- today's `PlsqlHit`, same fields and `title`.
  - `ProjectFacts` -- `@dataclass class ProjectFacts: values: dict[str, set[str]] = field(default_factory=dict)`; empty in this plan.
  - `DialectProfile` -- `@dataclass(frozen=True)` with `name: str`, `mask: Callable[[list[str], bool], tuple[list[str], bool]]` (returns masked lines and `unterminated`), `block_bounds: Callable[[list[str], int], tuple[int, int, bool]]` (first, last, ok), `handler_block: Callable[[list[str], list[str], int], tuple[str, bool]]` (text, ok), `chain_contains_variable: Callable[[str, int], bool]`, `concat_op: str`.
  - `FileView` -- today's fields plus `dialect: DialectProfile`, `degraded: bool = False`.
  - `ScanOutcome` -- `@dataclass: hits: list[SqlHit]; degraded_files: list[str]`.
  - `scan_file(path: Path, rules: list[Rule], dialect: DialectProfile, facts: ProjectFacts) -> tuple[list[SqlHit], bool]` (hits, degraded).
  - `scan_files(paths: Iterable[Path], rules: list[Rule], dialect: DialectProfile) -> ScanOutcome` -- builds an empty `ProjectFacts`, scans, dedups.
  - `dedup(hits: list[SqlHit]) -> list[SqlHit]`.
  - Post-check signature: `(match: re.Match, line_idx: int, view: FileView, facts: ProjectFacts) -> bool`; registry `POST_CHECKS: dict[str, Callable]`.
- Produces (dialect.py): `PLSQL: DialectProfile` bound to the existing Oracle masker, `plsql_block_bounds`, `extract_handler_block`, `plsql_chain_contains_variable`, `concat_op="||"`.
- Produces (files.py): `IGNORE_DIRS`, `SQL_EXTENSIONS` (today's `PLSQL_EXTENSIONS` value, now a literal set), `SNIFFED_EXTENSIONS`, `_SNIFF_CHUNK_CHARS`, `looks_like_sql(path) -> bool`, `iter_sql_files(root) -> Iterator[Path]`.
- Produces (plsql_rules.py): `CUSTOM_LOG_CALLS`, `RULES: list[Rule]`, `scan_project(root: Path) -> list[SqlHit]` (= `scan_files(iter_sql_files(root), RULES, PLSQL).hits`).

- [ ] **Step 1: Write the failing test** `tests/test_sql_engine.py`

```python
from pathlib import Path
from checks.sqlcode import engine, plsql_rules, files
from checks.sqlcode.dialect import PLSQL

def test_scan_files_returns_outcome_with_hits(tmp_path):
    p = tmp_path / "p.prc"
    p.write_text("CREATE OR REPLACE PROCEDURE p AUTHID CURRENT_USER IS\nBEGIN\n"
                 "  EXECUTE IMMEDIATE 'DELETE FROM t WHERE c = ''' || x || '''';\n"
                 "EXCEPTION WHEN OTHERS THEN RAISE;\nEND;\n", encoding="utf-8")
    out = engine.scan_files([p], plsql_rules.RULES, PLSQL)
    assert isinstance(out, engine.ScanOutcome)
    assert any(h.rule.id == "INJ-1" for h in out.hits)
    assert out.degraded_files == []

def test_post_checks_take_project_facts():
    import inspect
    for fn in engine.POST_CHECKS.values():
        assert list(inspect.signature(fn).parameters) == ["match", "line_idx", "view", "facts"]

def test_old_module_is_gone():
    assert not (Path(engine.__file__).parent.parent / "plsql.py").exists()
```

(The id is still `INJ-1` here; Task 2 renames it.)

- [ ] **Step 2: Run** `python -m pytest tests/test_sql_engine.py -v` -- expected FAIL (`ModuleNotFoundError: checks.sqlcode`).

- [ ] **Step 3: Create the package by moving code verbatim**, then make only these changes:
  - `_mask_plsql` returns `(lines, unterminated)` where `unterminated = in_string or in_block_comment` at the end; `mask_comments_only` / `mask_comments_and_strings` keep returning lines only.
  - `plsql_block_bounds` returns `(first, last, ok)`; `ok` is `False` only when a header candidate was found but none had a matching END spanning the line (the ±60 window fallback after seeing a header). The no-header-at-all fallback returns `ok=True` (today's behaviour for loose scripts).
  - `extract_handler_block` returns `(text, ok)`; `ok=False` when the loop runs out of tokens without reaching the closing END or a sibling WHEN.
  - In this task nothing consumes `ok` / `unterminated` yet (Task 5 does); `scan_file` returns `(hits, False)`.
  - Post-checks gain the `facts` parameter and call `view.dialect.block_bounds` instead of `plsql_block_bounds` directly.
  - `scan_file` takes `dialect` and `facts`; it builds `FileView(..., dialect=dialect)`, uses `dialect.mask`, `dialect.chain_contains_variable`, and `apply_block_check(rule, view, line_idx)` which uses `dialect.block_bounds` / `dialect.handler_block`.
  - `files.py` holds the file iteration; `SQL_EXTENSIONS` is written out as a literal set (`.sql .pls .pkb .pks .pck .fnc .prc .trg .typ .txt`) instead of being derived from `RULES`.
- [ ] **Step 4: Update callers.** `languages/sql/detector.py` imports `iter_sql_files` from `checks.sqlcode.files`; `plsql_analyzer.py` uses `plsql_rules.scan_project` and `engine.SqlHit`; `tests/test_plsql_analyzer.py` replaces `from checks import plsql` with `from checks.sqlcode import plsql_rules as plsql, files` and the `monkeypatch.setattr(plsql, "_SNIFF_CHUNK_CHARS", 7)` / `plsql.looks_like_sql` lines with `files`; `pyproject.toml` adds `"checks.sqlcode"` after `"checks.dnl"`.
- [ ] **Step 5: Teach the inventory about `checks/` packages.** In `tests/owasp_inventory.py` add

```python
def _module_of(rel: str) -> str:
    """checks/foo.py -> "foo"; checks/<pkg>/bar.py -> "<pkg>" (the name the
    import parser already records for `from checks.<pkg>...` imports)."""
    parts = rel.split("/")
    return parts[1] if len(parts) > 2 else Path(rel).stem
```

  and use `_module_of(rel)` instead of `Path(rel).stem` in `families_of` (the `module = ...` line) and in `_module_families` (the `stem = ...` line). `checks/dnl` stays excluded by `_sources()`.
- [ ] **Step 6: Run** `python -m pytest tests/test_sql_engine.py tests/test_plsql_analyzer.py tests/test_owasp_all_rules.py tests/test_owasp_readme.py -v` -- expected PASS (README `sql` row still `34`). Then `python -m pytest -q` -- all green.
- [ ] **Step 7: Commit**

```bash
git add -A checks/sqlcode checks/plsql.py languages/sql tests/owasp_inventory.py tests/test_plsql_analyzer.py tests/test_sql_engine.py pyproject.toml
git commit -m "Move the PL/SQL engine into a dialect-aware checks/sqlcode package"
```

---

### Task 2: Rename the Oracle rule ids

**Files:**
- Modify: `checks/sqlcode/plsql_rules.py`, `core/owasp_web.py` (SQL section only), `tests/test_plsql_analyzer.py`, `tests/test_sql_engine.py`, `languages/sql/README.md`
- Test: `tests/test_sql_engine.py`

**Interfaces:**
- Produces: the 34 ids below; later plans add `PLSQL-*` ids in the same scheme.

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

- [ ] **Step 1: Write the failing test** in `tests/test_sql_engine.py`

```python
import re
def test_every_oracle_rule_id_is_prefixed():
    ids = [r.id for r in plsql_rules.RULES]
    assert len(ids) == 34 and len(set(ids)) == 34
    assert all(re.fullmatch(r"PLSQL-[A-Z]+-\d{3}", i) for i in ids), ids
```

and change `"INJ-1"` to `"PLSQL-INJ-001"` in `test_scan_files_returns_outcome_with_hits`.
- [ ] **Step 2: Run** `python -m pytest tests/test_sql_engine.py -v` -- expected FAIL.
- [ ] **Step 3: Rename** in `plsql_rules.py` (rule ids, and any id mentioned in rule notes or comments). In `core/owasp_web.py` replace the eight Oracle `_add` lines with the same category pairs keyed by the new ids (spell each id out as a literal; a list comprehension like `[f"PLSQL-INJ-00{n}" ...]` is fine there because the mapping file is excluded from the inventory). Do **not** change any category or API tag in this task. Update the comment `# Oracle PL/SQL (checks/plsql.py)` to `checks/sqlcode/plsql_rules.py`.
- [ ] **Step 4: Update the tests** in `tests/test_plsql_analyzer.py`: every id string through the table above. Leave the `"INJ-1"` example in `tests/test_owasp_all_rules.py` (it only tests the id shape regex).
- [ ] **Step 5: Docs.** In `languages/sql/README.md`: Rules table uses the new ids; the module references point at `checks/sqlcode/`; add a section "Rule id migration" with the table above and one sentence: "Hard rename: update baselines, allowlists and `--fail-on` filters that name the old ids."
- [ ] **Step 6: Run** `python -m pytest tests/test_sql_engine.py tests/test_plsql_analyzer.py tests/test_owasp_all_rules.py tests/test_owasp_readme.py -v` -- PASS; then `python -m pytest -q`.
- [ ] **Step 7: Commit** -- `git commit -m "Prefix Oracle PL/SQL rule ids with PLSQL- (hard rename, migration table in the sql README)"`

---

### Task 3: Shared not-applicable mechanism and family coverage test

**Files:**
- Modify: `core/owasp_web.py`, `tests/owasp_inventory.py`, `README.md`
- Create: `tests/test_owasp_family_coverage.py`
- Test: `tests/test_owasp_family_coverage.py`, `tests/test_owasp_readme.py`

**Interfaces:**
- Produces (core/owasp_web.py): `NOT_APPLICABLE: dict[str, dict[str, str]] = {"sql": {"API6": <reason>}}` with reason text exactly: `"Abuse of a business flow (scripted purchasing, booking, sign-up) is controlled at the application or edge; neither stored code nor an ORDS handler definition carries a signal a static rule could use without guessing which procedures are sensitive flows."`
- Produces (tests/owasp_inventory.py):
  - `FULL_COVERAGE_FAMILIES: set[str] = {"sql"}`
  - `covered_codes(rules: dict, family: str) -> tuple[set[str], set[str]]` -- (Web 2025 codes, API 2023 codes) the family can emit, same emit rules as `coverage_rows`, excluding ids containing `-COV-`.
  - `coverage_rows(rules, na=None)` -- gaps columns subtract `na.get(family)` codes; `na` defaults to `core.owasp_web.NOT_APPLICABLE`.
  - `NA_TABLE_HEADER = "| Family | List | Category | Why not applicable |\n|---|---|---|---|"` and `na_rows(na: dict) -> list[str]` -- one row per (family in `FAMILIES` order, code), `List` is `Web 2025` or `API 2023`, `Category` is `"<code> <title>"`.

- [ ] **Step 1: Write the failing tests** `tests/test_owasp_family_coverage.py`

```python
import pytest
import owasp_inventory as inv
from core import owasp_web
from core.owasp_web import RULES, TITLES, NOT_APPLICABLE

def missing_for(rules, family, na):
    web, api = inv.covered_codes(rules, family)
    fam_na = na.get(family, {})
    out = [f"2025 {c}" for c in TITLES["2025"] if c not in web and c not in fam_na]
    out += [f"api2023 {c}" for c in TITLES["api2023"] if c not in api and c not in fam_na]
    return out

@pytest.mark.parametrize("family", sorted(inv.FULL_COVERAGE_FAMILIES))
def test_family_covers_every_category_or_marks_it_not_applicable(family):
    if family == "sql":
        pytest.xfail("sql reaches full coverage in Plan 4 (ORDS)")  # removed in Plan 4
    assert missing_for(RULES, family, NOT_APPLICABLE) == []

def test_no_code_is_both_covered_and_not_applicable():
    for family, codes in NOT_APPLICABLE.items():
        web, api = inv.covered_codes(RULES, family)
        assert not (set(codes) & (web | api)), family

def test_not_applicable_entries_are_well_formed():
    valid = set(TITLES["2025"]) | set(TITLES["api2023"])
    for family, codes in NOT_APPLICABLE.items():
        assert family in inv.FAMILIES
        for code, why in codes.items():
            assert code in valid and why.strip()

def test_coverage_check_names_a_dropped_category():
    sql_a05 = {r for r in inv.rule_ids()
               if r in RULES and RULES[r][0] == "A05" and "sql" in inv.families_of(r)}
    assert sql_a05
    reduced = {r: v for r, v in RULES.items() if r not in sql_a05}
    assert "2025 A05" in missing_for(reduced, "sql", NOT_APPLICABLE)
```

(A05 is used because `sql` has no A09 rule yet; Plan 2 switches the test to A09, as the spec asks, once A09 rules exist.)

Add to `tests/test_owasp_readme.py`:

```python
def test_readme_not_applicable_table_matches():
    text = README.read_text(encoding="utf-8")
    start, end = text.index("<!-- owasp-na:start -->"), text.index("<!-- owasp-na:end -->")
    rows = [ln for ln in text[start:end].splitlines() if ln.startswith("|")]
    assert rows == inv.NA_TABLE_HEADER.splitlines() + inv.na_rows(owasp_web.NOT_APPLICABLE)
```

- [ ] **Step 2: Run** `python -m pytest tests/test_owasp_family_coverage.py tests/test_owasp_readme.py -v` -- expected FAIL (`NOT_APPLICABLE` missing).
- [ ] **Step 3: Implement** `NOT_APPLICABLE`, `FULL_COVERAGE_FAMILIES`, `covered_codes`, the `na` parameter of `coverage_rows`, `NA_TABLE_HEADER` and `na_rows` as specified above. `coverage_rows` keeps its header and column order (no new column).
- [ ] **Step 4: README.** Regenerate the coverage table (the `sql` row's API gaps lose `API6`) by printing `inv.coverage_rows(RULES)` from a scratch script run outside the repo. Under the table add a short paragraph and the generated N/A table:

```markdown
#### Not applicable

Categories a family cannot meaningfully reach are listed in
`core/owasp_web.py` (`NOT_APPLICABLE`) with the reason, and drop out of the
gaps columns above. Families in `FULL_COVERAGE_FAMILIES`
(`tests/owasp_inventory.py`) must cover every other category;
`tests/test_owasp_family_coverage.py` enforces it.

<!-- owasp-na:start -->
| Family | List | Category | Why not applicable |
|---|---|---|---|
| sql | API 2023 | API6 Unrestricted Access to Sensitive Business Flows | <reason text> |
<!-- owasp-na:end -->
```

- [ ] **Step 5: Run** `python -m pytest tests/test_owasp_family_coverage.py tests/test_owasp_readme.py -v` -- PASS with one XFAIL (`sql`); then `python -m pytest -q`.
- [ ] **Step 6: Commit** -- `git commit -m "Add the shared OWASP not-applicable list and a full-coverage test per family"`

---

### Task 4: Per-file dialect classification and the coverage finding

**Files:**
- Modify: `checks/sqlcode/dialect.py`, `checks/sqlcode/files.py`, `languages/sql/detector.py`, `languages/sql/plsql_analyzer.py`, `languages/sql/__init__.py`, `core/owasp_web.py`, `tests/test_plsql_analyzer.py` (rewrite `test_detector_does_not_claim_plain_tsql_as_plsql`), `languages/sql/README.md`, `README.md` (regenerated table)
- Create: `checks/sqlcode/coverage.py`, `languages/sql/coverage_analyzer.py`, `tests/test_sql_dialect.py`

**Interfaces:**
- Consumes: `iter_sql_files`, `looks_like_sql` (Task 1).
- Produces (dialect.py):
  - `ANALYZED_DIALECTS: frozenset[str] = frozenset({"plsql"})` (Plan 3 adds `"tsql"`, Plan 4 `"ords"`).
  - `classify_file(path: Path) -> set[str]` -- markers only, subset of `{"plsql", "tsql"}`.
  - `@dataclass(frozen=True) class Classification: by_file: dict[Path, frozenset[str]]; inferred: frozenset[Path]; mixed: frozenset[Path]; unknown: frozenset[Path]` with `files_for(dialect: str) -> list[Path]` (sorted) and `frameworks() -> list[str]`.
  - `classify_project(root: Path) -> Classification` -- cached per resolved root with `functools.lru_cache(maxsize=8)`; tests call `classify_project.cache_clear()` via an autouse fixture in `tests/test_sql_dialect.py` and `tests/test_plsql_analyzer.py`.
  - `sql_shaped(path: Path) -> bool`.
- Produces (coverage.py): `coverage_findings(root: Path) -> list[Finding]`.

Classification rules (from the spec):
- Oracle markers: Oracle-only extension (`.pls .pkb .pks .pck .fnc .prc .trg .typ`), today's `_PLSQL_MARKERS`, plus `ALTER\s+SYSTEM\b`, `\bNOAUDIT\b`, `DBMS_NETWORK_ACL_ADMIN`, `CREATE\s+(?:OR\s+REPLACE\s+)?LIBRARY\b`, `CREATE\s+(?:OR\s+REPLACE\s+)?(?:AND\s+(?:RESOLVE|COMPILE)\s+)?JAVA\b`, a `\bWRAPPED\b` header line, `(?:CREATE|ALTER)\s+PROFILE\b`, `ACCOUNT\s+UNLOCK\b`, `\bIDENTIFIED\s+BY\b`, `DBMS_FGA\s*\.`, `DBMS_RLS\s*\.`.
- T-SQL markers: `\bsp_executesql\b`, `\bDECLARE\s+@`, `\bSET\s+@`, `^\s*GO\s*$` (multiline), `\bBEGIN\s+TRY\b`, `\bBEGIN\s+CATCH\b`, `\[dbo\]\.`, `\bsp_configure\b`, `\bWITH\s+ENCRYPTION\b`, `\bCREATE\s+OR\s+ALTER\b`, `\bxp_\w+`, `NVARCHAR\s*\(\s*MAX\s*\)`, `(?:CREATE|ALTER)\s+LOGIN\b`, `\bSERVER\s+AUDIT\b`, `\bSET\s+TRUSTWORTHY\b`, `\bsp_add(?:srv)?rolemember\b`, `\bADD\s+MEMBER\b`, `\bEXECUTE\s+AS\b`.
- Unmarked file: repo has marked files of exactly one dialect -> that dialect, and the file is in `inferred`; both dialects -> both, in `inferred` and `mixed`; none -> `unknown`.
- A file with markers of both dialects -> both, in `mixed`.
- A file is "for" a dialect only if that dialect is in `ANALYZED_DIALECTS`; files whose only dialects are not analysed join `unknown` for reporting (this is how T-SQL files are reported until Plan 3).
- `unknown` files count only if `sql_shaped(path)`: `looks_like_sql(path)` or a line matching `(?im)^\s*(?:CREATE|ALTER|DROP|GRANT|REVOKE|SELECT|INSERT|UPDATE|DELETE|MERGE)\b`.
- `frameworks()` = sorted analysed dialects with files, plus `"unsupported"` if any counted `unknown` file.

- [ ] **Step 1: Write the failing tests** `tests/test_sql_dialect.py`

```python
from pathlib import Path
import pytest
from checks.sqlcode import dialect
from languages.sql import detector
from enumerator import enumerate_target

@pytest.fixture(autouse=True)
def _clear():
    dialect.classify_project.cache_clear()
    yield
    dialect.classify_project.cache_clear()

def w(root, name, text):
    p = root / name; p.parent.mkdir(parents=True, exist_ok=True); p.write_text(text, encoding="utf-8"); return p

TSQL = "CREATE PROCEDURE dbo.p AS\nBEGIN\n  EXEC sp_executesql @sql;\nEND\nGO\n"
ORA = "CREATE OR REPLACE PROCEDURE p AUTHID CURRENT_USER IS\nBEGIN\n  NULL;\nEXCEPTION WHEN OTHERS THEN RAISE;\nEND;\n"
PLAIN = "GRANT SELECT ON t TO PUBLIC;\nCREATE TABLE t (id INT);\n"

def test_classify_file_markers(tmp_path):
    assert dialect.classify_file(w(tmp_path, "a.pkb", "x")) == {"plsql"}
    assert dialect.classify_file(w(tmp_path, "b.sql", TSQL)) == {"tsql"}
    assert dialect.classify_file(w(tmp_path, "c.sql", PLAIN)) == set()
    assert dialect.classify_file(w(tmp_path, "d.sql", "ALTER SERVER AUDIT a WITH (STATE = OFF);\n")) == {"tsql"}
    assert dialect.classify_file(w(tmp_path, "e.sql", "ALTER USER scott ACCOUNT UNLOCK;\n")) == {"plsql"}

def test_unmarked_file_inherits_single_repo_dialect(tmp_path):
    w(tmp_path, "pkg.pkb", ORA); plain = w(tmp_path, "grants.sql", PLAIN)
    c = dialect.classify_project(tmp_path)
    assert plain in c.files_for("plsql") and plain in c.inferred
    assert c.frameworks() == ["plsql"]

def test_unmarked_only_repo_is_reported_unsupported(tmp_path):
    w(tmp_path, "grants.sql", PLAIN)
    c = dialect.classify_project(tmp_path)
    assert c.frameworks() == ["unsupported"]
    (res,) = [r for r in enumerate_target(tmp_path) if r.language == "sql"]
    (f,) = res.findings
    assert f.check_id == "SQL-COV-001" and f.confidence == "REVIEW" and f.severity == "medium"
    assert "grants.sql" in f.description

def test_tsql_files_are_reported_until_analyzed(tmp_path):
    w(tmp_path, "p.sql", TSQL)
    assert detector.detect_frameworks(tmp_path) == ["unsupported"]
    (f,) = [f for r in enumerate_target(tmp_path) for f in r.findings if f.check_id == "SQL-COV-001"]
    assert "T-SQL" in f.description

def test_empty_or_comment_only_sql_is_not_reported(tmp_path):
    w(tmp_path, "empty.sql", ""); w(tmp_path, "notes.sql", "-- nothing here\n")
    assert dialect.classify_project(tmp_path).frameworks() == []

def test_mixed_repo_runs_oracle_on_oracle_files_only(tmp_path):
    w(tmp_path, "pkg.pkb", ORA); t = w(tmp_path, "p.sql", TSQL)
    c = dialect.classify_project(tmp_path)
    assert t not in c.files_for("plsql")
    assert c.frameworks() == ["plsql", "unsupported"]
```

Rewrite in `tests/test_plsql_analyzer.py`:

```python
def test_detector_does_not_claim_plain_tsql_as_plsql(tmp_path):
    _write(tmp_path, "proc.sql", "CREATE PROCEDURE dbo.p AS\nBEGIN\n  EXEC sp_executesql @sql;\nEND\n")
    assert detector.detect_language(tmp_path)
    assert "plsql" not in detector.detect_frameworks(tmp_path)
```

- [ ] **Step 2: Run** `python -m pytest tests/test_sql_dialect.py tests/test_plsql_analyzer.py -v` -- expected FAIL.
- [ ] **Step 3: Implement** `dialect.py` additions per the rules above (marker regexes compiled once, `(?i)`; file text via `core.fsutil.read_text_safe`).
- [ ] **Step 4: Implement** `coverage.py`. `SQL-COV-001`, severity `medium`, confidence `REVIEW`, `route=None`, `file` = the first unknown file (relative), `line=1`, title `"SQL Coverage: N SQL files were not analyzed"`, description: `"Dialect unknown or not analyzed by this scanner (supported: Oracle PL/SQL). Files:"` + up to 50 relative paths, then `"... and K more"`; for each file append the hint in parentheses when its markers say `T-SQL (recognised, not analyzed yet)`, or it contains `\$\$` with `LANGUAGE\s+plpgsql` -> `PL/pgSQL`, or `^DELIMITER\b` / `DEFINER\s*=` -> `MySQL`. Use `Finding` from `core.models` with the same fields the PL/SQL adapter sets.
- [ ] **Step 5: Wire it up.** `languages/sql/coverage_analyzer.py`: `@register("sql", "unsupported") class SqlCoverageAnalyzer(BaseFrameworkAnalyzer)` with `find_routes -> []`, `run_baseline_checks -> coverage.coverage_findings(self.target_path)`. `detector.detect_language` = any file from `iter_sql_files`; `detect_frameworks` = `classify_project(root).frameworks()`. `plsql_analyzer.py` scans `classify_project(root).files_for("plsql")` via `engine.scan_files(..., plsql_rules.RULES, PLSQL)`, and appends notes `"dialect inferred from the rest of the repo: <file>"` for inferred files and `"mixed dialect markers: <file>"` for mixed files. `plsql_rules.scan_project` scans `files_for("plsql")` too. `languages/sql/__init__.py` imports `coverage_analyzer`.
- [ ] **Step 6: Map the id.** In `core/owasp_web.py` SQL section: `_add(["SQL-COV-001"], "A06", "A04", None)  # coverage gap, not a risk category; excluded from family coverage`.
- [ ] **Step 7: Docs.** `languages/sql/README.md` "Detection" section rewritten: per-file classification, both marker lists in prose, inheritance, `SQL-COV-001`, and that T-SQL is recognised but reported until its analyzer lands. Regenerate the root README coverage table (`sql` rules +1).
- [ ] **Step 8: Run** `python -m pytest tests/test_sql_dialect.py tests/test_plsql_analyzer.py tests/test_owasp_all_rules.py tests/test_owasp_readme.py tests/test_owasp_family_coverage.py -v` -- PASS (one XFAIL); then `python -m pytest -q`.
- [ ] **Step 9: Commit** -- `git commit -m "Classify SQL files per dialect and report files no analyzer covers (SQL-COV-001)"`

---

### Task 5: Degraded structure keeps hits as REVIEW

**Files:**
- Modify: `checks/sqlcode/engine.py`, `languages/sql/plsql_analyzer.py`, `languages/sql/README.md`
- Test: `tests/test_sql_dialect.py`

**Interfaces:**
- Consumes: the `ok` / `unterminated` flags added in Task 1.
- Produces: `DEGRADED_NOTE = "Unit structure could not be parsed; checked at file scope."` in `engine.py`; `scan_file` returns `degraded=True` for a file when masking ended unterminated or any block/handler lookup returned `ok=False`; `ScanOutcome.degraded_files` lists those files (as `str(path)`).

Behaviour in `apply_block_check` when the file is unterminated or the lookup is not ok:
- `block_suppress` is not applied;
- `block_require` is applied against the whole file's comment-masked text;
- a kept hit gets `confidence="REVIEW"` and `block_note = DEGRADED_NOTE` (prefixed to any rule note).

- [ ] **Step 1: Write the failing tests** (append to `tests/test_sql_dialect.py`)

```python
from checks.sqlcode import engine, plsql_rules
from checks.sqlcode.dialect import PLSQL

def test_unbalanced_unit_keeps_suppressible_hits_as_review(tmp_path):
    p = w(tmp_path, "trunc.prc",
          "CREATE OR REPLACE PROCEDURE p AUTHID CURRENT_USER IS\nBEGIN\n  BEGIN\n"
          "    UPDATE t SET x = 1;\n  EXCEPTION\n    WHEN OTHERS THEN\n      v := 0;\n"
          "  RAISE;\n")   # truncated: no closing ENDs
    out = engine.scan_files([p], plsql_rules.RULES, PLSQL)
    exc2 = [h for h in out.hits if h.rule.id == "PLSQL-EXC-002"]
    assert exc2 and exc2[0].confidence == "REVIEW"
    assert engine.DEGRADED_NOTE in (exc2[0].block_note or "")
    assert str(p) in out.degraded_files

def test_unterminated_literal_marks_file_degraded(tmp_path):
    p = w(tmp_path, "open.prc",
          "CREATE OR REPLACE PROCEDURE p AUTHID CURRENT_USER IS\nBEGIN\n"
          "  EXECUTE IMMEDIATE 'SELECT 1 FROM t' || v;\n  v := 'never closed;\n")
    out = engine.scan_files([p], plsql_rules.RULES, PLSQL)
    assert str(p) in out.degraded_files

def test_well_formed_file_is_not_degraded(tmp_path):
    p = w(tmp_path, "ok.prc", ORA)
    assert engine.scan_files([p], plsql_rules.RULES, PLSQL).degraded_files == []

def test_degraded_files_appear_in_scan_notes(tmp_path):
    w(tmp_path, "trunc.prc", "CREATE OR REPLACE PROCEDURE p IS\nBEGIN\n  BEGIN\n  WHEN OTHERS THEN NULL;\n")
    (res,) = [r for r in enumerate_target(tmp_path) if r.framework == "plsql"]
    assert any("could not be parsed" in n and "trunc.prc" in n for n in res.notes)
```

- [ ] **Step 2: Run** `python -m pytest tests/test_sql_dialect.py -v` -- the four new tests FAIL.
- [ ] **Step 3: Implement** the behaviour above in `engine.py`; `plsql_analyzer.py` adds one note per degraded file: `"<relative file>: unit structure could not be parsed; unit-scoped checks ran at file scope and their hits are marked REVIEW"`.
- [ ] **Step 4: Docs.** `languages/sql/README.md` "How matching works" gains a "Degraded structure" bullet with the rules above.
- [ ] **Step 5: Run** `python -m pytest tests/test_sql_dialect.py tests/test_plsql_analyzer.py tests/test_sql_engine.py -v` -- PASS; then `python -m pytest -q`.
- [ ] **Step 6: Commit** -- `git commit -m "Keep suppressible SQL hits as REVIEW when unit structure cannot be parsed"`

---

## Self-review notes

- Spec delivery steps 1-3 are covered: step 1 (Tasks 1-2), step 2 (Task 3), step 3 (Tasks 4-5). Mapping changes for existing rules, new rules, T-SQL and ORDS are Plans 2-4.
- Deviation, recorded: until Plan 3, T-SQL files are routed to `SQL-COV-001` (via `ANALYZED_DIALECTS`) rather than a `tsql` framework with no analyzer, so no intermediate commit prints "no analyzer registered" for code it skipped.
