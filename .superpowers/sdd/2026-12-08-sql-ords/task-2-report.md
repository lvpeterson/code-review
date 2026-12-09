# Task 2 report: ORDS dialect, routes and analyzer

## Built
- `checks/sqlcode/dialect.py`: `"ords"` marker (comment- and string-blanked text has `ORDS.DEFINE_`, `ORDS.ENABLE_`,
  `ORDS.CREATE_ROLE`, `ORDS.CREATE_PRIVILEGE_MAPPING` or `ORDS_SERVICES.`); an ORDS file is `{"plsql","ords"}`.
  `ANALYZED_DIALECTS`, `DIALECT_NAMES["ords"]="ORDS"`, `DIALECT_ORDER`, `LAYER_DIALECTS`.
- `checks/sqlcode/coverage.py`: fixed display order, text `(supported: Oracle PL/SQL, T-SQL, ORDS)`.
- `languages/sql/ords_analyzer.py`: `routes`, `OrdsFacts`, `Privilege`, `build_ords_facts`, `covers`,
  `OrdsAnalyzer` registered `("sql","ords")`; imported in `languages/sql/__init__.py`.
- `checks/sqlcode/ords.py` (Task 1 file, small fix): a double-quoted argument (`p_x => "n"` or positional `"n"`)
  was dropped, so it looked absent and shifted later positional arguments. It is now kept as a dynamic value.

## Rulings (brief silent)
- "ords" is a layer: it never makes a file or repo "mixed" and is never inherited by unmarked files (otherwise
  every Oracle file in a repo with one ORDS script would get a "mixed dialect" note: Oracle output would change).
- Added `CREATE_PRIVILEGE_MAPPING` to the marker list and read it (privilege name, pattern) as a privilege; the
  parser does not read it and real scripts use it. A dynamic one is `unknown`.
- Privilege patterns/modules are arrays (`owa.vc_arr(...)`, also `sys.odcivarchar2list`, `apex_t_varchar2`, NULL, one
  string): read again from the call text with the parser's lexer. Any other expression, any non-literal element,
  or an unclosed call is `unknown=True`. Absent argument = empty list.
- `covers`: unknown privilege never covers (`any_unknown` tells Task 3). A route path with `<dynamic>` or
  `<unknown module>` is matched by module list only, never by pattern. Pattern and module matches are case-sensitive;
  trailing `/` is ignored and a missing leading `/` is added on both sides.
- Same module defined twice with different base paths: `<dynamic>`. Module defined under a non-literal name
  (`dynamic_modules`): handlers of unlisted modules get `<dynamic>`, not `<unknown module>`.
- Absent or non-literal module, pattern, base path or method gives `<dynamic>` (methods `["<dynamic>"]`).
- `meta["dynamic"]` is true for dynamic path, method, module, source, and for an unknown module. Extra meta keys:
  `dynamic_path`, `unknown_module`, `ords_service`. Extra fields (defaulted) on facts: `dynamic_modules`,
  `unreadable`; on `Privilege`: `file`, `line`.
- Notes: the brief's dynamic note; an unknown-module note; an unknown-privilege note; unreadable-file note;
  dynamic-module-name note.
- `handler_name` is `module/pattern` as written (a `define_service` pattern `/items/` gives `api//items/`).

## Tests
- `tests/test_ords_analyzer.py`: 79 tests (realistic two-directory install with several modules, q-quoted
  sources, wildcards and module lists, positional and named forms, 12 dynamic-privilege forms, 5 dynamic route
  forms, 14 negatives in comments, strings and T-SQL files, unreadable file, cached parse unchanged).
- Added to `tests/test_sql_dialect.py` (2), `tests/test_ords_parser.py` (1); `tests/test_tsql_detect.py` coverage text updated.
- Focused: ords analyzer + parser + dialect + tsql_detect: 389 passed (before the 3 later additions); parser+dialect 148 passed.
- RED: the analyzer test file run against base commit in a clean worktree: collection error (module missing).
  (Tests were written together with the code, so the RED run is the module-missing one, not per-test.)
- SQL files part: 6950 passed, 1 failed (a timing growth test in test_plsql_rules, passed alone on rerun; the run overlapped with idle monitors). Other files (-k owasp or report or analyzer or enumerat): 294 passed, 1 xfailed.

## Oracle compare
`oracle_merge_cmp.py` after the change: `3640 texts 283 hits b0cf1dbc385c2741` = the pre-Plan-4 value, identical.
T-SQL-only and Oracle-only repos keep `["tsql"]` / `["plsql"]` (tests).

## Concerns
- Classification blanks `'...'` strings only; a `q'[..]'` literal holding an odd number of apostrophes can flip the
  blanking and hide a later `ORDS.DEFINE_` call from the marker (the file would then not be an ORDS file). Fix would
  be to use the ORDS lexer for the marker. Not done (brief says blanked text).
- Positional orders of the parser were written from memory (see context); route parts use only the first four
  positions of `define_handler` and `define_service`, `define_privilege` the first four.
- Privileges defined in ORDS files only; privileges via other procedures are not seen (`any_unknown` stays False).
