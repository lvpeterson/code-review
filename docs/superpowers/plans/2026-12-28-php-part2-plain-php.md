# PHP Part 2: reading PHP, following input, plain pages

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development.
> Steps use checkbox (`- [ ]`) syntax for tracking. Read the spec sections named
> in your task before writing code; they hold the lists this plan refers to.

**Goal:** The scanner reads PHP code, follows client input to dangerous uses
within and across functions, and judges the login of plain PHP pages.

**Architecture:** `checks/php/` gets a parser wrapper that names what it could
not read, a project model that resolves names, and one value engine that asks a
single function, `safe_for`, whether a value is harmless for a use. Rules only
turn engine results into findings. `php / code` runs all of it.

**Tech Stack:** Python 3.10+, `tree-sitter` 0.26.0 (present),
`tree-sitter-php` 0.25.2 (new, 209 KB, needs the user's yes).

**Spec:** `docs/superpowers/specs/2026-12-27-php-design.md`

**Cost:** $220-340, 12-18 hours of agent time; roughly 2-4% of a week.
Pause points: after Task 3 and after Task 6. Real cost is compared with the
estimate after Task 3 and reported.

## Global Constraints

- Synthetic samples only; no client, target, app or person names, no local paths.
- Rule ids are quoted literals, each with a row in `core/owasp_web.py` as the
  spec's table gives it. No other language's findings change.
- Folder walking only through `checks/php/files.py` (`core/fsutil.py`).
- Never `safe`, `plain` or `protected` for something that was not read or not
  understood: the answer is then unknown, unread, or a REVIEW finding.
- Lists of safe forms and login proofs are the spec's, complete. Adding an entry
  is a change of the design.
- No recursion on input depth without a bound; budgets per function, file and scan.
- LANG-COV-001 stays for PHP. Its text lists what is still not checked, and is
  shortened only in the task that adds the check.
- Tests: `.venv` of the main checkout. At most 2 test workers for the whole
  session; the full suite uses 4, only with `full-suite.lock` held. Agents print
  failing tests and a one-line count only.
- No push, pull request, merge or download beyond the one package.

## Review Focus

1. A construct the grammar misreads without an error node (heredoc text that
   contains its own end marker, `?>` in a `//` comment): marked unread, noted.
2. A page whose check is in an included file, inside `try`, or after output.
3. A value made safe for one use and then used in another (`htmlspecialchars`
   into SQL, `escapeshellarg` inside quotes, `(int)` then joined with raw text).
4. A project with 3,000 files or one 2 MB generated file: bounded, noted.
5. PHP 5 style code: no namespaces, `mysql_query`, `<?`, `list()`, functions
   defined inside `if (!function_exists(...))`.

## Review and stop rules

Each task: one fresh Sonnet review; Task 7 (login) one fresh Opus review.
Haiku re-checks fixes. At most two fix rounds (Task 7: three), each by a new
agent. Blocking: a false "protected" or "safe"; a dangerous call missed with no
note; a crash or hang; a certain finding on the correct twin; an untrue note.
Everything else is logged as minor in the ledger and goes to the user as a list.

---

### Task 1: the grammar, checked, and the parser wrapper

**Files:** create `checks/php/parse.py`, `tests/test_php_parse.py`; modify
`pyproject.toml`, `requirements.txt`.
**Spec:** Parsing and unread code.

**Produces:**
- `parse(text: str) -> Tree` with `root: Node`, `text: bytes`,
  `unread: list[Span]`. `Span(start_line: int, end_line: int, why: str, owner: str | None)`.
- `Tree.is_unread(node) -> bool`; `node_text(tree, node) -> str`;
  `walk(node)`, iterative, in source order.

- [ ] Tests: a table of constructs with the expected node type and an empty
  `unread`: `<?`, `<?=`, mixed HTML, alternative syntax (`if: endif`),
  attributes against `#` comments, `match`, enums, `readonly`, property hooks,
  `|>`, `f(...)`, `f(?, 1)`, nested heredoc interpolation.
- [ ] Tests: a second table where the grammar errs or misreads (syntax error in
  one method; false heredoc end marker; indented heredoc end; `?>` in strings
  and in `//` comments). Assert the smallest enclosing function or top level is
  unread and its neighbours are not. A misreading without an error node is
  detected by a text check of its own.
- [ ] Tests: 5,000 nested parentheses, a 100,000-element array, 10,000 `elseif`:
  no exception, under 10 seconds each.
- [ ] Implement; run; commit.

### Task 2: names, classes and calls

**Files:** create `checks/php/project.py`, `tests/test_php_project.py`.
**Spec:** Names and calls.

**Consumes:** `files.collect`, `files.read`, `parse`.
**Produces:**
- `build(root: Path) -> Project`, once per scan (cached per root object, not by
  path), with `files: dict[str, PhpFile]`, `functions`, `classes`, `unread`, `budget`.
- `Func(name, cls, params, node, file, unread)`; `Cls(name, parent, interfaces, traits, methods, props, node, file)`.
- `Project.resolve_call(node, scope) -> Target`, where `Target.kind` is
  `"project"`, `"builtin"`, `"closure"`, `"partial"` or `"unresolved"`.
- `Project.resolve_name(name, scope, kind) -> str`, `Project.include_target(node, file) -> str | None`
  (`__DIR__`, `dirname(__FILE__)`, literal joins, and `include_path`-free relative paths).

- [ ] Tests for each sentence of the spec section, including: names ignore case,
  variables do not; two definitions give unresolved; conditional definitions;
  one implementation of an interface; traits with `insteadof`; `__call`.
- [ ] A project class or function with the name of a built-in in a namespace is
  the project's, and never gets the built-in's meaning.
- [ ] Implement; run; commit.

### Task 3: following values inside one function

**Files:** create `checks/php/tables.py`, `checks/php/flow.py`,
`checks/php/rules_taint.py`, `tests/test_php_flow.py`,
`tests/test_php_rules_taint.py`; modify `core/owasp_web.py`,
`languages/php/analyzers.py`, `checks/php/coverage.py`.
**Spec:** Following values; Dangerous uses (SQLI-001, CMD-001, PHP-INJ-001,
PHP-INJ-002).

**Produces:**
- `Value(state: "tainted"|"plain"|"unknown", source: str | None, parts: tuple, safe: frozenset[Use], const: str | None)`.
- `Use`, an enum: `SQL, SQL_QUOTED, COMMAND, HTML, HTML_ATTR, URL, PATH_READ, PATH_WRITE, REGEX, CODE, INCLUDE, SERIAL, TEMPLATE, HEADER, LOG`.
- `safe_for(value: Value, use: Use) -> bool`, the only place that decides it.
- `analyse(func, project) -> list[Hit]`; `Hit(use, call, value, node, func)`.

- [ ] Tests for travel: every form in "How they travel"; branches join to the
  worse value; a safe value joined with a raw one is raw.
- [ ] Tests for the safe-form table: for each entry the safe use, one other use
  where it is not safe, and each stated exception (`default` in
  `FILTER_VALIDATE_INT`, `getenv('HTTP_...')`, a default argument, a non-literal
  key). `addslashes`, `strip_tags`, `trim`, `escapeshellcmd`, `realpath`: not safe.
- [ ] Tests for the four rules: bad, correct and unreadable sample each; tainted
  is certain, unknown is REVIEW as the spec says.
- [ ] Implement; run; commit. **Pause point:** report real cost.

### Task 4: across functions and files

**Files:** create `checks/php/summaries.py`, `tests/test_php_summaries.py`;
modify `checks/php/flow.py`.
**Spec:** Across functions.

**Produces:** `summary(func, project, depth) -> Summary` with `returns`,
`writes`, `hits`; depth 5, `CODE_REVIEW_PHP_DEPTH` to change it.

- [ ] Tests: source, helper and sink in three files; a finding is reported at
  the sink with the path in its text; recursion and mutual recursion end; depth
  6 gives REVIEW and a count in the note; variables shared by an include;
  properties of one object; by-reference parameters; an unresolved call.
- [ ] Test: 3,000 generated files within 5 minutes with one worker; a spent
  budget keeps finished results and is noted.
- [ ] Implement; run; commit.

### Task 5: the other dangerous uses

**Files:** create `checks/php/rules_uses.py`, `tests/test_php_rules_uses.py`;
modify `checks/php/tables.py`, `core/owasp_web.py`.
**Spec:** Dangerous uses (all rows not in Task 3; MASS-001 is Part 3).

- [ ] Tests per rule: bad, correct, unreadable: PATH-001, PHP-UPL-001,
  DESER-001, SSRF-001, XML-001, REDIRECT-001, PHP-INJ-003, -004, -005,
  PHP-CMP-001, PHP-LOG-001, PHP-RES-002, PHP-CONSUME-001, SORT-001.
- [ ] Tests for version-dependent rows with `composer.json` PHP `^7.4`, `^8.2`
  and none.
- [ ] Unread functions and files get the line patterns at REVIEW.
- [ ] Implement; run; commit.

### Task 6: output in plain PHP and HTML

**Files:** create `checks/php/html_place.py`, `checks/php/rules_xss.py`,
`tests/test_php_xss.py`; modify `core/owasp_web.py`.
**Spec:** Output and templates (first two points and the last two).

**Produces:** `place(html_before: str) -> Place`, one of `TEXT, ATTR_QUOTED,
ATTR_SINGLE, ATTR_UNQUOTED, ATTR_URL, ATTR_OTHER, SCRIPT, STYLE, COMMENT, UNKNOWN`.

- [ ] Tests for `place`, including attributes split over several PHP blocks,
  and `if`/`else` branches that leave different HTML open (UNKNOWN, REVIEW).
- [ ] Tests for PHP-XSS-001 and -002 in every place; `exit`/`die` with a string;
  JSON and plain-text responses quiet, SVG not; unknown values grouped per file.
- [ ] Implement; run; commit. **Pause point.**

### Task 7: plain pages and their login

**Files:** create `checks/php/pages.py`, `checks/php/login.py`,
`tests/test_php_login.py`; modify `languages/php/analyzers.py`,
`core/owasp_web.py`.
**Spec:** Routes (Plain pages); Login (Plain pages); When an open route becomes
a finding; PHP-AUTHZ-004 (the parts for plain PHP).

**Produces:** `pages(project) -> list[Page]`;
`judge(steps: list[Step], complete: bool) -> Login(state, why)`, shared by the
frameworks later; routes with `auth` metadata as the other analyzers give it.

- [ ] Negatives first, none may read as protected: missing `exit` after
  `header`; `return` in an included file; `throw` inside `try`, in the page and
  in the include; check after a query or output; inverted condition; `||` with a
  client value; `isset` of a key written elsewhere without `password_verify`;
  dynamic key, `array_merge($_SESSION, ...)`, reference, `extract`,
  `session_decode`; an include found by a computed path; an unread function.
- [ ] Positives: each of the spec's two proofs, in PHP 5 and PHP 8 style.
- [ ] Tests for the AUTH-001 table rows for plain pages, and the note's count.
- [ ] Implement; run; commit. Opus review.

### Task 8: proof and documentation

**Files:** create `tests/fixtures/php/plain_app/`, its correct twin,
`mixed_html/`, `broken/`, `tests/test_php_apps.py`; modify
`languages/php/README.md`, root `README.md`, `checks/php/notes.py` (from
`coverage.notes`), `tests/owasp_inventory.py`.

- [ ] The bad app gives every rule of this part once; the correct twin gives no
  certain finding and only the listed REVIEW items; JSON, HTML and SARIF agree.
- [ ] LANG-COV-001 lists exactly what is still unchecked: Laravel and Symfony
  routes and login, Blade and Twig, ownership, mass assignment, settings, Composer.
- [ ] Hostile inputs of Part 1 and Task 1 through `main.py`: bounded, no crash.
- [ ] Final review of the whole branch (Sonnet), then the full suite once.
- [ ] Hand over: commits, results, real cost, list of minor items.
