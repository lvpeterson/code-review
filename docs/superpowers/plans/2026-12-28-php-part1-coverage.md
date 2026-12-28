# PHP Part 1: stop the false "clean" result

> **For agentic workers:** use superpowers:executing-plans to implement this plan
> task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Every scan of a project with PHP says what was not checked, and runs
the credential and crypto rules on all of its PHP.

**Architecture:** A new `php` language with one analyzer, `php / code`.
`checks/php/files.py` finds and reads PHP files for it and for the existing
`crypto / php` analyzer. No parser and no new package.

**Tech Stack:** Python 3.10+, standard library, the existing line-rule engine.

**Spec:** `docs/superpowers/specs/2026-12-27-php-design.md` (Part 1)

**Cost:** $40-70, 2-4 hours, one review and at most two fix rounds.

## Global Constraints

- Synthetic samples only; no client, app or person names and no local paths.
- Rule ids are quoted literals. No other language's findings change.
- Nothing is skipped silently: what is not read is counted in a scan note.
- `composer.json` that cannot be read never stops a scan.

## Review Focus

1. A very long word or line: bounded time, and the note says it was cut.
2. A file with `.inc` that is not PHP, and PHP in `bin/` or `build/`.
3. `'password' => 'hashed'`, validation rules and translated labels: no finding.
4. A real default password in a PHP array: still reported.
5. A scan forced with `--language php` or `--language crypto`.

---

### Task 1: PHP files, detection and the coverage finding

**Files:** create `checks/php/__init__.py`, `checks/php/files.py`,
`checks/php/coverage.py`, `languages/php/{__init__,detector,analyzers}.py`,
`tests/test_php_coverage.py`; modify `languages/__init__.py`, `enumerator.py`,
`core/coverage.py`, `pyproject.toml`.

**Produces:**
- `files.collect(root: Path) -> PhpFiles` with `sources: list[Path]`,
  `env: list[Path]`, `composer: list[Path]`, `skipped: list[Path]`.
- `files.read(path: Path) -> tuple[str, str | None]`: text safe to match, and
  why it was not read in full (`None` when it was).
- `coverage.frameworks(root, found) -> list[str]`,
  `coverage.finding(root, found) -> Finding`, `coverage.notes(...) -> list[str]`.

- [ ] Tests (fail first): a Laravel-like app gives `php / code` with one
  `LANG-COV-001`, medium, REVIEW, naming Laravel and what was not checked; the
  same with crypto in the app; upper-case extensions; an extensionless script
  with a `php` first line; `.inc` with and without `<?php`; PHP only in
  `build/` is still detected and noted; `vendor/` alone is not PHP;
  `--language php --framework laravel` says that framework was not analysed;
  broken or oddly typed `composer.json`; `--fail-on medium` fails.
- [ ] Implement, run `tests/test_php_coverage.py tests/test_language_coverage.py`,
  commit.

### Task 2: credentials and crypto on every PHP project

**Files:** create `checks/php/credentials.py`, `tests/test_php_credentials.py`;
modify `checks/crypto.py` (`scan_php`), `languages/crypto/detector.py`,
`enumerator.py`, `core/owasp_isr.py`.

**Produces:** `credentials.scan(root: Path) -> list[Finding]` over PHP and
`.env*` files (not `.example`, `.sample`, `.template`, `.dist`).

- [ ] Tests (fail first): `md5($password)`, `uniqid()` token and
  `CURLOPT_SSL_VERIFYPEER, false` in an app with none of the old trigger words
  give PHP-006, PHP-001, PHP-012; each credential once in a full scan and still
  present with `--language crypto`; `.env` values; Review Focus 1, 3 and 4;
  `isr_for("PHP-001")` is ISR05 and `isr_for("PHP-INJ-001")` is `None`.
- [ ] Implement: `scan_php` uses `files.collect` and `credentials`; the
  enumerator drops a `crypto / php` SECRET-* finding that `php / code` also
  has (same id, file, line); ISR prefix `PHP-` becomes `PHP-0`.
- [ ] Run the PHP, infra, crypto and OWASP tests, commit.

### Task 3: documentation and proof

- [ ] `languages/php/README.md`, `languages/crypto/README.md` (php section),
  root `README.md` (layout, language list, coverage row from
  `owasp_inventory.coverage_rows`), `php` in `FAMILIES`.
- [ ] Independent review (Sonnet). Blocking: a PHP project whose scan does not
  say it was not analysed; PHP not read and not noted; a real credential
  dropped by the noise filter; a crash or a scan that hangs; a changed finding
  in another language. Two fix rounds at most.
- [ ] Full suite once, commit locally.
