# Go Plan 4: Supply Chain and Coverage Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add GO-SCA-001..005 so that Go covers Web 2025 A03, and a test that fails when any OWASP category loses its last Go rule.

**Architecture:** A small parser reads `go.mod`, `go.sum`, `go.work` and `vendor/modules.txt` into one `GoModule` record per module. `rules_sca.py` matches the records against a dated, bundled table. A second module reads build and CI files for switched-off checksum protection. All of it is text only: no Go toolchain, no network, and the same result in a degraded run.

**Tech Stack:** Python 3.10+, pytest. No new dependency. The `go-ir` helper and its schema do not change.

**Spec:** `docs/superpowers/specs/2026-11-17-go-design.md`: "SCA and versions", "OWASP mapping", "Testing" (coverage test, README row), decisions 3, 6 and 7.

## Cost and time

Standard API prices, Sonnet implementers and reviewers.

| Part | Tasks | Estimate | Wall time |
|---|---|---|---|
| A: rules, mapping, coverage test | 1-5 | $30-55 | 3-5 h |
| B: acceptance on new public services | 6 | $8-15 | 1-2 h |

The main driver is checking the advisory table by hand (Task 2). The cheaper option is the Go end-of-support table and GO-SCA-003..005 without GO-SCA-001, which saves about $10-15; `--sca` would then be the only source of advisories. Part B needs downloads, so it waits for the user.

## Global Constraints

- Public repo: no client, engagement, target app, local path or person in any committed file. Prose uses `--`, never em-dashes. Fixtures are synthetic.
- Do not modify `checks/dnl/` or `languages/dotnet*`, and do not import from them. Commit only to the plan's branch. No push, PR or merge without the user.
- Rule ids are quoted literals in Python under `languages/go/`.
- `Finding.confidence` is `None` (definite) or `"REVIEW"`. Definite needs proof in the file. When the version that is really built is uncertain, the finding is REVIEW.
- A false "safe" is the worst outcome. A file or line that cannot be read or parsed gives a scan note or a REVIEW finding, never silence.
- Advisory and end-of-support rows are copied from an official page (`pkg.go.dev/vuln`, `vuln.go.dev`, `github.com/advisories`, `go.dev`), each with its `https` URL. No row from memory. Nothing is fetched at scan time.
- Scanned files are data: never run, never followed.
- No finding removed or changed for any existing rule.

## Review Focus

- A module version raised by `go.work` or by a pre-1.17 `go.mod`: the version in `go.mod` may not be the one built, so a hit is REVIEW with the reason (Task 2).
- A pseudo-version (`v0.0.0-20220314234659-1baeb1ce4c0b`), a `+incompatible` version and a prerelease compare correctly at the edges of a range (Task 2).
- An advisory module under `replace`: the replacement's version is the one checked, and a replacement by a fork or a path is REVIEW, not "safe" (Tasks 2 and 3).
- A build file in a directory that starts with a dot (`.github`, `.circleci`) is read although Go source there is skipped (Task 4).
- A `go.mod` in `testdata`, `vendor` or `node_modules` gives no finding, and a CRLF or BOM file parses the same (Task 1).

---

### Task 1: Module inventory

**Files:** Create `languages/go/gomod.py`; Test `tests/test_go_gomod.py`

**Interfaces (Produces):**

```python
@dataclass(frozen=True)
class Require:  path: str; version: str; line: int; indirect: bool
@dataclass(frozen=True)
class Replace:  old: str; old_version: str | None; new: str; new_version: str | None; line: int
                # property is_local -> bool: new starts with ./ ../ / or a drive letter, or is "." or ".."
@dataclass(frozen=True)
class GoModule:
    rel: str                    # posix path of go.mod from the scan root
    path: str                   # module path, "" when missing
    go: tuple[str, int] | None          # ("1.21", line)
    toolchain: tuple[str, int] | None   # ("1.22.3", line), the "go" prefix removed
    requires: tuple[Require, ...]
    replaces: tuple[Replace, ...]
    sums: dict[tuple[str, str], bool] | None   # (path, version) -> True when the module zip hash is there,
                                               # False when only the /go.mod hash is; None when no go.sum
    vendored: dict[str, str] | None     # path -> version from vendor/modules.txt; None when absent
    in_workspace: bool                  # listed in a `use` of a go.work under the scan root
def read_modules(root: Path) -> tuple[list[GoModule], list[str]]   # modules sorted by rel, notes
```

`sums` merges the workspace's `go.work.sum` when `in_workspace`. `replaces` of a `go.work` are added to the modules it uses.

- [ ] **Step 1:** Write failing tests: single-line and block `require` and `replace`; `// indirect`; quoted paths; comments; CRLF and BOM; `go 1.21`, `go 1.21.3`, `toolchain go1.22.3`, `toolchain default` (None); both `go.sum` line kinds; `vendor/modules.txt` with a `=>` line (the replacement's version is kept); `go.work` with `use ./a` and a block; a `go.mod` under `testdata` is not returned; an unreadable file and a line that does not parse inside `require (` each give one note that names the file.
- [ ] **Step 2:** Run `pytest tests/test_go_gomod.py -q`: fails on the import.
- [ ] **Step 3:** Implement, using `files.iter_go_mods` for discovery.
- [ ] **Step 4:** Same command passes.
- [ ] **Step 5:** Commit `feat(go): read go.mod, go.sum, go.work and vendored module versions`

### Task 2: Advisories and end of support (GO-SCA-001, GO-SCA-002)

**Files:** Create `languages/go/data/go_advisories.json`, `languages/go/rules_sca.py`; Modify `languages/go/analyzers.py` (append to `PROJECT_CHECKS`, add the notes once, from the owner analyzer); Test `tests/test_go_rules_sca.py`, `tests/test_go_sca_data.py`

**Interfaces:**
- Consumes: `gomod.read_modules`
- Produces: `rules_sca.check_project(model) -> list[Finding]`, `rules_sca.notes(model) -> list[str]`, `rules_sca.version_in(range_: str, version: str) -> bool | None` (None when the version does not parse), `rules_sca.modules(model)` (cached in `model.cache`)

**Data:** `{"as_of": ISO date, "modules": [{"module", "advisory", "cve", "url", "affected", "fixed", "severity", "summary"}], "unmaintained": [{"module", "url", "summary", "use"}], "go_releases": [{"version": "1.25", "eol": ISO date, "source"}]}`. `affected` uses space-separated comparators, `||` between alternatives. Modules: those the spec names for GO-SCA-001, with the advisories that matter for a service (about 25-40 rows). A module whose advisories have no fixed version has `fixed: ""`.

**Rules:**
- GO-SCA-001: severity from the row; one finding per module path and go.mod, listing every hit and the lowest version that fixes all of them. The version checked is the one in `vendor/modules.txt`, else the replacement's, else the `require`.
  - Definite: a vendored version, or a `require` in a module with `go >= 1.17`, not in a workspace and not replaced.
  - REVIEW with the reason: in a workspace, `go` below 1.17 or missing, a version only in `go.sum` with its zip hash, an unparsable version, an advisory module replaced by a path or another module.
  - Unmaintained module: medium, definite, names the successor.
- GO-SCA-002, low: Dockerfile `FROM golang:<version>` past its end date is definite, medium. A `go` or `toolchain` directive past it is REVIEW, because both are minimums and a newer toolchain may build it. An `ARG` default used in the `FROM` counts; an unresolved `ARG` or a version-less tag (`latest`, `alpine`) gives nothing here. A version newer than the table gives nothing.
- Note, once per scan with Go modules: the table's date and the `--sca` option.

- [ ] **Step 1:** Write failing tests for each line above, for the second and third Review Focus items, and for the data file: it parses, every range parses, every `fixed` version is outside `affected`, every URL is `https` on one of the official hosts, no duplicate (module, advisory), `as_of` is a date, and a broken data file gives a note and no exception.
- [ ] **Step 2:** Run both test files: fail on the import.
- [ ] **Step 3:** Collect the data from the official pages, then implement.
- [ ] **Step 4:** Both files pass, and `pytest tests/test_go_analyzers.py -q` still passes.
- [ ] **Step 5:** Commit `feat(go): known vulnerable modules and end-of-support Go versions (GO-SCA-001, 002)`

The data gets its own review: a fresh reviewer opens every URL and compares range, fixed version and severity. Any wrong row blocks.

### Task 3: go.sum and replace (GO-SCA-003, GO-SCA-004)

**Files:** Modify `languages/go/rules_sca.py`; Test `tests/test_go_rules_sca.py`

- GO-SCA-003: `go.sum` absent while `go.mod` has a requirement that is not replaced by a path: medium, definite; REVIEW when `vendor/modules.txt` exists or the module is in a workspace. A requirement with no line at all in `go.sum` for its version (the replacement's path and version when replaced): one low REVIEW finding per go.mod that names up to five of them and the total.
- GO-SCA-004, REVIEW: a `replace` to a path outside the scan root (low), to an absolute path (low), or of a module to a different module path (medium when the old one is in the advisory table or under `golang.org/x/`, `google.golang.org/` or `github.com/gin-gonic/`, else low). A path inside the scan root, or the same module at another version, gives nothing. The description names the target.

- [ ] **Step 1:** Write failing tests for each clause, positive and negative.
- [ ] **Step 2:** Run: the new tests fail.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run: pass.
- [ ] **Step 5:** Commit `feat(go): missing checksums and replaced modules (GO-SCA-003, 004)`

### Task 4: Checksum protection switched off (GO-SCA-005)

**Files:** Create `languages/go/buildfiles.py`; Modify `languages/go/rules_sca.py`; Test `tests/test_go_sca_buildfiles.py`

**Interfaces (Produces):** `buildfiles.iter_build_files(root) -> Iterator[Path]` (Dockerfiles, `*.dockerfile`, `Containerfile`, Makefiles and `*.mk`, `*.sh`, `Taskfile.y*ml`, `Jenkinsfile`, `.env*`, `go.env`, and YAML at the root or under `.github`, `.circleci`, `.gitlab`, `.azure-pipelines`, `.buildkite`, `.drone`; never under `vendor`, `node_modules`, `testdata` or `.git`); `buildfiles.env_settings(text) -> list[tuple[str, str, int]]` for `NAME=value`, `export`, `ENV NAME value`, `ENV A=1 B=2`, `go env -w NAME=value` and YAML `NAME: value`, quotes removed, whole-line comments skipped.

GO-SCA-005 only fires in a scan that has a Go module:
- `GOSUMDB=off`, `GOFLAGS` with `-insecure`, `go get -insecure`: medium, definite.
- `GONOSUMDB`, `GONOSUMCHECK`, `GOPRIVATE` or `GOINSECURE` with a pattern that covers public modules (`*`, or a public host with nothing but wildcards after it: `github.com`, `gitlab.com`, `bitbucket.org`, `golang.org`, `google.golang.org`, `gopkg.in`): medium, definite.
- The same names with a value the file does not settle (`$VAR`, `${{ ... }}`): low REVIEW.
- `GOINSECURE` with a private host: low REVIEW (plain HTTP is allowed for it).
- The others with a private host or an organisation path: nothing.

- [ ] **Step 1:** Write failing tests for each clause, for each file kind, and for the fourth Review Focus item.
- [ ] **Step 2:** Run: fail on the import.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run: pass.
- [ ] **Step 5:** Commit `feat(go): module checksum protection switched off in build files (GO-SCA-005)`

### Task 5: Mapping, coverage test and README

**Files:** Modify `core/owasp_web.py`, `README.md`, `languages/go/README.md`; Create `tests/test_go_owasp_coverage.py`, fixtures under `tests/fixtures/go/supply_chain/`

Rows: GO-SCA-001 A03 / A06 / none; GO-SCA-002 A03 / A06 / API9 always; GO-SCA-003, 004, 005 A03 / A08 / none.

- [ ] **Step 1:** Write failing tests, shaped like `tests/test_owasp_coverage.py`: every 2025, 2021 and API 2023 category has a `GO-` rule; removing the only rule of a category names it; a scan of the synthetic Go fixtures shows every A01-A10 (2025) and API1-API10 tag at least once, and the supply-chain fixture gives all five GO-SCA ids.
- [ ] **Step 2:** Run: A03 is named as missing.
- [ ] **Step 3:** Add the rows and the fixture, regenerate the README go row (both gap columns read "none"), document the five rules, the table's date, how to update it, and the known gaps, each labelled `silent` or `verify by hand`. One of them: a Go module with no detected framework runs no Go rule.
- [ ] **Step 4:** Run the new test, `tests/test_owasp*.py` and `tests/test_go_*.py`: pass.
- [ ] **Step 5 (controller):** Full gate in Docker (`go vet`, all Go packages, pytest). The only failures allowed are the known `tests/test_dnl_*` ones. Whole-branch review.
- [ ] **Step 6:** Commit `feat(go): supply chain rules mapped, OWASP coverage test for Go`

### Task 6: Acceptance (waits for the user)

Needs approval to clone two new public Go services into the session scratchpad. The bar is decision 7 of the spec. Results go to the ledger only, without names in the repo.

- [ ] **Step 1:** Scan both at full strength and degraded. No crash, no helper error.
- [ ] **Step 2:** Check 15 routes per service by hand against the reported auth, every definite high finding, and every GO-SCA finding. A route known to be open that is reported as protected blocks the plan.

---

## Not in this plan

- Standard-library advisories: the Go version that really builds the service is not in the repo in most cases. `--sca` and `govulncheck` cover it.
- `GOPROXY` settings: the checksum database still protects the download.
