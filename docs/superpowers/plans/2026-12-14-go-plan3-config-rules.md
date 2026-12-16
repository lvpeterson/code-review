# Go Plan 3: Configuration and Code Rules Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add the Go configuration, crypto, secret, session, JWT, CSRF,
error, logging, resource, business-flow and inventory rules (37 rule ids), so
that Go reaches Web 2025 A02, A04, A07 and A10 and API 2023 API2, API4, API6
and API9.

**Architecture:** Both fact producers (the go-ir helper and the tree-sitter
front end) emit four new generic fact kinds: calls to watched functions,
struct and map composites of watched types, secret comparisons and
secret-named literal assignments. Constant values are resolved where Go's
type checker knows them. What to watch is data in `go_tables.json`, read by
both producers. Python rule modules turn the facts into findings. Only two
tasks touch the analysis engines: Task 12 (a new taint sink class and
fail-open middleware).

**Tech Stack:** Go 1.26, `golang.org/x/tools` v0.53.0 (vendored), Python
3.10+, tree-sitter-go, pytest, Docker (`appsec-review-go-test` image).

**Spec:** `docs/superpowers/specs/2026-11-17-go-design.md`: sections
"Configuration", "Crypto, secrets, sessions, JWT", "Errors (A10)", "Logging
(A09)", "Resources (API4)", "Inventory (API9, A02)", the GO-DES-001 paragraph
of "Object-level and property-level", the GO-ERR-004 line of "Auth", "OWASP
mapping", and decisions 6, 8 and 9. SCA and the final coverage test are Plan
4.

## Cost and time

Estimated at standard API prices, assuming subagent-driven execution with
Sonnet implementers. Reviews run on Sonnet or Haiku, and on Opus for the four
tasks that touch access control or secrets (6, 7, 11, 12). Each part ends at a
stopping point. The cost is checked before each part starts, and the user is
asked before any part whose running total would pass its estimate by more
than 25%.

| Part | Tasks | Estimate | Wall time |
|---|---|---|---|
| A: generic facts in both producers | 1-4 | $60-90 | 4-6 h |
| B: crypto, secrets, sessions, JWT | 5-7 | $50-80 | 3-5 h |
| C: server config, errors, logging, inventory | 8-10 | $50-80 | 3-5 h |
| D: CSRF, business flows, alloc taint, fail-open, wrap-up | 11-13 | $60-100 | 4-6 h |
| Total | 13 | $220-350 | 14-22 h |

The biggest drivers are Part A (two producers that must agree) and Task 12
(engine changes, Opus review). The cheaper option is to stop after Part C.
That leaves out GO-CSRF-001, GO-DES-001 (the only API6 rule), GO-RES-004 and
GO-ERR-004, and saves roughly $60-100.

## Global Constraints

- Public repo: no client, engagement, target app, local path or person in any
  committed file. Prose uses `--`, never em-dashes. Fixtures are synthetic.
- Do not modify `checks/dnl/` or `languages/dotnet*`. Commit only to the
  plan's branch. No merge, push or PR without the user.
- Rule ids are quoted literals in Python under `languages/go/`, never only in
  JSON.
- A false "safe" is the worst outcome. A watched call, type or comparison is
  never skipped because a type did not resolve: the producer matches it by
  import path plus name and marks it `resolution: "name"`, and the rule
  reports it at `confidence="REVIEW"`. `Finding.confidence` is `None` or
  `"REVIEW"`.
- A finding is definite (`confidence=None`) only when its fact has
  `resolution: "type"` or the deciding value is a literal written at that
  spot. Everything else is REVIEW (spec "Degraded front end").
- Hermetic, as in Plans 1 and 2: no network, no toolchain switch, no cgo, no
  target code run. No new Go dependencies.
- `golang.org/x/tools` stays at v0.53.0, and the minimum Go stays 1.26.
- Plan 1 and 2 facts and findings do not change except where Tasks 4 and 12
  say so. `tests/test_go_parity.py` and `tests/test_go_taint_parity.py` stay
  green in every task.
- Severity follows the DNL rule for the same risk. Where there is none:
  definite misconfiguration is medium, weak defaults are low, and inventory is
  info or low.
- Go tests run only in Docker with the caps from Plan 2:
  `-m 14g -e GOMEMLIMIT=5GiB -e GOGC=50`, `go test -p 1 -parallel 2`,
  `--network none`. Targeted Go test: the `docker run` line of
  `tools/go-ir/test-in-docker.sh` with
  `cd tools/go-ir && go test -mod=vendor -p 1 -parallel 2 -run '<re>' ./internal/<pkg>`.
  Full suite (controller, at the end of each part):
  `tools/go-ir/test-in-docker.ps1 -q`. Known baseline: the 19 failures in
  `tests/test_dnl_*` (no .NET SDK in the image), nothing else.
- Subagents print only failing tests and a one-line count. They run targeted
  tests in the foreground and start no background jobs.
- Each task adds its rule ids to `core/owasp_web.py` with the spec's "OWASP
  mapping" rows. It also adds them to the go rule list in
  `languages/go/README.md`, and regenerates the README go coverage row through
  `tests/test_owasp_readme.py`.

## Review Focus

1. **A value given through a named constant, a package variable or a
   conversion** (`const skip = true; InsecureSkipVerify: skip`,
   `MinVersion: tls.VersionTLS10`, `key := []byte("k")` at package level).
   This must count as a literal, or the finding is lost. Tests in Tasks 2, 3
   and 5.
2. **A setting made after construction** (`cfg := &tls.Config{};
   cfg.InsecureSkipVerify = true`, `srv.ReadHeaderTimeout = 0`). Field
   assignments must be judged like literal fields. Tests in Tasks 2 and 5.
3. **A setting inside a function the helper could not type-check, or in a
   degraded run.** It is still reported, at REVIEW. Tests in Tasks 3 and 5.
4. **One safe and one unsafe setup in the same module** (two `main`
   packages, two `http.Server` values, `gin.SetMode` in one and not the
   other). The safe one must not hide the unsafe one. Tests in Tasks 8 and 9.
5. **Aliased, dot-imported and versioned import paths**
   (`jwt "github.com/golang-jwt/jwt/v5"`, `github.com/dgrijalva/jwt-go`,
   `. "crypto/tls"`). They match by import path and major version. Tests in
   Tasks 3 and 7.

---

## File Structure

```
languages/go/
  data/go_tables.json          + top-level "watch" (calls, types, secret names)
  data/facts.schema.json       schema v3
  facts.py                     + Value, CallFact, CompositeFact, CompareFact, AssignFact
  frontend_watch.py            NEW: front-end emitter for the four new fact kinds
  watch.py                     NEW: shared matching and confidence helpers for rules
  rules_crypto.py              NEW: GO-CRY-001..008
  rules_session.py             NEW: GO-SEC-001, GO-SESS-001..003, GO-JWT-001..002
  rules_config.py              NEW: GO-CFG-001..006, GO-RES-001, GO-RES-003
  rules_errors.py              NEW: GO-ERR-001..003, GO-LOG-002..003
  rules_inventory.py           NEW: GO-INV-001..004, GO-RES-002, GO-RES-005
  rules_flows.py               NEW: GO-CSRF-001, GO-DES-001
  rules_taint.py               + class "alloc" -> GO-RES-004
  rules_auth.py                + GO-ERR-004
  analyzers.py                 + "config" analyzer (project-wide rules)
  detector.py                  "config" whenever Go is present
tools/go-ir/internal/
  watch/                       NEW: watch.go (walk), value.go (constant values)
  facts/facts.go               + the four kinds
  taint/                       + alloc sinks (Task 12)
  mw/classify.go               + fail_open (Task 12)
tests/
  fixtures/go/facts/watch_*.json          hand-written facts per rule area
  fixtures/go/apps/config_*/              fixture apps + expected_findings.json
  test_go_watch_facts.py, test_go_watch_parity.py, test_go_rules_crypto.py,
  test_go_rules_session.py, test_go_rules_config.py, test_go_rules_errors.py,
  test_go_rules_inventory.py, test_go_rules_flows.py
```

## Fact schema v3 (contract for every task)

`schema_version` becomes 3 in the schema file, `facts.py`, `helper.py`,
`facts.go`, the front end and every fixture. An older helper then fails
`probe` with the existing "outdated" error. Every v2 object stays the same.
Four required top-level arrays are added, and every field below is required.

- **Value** (an expression): `kind` (`const` | `composite` | `func` | `nil` |
  `other`), `text` (source text, at most 120 characters), `const` (string,
  number or bool, or null), `items` (Values of a slice, array or map literal,
  else empty), `names` (identifier and selector names in the expression,
  innermost last, for example `["cfg", "Password"]`), `type` (types.Type
  string, or null when unknown), `error_text` (true when the expression calls
  `Error()` on an `error` value or formats one with a `%v`, `%s` or `%w` verb),
  `returns` (for a `func` Value: the constant results of every `return`
  statement, as strings, or null when any return is not constant), `span`
  (`[start_line, end_line]` of a func literal, else null).
  - `const` is set when the type checker gives a constant value. This covers
    named constants and constant conversions. It is also set for
    `[]byte("lit")` and for a package-level variable that is assigned only in
    its initialiser, when the initialiser is one of these. The front end sets
    it only for literals and for constants declared in the same file.
- **Point** (as in v2): `file`, `line`, `function`, `closure_line`.
- **`calls`:** Point fields plus `pkg`, `recv`, `name` (as in the taint table
  rows), `args` (Values), `assigned_to` (names on the left of `=` or `:=`, in
  order), `error_ignored` (true when the call's `error` result is assigned to
  `_` or the call is a statement whose results are dropped), `in_go`
  (true when started with `go`), `deferred`, `resolution`.
  Only calls that match a `watch.calls` row are emitted.
- **`composites`:** Point fields plus `pkg`, `type_name` (a named type, or
  `map` for a `map[string]...` literal), `origin` (`literal` | `assign`),
  `var` (the variable or field the value is stored in, or null), `fields`
  (object from field name or constant map key to Value), `resolution`.
  `origin: assign` is one fact per `x.F = v` assignment to a value of a
  watched type, with a single field. Nested composite literals each get their
  own fact. Only types in `watch.types` and maps whose keys match
  `watch.secret_names` are emitted.
- **`compares`:** Point fields plus `op` (`==` | `!=`), `left`, `right`
  (Values), `resolution`. Emitted only when either side's `names` contain a
  token from `watch.secret_names`.
- **`assigns`:** Point fields plus `target` (the name assigned), `scope`
  (`package` | `local` | `field`), `value` (Value), `resolution`. Emitted only
  when the target's name matches `watch.secret_names` and `value.const` is a
  non-empty string.

The `watch` table: `calls` rows `{pkg, recv, name, rules: [ids]}`, `types`
rows `{pkg, name, rules: [ids]}`, `secret_names` (name tokens, matched the
same way as `auth_name_vocabulary`). A row's `pkg` matches every major version
of a module the way taint rows do (`tables.pkg_candidates`). Each rule task
adds its own rows.

---

## Part A: generic facts in both producers

### Task 1: Schema v3 and the Python loader

**Files:**
- Modify: `languages/go/data/facts.schema.json`, `languages/go/facts.py`,
  `languages/go/helper.py:23`, `languages/go/frontend_ts.py` (version and
  empty arrays), `tools/go-ir/internal/facts/facts.go`, `tools/go-ir/main.go`
  (empty arrays), `languages/go/data/go_tables.json` (empty `watch`),
  `languages/go/tables.py`, `tests/fixtures/go/facts/*.json` (version 3)
- Create: `tests/fixtures/go/facts/watch_basic.json`
- Test: `tests/test_go_facts.py`, `tests/test_go_tables.py`,
  `tests/test_go_helper.py`

**Interfaces:**
- Produces (`facts.py`): frozen dataclasses `Value(kind, text, const, items,
  names, type, error_text, returns, span)`, `CallFact(pkg, recv, name, args,
  assigned_to, error_ignored, in_go, deferred, file, line, function,
  closure_line, resolution)`, `CompositeFact(pkg, type_name, origin, var,
  fields: dict[str, Value], file, line, function, closure_line, resolution)`,
  `CompareFact(op, left, right, file, line, function, closure_line,
  resolution)`, `AssignFact(target, scope, value, file, line, function,
  closure_line, resolution)`. `Facts` gains `calls`, `composites`,
  `compares`, `assigns` (lists). `merge_facts` concatenates them.
  `SCHEMA_VERSION = 3`.
- Produces (`tables.py`): `Tables.watch_call(pkg, recv, name) -> dict | None`,
  `Tables.watch_type(pkg, name) -> dict | None`,
  `Tables.is_secret_name(name: str) -> bool`.

- [ ] **Step 1: Write the failing tests.** `test_go_facts.py`: `watch_basic.json`
  (one fact of each kind, with a nested composite Value and a func Value) loads
  into the dataclasses with every field. Missing `calls` raises `FactsError`.
  A schema version of 2 raises `FactsError` naming 3. The JSON Schema
  validates `watch_basic.json` and rejects a Value without `const`.
  `test_go_tables.py`: with a row `{pkg: "github.com/golang-jwt/jwt", recv:
  null, name: "Parse"}`, `watch_call("github.com/golang-jwt/jwt/v5", None,
  "Parse")` matches and `watch_call("github.com/other/jwt", None, "Parse")`
  does not. `is_secret_name("dbPassword")`, `is_secret_name("API_KEY")` and
  `is_secret_name("signingSecret")` are true, and `is_secret_name("passwordless")`,
  `is_secret_name("tokenizer")` and `is_secret_name("keyboard")` are false.
- [ ] **Step 2: Run them.** Expected: FAIL (no `Value`, version 2).
- [ ] **Step 3: Implement.** The schema, dataclasses and loader follow the
  contract above. Both producers emit the four arrays empty. The Go `facts`
  types mirror the Python ones. Seed `watch.secret_names` with `password`,
  `passwd`, `pwd`, `secret`, `token`, `apikey`/`api_key`, `credential`,
  `privatekey`, `signingkey`, `hmackey`, `dsn`, `sessionkey`, `authorization`,
  `cookie`, `card`, `ssn`. Match on name tokens, as `looks_like_auth` does.
- [ ] **Step 4: Run** the three test files plus `tests/test_go_parity.py`.
  Expected: all pass.
- [ ] **Step 5: Commit** `feat(go): fact schema v3 with call, composite, compare and assign facts`

### Task 2: Helper emitter

**Files:**
- Create: `tools/go-ir/internal/watch/watch.go`, `tools/go-ir/internal/watch/value.go`,
  `tools/go-ir/internal/watch/watch_test.go`
- Modify: `tools/go-ir/main.go`, `tools/go-ir/internal/tables/` (load `watch`)
- Create: `tests/fixtures/go/apps/watch_shapes/` (go.mod, main.go, a stub
  vendor for one third-party module, `expected_watch.json`)
- Test: `watch_test.go`, `tests/test_go_helper_facts.py`

**Interfaces:**
- Consumes: Task 1 types. `load.Program.Variants()` (plain variants first, as
  `routes` uses).
- Produces: `watch.Run(prog *load.Program, t *tables.Tables) (calls
  []facts.Call, comps []facts.Composite, cmps []facts.Compare, asg
  []facts.Assign)`, called from `main.go` under the same panic guard as
  `object.Run`. A panic yields no watch facts plus the note
  `"watch facts failed: <err>"`, and Python turns that note into one REVIEW
  finding per scan (Task 4).

- [ ] **Step 1: Write the failing tests** (`watch_test.go`, table-driven,
  source strings in a temp module). Each row asserts the emitted fact:
  - `tls.Config{InsecureSkipVerify: true}` gives a composite with field
    `InsecureSkipVerify` `const: "true"` and `resolution: "type"`.
  - `const skip = true` then `tls.Config{InsecureSkipVerify: skip}` gives
    `const: "true"`.
  - `MinVersion: tls.VersionTLS10` gives `const: "769"`.
  - `cfg := &tls.Config{}; cfg.InsecureSkipVerify = true` gives two facts,
    the second with `origin: "assign"` and `var: "cfg"`.
  - `http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}`
    gives two composite facts.
  - `var key = []byte("k1")` at package level, then `aes.NewCipher(key)`,
    gives a call with arg 0 `const: "k1"`. When `key` is also assigned in a
    function, the const is null.
  - `bcrypt.GenerateFromPassword(p, 8)` gives arg 1 `const: "8"`.
  - `_ = rand.Read(b)` and `rand.Read(b)` as a statement give
    `error_ignored: true`, and `if _, err := rand.Read(b); err != nil`
    gives false.
  - `http.Error(w, err.Error(), 500)` gives arg 1 `error_text: true`, and so
    does `fmt.Sprintf("%v", err)`.
  - `if token == expected` gives a compare, and `if count == 3` gives none.
  - `const apiKey = "abc123"` gives an assign with `scope: "package"`.
  - A func literal `func(t *jwt.Token) (any, error) { return key, nil }` as
    arg 1 of a watched `jwt.Parse` gives a `func` Value with `span` set and
    `returns: null`. `func() bool { return true }` gives `returns: ["true"]`.
  - A call into the unresolved third-party module (`watch_shapes` stub left
    out) gives `resolution: "name"` and is still emitted.
  - `_test.go` files, `testdata/` and generated files emit nothing.
- [ ] **Step 2: Run them in Docker.** Expected: FAIL (package `watch` missing).
- [ ] **Step 3: Implement.** Walk the syntax of every package variant once,
  with `types.Info`. Constant values come from `info.Types[e].Value`,
  formatted with `constant.Value.ExactString` (strings unquoted). Callee
  matching works like the taint matcher (resolved `types.Func`, else the
  file's import spec plus the selector name). The package-variable rule
  follows the Value contract: it is "assigned only in its initialiser" when no
  `*ast.AssignStmt`, `IncDec` or address-of expression in the module refers to
  it.
- [ ] **Step 4: Run** the watch tests and `tests/test_go_helper_facts.py`
  (`watch_shapes` output equals `expected_watch.json`). Expected: all pass.
- [ ] **Step 5: Commit** `feat(go-ir): emit watched calls, composites, comparisons and secret assignments`

### Task 3: Front-end emitter and parity

**Files:**
- Create: `languages/go/frontend_watch.py`
- Modify: `languages/go/frontend_ts.py` (call it), `languages/go/model.py`
  (limited functions: keep the helper's watch facts, see Step 3)
- Test: `tests/test_go_watch_facts.py`, `tests/test_go_watch_parity.py`

**Interfaces:**
- Consumes: Task 1 types and `Tables.watch_*`. The front end's existing
  import-alias map.
- Produces: `watch_facts(tree, src: bytes, rel: str, imports: dict[str, str],
  tables: Tables) -> tuple[list[CallFact], list[CompositeFact],
  list[CompareFact], list[AssignFact]]`, all at `resolution: "name"`.

- [ ] **Step 1: Write the failing tests.** `test_go_watch_facts.py` repeats
  every Task 2 row that tree-sitter can decide. That covers literals, a
  constant declared in the same file, assignments, `error_text`, `returns`,
  aliases and dot imports. Expect `resolution: "name"` on every row, and
  `const: null` where the value comes from another file or package.
  `test_go_watch_parity.py` (helper tests, run in Docker): on `watch_shapes`,
  every helper fact has a front-end fact at the same `(kind, file, line,
  pkg, name)`. Front-end consts are a subset of the helper's (a front-end
  const is never different).
- [ ] **Step 2: Run them.** Expected: FAIL (module missing).
- [ ] **Step 3: Implement.** In a degraded run, the front end's facts are the
  only ones. For a limited function, the helper's watch facts are kept as they
  are (they come from syntax, not SSA). The front end does not re-emit them.
  A parity test row covers a limited function.
- [ ] **Step 4: Run** both files, `tests/test_go_frontend.py` and
  `tests/test_go_parity.py`. Expected: all pass.
- [ ] **Step 5: Commit** `feat(go): front-end watch facts at name resolution`

### Task 4: The config analyzer and rule plumbing

**Files:**
- Create: `languages/go/watch.py`
- Modify: `languages/go/analyzers.py`, `languages/go/detector.py`,
  `languages/go/README.md`, `README.md` (go row)
- Test: `tests/test_go_analyzers.py`, `tests/test_go_detector.py`,
  `tests/test_language_coverage.py`

**Interfaces:**
- Produces (`watch.py`):
  - `confidence(fact, *values: Value) -> str | None`: None when
    `fact.resolution == "type"` and every deciding Value has a non-null
    `const`, or when the fact sits in a non-degraded run and the Values are
    literals written at that spot (`kind == "const"` and `text` is that
    literal). Otherwise `"REVIEW"`.
  - `finding(rule_id, severity, title, description, fact, confidence) -> Finding`
    (file and line from the fact, `route=None`).
  - `calls_for(model, rule_id) -> list[CallFact]` and
    `composites_for(model, rule_id) -> list[CompositeFact]`: the facts whose
    watch row lists the rule.
  - `objects_by_var(composites) -> dict[tuple[str|None, str|None, str], dict[str, Value]]`:
    the fields of one value merged by `(file, function, var)`, literal first,
    then assignments in line order (a later assignment wins).
- Produces (`analyzers.py`): a registered `("go", "config")` analyzer with no
  routes. Its `run_baseline_checks` calls each `rules_*.check_project(model)`
  added by later tasks, and nothing yet. A `watch facts failed` note from the
  helper is added to the model's degraded reason ("Go config rules incomplete:
  watch facts failed"), so the run is marked degraded rather than looking
  clean.

- [ ] **Step 1: Write the failing tests.** A facts document with the
  `watch facts failed` note gives a model whose `degraded` names it.
  `detect_frameworks` on any Go
  project includes `"config"` (with gin: `["config", "gin"]`).
  `enumerate_target` on a Go module with no web framework returns a
  `go / config` result and no `LANG-COV-001`. It still needs the helper or
  `--allow-degraded` (preflight). `watch.confidence` covers the four cases
  (typed const, typed non-const, name-resolved literal, degraded run).
  `objects_by_var` covers literal plus a later assignment.
- [ ] **Step 2: Run them.** Expected: FAIL.
- [ ] **Step 3: Implement.** Update `tests/test_language_coverage.py`: its Go
  cases move to a language that still has no framework fallback, and a new
  case asserts the Go config result instead. Update the README sentence on
  "no web framework" in `languages/go/README.md` to say that the config rules
  run but taint and route rules do not.
- [ ] **Step 4: Run** the three test files and every `tests/test_go_*.py` that
  does not need Docker. Expected: all pass.
- [ ] **Step 5: Commit** `feat(go): config analyzer runs on every Go project`
- [ ] **Step 6 (controller): Part A gate.** Run the full suite in Docker,
  then rescan the three trial services from Plan 2 in the session scratchpad
  (`--network none`, nothing committed). Record the fact counts and the scan
  time against Plan 2's runs. Stop if the scan time grows by more than 25% or
  any Plan 2 finding changes. Report the Part A cost.

## Part B: crypto, secrets, sessions, JWT

Each task in Parts B and C follows the same steps:
1. Add the `watch` rows its rules need.
2. Write failing tests against hand-written facts
   (`tests/fixtures/go/facts/watch_<area>.json`).
3. Add a fixture app `tests/fixtures/go/apps/config_<area>/` with
   `expected_findings.json` (rule id, file, line, confidence) for the helper,
   and the same file with every confidence REVIEW for a degraded run.
4. Implement `check_project(model) -> list[Finding]` in the rule module and
   register it in the config analyzer.
5. Add the OWASP rows and README entries.
6. Run the rule tests, the fixture app through both producers (Docker for
   the helper) and the parity tests.
7. Commit.

The bullets under each task are the required test cases (positive, negative,
REVIEW). Each case is one test.

### Task 5: TLS, ciphers, key sizes, password hashing (GO-CRY-003, 005, 006, 007, 008)

**Files:** create `languages/go/rules_crypto.py`,
`tests/test_go_rules_crypto.py`, `tests/fixtures/go/facts/watch_crypto.json`,
`tests/fixtures/go/apps/config_crypto/`.

**Interfaces:** Produces `rules_crypto.check_project(model) -> list[Finding]`.
Task 6 adds to the same module.

- GO-CRY-006 (high): `InsecureSkipVerify` true from a literal, from a named
  constant (Review Focus 1) and from a later field assignment (Review Focus 2)
  is reported. False is not. An unknown value (a function parameter) is
  REVIEW. `VerifyPeerCertificate` given a `func` Value with `returns:
  ["nil"]` is reported. A grpc `credentials.NewTLS` of such a config is
  reported once, at the `tls.Config`.
- GO-CRY-005 (medium): `MinVersion` below `0x0303` is reported. A missing
  `MinVersion` on a server config is not (Go's default is TLS 1.2). A
  `CipherSuites` item in `tls.InsecureCipherSuites()` IDs (table list in
  `watch`) is reported.
- GO-CRY-003 (medium): `des.NewCipher`, `des.NewTripleDESCipher` and
  `rc4.NewCipher` are reported. `cipher.NewCBCEncrypter` or
  `NewCFBEncrypter` with an IV arg whose const is set, or whose text is
  `make([]byte, n)`, is reported. `gcm.Seal` with a constant nonce is
  reported. A `crypto/rand`-filled IV is not.
- GO-CRY-007 (medium): `rsa.GenerateKey(rand.Reader, 1024)` is reported and
  2048 is not. `elliptic.P224()` is reported. A non-constant size is REVIEW.
- GO-CRY-008 (medium): bcrypt cost const below 10 is reported, and
  `bcrypt.DefaultCost` is not. scrypt with N < 32768 and argon2 `IDKey` with
  memory < 19456 KiB are reported. `sha256.Sum256` on a Value whose names
  include a password token is reported as GO-CRY-008 (plain SHA-2 for
  passwords).
- Degraded run: the same app gives the same ids, all REVIEW, except literal
  `InsecureSkipVerify: true` and `des.NewCipher` (purely syntactic, definite).
  This covers Review Focus 3.
- [ ] Steps 1-7 as above. Commit `feat(go): TLS, cipher, key size and password hashing rules`

### Task 6: Hashes, randomness, hardcoded keys and credentials (GO-CRY-001, 002, 004, GO-SEC-001)

**Files:** modify `languages/go/rules_crypto.py`; create
`languages/go/rules_session.py`, `tests/test_go_rules_session.py`,
`tests/fixtures/go/facts/watch_secrets.json`,
`tests/fixtures/go/apps/config_secrets/`. Review: Opus (secrets).

**Interfaces:** Produces `rules_session.check_project(model) -> list[Finding]`.
Task 7 adds to the same module. Consumes `checks.secrets` placeholder
detection: expose `is_placeholder(value: str) -> bool` there, as a refactor
with no behaviour change, if no such function exists.

- GO-CRY-001 (medium): `md5.Sum`, `md5.New`, `sha1.Sum` and `sha1.New` whose
  argument or `assigned_to` names include a password, token or signature
  token are reported. The same calls on other names (`etag`, `checksum`,
  `cacheKey`) are not reported. Any other md5 or sha1 use is one REVIEW
  finding per function (spec: "else REVIEW"), at low severity.
- GO-CRY-002 (medium): `math/rand` and `math/rand/v2` calls whose
  `assigned_to` or enclosing function name includes token, id, key, nonce,
  password, secret, otp or salt are reported. A `math/rand` call in a function
  named `shuffleCards` is not.
- GO-CRY-004 (high): `aes.NewCipher`, `hmac.New` (arg 1), `chacha20poly1305.New`
  and a JWT `SignedString` with a const key arg are reported, including a
  package-level `[]byte("...")` (Review Focus 1). A key from `os.Getenv` is
  not. A key that is a function parameter is not reported (the caller's
  constant is a known gap; add it to the README).
- GO-SEC-001 (high): an `assigns` fact with a non-placeholder value is
  reported (`const dbPassword = "s3cr3t!"`). `password = "changeme"`,
  `"<password>"`, `""` and `os.Getenv` are not. A `map` composite key
  `"password"` with a const value is reported. A `sql.Open` DSN const
  containing `:pass@` is reported (pattern `://[^:/@]+:[^@]+@` or
  `user=... password=...`). A secret-named struct field in a composite
  literal with a const string is reported. Values in `_test.go` files never
  arrive (Task 2).
- [ ] Steps 1-7. Commit `feat(go): weak hash, weak random, hardcoded key and credential rules`

### Task 7: Cookies, sessions, secret comparison, JWT (GO-SESS-001..003, GO-JWT-001, 002)

**Files:** modify `languages/go/rules_session.py`; create
`tests/fixtures/go/facts/watch_session.json`,
`tests/fixtures/go/apps/config_session/`. Review: Opus (access control).

- GO-SESS-001 (medium): an `http.Cookie` literal without `Secure: true` or
  without `HttpOnly: true` is reported, as one finding naming the missing
  flags. `SameSite: http.SameSiteNoneMode` without Secure is reported. gin
  `c.SetCookie` with arg 5 (secure) or arg 6 (httpOnly) const false is
  reported. echo uses `http.Cookie`. fiber `fiber.Cookie` composites are
  checked the same way. gorilla/sessions `Options` composites are checked the
  same way. A cookie whose flags come from a config variable is REVIEW.
- GO-SESS-002 (high): `sessions.NewCookieStore` or `securecookie.New` with an
  empty or const key is reported. A store with only one key argument (hash
  key without an encryption key) is REVIEW.
- GO-SESS-003 (medium): a `compares` fact on secret names is reported, as are
  `bytes.Equal` and `strings.Compare` calls whose args have secret names.
  `subtle.ConstantTimeCompare` and `hmac.Equal` are not. A comparison against
  `""` or `nil` is not reported (an emptiness check).
- GO-JWT-001 (high): `jwt.Parse` or `ParseWithClaims` with a keyfunc `func`
  Value whose span never reads `.Method` (the rule reads the source lines of
  `span`) and no `jwt.WithValidMethods` arg is reported. With either, it is
  not. A keyfunc that is a named function is REVIEW. `ParseUnverified` is
  reported when its result flows to a route handler (any call fact in a
  function that is a route handler; else REVIEW).
  `jwt.UnsafeAllowNoneSignatureType` and `jws.WithInsecureNoSignature`
  anywhere are reported. Import paths `github.com/golang-jwt/jwt/v4`, `/v5`,
  `github.com/dgrijalva/jwt-go` and an aliased import all match (Review
  Focus 5).
- GO-JWT-002 (medium): v4 `VerifyExpiresAt(_, false)` is reported. A v5
  `jwt.NewParser(...)` without `WithExpirationRequired`, in a module that
  also mints tokens (a `NewWithClaims` call) whose claims composite has no
  `exp`/`ExpiresAt`, is reported. A lifetime const over 30 days
  (`time.Hour * 24 * 365`, read from `const`) is REVIEW.
- [ ] Steps 1-7. Commit `feat(go): cookie, session, secret comparison and JWT rules`
- [ ] **Controller: Part B gate.** Run the full suite in Docker, rescan the
  three trial services and triage every new finding by hand (true, false or
  unclear). Write the counts to the ledger. Report the Part B cost and the
  false-positive rate before starting Part C.

## Part C: server config, errors, logging, inventory

### Task 8: Server and framework configuration (GO-CFG-001..006, GO-RES-001, GO-RES-003)

**Files:** create `languages/go/rules_config.py`,
`tests/test_go_rules_config.py`, `tests/fixtures/go/facts/watch_config.json`,
`tests/fixtures/go/apps/config_server/` (two `main` packages, Review Focus 4).

- GO-CFG-001: gin with no `gin.SetMode(gin.ReleaseMode)` call, and no
  `GIN_MODE=release` in `Dockerfile*`, `*.env`, `Makefile`, `*.yaml` or
  `*.yml` at the repo root or in `deploy/`, is low REVIEW. It is reported per
  `main` package that creates a gin engine, so `SetMode` in one `main` does
  not hide the other. echo `e.Debug = true` is medium. fiber
  `EnablePrintRoutes` gives no finding.
- GO-CFG-002: rs/cors `Options`, gin-contrib/cors `Config`, echo
  `CORSConfig`, fiber cors `Config` and chi cors `Options` with
  `AllowedOrigins`/`AllowOrigins` containing `"*"`, or an `AllowOriginFunc`
  whose `returns` are `["true"]`, or `AllowAllOrigins: true`, together with
  credentials allowed, are high. The same without credentials is low. Origins
  from a variable are REVIEW.
- GO-CFG-003: a blank import of `net/http/pprof` in a package that serves
  `DefaultServeMux` (a `nil` handler to `ListenAndServe`, from the Plan 1
  root-wrapper facts) is medium. gin `pprof.Register`, echo and fiber pprof
  middleware are medium. `expvar` imported with `DefaultServeMux` served is
  low.
- GO-CFG-004: `http.ListenAndServe` (not TLS) on a non-loopback address
  const, in a module that sets cookies (any `http.Cookie` or `SetCookie` fact)
  or has a route with `protected` auth, is REVIEW medium. No finding when a
  `Dockerfile` or yaml mentions a TLS-terminating proxy (table words:
  `ingress`, `tls:`, `certificate`, `traefik`, `nginx`).
- GO-CFG-005: a module that executes HTML templates (`html/template` Execute
  call facts) with no security-header middleware (`unrolled/secure`,
  `gin-contrib/secure`, echo `Secure`, fiber `helmet`) and no
  `Header().Set("Content-Security-Policy"` or `X-Frame-Options` call is low.
- GO-CFG-006: `grpc.NewServer` with no `grpc.Creds` option arg, serving on a
  non-loopback listener const, is medium. `grpc.Dial`/`NewClient` with
  `insecure.NewCredentials()` or `grpc.WithInsecure()` to a non-loopback
  target const is medium, and to a variable target is REVIEW.
- GO-RES-001: an `http.Server` composite (merged by var) with neither
  `ReadHeaderTimeout` nor `ReadTimeout` is medium. Package-level
  `http.ListenAndServe` and `ListenAndServeTLS` are medium. A fiber `Config`
  with `ReadTimeout` 0 or absent is REVIEW low. With two servers, only the
  unsafe one is reported.
- GO-RES-003: `http.Get`, `Post`, `Head` and `PostForm`, `http.DefaultClient`
  use and an `http.Client` composite without `Timeout` are low. A client with
  `Timeout` set is not reported. `NewRequestWithContext` with a deadline
  context is out of scope and not reported (note in the README).
- [ ] Steps 1-7. Commit `feat(go): server, CORS, pprof, TLS listener, header and timeout rules`

### Task 9: Errors and logging (GO-ERR-001..003, GO-LOG-002, 003)

**Files:** create `languages/go/rules_errors.py`,
`tests/test_go_rules_errors.py`, `tests/fixtures/go/facts/watch_errors.json`,
`tests/fixtures/go/apps/config_errors/`.

- GO-ERR-001 (medium): `error_ignored` on `crypto/rand.Read`,
  `bcrypt.CompareHashAndPassword`, JWT `Parse*`, `(*sql.Tx).Commit`,
  `os.Chmod`, `os.Chown`, `(*tls.Conn).Handshake` and `(*sessions.Session).Save`
  is reported. The same calls with the error checked are not.
- GO-ERR-002 (medium): `http.Error`, gin `c.JSON`/`c.String`/
  `c.AbortWithStatusJSON`, echo `c.JSON`/`c.String`, and fiber `c.Status().JSON`
  and `SendString`, with any arg Value whose `error_text` is true (at any
  depth of `items`), are reported. The status arg does not need to be 5xx when
  it is a variable. With a const 4xx status, the finding is low.
- GO-ERR-003 (medium): `gin.New()` with no `gin.Recovery`/`CustomRecovery`
  `Use` on that engine (Plan 1 middleware facts), echo with no
  `middleware.Recover`, and fiber with no `recover.New` are reported. A `go`
  statement (`in_go`) inside a route handler whose func literal span has no
  `recover()` call is reported. `gin.Default()` is not.
- GO-LOG-002 (medium): a log call (the taint table's `log` sink rows, added
  to `watch.calls` by reference to that list) with an arg whose `names` include
  a secret token is reported, as is `httputil.DumpRequest` whose result is
  logged in the same function. An arg named `passwordLength` is not
  (`length`, `len`, `count`, `hash`, `valid`, `ok`, `set` are exempt last
  tokens).
- GO-LOG-003 (low, REVIEW): a project middleware classified `denies` (Plan 1)
  whose function has no log call fact is reported. A login handler (route path
  or handler name in the GO-DES-001 login vocabulary, Task 11) whose function
  has a 401/403 response and no log call fact is reported. This task adds
  `watch.flows.login_words` (login, signin, logon, auth, session, token) to
  `go_tables.json`. Task 11 reuses it.
- [ ] Steps 1-7. Commit `feat(go): ignored errors, leaked error text, panic recovery and logging rules`

### Task 10: Inventory and request size (GO-INV-001..004, GO-RES-002, GO-RES-005)

**Files:** create `languages/go/rules_inventory.py`,
`tests/test_go_rules_inventory.py`, `tests/fixtures/go/facts/watch_inventory.json`,
`tests/fixtures/go/apps/config_inventory/`.

- GO-INV-001 (low, always API9): a route path starting with `/debug/`, pprof
  and expvar handler mounts (from the GO-CFG-003 facts), and gin pprof are
  reported, once per mount.
- GO-INV-002 (medium when the route's auth is `unprotected`, low REVIEW when
  `unknown`, none when `protected`): swaggo `ginSwagger.WrapHandler`,
  `echoSwagger.WrapHandler`, `fiberSwagger.HandlerDefault` and
  `httpSwagger.Handler` routes, and static mounts serving `swagger.json` or
  `openapi.yaml`.
- GO-INV-003 (low REVIEW): two or more of `/v1`, `/v2`, ... prefixes with at
  least one shared path suffix. The finding names the older version.
- GO-INV-004 (low): a `reflection.Register` call fact.
- GO-RES-002 (medium): `io.ReadAll`, `ioutil.ReadAll` or
  `json.NewDecoder(...).Decode` whose arg text ends in `.Body` of the request,
  or `r.ParseMultipartForm` with a const over 32 MiB, in a route handler
  whose chain and handler have no `http.MaxBytesReader`/`MaxBytesHandler`
  call fact, is reported. A gin engine with `MaxMultipartMemory` assigned
  over 32 MiB is reported. echo with no `middleware.BodyLimit` on a route
  that reads the body is low. A fiber `Config.BodyLimit` over 32 MiB is
  reported.
- GO-RES-005 (low, project-level): routes exist, at least one is
  `protected`, and no rate limiter appears in any chain or call fact (the
  limiter list). This gives one finding per scan. This task adds
  `watch.flows.limiters` (the libraries named under GO-DES-001 in Task 11) to
  `go_tables.json`. Task 11 reuses it.
- [ ] Steps 1-7. Commit `feat(go): debug endpoint, API docs, versioning, reflection and body size rules`
- [ ] **Controller: Part C gate.** Same as Part B. After it, the README go
  row must show A02, A04, A07, A10, API2, API4 and API9 covered, and only
  API6 among the categories this plan adds still missing.

## Part D: route-level rules and engine changes

### Task 11: CSRF and sensitive business flows (GO-CSRF-001, GO-DES-001)

**Files:** create `languages/go/rules_flows.py`,
`tests/test_go_rules_flows.py`, `tests/fixtures/go/apps/config_flows/`.
Review: Opus (access control).

**Interfaces:** Produces `rules_flows.check(model, triples, framework,
orphans, is_owner) -> list[Finding]` (route-level, same signature as
`rules_taint.check`), called from `GoAnalyzer.run_baseline_checks`. Consumes
`watch.flows.login_words` (Task 9) and `watch.flows.limiters` (Task 10), and
adds `watch.flows.flow_words` and `watch.flows.csrf`.

- GO-CSRF-001 (medium): a POST, PUT, PATCH or DELETE route whose auth is
  `protected` by a middleware that reads a cookie credential
  (`reads_credentials` with cookie, from Plan 1), with no CSRF middleware in
  its chain (gorilla/csrf `Protect`, gin csrf, echo `CSRF`, fiber csrf; table
  rows), and that reads form values, is reported. A route protected by a
  bearer header is not. An `unknown` auth chain is REVIEW.
- GO-DES-001 (medium, always API6): routes whose path or handler name
  matches the flow vocabulary (login, signin, signup, register, password,
  reset, otp, mfa, verify, checkout, payment, coupon, redeem, invite) with no
  limiter in the chain (`x/time/rate`, `ulule/limiter`, `didip/tollbooth`,
  `go-chi/httprate`, echo `RateLimiter`, fiber `limiter`, gin rate-limit rows)
  and no CAPTCHA verify call in the handler are reported. When a limiter
  exists elsewhere in the module but not in this chain, the finding is
  REVIEW.
- [ ] Steps 1-7, with the fixture app checked through the route rules.
  Commit `feat(go): CSRF and sensitive business flow rules`

### Task 12: Unbounded allocation taint and fail-open middleware (GO-RES-004, GO-ERR-004)

**Files:** modify `languages/go/data/go_tables.json` (sinks of class
`alloc`), `tools/go-ir/internal/taint/` (`make` as an `alloc` sink, the clean
rule below), `languages/go/frontend_taint.py`, `languages/go/rules_taint.py`,
`tools/go-ir/internal/mw/classify.go`, `languages/go/frontend_classify.py`,
`languages/go/rules_auth.py`, schema (`middleware_ref.fail_open`). Tests:
`tools/go-ir/internal/taint/alloc_test.go`, `mw/failopen_test.go`,
`tests/test_go_rules_taint.py`, `tests/test_go_auth.py`, parity tests.
Review: Opus (access control).

- GO-RES-004 (medium): a request value reaching gorm `Limit`, mongo
  `SetLimit`, a SQL `LIMIT` placeholder arg (when the query const contains
  `LIMIT ?` or `LIMIT $n` at that arg), or `make` length or capacity is
  reported. `strconv.Atoi` does not clean `alloc` (numbers are exactly the
  problem). A comparison of the value with a constant on the path (`if n >
  100`), `min(n, C)`, or a clamp assignment cleans it. The front end gives the
  same result in one function, at REVIEW.
- GO-ERR-004 (high): a middleware that has a deny path and also calls next
  in the error branch of a token parse or session lookup (the `err != nil`
  branch of a call in the identity or JWT rows) gets `fail_open: true` and the
  finding. A middleware whose error branch denies does not. When the deny
  classification is `unknown`, `fail_open` is null and gives no finding.
- [ ] Steps 1-7 (Go tests in Docker for both changes). Commit
  `feat(go): unbounded allocation taint and fail-open auth middleware`

### Task 13: Wrap-up

**Files:** `languages/go/README.md` (rules, known gaps), `README.md` (go
row and Go section), `.superpowers` ledger (not committed).

- [ ] **Step 1:** The README go row is regenerated. The only gap left is
  Web 2025 A03 (supply chain), which belongs to Plan 4. The API 2023 column
  shows no gap. Any other gap fails the task.
- [ ] **Step 2:** Every known gap named in Tasks 5-12 is listed in the Go
  README "Known gaps" section.
- [ ] **Step 3 (controller):** Full suite in Docker. Rescan the three trial
  services and compare against the Part C gate. Run a final whole-branch
  review on Sonnet, with Opus for the Task 6, 7, 11 and 12 diffs.
- [ ] **Step 4:** Commit `docs(go): Plan 3 rules in the README and coverage table`

---

## Not in this plan

- GO-SCA-001..005, the OWASP coverage test that fails on any gap, and
  acceptance on new public services: Plan 4.
- Taint from secret or random sources (a `math/rand` value tracked into a
  cookie in another function). Plan 3's rules for these are local by design,
  and the README says so.
