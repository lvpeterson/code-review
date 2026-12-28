# Go Plan 2: Taint Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Trace request data to dangerous calls across a whole Go module and
report it with its path, add object-level and property-level rules, and
retire Go's interim presence-only checks.

**Architecture:** The helper builds SSA for module packages (with bundled
stubs for missing libraries), solves function summaries bottom-up and emits
flows, struct and response facts. Functions it cannot analyse are listed as
limited. The tree-sitter front end emits the same facts for one function at a
time, for degraded scans and for limited functions. Python rules turn facts
into findings.

**Tech Stack:** Go 1.26, `golang.org/x/tools` v0.53.0 (`go/ssa`,
`go/ssa/ssautil`, `go/callgraph/cha`, `go/callgraph/vta`, vendored), Python
3.10+, tree-sitter-go, pytest, Docker (`golang:1.26` based test image).

**Spec:** `docs/superpowers/specs/2026-11-17-go-design.md` (sections "Helper",
"Taint sources, sinks, sanitizers", "Object-level and property-level",
"Finding model and report", decision 10). GO-DES-001 and LOG-002/003 are
Plan 3.

## Global Constraints

- Public repo: no client, engagement, target app, local path or person in any
  committed file; prose uses `--`, never em-dashes; fixtures are synthetic.
- Do not modify `checks/dnl/` or `languages/dotnet*`. Commit only to this
  branch. No merge (including `main` into this branch), push or PR.
- Rule ids are quoted literals in Python under `languages/go/`, never only in
  JSON.
- A false "safe" is the worst outcome. A sink is never skipped because a type,
  callee or package did not resolve: it becomes a REVIEW flow or the function
  is listed as limited. `Finding.confidence` is `None` or `"REVIEW"`.
- Hermetic as in Plan 1: no network, no toolchain switch, no cgo, no target
  code run. The network is used once, in Task 4, to vendor the SSA packages.
- `golang.org/x/tools` stays at v0.53.0; the minimum Go stays 1.26.
- Plan 1 route and auth facts do not change except where Task 1 says so;
  `tests/test_go_parity.py` stays green in every task.
- Go tests run only in Docker with the caps from `53ea612`:
  `-m 14g -e GOMEMLIMIT=5GiB -e GOGC=50`, `go test -p 1 -parallel 2`,
  `--network none`. Raising a cap is not a fix for a memory regression.
- Subagents run targeted tests in the foreground and start no background jobs.
  Targeted Go test: the `docker run` line of `tools/go-ir/test-in-docker.sh`
  with `cd tools/go-ir && go test -mod=vendor -p 1 -parallel 2 -run '<re>' ./internal/<pkg>`.
  Full suite (controller, at Tasks 7 and 13): `tools/go-ir/test-in-docker.ps1 -q`.
  Known baseline: exactly 2 failures, both in `tests/test_dnl_end_to_end.py`
  (no .NET SDK in the image).

## Review Focus

1. **Calls between packages that have `_test.go` files:** the loader keeps the
   test variant of a package, whose types differ from the variant its
   importers use, so calls would silently land in a function with no body. A
   handler-to-repository flow must survive. Test in Task 4.
2. **Query built byte by byte or rune by rune:** "numbers are clean" must not
   apply to `byte` and `rune`. Test in Task 6.
3. **The right sanitizer for the wrong sink:** `html.EscapeString` before
   `template.JS`, `filepath.Clean` before `os.Open`, `url.QueryEscape` before
   SQL. Each must still be reported. Test in Task 6.
4. **Recursion, very large generated functions, or a builder panic:** the run
   ends within its budget, and the affected functions are limited and named.
   Tests in Tasks 4 and 7.
5. **One safe caller and one unsafe caller of the same helper:** the safe
   caller's constant or sanitizer must not hide the unsafe caller. Test in
   Task 6.

---

## File Structure

```
tools/go-ir/
  internal/facts/facts.go        + Flow, Point, Hop, Struct, Response, LimitedFunction
  internal/tables/taint.go       taint catalog types and lookups
  internal/load/load.go          + Program.Plain (non-test variants), std preload
  internal/stubs/                stubs.go, _src/<import path>/*.go (embedded)
  internal/ssair/                recheck.go (types with stubs, prune), build.go (SSA, limited)
  internal/taint/                labels.go, summary.go, calls.go, solve.go,
                                 match.go, clean.go, emit.go
  internal/object/               identity.go, structs.go, responses.go
languages/go/
  data/go_tables.json            + top-level "taint"
  data/facts.schema.json         schema v2
  facts.py, tables.py, model.py  extended
  frontend_taint.py              single-function taint (degraded and limited)
  frontend_objects.py            structs and responses (degraded)
  flows.py                       route attribution and deduplication
  rules_taint.py                 GO-INJ, XSS, PATH, REDIR, SSRF, LOG-001, DESER, CONSUME
  rules_object.py                GO-AUTHZ-003/005/006
  dangerous_sinks.py, _ts_utils.py   DELETED (Task 12)
tests/
  fixtures/go/apps/taint_*       fixture apps, each with an expected_flows.json
  test_go_taint_tables.py, test_go_frontend_taint.py, test_go_flows.py,
  test_go_rules_taint.py, test_go_rules_object.py, test_go_taint_parity.py
```

## Fact schema v2 (contract for every task)

`schema_version` becomes 2 in the schema file, `facts.py`, `helper.py`,
`facts.go`, the front end and every fixture. An older helper then fails
`probe` with the existing "outdated" error. All Plan 1 objects stay the same.
Four required top-level arrays are added; every field below is required.

- **`flows`:**
  - `class`: `sql` `command` `nosql` `ldap` `template` `xss_html`
    `xss_context` `xss_text_template` `xss_write` `path` `redirect` `ssrf`
    `log` `deser` `object_id` `model_write`
  - `source`: Point plus `kind` (`request` | `outbound` | `unproven`) and
    `name` (constant parameter or header key, or null)
  - `sink`: Point plus `arg` (int or null)
  - `hops`: ordered `{file, line, note}`, source to sink, both ends excluded,
    at most 20
  - `resolution` (`type` | `name`), `via_unknown` (bool), `detail` (`shell` |
    `content_type_unknown` | null), `identity` (`none` | `compare` | `query` |
    `unknown`; null unless `object_id`), `type` (struct id; null unless
    `model_write`, where it may also be `map`)
- **Point:** `api` (display text such as `(*sql.DB).Query`), `file`, `line`,
  `function` (enclosing declared function id, or null at package level),
  `closure_line` (start line of the innermost func literal, or null)
- **`structs`:** `id` (`<pkg>.<Name>`), `name`, `file`, `line`, `persisted`
  (bool), `resolution`, `fields`: `{name, json, json_hidden, binding_hidden,
  type_ref, embedded}`. `json` is the tag name or null. `type_ref` is a struct
  id seen through pointers, slices, arrays and maps, or null.
- **`responses`:** Point fields plus `type` (struct id) and `resolution`.
- **`limited_functions`:** `function`, `file`, `start_line`, `end_line`,
  `reason` (`types unresolved` | `taint budget reached` | `analysis failed`).

`unproven` exists only in front-end flows. It means a value that is neither a
constant nor traceable inside the function.

---

### Task 1: Early exits in labelled statements and bare blocks (both producers)

A `return` inside a labelled loop or a bare `{ }` block is not seen as an early
exit today, so a later `Use` is wrongly unconditional -- a false "safe".

**Files:**
- Modify: `tools/go-ir/internal/routes/walk.go:98-148`, `languages/go/frontend_flow.py`,
  `languages/go/README.md`
- Create: `tests/fixtures/go/apps/gin_exits/` (go.mod, main.go, stub vendor)
- Test: `tools/go-ir/internal/routes/fix5_test.go`, `tests/test_go_frontend.py`,
  `tests/test_go_parity.py` (`EXPECTED_STATES`)

**Interfaces:**
- Produces: unchanged signatures `exitsEarly(stmt ast.Stmt) bool` and
  `exits_early(stmt: Node) -> bool`, now true for a labelled statement or bare
  block that can leave the block around it. A `break`/`continue` whose label
  is declared inside the inspected statement, including on that statement, only
  leaves that statement and does not count. A break to an outer label, `goto`
  and `return` count.

- [ ] **Step 1: Write the failing tests.** For each shape, followed by
  `r.Use(auth)` and `r.GET("/x", h)`, assert the `Use`'s `conditional` value in
  both producers:

```go
{"labelled loop return", "outer:\n for _, x := range xs { if x { return } }", true},
{"bare block return", "{\n if off { return }\n}", true},
{"nested bare blocks", "{ { if off { return } } }", true},
{"labelled switch return", "sw:\n switch { case off: return }", true},
{"break to own label", "outer:\n for _, x := range xs { for { if x { break outer } } }", false},
{"continue own label", "outer:\n for _, x := range xs { if x { continue outer } }", false},
{"bare block no exit", "{\n log.Println(off)\n}", false},
```

  Also cover a `Use` inside a labelled or bare block after an early exit in
  that block (`true`), and a plain bare block containing only `r.Use(auth)`
  (`false`). `gin_exits` has `/labelled` and `/bare`, each in its own setup
  function where `Use` follows the exit, and `/plain`, which has no early exit.
  `EXPECTED_STATES["gin_exits"] = {"/labelled": "unknown", "/bare": "unknown", "/plain": "protected"}`.

- [ ] **Step 2: Run both test files.** Expected: every `true` row except those
  already handled by an inner `if` fails, and both `EXPECTED_STATES` unknown
  rows fail.
- [ ] **Step 3: Implement in both producers.** In `leaves`, carry the set of
  labels declared at or below the inspected statement. Remove the labelled and
  bare-block routing limitation from the README if it is listed, and keep the
  separate deny-classification note.
- [ ] **Step 4: Run** the routes tests, `tests/test_go_frontend.py` and
  `tests/test_go_parity.py`. Expected: all pass.
- [ ] **Step 5: Commit** `fix(go): early exits in labelled statements and bare blocks`

### Task 2: Fact schema v2

**Files:**
- Modify: `languages/go/data/facts.schema.json`, `languages/go/facts.py`,
  `languages/go/helper.py:23`, `languages/go/frontend_ts.py:746`,
  `languages/go/model.py` (`_drop_dirs`), `tools/go-ir/internal/facts/facts.go`,
  `tools/go-ir/main.go`, `tests/fixtures/go/facts/*.json`
- Create: `tests/fixtures/go/facts/flows.json`
- Test: `tests/test_go_facts.py`, `tests/test_go_helper.py`, `tests/test_go_routes.py`

**Interfaces:**
- Produces (`facts.py`): dataclasses `Hop(file, line, note)`,
  `FlowSource(kind, name, api, file, line, function, closure_line)`,
  `FlowSink(arg, api, file, line, function, closure_line)`,
  `Flow(cls, source, sink, hops, resolution, via_unknown, detail, identity, type)`
  (JSON key `class` maps to `cls`), `StructField`, `StructFact`,
  `ResponseFact`, `LimitedFunction`, with field names as in the schema.
  `Facts` gains `flows`, `structs: dict[str, StructFact]`, `responses` and
  `limited_functions`.
- `merge_facts` concatenates the lists, unions the structs and raises
  `FactsError` on a duplicate struct id. `_drop_dirs` drops a flow when its
  source or sink is in a dropped dir, and drops structs, responses and limited
  functions by file.
- Produces (Go): structs with identical json tags. Every slice encodes as `[]`.

- [ ] **Step 1: Write the failing tests:** `test_flows_fixture_round_trips`
  (one flow per class value; `cls`, `hops` order and `identity` asserted),
  `test_missing_flow_key_names_its_location` (delete
  `flows[0].source.closure_line`; `FactsError` matches
  `flows\[0\]\.source.*closure_line`), `test_schema_v1_is_rejected`,
  `test_merge_concatenates_flows_and_rejects_duplicate_struct`,
  `test_drop_dirs_removes_flows_touching_a_failed_module`, and
  `test_probe_schema_1_is_outdated`. Both producers' output for every fixture
  app still validates against the schema.
- [ ] **Step 2: Run** the three files. Expected: the new tests fail.
- [ ] **Step 3: Implement.** Both producers emit the four arrays, empty.
- [ ] **Step 4: Run** the three files plus `tests/test_go_frontend.py` and
  (Docker) `tests/test_go_helper_facts.py`. Expected: all pass.
- [ ] **Step 5: Commit** `feat(go): fact schema v2 with flows, structs, responses and limited functions`

### Task 3: Taint catalog

**Files:**
- Modify: `languages/go/data/go_tables.json` (top-level `taint`),
  `languages/go/tables.py`, `tools/go-ir/internal/tables/tables.go`
- Create: `tools/go-ir/internal/tables/taint.go`, `taint_test.go`
- Test: `tests/test_go_taint_tables.py`

**Interfaces:**
- Produces `taint` with these lists. A **matcher** is `{pkg, recv, name}`:
  `pkg` is an import path that also matches its `/vN` forms, `recv` is a type
  name without `*` or null for a function, and `name` is exact. There are no
  regular expressions. Argument indexes exclude the receiver.
  - `sources`: matcher, `kind` (`request`|`outbound`), `yields`: `result` |
    `field` | `arg:<n>` (pointee), `key_arg` (int or null), `object_id` (bool:
    path parameters)
  - `sinks`: matcher, `class`, `args` (indexes; `-1` means all variadic
    arguments), `when` (`always` | `string_only` for gorm conditions |
    `html_response` | `response_writer` | `shell_aware` | `interface_target`)
  - `conversions`: matcher of a type, `class` (`xss_html` for `template.HTML`;
    `xss_context` for `JS`, `JSStr`, `URL`, `Srcset`, `HTMLAttr`, `CSS`)
  - `sanitizers`: matcher, `result`, `cleans` (list of classes)
  - `propagators`: packages or matchers whose calls pass taint from arguments
    and receiver to results, pointees or receiver without `via_unknown`
  - `identity`: matchers whose results are the caller's identity
  - `data_access`: matchers for `object_id` sinks plus `repository_prefixes`:
    `Get Find Load Fetch Read Delete Remove Update`
  - `persist`: matchers for `model_write` (gorm `Create Save Updates
    UpdateColumns`, sqlx `NamedExec`, mongo `InsertOne InsertMany ReplaceOne
    UpdateOne`) with `args`
  - `serializers`: matchers with the argument that is serialized
- Archive entry names (`archive/zip` `FileHeader.Name`, `archive/tar`
  `Header.Name`) are `request` field sources, so zip slip is a `path` flow.
- Rows: every source, sink and sanitizer named in the spec section "Taint
  sources, sinks, sanitizers", for net/http, chi, gorilla/mux, gin, echo and
  fiber. Use both major versions wherever Plan 1 lists both. Never add a
  sanitizer row for `filepath.Clean`, `strings.Replace*` or `fmt.Sprintf`.
- Cleaning sets: `html.EscapeString` and `template.HTMLEscapeString` clean
  `xss_html`, `xss_text_template` and `xss_write`. `filepath.Base` cleans
  `path`. `url.QueryEscape` and `url.PathEscape` clean `ssrf` and `redirect`.
  `ldap.EscapeFilter` cleans `ldap`. `strconv` parsers and `uuid.Parse` clean
  every class except `object_id` and `model_write`.
- Produces (Python): `Tables.taint: dict` and
  `Tables.taint_match(section: str, pkg: str | None, recv: str | None, name: str) -> dict | None`.
- Produces (Go): `(*Tables).Taint Taint` and
  `(t *Taint) Match(section, pkg, recv, name string) (Row, bool)` with the same
  semantics.

- [ ] **Step 1: Write the failing tests.** Check that every `class` is a
  schema class; that every class except `object_id` and `model_write` has at
  least one sink or conversion; that no sanitizer cleans `object_id`; and that
  `html.EscapeString` does not clean `xss_context`. Check that
  `taint_match("sinks", "database/sql", "DB", "Query")["args"] == [0]`,
  that `QueryContext` gives `[1]`, and that `exec.Command` is `[0, -1]`. Check
  that fiber v3 and echo v5 sources match, that `example.com/gin` matches
  nothing, and that `filepath.Clean` is not a sanitizer. Include one
  parametrized row for every API named in the spec's source and sink lists.
  The Go test asserts the same lookups.
- [ ] **Step 2: Run** them. Expected: fail.
- [ ] **Step 3: Implement** the rows and lookups. Check argument indexes
  against the real signatures (`http.NewRequestWithContext` URL is index 2,
  and `http.Redirect` URL is index 2).
- [ ] **Step 4: Run** `tests/test_go_taint_tables.py`, `tests/test_go_tables.py`
  and the Go tables tests. Expected: all pass.
- [ ] **Step 5: Commit** `feat(go): taint catalog shared by both producers`

### Task 4: SSA build for well-typed packages

**Files:**
- Modify: `tools/go-ir/internal/load/load.go`, `tools/go-ir/go.mod`, `vendor/`
- Create: `tools/go-ir/internal/ssair/build.go`, `build_test.go`, `testdata/`,
  `tests/fixtures/go/apps/taint_layers/` (handler, service and repository
  packages; the repository package has an internal `_test.go`)

**Interfaces:**
- Produces:
  - `load.Program.Plain []*packages.Package`: the non-test variant of every
    module package. `Program.Packages` does not change.
  - `ssair.Build(p *load.Program) *ssair.Result` with `Prog *ssa.Program`,
    `Packages []*ssa.Package`, `Funcs []*ssa.Function` (with bodies, including
    anonymous functions and generic instances, sorted by position),
    `Limited []facts.LimitedFunction` and `Notes []string`.
  - `(r *Result) DeclID(fn *ssa.Function) (id string, closureLine int)`. The id
    equals the Plan 1 function id of the enclosing declaration.
    `closureLine` is 0 outside literals.
- Use `ssautil.Packages`, not `AllPackages`, over `Plain` with
  `ssa.InstantiateGenerics`, so dependencies have no bodies. Build one package
  at a time with panics recovered. If a package panics, restart the build with
  its bodies removed and list its functions as limited (`analysis failed`).
  Until Task 5, every function of an ill-typed package is limited
  (`types unresolved`). Drop references to dependency syntax after the build.

- [ ] **Step 1: Vendor** with network, once: in `golang:1.26`, add the four
  x/tools packages, then run `go mod tidy && go mod vendor`. `go.mod` must
  still say x/tools v0.53.0.
- [ ] **Step 2: Write the failing tests:**
  `TestCrossPackageCalleeHasBodyWithTestFiles` (in `taint_layers`, the static
  callee of the handler's repository call has `len(Blocks) > 0`; Review Focus
  1), `TestDependenciesHaveNoBodies` (`(*sql.DB).Query` has no blocks),
  `TestClosureMapsToDeclaration`, `TestMethodAndInitIDsMatchFunctionsFacts`
  (every `DeclID` exists in `Program.Functions()`),
  `TestIllTypedPackageIsLimited` (`nodeps`), `TestGenericInstanceIsBuilt`, and
  `TestBuilderPanicLimitsOnlyThatPackage` (an injected package builder panics).
- [ ] **Step 3: Run** them. Expected: fail to compile.
- [ ] **Step 4: Implement**, then run the ssair, load and routes tests under
  the caps. Expected: all pass. Record peak memory for `taint_layers` in the
  report.
- [ ] **Step 5: Commit** `go-ir: SSA build over plain module packages`

### Task 5: Bundled stubs, re-check and pruning

**Files:**
- Create: `tools/go-ir/internal/stubs/stubs.go`, `stubs_test.go`, `_src/...`,
  `tools/go-ir/internal/ssair/recheck.go`, `recheck_test.go`,
  `tests/fixtures/go/apps/taint_nodeps/` (gin and gorm, no vendor)
- Modify: `internal/ssair/build.go`, `internal/load/load.go` (std preload),
  `tools/go-ir/README.md`

**Interfaces:**
- Produces: `stubs.Lookup(importPath string) (files map[string]string, ok bool)`
  (handles `/vN`), `stubs.StdImports() []string`, and
  `Result.Stubbed map[*types.Package]bool`.
- Stubs cover gin, echo v4/v5, chi v5, gorilla/mux, fiber v2/v3, gorm, sqlx,
  pgx v5 (and pgxpool), squirrel, mongo-driver v1/v2 (`mongo`, `bson`,
  `options`), resty v2, go-ldap v3, yaml v2/v3, google/uuid, golang-jwt v4/v5,
  logrus and zap. They are hand-written from each library's public API, with
  declarations only (function bodies are `panic("stub")`), and no code is
  copied. They include every symbol the catalog names, plus the constructors,
  receivers and context types needed to reach them.
- `stubs.StdImports()` is added to the load patterns so stubs and the target
  share one `*types.Package` for each standard package. Module package
  filtering is unchanged.
- `recheck`: type-check ill-typed module packages again in dependency order.
  The importer uses, in order: a re-checked module package; a loaded,
  error-free package; a stub; an empty package. A real package always wins. A
  module package that imports a re-checked one is re-checked too, so every
  type has a single identity.
- Pruning: on a copy of the AST, never `Program`'s own, drop the body of any
  function where an error falls inside its span, or an expression in its body
  or its signature contains an invalid type. List each one as limited
  (`types unresolved`). Turn bad package-level initialisers into declarations
  with no value. If a package-level type is invalid, every function whose
  types mention it is pruned. If the package still cannot be built, its
  functions are all limited. Add one note:
  `taint limited to single functions in: <packages>`.

- [ ] **Step 1: Write the failing tests:** `TestEveryStubTypeChecks`;
  `TestEveryCatalogSymbolExistsInItsStub` (third-party catalog rows only, with
  argument indexes inside each signature); `TestStubNeverReplacesRealPackage`
  (the vendored `gin` fixture has nothing in `Stubbed`);
  `TestSharedStdIdentity` (a stub's `http.ResponseWriter` is identical to the
  target's); `TestNodepsHandlerBuilds` (the handler and gorm repository in
  `taint_nodeps` have bodies); `TestUnknownLibraryPrunesOnlyItsFunctions` (one
  function uses `example.test/unknown`, its sibling still builds and only the
  first is limited); `TestReceiverWithInvalidFieldIsLimited`; and
  `TestImporterOfRecheckedPackageIsRechecked`. Also assert that route facts
  for `nodeps` are byte-identical before and after.
- [ ] **Step 2: Run** them. Expected: fail.
- [ ] **Step 3: Implement.** Embed with `//go:embed all:_src`. The `_` prefix
  keeps the stubs out of `./...`.
- [ ] **Step 4: Run** the stubs, ssair and load tests, then
  `tests/test_go_parity.py`. Expected: all pass.
- [ ] **Step 5: Commit** `go-ir: bundled library stubs and pruned re-check for SSA`

### Task 6: Taint engine

**Files:**
- Create: `tools/go-ir/internal/taint/{labels,summary,calls,solve,match,clean}.go`
  and tests, with `testdata/` modules

**Interfaces:**
- Consumes: `ssair.Result`, `tables.Taint`.
- Produces: `taint.Run(r *ssair.Result, t *tables.Tables, b Budget) *Result`,
  where `Budget{Steps int; Deadline time.Time}` (zero means unlimited) and
  `Result{Flows []Flow; Limited []facts.LimitedFunction; Facts *Values}`.
  `Values.Labels(v ssa.Value) []Label` is what Task 8 reads.
- **Labels.** A label is a source, an `identity` row or a parameter (including
  free variables),
  plus an access path of at most 3 fields (then `*`, meaning everything below),
  the set of cleaned classes, `via_unknown`, `resolution` and a parent link
  used to build hops. Keep one label per (origin, path, cleaned set), choosing
  the shortest hop chain. Two paths that clean different classes are never
  merged into one cleaner label.
- **Summaries.** Parameter to result, parameter to parameter pointee or field,
  parameter to sink, and source to result or pointee. Solve strongly connected
  components bottom-up, each to a fixpoint. Apply a summary per call, so one
  caller's constants or cleaning never affect another caller. Package-level
  variables are program-wide cells, so repeat the whole solve until they are
  stable (at most 4 passes, after which functions reading a changed cell are
  limited).
- **Callees.** A static callee is used directly. For interface calls use VTA
  over a CHA graph, falling back to CHA implementations in the module when VTA
  finds none. Function values use VTA only. A call with no body applies, in
  order: source, sink, sanitizer, propagator. Anything else is unknown:
  arguments and receiver pass to results and pointees with `via_unknown`. An
  interface call whose interface is declared outside the module, or is
  exported, also gets the unknown effect. A flow that depends on a stub
  symbol has `resolution: "name"`.
- **Elements.** Maps, slices, arrays and channels hold element-level taint.
  Cover `append`, `copy`, range, conversions, concatenation, phi, defer, go,
  closures, bound methods, multiple returns and type assertions.
- **Types.** Integer, float, bool and complex values are clean for every class
  except `object_id` and `model_write`. `byte`/`uint8`, `rune`/`int32` and
  types based on them are not cleaned.
- **Request fields.** Reading a listed `*http.Request` field is a source
  unless the request comes from `http.NewRequest*` in the same function.
- **Guards.** Dominance-checked and only on the branch where the check
  succeeded: a map lookup whose `ok` is tested, or equality or `switch`
  against constants (all classes except `object_id` and `model_write`);
  `filepath.IsLocal` (`path`); `regexp.MatchString` with a constant pattern
  anchored at both ends (every class except `object_id`, `model_write` and
  `path`); and, for `redirect`, a host comparison with a constant, or
  `strings.HasPrefix(u, "/")` together with rejecting both `//` and `/\`.
  `os.Root` methods are not path sinks. Any change to the value after the
  guard cancels it.

- [ ] **Step 1: Write the failing tests** (table-driven; each case asserts the
  exact set of `(class, source line, sink line, via_unknown, resolution)`).
  One case for each: direct flow; handler to service to repository; struct
  field set by a callee; a sibling field that is not tainted; a path deeper
  than 3; map, slice and channel; closure and bound method; an interface with
  two implementations where only one has the sink; a function value; multiple
  returns; recursion and mutual recursion; a package-level variable; an unknown
  call (`via_unknown`); `fmt.Sprintf` and `strings.Builder` (no `via_unknown`);
  a `json.Decode` target; a `Bind` target field; `int` from `Atoi` (no flow);
  **byte and rune rebuild (flow; Review Focus 2)**; **the three wrong-sink
  sanitizers (flow; Review Focus 3)**; **`filepath.Base` on one branch only
  (flow)**; **a safe and an unsafe caller of one helper (exactly one flow;
  Review Focus 5)**; each guard on its success branch (no flow), on the other
  branch (flow) and with the value changed after the check (flow); an unanchored
  regexp (flow); an outbound request's header (no request source); and a hop
  chain with exact files and lines.
- [ ] **Step 2: Run** them. Expected: fail to compile.
- [ ] **Step 3: Implement.** Iterate in sorted order everywhere, so two runs
  give identical output. Add a test that runs the solver twice and compares.
- [ ] **Step 4: Run** `./internal/taint` under the caps. Expected: all pass.
- [ ] **Step 5: Commit** `go-ir: summary-based taint engine over SSA`

### Task 7: Sink conditions, budgets and flow output

**Files:**
- Create: `tools/go-ir/internal/taint/emit.go`, `emit_test.go`,
  `tests/fixtures/go/apps/taint_sinks/` with `expected_flows.json`
- Modify: `internal/taint/match.go`, `tools/go-ir/main.go`,
  `languages/go/helper.py`, `tools/go-ir/README.md`
- Test: `tests/test_go_helper_facts.py`, `tests/test_go_helper.py`

**Interfaces:**
- `string_only` (gorm): the sink applies when the first condition argument's
  static type is a string. It also applies when that type is an interface and
  its value is not provably a non-string.
- `shell_aware`: `detail: "shell"` when the program is `sh`, `bash`, `cmd`,
  `powershell` or `pwsh` (with or without `.exe` or a directory) and a tainted
  argument follows a constant `-c`, `/c` or `-Command`.
- `html_response`: a constant non-HTML content type set in the same function
  on every path before the write means no flow. A constant HTML type gives a
  flow with `detail: null`. Anything else, including a content type set in
  another function, gives `detail: "content_type_unknown"`.
- `response_writer` (`text/template` `Execute*`; `fmt.Fprint*` and
  `io.WriteString`, which must also pass `html_response`): the writer argument
  is, or may be, an `http.ResponseWriter` or a framework response. Provably
  another writer (file, buffer, standard output) means no flow.
- `interface_target` (`deser`): `gob` decode applies when the target type
  contains an interface-typed field at any depth. `yaml.v2` `Unmarshal` applies
  when the target is an interface (or a map or slice of them) whose value
  reaches a type switch, and the flow is always `via_unknown: true`. A target
  type that cannot be determined counts as a match, with `via_unknown: true`.
- Produces: `taint.Emit(r *ssair.Result, res *Result, t *tables.Tables) []facts.Flow`,
  sorted by sink file, sink line, class, source file and source line.
- CLI: `facts` gains `--taint-seconds N` (default 300 per module; 0 is
  unlimited) and `--taint-steps N` (default 0, unlimited; used by tests).
  `run_facts` passes 300, or the value of `CODE_REVIEW_GO_TAINT_SECONDS` when
  it is a whole number of 0 or more. Anything else falls back to 300 with a
  warning on stderr.
- When a budget runs out, keep the flows already found, list every function in
  an unfinished component and all its callers as limited
  (`taint budget reached`), and add one note naming their packages. A panic
  does the same for every function, with the reason `analysis failed`. Routes
  and auth facts are still emitted, and the exit code is 0.

- [ ] **Step 1: Write the failing tests.** `taint_sinks` has one vulnerable
  and one safe handler per class, for net/http, gin, echo and fiber, plus
  outbound-to-SQL. Its vulnerable flows must match `expected_flows.json`
  exactly, and no safe handler may appear. Also test each `when` rule in both
  directions; `--taint-steps 1` (limited functions, a note, unchanged routes);
  recursion and a 5,000-statement function that finish under a step budget; an
  injected solver panic (Review Focus 4); flows of `taint_nodeps`, all with
  `resolution: "name"`; schema validation; and the environment variable
  values `""`, `"x"`, `"-1"`, `"0"` and `"60"`.
- [ ] **Step 2: Run** them. Expected: fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the targeted tests; the controller then runs the full
  suite. Expected: only the baseline failures.
- [ ] **Step 5: Commit** `go-ir: emit taint flows with sink conditions and budgets`

### Task 8: Object-level facts in the helper

**Files:**
- Create: `tools/go-ir/internal/object/{identity,structs,responses}.go` and
  tests, `tests/fixtures/go/apps/taint_objects/` with `expected_flows.json`
- Modify: `tools/go-ir/main.go`, `internal/taint/match.go`

**Interfaces:**
- Produces: `object.Run(r *ssair.Result, tr *taint.Result, t *tables.Tables) object.Result`
  with `Structs`, `Responses` and `Flows` (classes `object_id` and
  `model_write`).
- **`object_id`:** the source is a path parameter, or a query, form or bound
  field whose name contains the whole word `id`, `ids`, `uid`, `uuid` or
  `guid` (word splitting as in `checks/idor.py`). The sink is a `data_access`
  row, or a call to a function with no body whose name starts with a
  repository prefix followed by an uppercase letter or the end of the name
  (`via_unknown: true`). Module functions are followed, not matched by name.
- **`identity`:**
  - `query`: an identity value reaches the same data-access call.
  - `compare`: in a function on the flow's path, a branch compares an identity
    value with the id or the loaded object. The unequal side must leave the
    function without reaching the other side, and the branch must come before
    the object is returned, written to a response or changed. For update and
    delete sinks it must dominate the sink.
  - `unknown`: identity and the id (or loaded object) both go into a call whose
    result is branched on, or a comparison exists that does not meet the
    `compare` rules.
  - `none`: anything else. Combine paths by taking the least safe result, in
    the order `none`, `unknown`, `compare`, `query`.
- **`model_write`:** a request bind target, or a whole map from the request,
  reaches a `persist` argument as the whole object (empty access path).
  Copying selected fields into another struct is not a flow. `gorm`'s
  `Select(...)` or `Omit(...)` in the same call chain sets `via_unknown: true`.
- **`structs`:** module structs used by a bind, `persist` or `serializers`
  call, plus the structs their fields refer to (3 levels). `persisted` is true
  when the struct embeds `gorm.Model`, has a `gorm`, `db` or `bson` tag, or
  reaches a `persist` or `data_access` target. `binding_hidden` is true for
  `binding:"-"` or `json:"-"`, whichever the bind call honours.
- **`responses`:** follows the serialized argument through interfaces,
  pointers, slices, maps and map literals such as `gin.H`, up to 3 levels, with
  one fact per struct found.

- [ ] **Step 1: Write the failing tests.** Give each `identity` value a
  positive case. Add near misses: a comparison that only logs (`unknown`), a
  comparison after the response is written (`unknown`), and a check in one of
  two callers (`none`). An integer id from `Atoi` still flows. `width` and
  `valid` are not ids. Cover whole-object bind-save (flow), copied fields (no
  flow), `Updates(map)` (`type: "map"`) and `Select(...)` (`via_unknown`).
  Cover `gin.H{"user": u}`, `[]User` and a nested struct, and embedded
  `gorm.Model` (persisted). A DTO is listed but not persisted.
- [ ] **Step 2: Run** them. Expected: fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the object and taint tests and
  `tests/test_go_helper_facts.py`. Expected: all pass, and
  `expected_flows.json` matches exactly.
- [ ] **Step 5: Commit** `go-ir: object identity, model write, struct and response facts`

### Task 9: Degraded front end: single-function facts

**Files:**
- Create: `languages/go/frontend_taint.py`, `languages/go/frontend_objects.py`
- Modify: `languages/go/frontend_ts.py` (calls them)
- Test: `tests/test_go_frontend_taint.py`

**Interfaces:**
- Produces: `extract_flows(root: Path, dirs: list[str] | None = None, only: set[tuple[str, int]] | None = None) -> list[dict]`.
  `only` limits it to declarations at `(file, start_line)`. Also
  `extract_objects(root: Path, dirs: list[str] | None = None) -> tuple[list[dict], list[dict]]`
  (structs, responses). Every fact has `resolution: "name"` and an empty
  `limited_functions`.
- Matching uses import aliases plus declared variable, parameter, field and
  constructor-result types in the same package. When a receiver's type is
  unknown, a sink method name still matches if the file's package imports the
  sink's package, including through another file in the same package.
- Taint is tracked within one declaration and its literals. Assignments only
  add taint: a later clean assignment does not remove it. A sanitizer applies
  only to the expression it wraps, and guards are not modelled.
- `unproven` flows are emitted for `sql`, `command`, `nosql`, `ldap`,
  `template`, `path`, `redirect` and `ssrf` when the sink argument depends on a
  parameter, receiver or struct field, package variable, or the result of a
  call that is not in the catalog. Never from constants, or from `os.Getenv`,
  `flag` or `time` results alone. The other classes need a request source
  (`log`, `xss_*`, `deser`).
- `object_id` with `identity: "unknown"` is emitted when an id-like request
  value reaches a data-access name or is passed to any non-catalog call.
  `identity: "query"` applies only when an identity value is an argument of
  the same call. `model_write` needs the bind and the write in the same
  function.

> This replaces the spec's "REVIEW flow at that call" for degraded mode. A
> call has no sink class, so it cannot map to a rule. Reporting at the sink,
> with an `unproven` source, covers the same gap and names the right risk.

- [ ] **Step 1: Write the failing tests:** one request flow per class and
  framework, with an aliased import; every `unproven` origin above, and each
  excluded origin; the wrong-sink sanitizers; a clean reassignment (still a
  flow); an unknown receiver with the import in a sibling file (flow); `only`
  filtering; `_test.go`, vendored, generated and syntax-error files (no crash);
  and structs and responses from `taint_objects`. Output validates against the
  schema. Move every vulnerable shape from `tests/test_go_dangerous_sinks.py`
  here; each must give a flow.
- [ ] **Step 2: Run** them. Expected: fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** this file plus `tests/test_go_frontend.py` and
  `tests/test_go_facts.py`. Expected: all pass.
- [ ] **Step 5: Commit** `feat(go): single-function taint and object facts in the degraded front end`

### Task 10: Model: merge single-function results for limited functions

**Files:**
- Modify: `languages/go/model.py`
- Create: `languages/go/flows.py`
- Test: `tests/test_go_routes.py`, `tests/test_go_flows.py`

**Interfaces:**
- `prepare` runs `extract_flows(root, only=...)` for `limited_functions` and
  appends the results. It rewrites each flow's front-end function ids to
  helper ids by `(file, start_line)`. An id it cannot map becomes null. It adds
  the note `taint limited to single functions for <n> function(s) in: <dirs>`
  (at most 10 dirs, then `and <k> more`). It does not set `model.degraded`. If
  this step raises, add the note
  `single-function checks failed for limited functions: <error>` and set
  `model.degraded` to
  `"Go taint analysis is incomplete: single-function checks failed."`.
- Helper facts for degraded dirs are dropped before merging, as in Plan 1,
  including all four new lists.
- `flows.route_for(point, facts) -> RouteFact | None`: the route whose
  `handler` is `point.function`. Otherwise, for an inline handler (`handler`
  is null), the nearest route above in the same file with
  `0 <= closure_line - route.line <= 3`.
- `flows.select(flows: list[Flow]) -> list[tuple[Flow, int]]`: one flow per
  (rule key, sink file, sink line, sink api), plus how many others were
  merged. Outbound flows use a separate rule key. Prefer, in order: not
  `via_unknown` and `type` resolution; a `request` source over `outbound` over
  `unproven`; fewer hops; then file and line. For `object_id`, the least safe
  `identity` comes first.

- [ ] **Step 1: Write the failing tests:** a limited function with a SQL sink
  gives one front-end flow with the helper's function id; a function that is
  not limited gives none; a raised error sets `degraded`; the note is
  truncated; a degraded module never has both producers' flows; route
  attribution by handler and inline, and none for a helper function; and
  `select` ordering, including a REVIEW flow that never replaces a proven one.
- [ ] **Step 2: Run** them. Expected: fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** both files plus `tests/test_go_analyzers.py`. Expected:
  all pass.
- [ ] **Step 5: Commit** `feat(go): single-function checks for limited functions and flow selection`

### Task 11: Taint rules

**Files:**
- Create: `languages/go/rules_taint.py`
- Modify: `core/owasp_web.py`, `languages/go/analyzers.py`
- Test: `tests/test_go_rules_taint.py`

**Interfaces:**
- Produces: `check(model: GoModel, routes: list[tuple[RouteFact, Route, AuthVerdict]], framework: str, orphans: list[str], owner: bool) -> list[Finding]`.
  A flow attached to a route belongs to that route's analyzer. A flow with no
  route belongs to the owner analyzer. No flow is lost or reported twice.

| Class | Rule | Severity |
|---|---|---|
| `sql` / `command` / `nosql` / `ldap` / `template` | `GO-INJ-001` / `002` / `003` / `004` / `005` | high |
| `xss_html`, `xss_context` / `xss_text_template` / `xss_write` | `GO-XSS-001` / `002` / `003` | high / high / medium |
| `path` | `GO-PATH-001` | high |
| `redirect` | `GO-REDIR-001` | medium |
| `ssrf` | `GO-SSRF-001` | high |
| `log` | `GO-LOG-001` | low |
| `deser` | `GO-DESER-001` | medium |
| `outbound` source to `sql`, `command`, `path`, `redirect` or `template` | `GO-CONSUME-001` | medium |

- `outbound` to any other class gives no finding. A command flow with
  `detail: "shell"` says the value reaches a shell.
- A finding is REVIEW when the model is degraded, `resolution` is `name`,
  `via_unknown` is true, the source is `unproven`, or `detail` is
  `content_type_unknown`. The description says which of these applies, and
  names the source, the sink and every hop as `file:line`, plus
  `+<n> more source(s)` when flows were merged. For `unproven` it says that
  untrusted input was not proven to reach the sink.
- OWASP rows exactly as in the spec's mapping table for these ids.

- [ ] **Step 1: Write the failing tests:** every table row (id, severity and
  OWASP tags, with and without an API surface); each REVIEW cause and its text;
  a fully resolved flow with `confidence is None` and its exact hop text; the
  outbound mapping and its exclusions; and ownership with two frameworks, an
  orphan framework and no route (every flow exactly once).
- [ ] **Step 2: Run** them. Expected: fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** this file, `tests/test_go_analyzers.py` and
  `tests/test_owasp_all_rules.py`. Expected: all pass.
- [ ] **Step 5: Commit** `feat(go): taint rules for injection, XSS, path, redirect, SSRF, logs and consumption`

### Task 12: Object rules, and retire the interim checks

**Files:**
- Create: `languages/go/rules_object.py`
- Modify: `languages/go/analyzers.py`, `core/owasp_web.py`, `README.md`,
  `languages/go/README.md`, `tests/test_owasp_all_rules.py`,
  `tests/test_go_analyzers.py`
- Delete: `languages/go/dangerous_sinks.py`, `languages/go/_ts_utils.py`,
  `tests/test_go_dangerous_sinks.py`
- Test: `tests/test_go_rules_object.py`

**Interfaces:**
- Produces: `check(...)` with the same signature and ownership as Task 11.
- `GO-AUTHZ-003` (medium): `identity: none` is reported. `unknown` is REVIEW.
  `compare` and `query` are not reported, unless the flow is `name`-resolved or
  `via_unknown`, which is REVIEW. REVIEW also applies as in Task 11. In a
  degraded scan, a route with an id-like path parameter whose handler cannot be
  resolved, or has no `object_id` flow, is REVIEW, so degraded mode never
  reports less than IDOR-001 did.
- `GO-AUTHZ-005` (medium): a `model_write` flow whose struct (or an embedded
  struct) has a field that is not `binding_hidden` and is named `Role*`,
  `IsAdmin`, `Admin`, `Permissions`, `Balance`, `OwnerID`, `UserID`,
  `Verified` or `Password*`. `type: "map"` is always reported. An unknown
  struct is REVIEW.
- `GO-AUTHZ-006` (medium): a response whose struct is `persisted`, or that
  nests a persisted struct within 3 levels, with a field that is not
  `json_hidden` and is named `Password*`, `*Hash`, `*Token`, `*Secret` or
  `APIKey`. Name matching ignores case. There is one finding per (response,
  struct), and it names the fields.
- OWASP: 003 is `A01`/`A01`/`API1`; 005 and 006 are `A06`/`A04`/`API3`.
- Go no longer emits CMD-001, PATH-001, SSRF-001, REDIRECT-001 or IDOR-001.
  Other languages are unchanged.

- [ ] **Step 1: Write the failing tests:** each identity value, resolved and
  unresolved; the degraded id-route case; each sensitive name and near misses
  (`Passport`, `Hashtag`, `Tokenizer`, `Roles` matches); hidden, embedded and
  nested fields, map writes and an unknown struct; a DTO that is not
  reported; ownership; and that none of the five retired ids appears in any
  Go result, helper or degraded. The Go case in `test_owasp_all_rules.py`
  now checks `GO-AUTHZ-003`.
- [ ] **Step 2: Run** them. Expected: fail.
- [ ] **Step 3: Implement**, delete the interim code, and regenerate the root
  README row with `tests/owasp_inventory.coverage_rows`. In
  `languages/go/README.md`, replace the interim section with the new rules,
  stubs, limited functions and known gaps: gRPC messages are not sources,
  values stored in an object by one request and read in another are not
  traced, XXE and header injection have no rule (with the spec's reasons), and
  `GO-DES-001` is in Plan 3.
- [ ] **Step 4: Run** every `tests/test_go_*.py` and `tests/test_owasp_*.py`.
  Expected: all pass.
- [ ] **Step 5: Commit** `feat(go): object-level rules; retire the interim sink and IDOR checks`

### Task 13: Flow parity, end to end and acceptance

**Files:**
- Create: `tests/test_go_taint_parity.py`
- Modify: `tests/test_go_parity.py` (new apps in its lists),
  `tools/go-ir/README.md`, `languages/go/README.md`

- [ ] **Step 1: Write the parity tests** (`needs_go`). For every `taint_*` app,
  require a helper run that is really `go-ir` and not degraded, and compare
  sinks as `(class, file, line)`:
  - Every sink in `expected_flows.json` is found by the helper.
  - Every one is also found by the degraded front end, as `request` or
    `unproven`, or is in that app's `degraded_misses` list. Entries in that
    list may only be `log`, `xss_*`, `deser` or `model_write` flows that cross
    functions. An entry the front end does find fails the test.
  - No sink marked safe in an app is reported by the helper.
  - Every degraded finding is REVIEW.
- [ ] **Step 2: Write the end-to-end test:** scan the `taint_*` apps with the
  helper, and check that every rule from Tasks 11 and 12 appears at least once,
  that every Go finding has Web 2025 and Web 2021 tags, and that API1, API3,
  API7 and API10 appear. The HTML report of `taint_layers` shows every hop of
  the handler-to-repository SQL flow.
- [ ] **Step 3: Run** both in Docker. If a producer is wrong, fix it and add a
  regression test; do not loosen the test.
- [ ] **Step 4: Acceptance** on three public Go services (gin or echo with
  gorm, chi or net/http with `database/sql`, and one scanned without its
  dependencies). Clone them only into the session scratchpad. Use the network
  only for `git clone --depth 1` and `go mod download`; scan with
  `--network none`, and never run target code. Record scan time, peak memory,
  the number of limited functions, ten hand-checked findings, and five
  hand-picked dangerous calls that the scan must report or be able to justify.
  A missed request-to-sink path, or a crash, blocks the plan. Use the results
  to set the default budget, and to decide whether VTA is worth keeping. Write
  the summary to the shared notes folder, with no names, URLs or paths.
- [ ] **Step 5: Run the full suite.** Expected: only the baseline failures.
- [ ] **Step 6: Commit** `test(go): flow parity, end-to-end coverage and Plan 2 notes`
