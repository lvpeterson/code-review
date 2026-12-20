# go-ir

Go front end for the Go analyzers. A Go program built on `go/packages` that
prints facts (routers, routes, middleware, functions) as JSON; the Python
package under `languages/go/` consumes them. Fact schema v4.

CLI contract: `go-ir probe` and `go-ir facts --root R --tables T [--skip DIR]...`
print one JSON document on stdout (fact schema v4, `languages/go/data/facts.schema.json`);
diagnostics go in the document, not the exit code. Exit codes: 0 success, 1 the JSON
could not be written, 2 the tables or root could not be read or loaded, 3 Go
could not be queried (`probe`), 64 usage error. The helper runs hermetically (no
network, no target code executed); Python builds that environment in
`languages/go/helper.py`.

Commands:

- `go-ir probe` -- prints `{"schema_version": 4, "go_version": "...", "ok": true}`;
  exit 3 if `go env GOVERSION` fails.
- `go-ir facts --root R --tables T [--skip DIR]... [--taint-seconds N] [--taint-steps N]` -- loads every Go module under
  R (`go.mod` outside `vendor/`, `testdata/` and hidden directories; one load
  from R when it has a `go.work`) with `go/packages` and prints the fact
  document: modules, functions, unresolved modules (imports that did not
  resolve, mapped to module paths), load diagnostics, and routers, routes,
  middleware uses and root wrappers for net/http, gin, echo, chi, gorilla/mux,
  fiber and gRPC (`internal/routes`). Router values are followed without SSA
  through locals, struct fields, package variables, function parameters (every
  call site must pass the same known router, else the router is `complete:
  false`) and returned routers. `seq` numbers registrations per router tree by a
  depth-first walk from the creating function (the init functions and main for a
  package variable); it is null for a registration reached by more than one path
  or from a loop, goroutine, deferred call or function literal. Where a module
  did not resolve, routers are found by import alias and declarations and carry
  `resolution: "name"`. Load errors never change the exit code; `_test.go` and
  generated files are loaded but yield no routes, and `_test.go` functions are
  not listed.

  `internal/mw` fills the analysis fields of those facts: middleware behaviour
  (`denies`, `never_denies`, `fail_open`, `unknown`), `reads_credentials`, `fail_open` (GO-ERR-004: true when
  the error that lets the request through comes from a token parse or session lookup row, resolved by type, and the
  proof holds only on the branch that tests the error or directly after it; false for
  `denies` and `never_denies`; null otherwise), the
  reason, and per route `handler_auth`, `response_kind` and `extra_params`. It
  runs the same algorithm as the degraded front end (a deny exit counts as
  `denies` only when its branch condition derives from credential data), with
  deny helpers resolved one call level across packages through the type
  information. A middleware whose body is not in the program (a library, an
  unresolved name) keeps `behaviour: null` so the Python side consults its
  catalog; a factory is classified on the handler literal it returns.

Requirements: Go 1.26 or newer (the older of the two supported releases).
`golang.org/x/tools` v0.53.0 is the newest tag whose `go` directive is at most
1.26 (it declares 1.26.0); it is vendored under `vendor/` together with
`golang.org/x/mod` and `golang.org/x/sync`, so builds and tests need no
network (`go build -mod=vendor`). To update: run `go get golang.org/x/tools@<tag>
&& go mod tidy && go mod vendor` in this directory with network access, once.

Synthetic apps for the tests live under `tests/fixtures/go/apps/`; each has
stub vendor packages (real import paths, only the symbols the app uses) so it
type-checks offline.

## Bundled stubs and the SSA build

`internal/ssair` builds SSA for the module packages. A module package whose
imports do not resolve (a library that is not vendored or downloaded) is
type-checked again, in dependency order, with this importer: a re-checked module
package; a loaded package that has source (a real package always wins); a
bundled stub from `internal/stubs/_src`; an empty package. A module package
that imports a re-checked one is re-checked too, so every type has one identity.
The stubs are declaration-only stand-ins written by hand from each library's
public API (bodies are `panic("stub")`, no library code is copied) for the
libraries named in the taint catalog; a path with another major version has no
stub. They are never used for route or auth facts, and a flow that depends on one
is by name only. `stubs.StdImports()` is added to the load patterns so stubs and
the target share one `*types.Package` per standard package.

After that check, on a copy of the syntax (the loaded one is never changed), a
function whose span holds a type error, or whose types mention an invalid type
or an invalid package-level type, loses its body (or its declaration, when its
signature is bad); bad package-level initialisers become declarations without a
value; a bad constant group is dropped whole. Every such function is listed as
limited (`types unresolved`) and a note says `taint limited to single functions
in: <packages>`. A package that still cannot be built (syntax errors) has all
its functions limited. A panic while creating, building or collecting one
package limits and names only that package (`analysis failed`).

## Taint flows, sink conditions and budgets

`facts` also prints `flows` and `limited_functions` (`internal/taint`). `taint.Emit` turns the engine's flows into
fact flows, sorted by sink file, sink line, class, source file and source line. Each catalog sink row has a `when`
condition; a flow is removed only when the condition is PROVEN not to apply, and whatever cannot be decided keeps
the flow:

- `string_only` (gorm, squirrel): applies when the first condition argument is a string, or an interface whose
  value is not provably something else (a struct, map, number).
- `map_keys` (squirrel `SetMap`): only the keys are SQL; a map literal with constant keys is dropped.
- `select_columns` (gorm `Select`): the variadic arguments are bound when the constant first argument has as many
  `?` as there are arguments, or `@name` placeholders.
- `limit_arg` (class `alloc`: database/sql, sqlx, pgx, gorm `Raw`/`Exec`): `query_arg` is the SQL text and `args` the
  variadic arguments after it. The flow applies only to the argument that lines up with a `LIMIT ?` or `LIMIT $n`
  of a constant query (a literal row count, `LIMIT ALL` and a query without LIMIT give none); a LIMIT whose position
  cannot be told keeps every argument with `via_unknown`. The `alloc` class
  is solved on its own: `run` makes two solves over the same SSA. The main solve cleans `alloc` at every source and has
  no alloc sink; the alloc solve has only alloc sinks and the `alloc` bit, with every other class cleaned at the
  source, and its flows are merged in the stable order (`limited_functions` is the union; a stop of the alloc solve
  keeps the flows of the main one). The grade is decided at the sink from the SSA value (see GO-RES-004 in
  `languages/go/README.md`, `internal/taint/alloc_prove.go`): CLEAR when it is proven small (no flow), SEEN when a
  limit check was seen on the way (`detail` `alloc_bound_seen`, `alloc_bound_large:<N>` for a constant above
  `alloc_max_bound`, `alloc_negative_limit` when only the lower bound of a query limit is missing; low severity,
  REVIEW), else NONE. `strconv.Atoi` does not clean `alloc`. In the alloc solve a module closure passed to a function
  without a body counts as called there with its captured values.
  `make` (length, capacity, map reserve, channel size) is an `alloc` sink handled in the engine, api `make`.
- `shell_aware` (`os/exec`): never removes a flow; `detail: "shell"` when the program is `sh`, `bash`, `cmd`,
  `powershell` or `pwsh` and a non-constant argument follows a constant `-c`, `/c` or `-Command`.
- `html_response`: dropped only when the same function sets a constant non-HTML content type (`Header().Set`,
  gin `Header`, fiber `Set`/`Type`) on every path before the write, nothing wrote to the response before it and
  nothing in between passes the response to other code. A constant HTML type keeps the flow with `detail: null`;
  anything else (none, another function, not constant) keeps it with `detail: "content_type_unknown"`.
  `Add` and `Del` of Content-Type never count; a type set by the call itself (`Blob`, `Data`) proves nothing,
  because the frameworks keep an earlier header.
- `response_writer` (`fmt.Fprint*`, `io.WriteString`, `text/template` `Execute*`): dropped when the writer is
  provably a file, buffer or builder. `fmt.Fprint*` and `io.WriteString` must also pass `html_response`.
- `interface_target` (`gob`, `yaml.v2`): kept when the target type holds an interface at any depth (or has its own
  decoder); an undetermined target keeps the flow with `via_unknown`; every kept yaml flow is `via_unknown`.
- `nosql_filter` (mongo, mgo): dropped only for a literal document (map, list or struct) with constant keys, no
  `$where`, `$expr`, `$function` or `$accumulator` key at any depth, and only scalar values.
- `location_header`: a constant header name other than `Location` drops the flow; a name that is not constant keeps
  it with `via_unknown`.

`--taint-seconds N` (default 300, 0 is unlimited) is the time budget per module (a scan root with several modules
gets N seconds for each); `--taint-steps N` (default 0, unlimited) limits solver steps and is meant for tests.
`languages/go/helper.py` passes 300, or `CODE_REVIEW_GO_TAINT_SECONDS` when it is a whole number of 0 or more;
anything else falls back to 300 with a warning. When a budget runs out, the flows already found are kept, every
function in an unfinished component and its callers is listed in `limited_functions` (`taint budget reached`) and
one note names their packages. A panic in the build or the solver does the same with the reason `analysis failed`.
Routes and auth facts are still printed and the exit code stays 0.

### What a limited function means

A limited function is one the helper did not (fully) analyse: `types unresolved` (a type error, or an import that
is neither vendored nor stubbed), `taint budget reached` (the time or step budget ran out in its component or in a
callee) or `analysis failed` (a panic). The helper prints no flow that starts or ends in it, and it prints no
flow into an analysed callee whose only callers are limited. The Python side never treats that as "safe": it runs
the single-function front end over the limited function, adds its flows as `unproven` or by-name REVIEW flows, and
names the function in a scan note. A value that crosses a limited function in either direction is REVIEW. The
default budget is 300 seconds per module, enough for every synthetic app in `tests/fixtures/go/apps` in about two
seconds each; a service whose scan runs out of budget reports the unfinished functions as limited rather than
failing, and `CODE_REVIEW_GO_TAINT_SECONDS` raises or lowers it (0 is unlimited).

## Tests

Go is not required on the dev machine. The Docker loop builds `golang:1.26`
with Python and runs the Go tests plus pytest with the network disabled:

    tools/go-ir/test-in-docker.sh [pytest args]
    tools/go-ir/test-in-docker.ps1 [pytest args]

`tests/test_go_parity.py` runs every synthetic app through the helper and the
degraded front end and checks that neither producer calls a route protected
where the other disagrees. `tests/test_go_taint_parity.py` does the same for the
`taint_*` apps and their flows: the helper must find exactly the sinks in the app's
hand-kept `expected_flows.json` and none of the safe ones in `parity.json`, the
front end must find every one of them (as `request` or `unproven`), and the real
scan and HTML report must show every rule, its OWASP tags and every hop.

Go-dependent pytest tests carry the `needs_go` marker and skip when `go` is
not on PATH.

The runner passes `-p 1` to `go test`: the `routes` package's tests exceeded
10 GB of memory when several packages ran in parallel, so packages run one at a
time, with `-parallel 2` inside a package. The container is also capped
(`-m`, default 14g, override with `GO_IR_TEST_MEMORY`) and Go is held to
`GOMEMLIMIT=5GiB` with `GOGC=50`, so the `routes` tests finish instead of being
killed. Docker Desktop needs at least that much memory assigned to its VM.
