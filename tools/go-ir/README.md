# go-ir

Go front end for the Go analyzers. A Go program built on `go/packages` that
prints facts (routers, routes, middleware, functions) as JSON; the Python
package under `languages/go/` consumes them. Fact schema v1.

CLI contract: `go-ir probe` and `go-ir facts --root R --tables T [--skip DIR]...`
print one JSON document on stdout (fact schema v1, `languages/go/data/facts.schema.json`);
diagnostics go in the document, not the exit code. Exit codes: 0 success, 1 the JSON
could not be written, 2 the tables or root could not be read or loaded, 3 Go
could not be queried (`probe`), 64 usage error. The helper runs hermetically (no
network, no target code executed); Python builds that environment in
`languages/go/helper.py`.

Commands:

- `go-ir probe` -- prints `{"schema_version": 1, "go_version": "...", "ok": true}`;
  exit 3 if `go env GOVERSION` fails.
- `go-ir facts --root R --tables T [--skip DIR]...` -- loads every Go module under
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
  (`denies`, `never_denies`, `fail_open`, `unknown`), `reads_credentials`, the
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

## Tests

Go is not required on the dev machine. The Docker loop builds `golang:1.26`
with Python and runs the Go tests plus pytest with the network disabled:

    tools/go-ir/test-in-docker.sh [pytest args]
    tools/go-ir/test-in-docker.ps1 [pytest args]

`tests/test_go_parity.py` runs every synthetic app through the helper and the
degraded front end and checks that neither producer calls a route protected
where the other disagrees.

Go-dependent pytest tests carry the `needs_go` marker and skip when `go` is
not on PATH.

The runner passes `-p 1` to `go test`: the `routes` package's tests exceeded
10 GB of memory when several packages ran in parallel, so packages run one at a
time, with `-parallel 2` inside a package. The container is also capped
(`-m`, default 14g, override with `GO_IR_TEST_MEMORY`) and Go is held to
`GOMEMLIMIT=5GiB` with `GOGC=50`, so the `routes` tests finish instead of being
killed. Docker Desktop needs at least that much memory assigned to its VM.
