# go-ir

Go front end for the Go analyzers. A Go program built on `go/packages` that
prints facts (routers, routes, middleware, functions) as JSON; the Python
package under `languages/go/` consumes them. Fact schema v1.

Commands:

- `go-ir probe` -- prints `{"schema_version": 1, "go_version": "...", "ok": true}`;
  exit 3 if `go env GOVERSION` fails.
- `go-ir facts --root R --tables T [--skip DIR]...` -- loads every Go module under
  R (`go.mod` outside `vendor/`, `testdata/` and hidden directories; one load
  from R when it has a `go.work`) with `go/packages` and prints the fact
  document: modules, functions, unresolved modules (imports that did not
  resolve, mapped to module paths) and load diagnostics. Routers and routes
  arrive in a later task and are empty for now. Load errors never change the
  exit code; `_test.go` files are loaded but their functions are not listed.

Requirements: Go 1.26 or newer (the older of the two supported releases).
`golang.org/x/tools` v0.53.0 is the newest tag whose `go` directive is at most
1.26 (it declares 1.26.0); it is vendored under `vendor/` together with
`golang.org/x/mod` and `golang.org/x/sync`, so builds and tests need no
network (`go build -mod=vendor`). To update: run `go get golang.org/x/tools@<tag>
&& go mod tidy && go mod vendor` in this directory with network access, once.

Synthetic apps for the tests live under `tests/fixtures/go/apps/`; each has
stub vendor packages (real import paths, only the symbols the app uses) so it
type-checks offline.

## Tests

Go is not required on the dev machine. The Docker loop builds `golang:1.26`
with Python and runs the Go tests plus pytest with the network disabled:

    tools/go-ir/test-in-docker.sh [pytest args]
    tools/go-ir/test-in-docker.ps1 [pytest args]

Go-dependent pytest tests carry the `needs_go` marker and skip when `go` is
not on PATH.
