# go-ir

Go front end for the Go analyzers. A Go program built on `go/packages` that
prints facts (routers, routes, middleware, functions) as JSON; the Python
package under `languages/go/` consumes them. Fact schema v1.

Commands:

- `go-ir probe` -- prints `{"schema_version": 1, "go_version": "...", "ok": true}`;
  exit 3 if `go env GOVERSION` fails.

Requirements: Go 1.26 or newer (the older of the two supported releases).
`golang.org/x/tools` is added and vendored in a later task; its chosen tag is
recorded here and in `go.mod` when that happens.

## Tests

Go is not required on the dev machine. The Docker loop builds `golang:1.26`
with Python and runs the Go tests plus pytest with the network disabled:

    tools/go-ir/test-in-docker.sh [pytest args]
    tools/go-ir/test-in-docker.ps1 [pytest args]

Go-dependent pytest tests carry the `needs_go` marker and skip when `go` is
not on PATH.
