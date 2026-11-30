// Command go-ir is the Go front end of the appsec-review scanner. It prints
// facts about a Go module as JSON for the Python package to consume.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"

	"github.com/appsec-review/go-ir/internal/facts"
	"github.com/appsec-review/go-ir/internal/load"
	"github.com/appsec-review/go-ir/internal/routes"
	"github.com/appsec-review/go-ir/internal/tables"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: go-ir probe | facts --root R --tables T [--skip DIR]...")
		os.Exit(64)
	}
	switch os.Args[1] {
	case "probe":
		os.Exit(probe())
	case "facts":
		os.Exit(runFacts(os.Args[2:]))
	default:
		fmt.Fprintf(os.Stderr, "go-ir: unknown command %q\n", os.Args[1])
		os.Exit(64)
	}
}

func probe() int {
	cmd := exec.Command("go", "env", "GOVERSION")
	cmd.Env = load.Env(false)
	out, err := cmd.Output()
	if err != nil {
		fmt.Fprintf(os.Stderr, "go-ir: `go env GOVERSION` failed: %v\n", err)
		return 3
	}
	doc := facts.Probe{
		SchemaVersion: facts.SchemaVersion,
		GoVersion:     strings.TrimSpace(string(out)),
		OK:            true,
	}
	if err := json.NewEncoder(os.Stdout).Encode(doc); err != nil {
		fmt.Fprintf(os.Stderr, "go-ir: %v\n", err)
		return 1
	}
	return 0
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

// runFacts prints the fact document for the modules under --root. Load
// problems become diagnostics; the exit code is 0 unless the command line or
// the tables file is unusable.
func runFacts(args []string) int {
	fs := flag.NewFlagSet("facts", flag.ContinueOnError)
	root := fs.String("root", "", "scan root")
	tablesPath := fs.String("tables", "", "path to go_tables.json")
	var skip multiFlag
	fs.Var(&skip, "skip", "directory (relative to root) to leave out; repeatable")
	if err := fs.Parse(args); err != nil {
		return 64
	}
	if *root == "" || *tablesPath == "" {
		fmt.Fprintln(os.Stderr, "usage: go-ir facts --root R --tables T [--skip DIR]...")
		return 64
	}
	tbl, err := tables.Read(*tablesPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "go-ir: %v\n", err)
		return 2
	}
	prog, err := load.Load(*root, skip)
	if err != nil {
		fmt.Fprintf(os.Stderr, "go-ir: %v\n", err)
		return 2
	}
	gv := goVersion()
	funcs := prog.Functions()
	rs := routes.Extract(prog, tbl)
	notes := append(append([]string{}, prog.Notes...), rs.Notes...)
	doc := facts.Document{
		SchemaVersion:     facts.SchemaVersion,
		Producer:          "go-ir",
		GoVersion:         &gv,
		Modules:           orEmpty(prog.Modules),
		UnresolvedModules: orEmpty(prog.Unresolved),
		Diagnostics:       orEmpty(prog.Diagnostics),
		Functions:         orEmpty(funcs),
		Routers:           orEmpty(rs.Routers),
		Routes:            orEmpty(rs.Routes),
		MiddlewareUses:    orEmpty(rs.Uses),
		RootWrappers:      orEmpty(rs.Wrappers),
		Notes:             orEmpty(notes),
	}
	if err := writeDocument(os.Stdout, doc); err != nil {
		fmt.Fprintf(os.Stderr, "go-ir: %v\n", err)
		return 1
	}
	return 0
}

// writeDocument encodes the fact document with every array present, never null.
func writeDocument(w io.Writer, doc facts.Document) error {
	doc.Normalize()
	return json.NewEncoder(w).Encode(doc)
}

func orEmpty[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func goVersion() string {
	cmd := exec.Command("go", "env", "GOVERSION")
	cmd.Env = load.Env(false)
	if out, err := cmd.Output(); err == nil {
		if v := strings.TrimSpace(string(out)); v != "" {
			return v
		}
	}
	return runtime.Version()
}
