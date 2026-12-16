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
	"time"

	"golang.org/x/tools/go/ssa"

	"github.com/appsec-review/go-ir/internal/facts"
	"github.com/appsec-review/go-ir/internal/load"
	"github.com/appsec-review/go-ir/internal/object"
	"github.com/appsec-review/go-ir/internal/routes"
	"github.com/appsec-review/go-ir/internal/ssair"
	"github.com/appsec-review/go-ir/internal/tables"
	"github.com/appsec-review/go-ir/internal/taint"
	"github.com/appsec-review/go-ir/internal/watch"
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
func runFacts(args []string) int { return runFactsTo(os.Stdout, args, nil) }

// defaultTaintPasses is how many rounds over the program the taint engine may take for package-level variables
// that keep changing. A variable fed through a chain of functions needs one round per link.
const defaultTaintPasses = 12

// defaultTaintSeconds is the taint budget of one module when --taint-seconds is not given.
const defaultTaintSeconds = 300

// runFactsTo is runFacts with the output stream and a fault hook (tests only) as parameters.
func runFactsTo(out io.Writer, args []string, fault func(fn *ssa.Function, n int)) int {
	fs := flag.NewFlagSet("facts", flag.ContinueOnError)
	root := fs.String("root", "", "scan root")
	tablesPath := fs.String("tables", "", "path to go_tables.json")
	var skip multiFlag
	fs.Var(&skip, "skip", "directory (relative to root) to leave out; repeatable")
	taintSeconds := fs.Int("taint-seconds", defaultTaintSeconds, "taint time budget per module in seconds (0 is unlimited)")
	taintSteps := fs.Int("taint-steps", 0, "taint step budget (0 is unlimited; for tests)")
	if err := fs.Parse(args); err != nil {
		return 64
	}
	if *root == "" || *tablesPath == "" || *taintSeconds < 0 || *taintSteps < 0 {
		fmt.Fprintln(os.Stderr, "usage: go-ir facts --root R --tables T [--skip DIR]... [--taint-seconds N] [--taint-steps N]")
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
	tout := analyzeTaint(prog, tbl, *taintSeconds, *taintSteps, fault)
	notes = append(notes, tout.Notes...)
	wf := runWatch(prog, tbl)
	notes = append(notes, wf.notes...)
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
		Flows:             tout.Flows,
		Structs:           tout.Structs,
		Responses:         tout.Responses,
		LimitedFunctions:  tout.Limited,
		Calls:             wf.calls,
		Composites:        wf.comps,
		Compares:          wf.cmps,
		Assigns:           wf.asg,
	}
	if err := writeDocument(out, doc); err != nil {
		fmt.Fprintf(os.Stderr, "go-ir: %v\n", err)
		return 1
	}
	return 0
}

// watchFacts is the output of the watch emitter.
type watchFacts struct {
	calls []facts.Call
	comps []facts.Composite
	cmps  []facts.Compare
	asg   []facts.Assign
	notes []string
}

// runWatch extracts the watched calls, composites, comparisons and secret assignments. A panic yields no
// watch facts and the note "watch facts failed: <err>"; the other facts are still printed.
func runWatch(prog *load.Program, tbl *tables.Tables) (out watchFacts) {
	defer func() {
		if rec := recover(); rec != nil {
			out = watchFacts{notes: []string{fmt.Sprintf("watch facts failed: %v", rec)}}
		}
	}()
	out.calls, out.comps, out.cmps, out.asg = watch.Run(prog, tbl)
	return out
}

// analysis is the taint output plus the object facts built from it.
type analysis struct {
	taint.Output
	Structs   []facts.Struct
	Responses []facts.Response
}

// taintBudget turns the flags into a budget. The time limit is per module: a scan root with several modules
// gets that many times the seconds, because one analysis covers them all.
func taintBudget(seconds, steps, modules int) taint.Budget {
	b := taint.Budget{Steps: steps, Passes: defaultTaintPasses}
	if seconds > 0 {
		if modules < 1 {
			modules = 1
		}
		b.Deadline = time.Now().Add(time.Duration(seconds) * time.Duration(modules) * time.Second)
	}
	return b
}

// analyzeTaint builds the SSA program and runs the taint engine. Whatever goes wrong in either, the facts that
// do not depend on it (routes, auth) are still printed: the failure becomes limited functions and a note.
func analyzeTaint(prog *load.Program, tbl *tables.Tables, seconds, steps int, fault func(fn *ssa.Function, n int)) (out analysis) {
	defer func() {
		if rec := recover(); rec != nil {
			out = analysis{Output: taint.Output{Notes: []string{fmt.Sprintf("taint analysis failed: %v", rec)}}}
			for _, f := range prog.Functions() {
				out.Limited = append(out.Limited, facts.LimitedFunction{Function: f.ID, File: f.File, StartLine: f.StartLine,
					EndLine: f.EndLine, Reason: "analysis failed"})
			}
			for _, f := range prog.PackageInitDecls() {
				out.Limited = append(out.Limited, facts.LimitedFunction{Function: f.ID, File: f.File, StartLine: f.StartLine,
					EndLine: f.EndLine, Reason: "analysis failed"})
			}
		}
	}()
	r := ssair.Build(prog)
	// the clock starts when the engine does: building the SSA program is not part of the taint budget
	out.Output = taint.Analyze(r, tbl, taint.Options{Budget: taintBudget(seconds, steps, len(prog.Modules)), BeforeAnalyze: fault})
	out.Notes = append(append([]string{}, r.Notes...), out.Notes...)
	return addObjects(r, tbl, out)
}

// addObjects adds the object facts. A failure keeps the taint facts, drops the object facts and lists every
// function as limited (the object analysis cannot say which it covered), so nothing passes as clean.
func addObjects(r *ssair.Result, tbl *tables.Tables, in analysis) (out analysis) {
	defer func() {
		if rec := recover(); rec != nil {
			out = in
			out.Output = taint.LimitAll(r, in.Output, "analysis failed", fmt.Sprintf("object analysis: %v", rec))
		}
	}()
	res := object.Run(r, in.Result, tbl)
	out = in
	out.Flows = append(append([]facts.Flow(nil), in.Flows...), res.Flows...)
	taint.SortFlows(out.Flows)
	out.Structs, out.Responses = res.Structs, res.Responses
	out.Notes = append(append([]string(nil), in.Notes...), res.Notes...)
	return out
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
