package taint

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/appsec-review/go-ir/internal/load"
	"github.com/appsec-review/go-ir/internal/ssair"
)

// expectedFlow is the comparable part of a fact flow in expected_flows.json (hops are not pinned).
type expectedFlow struct {
	Class  string `json:"class"`
	Source struct {
		Kind string `json:"kind"`
		API  string `json:"api"`
		File string `json:"file"`
		Line int    `json:"line"`
	} `json:"source"`
	Sink struct {
		API      string  `json:"api"`
		File     string  `json:"file"`
		Line     int     `json:"line"`
		Arg      *int    `json:"arg"`
		Function *string `json:"function"`
	} `json:"sink"`
	ViaUnknown bool    `json:"via_unknown"`
	Detail     *string `json:"detail"`
	Resolution string  `json:"resolution"`
}

func appRoot(t *testing.T, app string) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", "..", "..", "..", "tests", "fixtures", "go", "apps", app))
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func analyzeApp(t *testing.T, app string) Output {
	t.Helper()
	hermetic(t)
	prog, err := load.Load(appRoot(t, app), nil)
	if err != nil {
		t.Fatal(err)
	}
	r := ssair.Build(prog)
	return Analyze(r, loadTables(t), Options{})
}

func flowsAsExpected(t *testing.T, out Output) []expectedFlow {
	t.Helper()
	b, err := json.Marshal(out.Flows)
	if err != nil {
		t.Fatal(err)
	}
	var fl []expectedFlow
	if err := json.Unmarshal(b, &fl); err != nil {
		t.Fatal(err)
	}
	return fl
}

// The vulnerable handlers of taint_sinks give exactly the flows of expected_flows.json; no safe handler appears.
func TestSinksFixtureMatchesExpectedFlows(t *testing.T) {
	out := analyzeApp(t, "taint_sinks")
	if len(out.Limited) != 0 || len(out.Notes) != 0 {
		t.Fatalf("limited %v notes %v", out.Limited, out.Notes)
	}
	got := flowsAsExpected(t, out)
	path := filepath.Join(appRoot(t, "taint_sinks"), "expected_flows.json")
	if os.Getenv("GO_IR_WRITE_EXPECTED") == "1" {
		b, _ := json.MarshalIndent(got, "", "  ")
		if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var want []expectedFlow
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	gj, _ := json.MarshalIndent(got, "", " ")
	wj, _ := json.MarshalIndent(want, "", " ")
	if string(gj) != string(wj) {
		t.Errorf("flows differ from expected_flows.json (got %d, want %d)", len(got), len(want))
	}
	for _, f := range got {
		if f.Sink.Function == nil || !strings.Contains(*f.Sink.Function, "Vuln") {
			t.Errorf("flow outside a vulnerable handler: %+v", f.Sink)
		}
	}
	vuln := map[string]bool{}
	for _, f := range got {
		vuln[*f.Sink.Function] = true
	}
	if len(vuln) < 20 {
		t.Errorf("only %d vulnerable handlers reported", len(vuln))
	}
}

// Every function whose name says it is safe is analysed (not limited) and has no flow.
func TestSinksFixtureSafeHandlersAreAnalysed(t *testing.T) {
	hermetic(t)
	prog, err := load.Load(appRoot(t, "taint_sinks"), nil)
	if err != nil {
		t.Fatal(err)
	}
	r := ssair.Build(prog)
	res := Run(r, loadTables(t), Budget{})
	n := 0
	for _, fn := range r.Funcs {
		id, _ := r.DeclID(fn)
		if !strings.Contains(id, ".Safe") {
			continue
		}
		n++
		if res.Facts.m[fn] == nil {
			t.Errorf("%s was not analysed", id)
		}
	}
	if n < 20 {
		t.Errorf("only %d safe handlers found", n)
	}
	for _, f := range Emit(r, res, loadTables(t)) {
		if f.Sink.Function != nil && strings.Contains(*f.Sink.Function, ".Safe") {
			t.Errorf("safe handler reported: %+v", f.Sink)
		}
	}
}

// taint_nodeps has no vendored dependencies: every flow is by name, and nothing is limited.
func TestNodepsFlowsAreByName(t *testing.T) {
	out := analyzeApp(t, "taint_nodeps")
	if len(out.Flows) == 0 {
		t.Fatal("no flows")
	}
	for _, f := range out.Flows {
		if f.Resolution != "name" {
			t.Errorf("flow %s %s:%d has resolution %q", f.Class, f.Sink.File, f.Sink.Line, f.Resolution)
		}
	}
	if len(out.Limited) != 0 {
		t.Errorf("limited: %v", out.Limited)
	}
}
