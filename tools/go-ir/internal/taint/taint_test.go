package taint

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"golang.org/x/tools/go/ssa"

	"github.com/appsec-review/go-ir/internal/load"
	"github.com/appsec-review/go-ir/internal/ssair"
)

func TestFlows(t *testing.T) {
	l := sharedModule(t)
	if len(l.r.Limited) != 0 {
		t.Fatalf("case module has limited functions (a case does not compile?): %v\ndiagnostics: %v", l.r.Limited, l.prog.Diagnostics)
	}
	for _, c := range cases() {
		c := c
		t.Run(c.name, func(t *testing.T) {
			got := gotKeys(l.res, "cases/"+c.name+"/")
			want := wantKeys(t, l, c)
			if d := diff(got, want); d != "" {
				t.Errorf("flow set differs:\n%s", d)
			}
			for _, w := range c.want {
				if w.hops == nil {
					continue
				}
				var hit bool
				for _, f := range l.res.Flows {
					if !strings.HasPrefix(f.Sink.File, "cases/"+c.name+"/") {
						continue
					}
					var wantHops []string
					for _, m := range w.hops {
						wantHops = append(wantHops, l.marker[c.name][m])
					}
					if strings.Join(hopStrings(f), ",") == strings.Join(wantHops, ",") {
						hit = true
					}
				}
				if !hit {
					t.Errorf("no flow with hops %v", w.hops)
				}
			}
		})
	}
}

// A flow's other fields: source kind, sink api, arg index, function ids.
func TestFlowFields(t *testing.T) {
	l := sharedModule(t)
	var f *Flow
	for i := range l.res.Flows {
		if l.res.Flows[i].Sink.File == "cases/direct/x.go" {
			f = &l.res.Flows[i]
		}
	}
	if f == nil {
		t.Fatal("no flow in case direct")
	}
	if f.Class != "sql" || f.Source.Kind != "request" || f.Source.API != "(*http.Request).FormValue" ||
		f.Sink.API != "(*sql.DB).Query" || f.Sink.Arg == nil || *f.Sink.Arg != 0 {
		t.Errorf("unexpected flow fields: %+v source %+v sink %+v", f, f.Source, f.Sink)
	}
	if f.Source.Name == nil || *f.Source.Name != "q" {
		t.Errorf("source name = %v, want q", f.Source.Name)
	}
	if f.Sink.Function == nil || *f.Sink.Function != "example.test/flows/cases/direct.H" {
		t.Errorf("sink function = %v", f.Sink.Function)
	}
	if f.Resolution != "type" || f.ViaUnknown || len(f.Hops) != 0 {
		t.Errorf("resolution %q unknown %v hops %v", f.Resolution, f.ViaUnknown, f.Hops)
	}
}

// Values.Labels is what Task 8 reads: the request value carries one source label with no cleaning.
func TestValuesLabels(t *testing.T) {
	l := sharedModule(t)
	var h *ssa.Function
	for _, fn := range l.r.Funcs {
		if id, cl := l.r.DeclID(fn); id == "example.test/flows/cases/direct.H" && cl == 0 {
			h = fn
		}
	}
	if h == nil {
		t.Fatal("direct.H not built")
	}
	var call *ssa.Call
	for _, b := range h.Blocks {
		for _, in := range b.Instrs {
			if c, ok := in.(*ssa.Call); ok && c.Common().Value.Name() == "FormValue" {
				call = c
			}
		}
	}
	if call == nil {
		for _, b := range h.Blocks {
			for _, in := range b.Instrs {
				if c, ok := in.(*ssa.Call); ok && c.Common().Method != nil && c.Common().Method.Name() == "FormValue" {
					call = c
				}
				if c, ok := in.(*ssa.Call); ok && c.Common().StaticCallee() != nil && c.Common().StaticCallee().Name() == "FormValue" {
					call = c
				}
			}
		}
	}
	if call == nil {
		t.Fatal("no FormValue call")
	}
	ls := l.res.Facts.Labels(call)
	if len(ls) != 1 || ls[0].Origin == nil || ls[0].Origin.Kind != OriginSource || ls[0].Path != "" || ls[0].Cleaned&^bitAlloc != 0 || ls[0].ViaUnknown {
		t.Errorf("labels of the request value: %+v", ls)
	}
	if l.res.Facts.Labels(h.Params[0]) == nil {
		t.Log("parameter has no labels (concrete labels only)")
	}
}

func TestRunTwiceIsIdentical(t *testing.T) {
	l := sharedModule(t)
	dump := func(r *Result) string {
		b, err := json.Marshal(r.Flows)
		if err != nil {
			t.Fatal(err)
		}
		lim, _ := json.Marshal(r.Limited)
		return string(b) + string(lim)
	}
	a := dump(l.res)
	if len(l.res.Flows) < 30 {
		t.Fatalf("only %d flows: the comparison would be trivial", len(l.res.Flows))
	}
	for i := 0; i < 2; i++ {
		if b := dump(Run(l.r, l.tb, Budget{})); a != b {
			t.Fatalf("run %d differs from the first run", i+2)
		}
	}
}

// With a deadline in the past nothing can finish: every declared function is listed, none is dropped.
func TestBudgetDeadlineListsEveryFunction(t *testing.T) {
	l := sharedModule(t)
	res := Run(l.r, l.tb, Budget{Deadline: inPast()})
	got := map[string]bool{}
	for _, lf := range res.Limited {
		if lf.Reason != "taint budget reached" {
			t.Errorf("reason %q", lf.Reason)
		}
		got[lf.Function] = true
	}
	for id := range declIDs(l) {
		if !got[id] {
			t.Errorf("function %s is not listed as limited", id)
		}
	}
	checkNothingDropped(t, l, res)
	if len(res.Flows) != 0 {
		t.Errorf("flows found with no time: %d", len(res.Flows))
	}
}

// A step budget: flows found are a subset of the full run, and a caller of a limited function is limited.
func TestBudgetSteps(t *testing.T) {
	l := sharedModule(t)
	full := map[string]bool{}
	for _, k := range gotKeys(l.res, "") {
		full[k] = true
	}
	if len(l.res.Limited) != 0 {
		t.Fatalf("unlimited run has limited functions: %v", l.res.Limited)
	}
	sawLimited, sawPartial := false, false
	for _, steps := range []int{1, 100, 400, 1500, 4000} {
		res := Run(l.r, l.tb, Budget{Steps: steps})
		lim := map[string]bool{}
		for _, lf := range res.Limited {
			lim[lf.Function] = true
		}
		if len(lim) > 0 {
			sawLimited = true
		}
		if len(res.Flows) > 0 && len(lim) > 0 {
			sawPartial = true
		}
		for _, k := range gotKeys(res, "") {
			if !full[k] {
				t.Errorf("steps %d: flow not in the full run: %s", steps, k)
			}
		}
		for _, fn := range l.r.Funcs {
			id, _ := l.r.DeclID(fn)
			for _, c := range staticModuleCallees(fn) {
				cid, _ := l.r.DeclID(c)
				if cid != "" && id != "" && lim[cid] && !lim[id] {
					t.Errorf("steps %d: %s calls limited %s but is not limited", steps, id, cid)
				}
			}
		}
		checkNothingDropped(t, l, res)
		if steps == 1 && len(lim) == 0 {
			t.Error("a one-step budget limited nothing")
		}
	}
	if !sawLimited {
		t.Error("no budget limited anything")
	}
	if !sawPartial {
		t.Log("no step budget gave both flows and limited functions")
	}
}

func fastHTTPFiles() map[string]string {
	return map[string]string{
		"go.mod": "module example.test/fh\n\ngo 1.26\n\nrequire (\n\tgithub.com/gofiber/fiber/v2 v2.52.0\n\tgithub.com/valyala/fasthttp v1.50.0\n)\n",
		"vendor/modules.txt": "# github.com/gofiber/fiber/v2 v2.52.0\n## explicit; go 1.26\ngithub.com/gofiber/fiber/v2\n" +
			"# github.com/valyala/fasthttp v1.50.0\n## explicit; go 1.26\ngithub.com/valyala/fasthttp\n",
		"vendor/github.com/valyala/fasthttp/f.go": `package fasthttp

type Request struct{ raw []byte }

// Raw has no catalog row.
func (r *Request) Raw() []byte { return r.raw }
`,
		"vendor/github.com/gofiber/fiber/v2/f.go": `package fiber

import "github.com/valyala/fasthttp"

type Ctx struct{}

func (c *Ctx) Request() *fasthttp.Request { return nil }
`,
		"cases/app/x.go": `package app

import (
	"time"
	"database/sql"

	"github.com/gofiber/fiber/v2"
)

var db *sql.DB

func H(c *fiber.Ctx) error {
	req := c.Request() // @src
	raw := req.Raw()
	db.Query(string(raw)) // @sink
	return nil
}
`,
	}
}

// Data read through a tainted fasthttp object stays tainted, and is not a via_unknown flow.
func TestFastHTTPObjectStaysTainted(t *testing.T) {
	files := fastHTTPFiles()
	l := buildModule(t, "fh", files, Budget{})
	if len(l.r.Limited) != 0 {
		t.Fatalf("limited: %v diagnostics: %v", l.r.Limited, l.prog.Diagnostics)
	}
	got := gotKeys(l.res, "cases/app/")
	want := []string{flowText("sql", l.marker["app"]["src"], l.marker["app"]["sink"], false, "type")}
	if d := diff(got, want); d != "" {
		t.Errorf("flow set differs:\n%s", d)
	}
}

// The real fixture app: handler -> repository, directly and through the service. One flow, shortest hops.
func TestLayersFixture(t *testing.T) {
	hermetic(t)
	root, err := filepath.Abs(filepath.Join("..", "..", "..", "..", "tests", "fixtures", "go", "apps", "taint_layers"))
	if err != nil {
		t.Fatal(err)
	}
	prog, err := load.Load(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := ssair.Build(prog)
	res := Run(r, loadTables(t), Budget{})
	line := func(file, sub string) int {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(file)))
		if err != nil {
			t.Fatal(err)
		}
		for i, l := range strings.Split(string(b), "\n") {
			if strings.Contains(l, sub) {
				return i + 1
			}
		}
		t.Fatalf("%q not in %s", sub, file)
		return 0
	}
	if len(res.Flows) != 1 {
		t.Fatalf("flows = %d, want 1: %+v", len(res.Flows), res.Flows)
	}
	f := res.Flows[0]
	if f.Class != "sql" || f.Source.File != "handler/handler.go" || f.Source.Line != line("handler/handler.go", `Get("name")`) ||
		f.Sink.File != "repository/repository.go" || f.Sink.Line != line("repository/repository.go", "db.Query(") {
		t.Errorf("flow: %+v %+v %+v", f, f.Source, f.Sink)
	}
	want := []string{"handler/handler.go:" + itoa(line("handler/handler.go", "_ = repository.FindByName"))}
	if strings.Join(hopStrings(f), ",") != strings.Join(want, ",") {
		t.Errorf("hops = %v, want %v", hopStrings(f), want)
	}
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// Per-program data lives in Program.Aux or in per-run values: the package has no package-level variable.
func TestNoPackageLevelVariables(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	for _, e := range entries {
		n := e.Name()
		if !strings.HasSuffix(n, ".go") || strings.HasSuffix(n, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), n, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			if g, ok := d.(*ast.GenDecl); ok && g.Tok == token.VAR {
				for _, s := range g.Specs {
					for _, id := range s.(*ast.ValueSpec).Names {
						if id.Name != "_" {
							found = append(found, n+": "+id.Name)
						}
					}
				}
			}
		}
	}
	sort.Strings(found)
	if len(found) > 0 {
		t.Errorf("package-level variables: %v", found)
	}
}

// The engine finishes on real apps: no panic, nothing limited by the engine itself, flows listed in order.
func TestFixtureAppsRun(t *testing.T) {
	for _, app := range []string{"gin", "echo", "fiber", "chi", "gorillamux", "nethttp", "grpcsvc", "taint_nodeps", "workspace"} {
		app := app
		t.Run(app, func(t *testing.T) {
			hermetic(t)
			root, err := filepath.Abs(filepath.Join("..", "..", "..", "..", "tests", "fixtures", "go", "apps", app))
			if err != nil {
				t.Fatal(err)
			}
			prog, err := load.Load(root, nil)
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			res := Run(ssair.Build(prog), loadTables(t), Budget{})
			if res.Panic != "" {
				t.Fatalf("panic: %s", res.Panic)
			}
			if len(res.Limited) != 0 {
				t.Errorf("limited by the engine: %v", res.Limited)
			}
			t.Logf("%s: %d flows in %s", app, len(res.Flows), time.Since(start).Round(time.Millisecond))
		})
	}
}

// Every declared function was either analysed to the end or is listed as limited: none is dropped.
func checkNothingDropped(t *testing.T, l *loaded, res *Result) {
	t.Helper()
	lim := map[string]bool{}
	for _, lf := range res.Limited {
		lim[lf.Function] = true
	}
	for _, fn := range l.r.Funcs {
		id, _ := l.r.DeclID(fn)
		if id == "" || lim[id] {
			continue
		}
		if res.Facts.m[fn] == nil {
			t.Errorf("%s was neither analysed nor listed as limited", fn)
		}
	}
}

const passCapSrc = `package passcap

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

var g1, g2, g3, g4, g5 string

func s6() {
	db.Query(g5)
}

func s5() { g5 = g4 }

func s4() { g4 = g3 }

func s3() { g3 = g2 }

func s2() { g2 = g1 }

func s1(r *http.Request) { g1 = r.FormValue("q") }
`

// A chain of package-level variables that needs more than four rounds: the functions that read a cell that
// is still changing after the fourth round are listed as limited.
func TestGlobalCellsStopAtFourPasses(t *testing.T) {
	l := buildModule(t, "passcap", map[string]string{"go.mod": flowsGoMod, "cases/passcap/x.go": passCapSrc}, Budget{})
	if len(l.r.Limited) != 0 {
		t.Fatalf("limited by the build: %v %v", l.r.Limited, l.prog.Diagnostics)
	}
	var ids []string
	for _, lf := range l.res.Limited {
		if lf.Reason != "taint budget reached" {
			t.Errorf("reason %q", lf.Reason)
		}
		ids = append(ids, lf.Function)
	}
	// C-1: s6 reads the cell the forced s5 writes, so it is limited too.
	want := []string{"example.test/flows/cases/passcap.s6", "example.test/flows/cases/passcap.s5"}
	if strings.Join(ids, ",") != strings.Join(want, ",") {
		t.Errorf("limited = %v, want %v", ids, want)
	}
}

// Two complete builds of the same source give the same output.
func TestDeterministicAcrossBuilds(t *testing.T) {
	files := map[string]string{"go.mod": flowsGoMod}
	for _, c := range cases() {
		for n, body := range c.files {
			files["cases/"+c.name+"/"+n] = body
		}
	}
	dump := func(l *loaded) string {
		b, _ := json.Marshal(l.res.Flows)
		return string(b)
	}
	a, b := dump(buildModule(t, "a", files, Budget{})), dump(buildModule(t, "b", files, Budget{}))
	if a != b {
		t.Error("two builds of the same module give different flows")
	}
}

// peakRSS logs the high-water mark of the test process (Linux only).
func TestZPeakMemory(t *testing.T) {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Skip("no /proc")
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "VmHWM:") {
			t.Log(strings.TrimSpace(line))
		}
	}
}
