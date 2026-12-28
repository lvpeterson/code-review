package taint

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"golang.org/x/tools/go/ssa"

	"github.com/appsec-review/go-ir/internal/tables"
)

// Alloc has a solve of its own (Run): it must not change what the other classes find or what they cost.

const k1Src = `package k1

import (
	"database/sql"
	"net/http"
	"strconv"
)

var db *sql.DB

func Page(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("name")
	w.Write([]byte("<b>" + name + "</b>"))
	db.Query("SELECT * FROM t WHERE n = '" + name + "'")
	n, _ := strconv.Atoi(r.FormValue("n"))
	_ = make([]byte, n)
	m, _ := strconv.Atoi(r.FormValue("m"))
	if m > 100 {
		m = 100
	}
	_ = make([]byte, m)
}
`

func k1Module(t *testing.T, tb *tables.Tables) *loaded {
	t.Helper()
	l := buildModule(t, "k1", map[string]string{"go.mod": "module example.test/k1\n\ngo 1.26\n", "cases/k1/x.go": k1Src}, Budget{})
	if tb != nil {
		l.res = Run(l.r, tb, Budget{})
	}
	return l
}

// tablesWithoutAlloc reads the catalog with every alloc sink row removed.
func tablesWithoutAlloc(t *testing.T) *tables.Tables {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "languages", "go", "data", "go_tables.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	var taint map[string]json.RawMessage
	if err := json.Unmarshal(doc["taint"], &taint); err != nil {
		t.Fatal(err)
	}
	var sinks []map[string]any
	if err := json.Unmarshal(taint["sinks"], &sinks); err != nil {
		t.Fatal(err)
	}
	var keep []map[string]any
	for _, s := range sinks {
		if s["class"] != "alloc" {
			keep = append(keep, s)
		}
	}
	if len(keep) == len(sinks) {
		t.Fatal("no alloc rows in the catalog")
	}
	taint["sinks"], _ = json.Marshal(keep)
	doc["taint"], _ = json.Marshal(taint)
	out, _ := json.Marshal(doc)
	p := filepath.Join(t.TempDir(), "tables.json")
	if err := os.WriteFile(p, out, 0o644); err != nil {
		t.Fatal(err)
	}
	tb, err := tables.Read(p)
	if err != nil {
		t.Fatal(err)
	}
	return tb
}

func nonAllocFlows(res *Result) []string {
	var out []string
	for _, f := range res.Flows {
		if f.Class == "alloc" {
			continue
		}
		out = append(out, fmt.Sprintf("%s %s:%d -> %s:%d via=%v res=%s detail=%q hops=%v", f.Class, f.Source.File, f.Source.Line,
			f.Sink.File, f.Sink.Line, f.ViaUnknown, f.Resolution, f.Detail, f.Hops))
	}
	return out
}

func limitedKeys(res *Result) string {
	var ks []string
	for _, l := range res.Limited {
		ks = append(ks, l.Function+"|"+l.Reason)
	}
	sort.Strings(ks)
	return strings.Join(ks, ",")
}

// The flows of the other classes are the same with the alloc rows in the table and without them.
func TestAllocRowsDoNotChangeOtherClasses(t *testing.T) {
	with := k1Module(t, nil)
	without := Run(with.r, tablesWithoutAlloc(t), Budget{})
	a, b := nonAllocFlows(with.res), nonAllocFlows(without)
	if len(a) < 2 {
		t.Fatalf("expected an xss and a sql flow, got %v", a)
	}
	if d := diff(a, b); d != "" {
		t.Errorf("non-alloc flows differ:\n%s", d)
	}
	if limitedKeys(with.res) != limitedKeys(without) {
		t.Errorf("limited functions differ: %q vs %q", limitedKeys(with.res), limitedKeys(without))
	}
	var allocs int
	for _, f := range with.res.Flows {
		if f.Class == "alloc" {
			allocs++
		}
	}
	if allocs != 1 {
		t.Errorf("want 1 alloc flow (the unchecked make), got %d", allocs)
	}
	for _, f := range without.Flows {
		if f.Class == "alloc" && f.Sink.API != "make" { // make has no catalog row
			t.Errorf("alloc flow without alloc rows: %+v", f)
		}
	}
}

// No label of the main solve differs by the alloc bit: every label is cleaned for alloc at its source.
func TestMainSolveLabelsDoNotSplitOnAlloc(t *testing.T) {
	l := k1Module(t, nil)
	n := 0
	for _, byVal := range l.res.Facts.m {
		for _, ls := range byVal {
			for _, lb := range ls {
				n++
				if lb.Cleaned&bitAlloc == 0 {
					t.Fatalf("a label of the main solve is not cleaned for alloc: %+v", lb)
				}
			}
		}
	}
	if n == 0 {
		t.Fatal("no labels")
	}
}

// A stop in the alloc solve is reported and does not drop a flow of the main solve.
func TestAllocSolveStopKeepsMainFlows(t *testing.T) {
	l := k1Module(t, nil)
	base := nonAllocFlows(l.res)
	res := run(l.r, l.tb, Budget{}, hooks{beforeAnalyzeAlloc: func(_ *ssa.Function, n int) {
		if n == 1 {
			panic(budgetPanic{})
		}
	}})
	if d := diff(nonAllocFlows(res), base); d != "" {
		t.Errorf("main flows changed by a stop of the alloc solve:\n%s", d)
	}
	if len(res.Limited) == 0 {
		t.Fatal("a stop of the alloc solve is not reported")
	}
	for _, lf := range res.Limited {
		if lf.Reason != reasonBudget {
			t.Errorf("reason %q", lf.Reason)
		}
	}
	if len(l.res.Limited) != 0 {
		t.Errorf("unexpected limited functions without a stop: %v", l.res.Limited)
	}
}

// A panic while the alloc flows are graded keeps the flows of every class and lists every function as limited.
func TestPanicWhileGradingKeepsTheFlows(t *testing.T) {
	l := k1Module(t, nil)
	res := run(l.r, l.tb, Budget{}, hooks{beforeGrade: func() { panic("injected") }})
	if a, b := nonAllocFlows(l.res), nonAllocFlows(res); strings.Join(a, "\n") != strings.Join(b, "\n") {
		t.Errorf("other classes changed:\n%s\nwanted\n%s", strings.Join(b, "\n"), strings.Join(a, "\n"))
	}
	if len(res.Flows) != len(l.res.Flows) {
		t.Errorf("%d flows, wanted %d", len(res.Flows), len(l.res.Flows))
	}
	if len(res.Limited) == 0 || res.Panic == "" {
		t.Errorf("the stop is not reported: limited %v, panic %q", res.Limited, res.Panic)
	}
}
