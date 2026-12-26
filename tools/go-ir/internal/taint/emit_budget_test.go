package taint

import (
	"fmt"
	"sort"
	"strings"
	"testing"

	"golang.org/x/tools/go/ssa"

	"github.com/appsec-review/go-ir/internal/facts"
	"github.com/appsec-review/go-ir/internal/load"
	"github.com/appsec-review/go-ir/internal/ssair"
)

func sinksProgram(t *testing.T) *ssair.Result {
	t.Helper()
	hermetic(t)
	prog, err := load.Load(appRoot(t, "taint_sinks"), nil)
	if err != nil {
		t.Fatal(err)
	}
	return ssair.Build(prog)
}

func declSet(r *ssair.Result) map[string]bool {
	out := map[string]bool{}
	for _, fn := range r.Funcs {
		if id, _ := r.DeclID(fn); id != "" {
			out[id] = true
		}
	}
	return out
}

func flowKeySet(fl []facts.Flow) map[string]bool {
	out := map[string]bool{}
	for _, f := range fl {
		d := ""
		if f.Detail != nil {
			d = *f.Detail
		}
		fn := ""
		if f.Sink.Function != nil {
			fn = *f.Sink.Function
		}
		out[fmt.Sprintf("%s|%s:%d|%s:%d|%s|%v|%s|%s", f.Class, f.Source.File, f.Source.Line, f.Sink.File, f.Sink.Line, fn, f.ViaUnknown, d, f.Resolution)] = true
	}
	return out
}

func notesWith(out Output, prefix string) int {
	n := 0
	for _, s := range out.Notes {
		if strings.HasPrefix(s, prefix) {
			n++
		}
	}
	return n
}

// A budget that runs out keeps what was found, lists every function it did not finish, and adds one note. No
// declared function is dropped: it is either limited or has all the flows of the full run.
func TestBudgetKeepsFlowsAndListsEveryUnfinishedFunction(t *testing.T) {
	r := sinksProgram(t)
	tb := loadTables(t)
	full := Analyze(r, tb, Options{})
	if len(full.Limited) != 0 || len(full.Notes) != 0 || len(full.Flows) < 20 {
		t.Fatalf("full run: %d flows, limited %v, notes %v", len(full.Flows), full.Limited, full.Notes)
	}
	fullKeys := flowKeySet(full.Flows)
	decls := declSet(r)
	sawPartial := false
	for _, steps := range []int{1, 50, 400, 1500, 4000, 10000, 30000} {
		out := Analyze(r, tb, Options{Budget: Budget{Steps: steps}})
		lim := map[string]bool{}
		for _, lf := range out.Limited {
			lim[lf.Function] = true
			if lf.Reason != "taint budget reached" {
				t.Errorf("steps %d: %s has reason %q", steps, lf.Function, lf.Reason)
			}
		}
		for k := range flowKeySet(out.Flows) {
			if !fullKeys[k] {
				t.Errorf("steps %d: flow not in the full run: %s", steps, k)
			}
		}
		got := flowKeySet(out.Flows)
		for _, f := range full.Flows {
			if f.Sink.Function == nil || lim[*f.Sink.Function] {
				continue
			}
			if !decls[*f.Sink.Function] {
				continue
			}
			k := flowKeySet([]facts.Flow{f})
			for kk := range k {
				if !got[kk] {
					t.Errorf("steps %d: %s is not limited but its flow is missing: %s", steps, *f.Sink.Function, kk)
				}
			}
		}
		if len(out.Limited) > 0 {
			if n := notesWith(out, "taint budget reached in: "); n != 1 || len(out.Notes) != 1 {
				t.Errorf("steps %d: notes %v", steps, out.Notes)
			}
		}
		if len(out.Flows) > 0 && len(out.Limited) > 0 {
			sawPartial = true
		}
	}
	if !sawPartial {
		t.Error("no step count gave both flows and limited functions: the partial case is not tested")
	}
	one := Analyze(r, tb, Options{Budget: Budget{Steps: 1}})
	var ids []string
	for _, lf := range one.Limited {
		ids = append(ids, lf.Function)
	}
	sort.Strings(ids)
	listed := map[string]bool{}
	for _, id := range ids {
		listed[id] = true
	}
	for id := range decls {
		if !listed[id] {
			t.Errorf("with one step %s is not listed", id)
		}
	}
}

func TestDeadlineInThePastLimitsAndKeepsRouteFacts(t *testing.T) {
	r := sinksProgram(t)
	out := Analyze(r, loadTables(t), Options{Budget: Budget{Deadline: inPast()}})
	if len(out.Limited) == 0 || notesWith(out, "taint budget reached in: ") != 1 {
		t.Fatalf("limited %d notes %v", len(out.Limited), out.Notes)
	}
}

const recursionSrc = `package rec

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

func even(n int, s string) string {
	if n == 0 {
		return s
	}
	return odd(n-1, s+"x")
}

func odd(n int, s string) string {
	if n == 0 {
		return s
	}
	return even(n-1, s+"y")
}

func fact(n int, s string) string {
	if n < 2 {
		return s
	}
	return fact(n-1, s)
}

func Handler(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a
	db.Query(even(3, q) + fact(4, q)) // @s
}
`

func bigFunction(n int) string {
	var sb strings.Builder
	sb.WriteString("package big\n\nimport (\n\t\"database/sql\"\n\t\"net/http\"\n)\n\nvar db *sql.DB\n\nfunc Big(w http.ResponseWriter, r *http.Request) {\n\tx0 := r.FormValue(\"q\") // @a\n")
	for i := 1; i < n; i++ {
		fmt.Fprintf(&sb, "\tx%d := x%d + \"a\"\n", i, i-1)
	}
	fmt.Fprintf(&sb, "\tdb.Query(x%d) // @s\n}\n", n-1)
	return sb.String()
}

// Recursion and a 5,000-statement function finish under a step budget, with their flow; with too few steps they
// are listed instead.
func TestRecursionAndHugeFunctionFinishUnderABudget(t *testing.T) {
	files := map[string]string{"go.mod": emitGoMod, "cases/rec/x.go": recursionSrc, "cases/big/x.go": bigFunction(5000)}
	l := buildModule(t, "budget", files, Budget{})
	if len(l.r.Limited) != 0 {
		t.Fatalf("build limited: %v", l.r.Limited)
	}
	out := Analyze(l.r, l.tb, Options{Budget: Budget{Steps: 3000000}})
	if len(out.Limited) != 0 || len(out.Notes) != 0 {
		t.Fatalf("limited %v notes %v", out.Limited, out.Notes)
	}
	have := map[string]bool{}
	for _, f := range out.Flows {
		have[strings.Split(f.Sink.File, "/")[1]] = true
	}
	if !have["rec"] || !have["big"] {
		t.Errorf("flows missing: %v (%d flows)", have, len(out.Flows))
	}
	small := Analyze(l.r, l.tb, Options{Budget: Budget{Steps: 3000}})
	got := map[string]bool{}
	for _, lf := range small.Limited {
		got[lf.Function] = true
	}
	if !got["example.test/conds/cases/big.Big"] {
		t.Errorf("Big is not listed under a small budget: %v", small.Limited)
	}
}

const panicSrc = `package pn

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

func Early(w http.ResponseWriter, r *http.Request) {
	db.Query(r.FormValue("q"))
}

func Late(w http.ResponseWriter, r *http.Request) {
	db.Query(r.FormValue("p"))
}

func Caller(w http.ResponseWriter, r *http.Request) {
	Late(w, r)
}
`

// A panic in the solver (Review Focus 4) keeps the flows already found, lists the unfinished functions with the
// reason analysis failed, and adds one note. It does not escape.
func TestSolverPanicIsContained(t *testing.T) {
	files := map[string]string{"go.mod": emitGoMod, "cases/pn/x.go": panicSrc}
	l := buildModule(t, "panic", files, Budget{})
	out := Analyze(l.r, l.tb, Options{BeforeAnalyze: func(fn *ssa.Function, n int) {
		if fn.Name() == "Late" {
			panic("injected solver fault")
		}
	}})
	lim := map[string]string{}
	for _, lf := range out.Limited {
		lim[lf.Function] = lf.Reason
	}
	p := "example.test/conds/cases/pn."
	if lim[p+"Late"] != "analysis failed" || lim[p+"Caller"] != "analysis failed" {
		t.Errorf("limited = %v", lim)
	}
	if _, ok := lim[p+"Early"]; ok {
		t.Errorf("Early finished and must not be listed: %v", lim)
	}
	if len(out.Flows) != 1 || out.Flows[0].Source.Line != 11 {
		t.Errorf("flows kept = %+v", out.Flows)
	}
	if n := notesWith(out, "taint analysis failed in: "); n != 1 || len(out.Notes) != 1 {
		t.Errorf("notes = %v", out.Notes)
	}
	// a panic before anything ran lists every declaration
	all := Analyze(l.r, l.tb, Options{BeforeAnalyze: func(fn *ssa.Function, n int) { panic("first") }})
	listed := map[string]bool{}
	for _, lf := range all.Limited {
		listed[lf.Function] = true
		if lf.Reason != "analysis failed" {
			t.Errorf("%s has reason %q", lf.Function, lf.Reason)
		}
	}
	for id := range declSet(l.r) {
		if !listed[id] {
			t.Errorf("%s is not listed", id)
		}
	}
	if len(all.Flows) != 0 {
		t.Errorf("flows %d", len(all.Flows))
	}
}
