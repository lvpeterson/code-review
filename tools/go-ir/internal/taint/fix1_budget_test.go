package taint

import (
	"strings"
	"testing"
)

const i4Src = `package i4init

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

var Handler = func(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a
	db.Query(q) // @s
}

func Plain(w http.ResponseWriter, r *http.Request) {
	db.Query(r.FormValue("p")) // @s2
}

func Serve(w http.ResponseWriter, r *http.Request) { Handler(w, r) }
`

// I-4: package-level closures and initialiser code have no declaration of their own. When the budget stops the
// run they are listed anyway: the closure under its package-level variable, the initialiser as <pkg>.init.
func TestFix1InitClosuresAreListed(t *testing.T) {
	files := map[string]string{"go.mod": fix1GoMod, "cases/i4init/x.go": i4Src}
	full := buildModule(t, "i4", files, Budget{})
	if len(full.r.Limited) != 0 || len(full.res.Limited) != 0 {
		t.Fatalf("limited: %v %v %v", full.r.Limited, full.res.Limited, full.prog.Diagnostics)
	}
	m := full.marker["i4init"]
	want := []string{flowText("sql", m["a"], m["s"], false, "type")}
	if got := gotKeys(full.res, "cases/i4init/"); len(got) != 2 || got[0] != want[0] && got[1] != want[0] {
		t.Fatalf("full run flows = %v, want the closure flow and Plain's", got)
	}

	p := "example.test/fix1/cases/i4init."
	wantIDs := []string{p + "Handler", p + "Plain", p + "Serve", p + "init"}
	res := Run(full.r, full.tb, Budget{Steps: 1})
	if got := idsOf(res); strings.Join(got, ",") != strings.Join(wantIDs, ",") {
		t.Errorf("limited = %v, want %v", got, wantIDs)
	}
	for _, lf := range res.Limited {
		if lf.Reason != "taint budget reached" || lf.File != "cases/i4init/x.go" || lf.StartLine == 0 || lf.EndLine < lf.StartLine {
			t.Errorf("bad entry %+v", lf)
		}
		if lf.Function == p+"Handler" && (lf.StartLine != 10 || lf.EndLine != 13) {
			t.Errorf("Handler spans %d-%d, want 10-13", lf.StartLine, lf.EndLine)
		}
	}
	if len(res.Flows) != 0 {
		t.Errorf("flows with one step: %d", len(res.Flows))
	}
	// the listing is the same on every run
	for i := 0; i < 5; i++ {
		if got := flowDump(t, Run(full.r, full.tb, Budget{Steps: 1})); got != flowDump(t, res) {
			t.Fatalf("budget run %d differs", i)
		}
	}
}

const i8Src = `package i8limit

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

var g1, g2, g3, g4, g5 string

func s6() { db.Query(g5) }

func s5() { g5 = g4 }

func s4() { g4 = g3 }

func s3() { g3 = g2 }

func s2() { g2 = g1 }

func s1(r *http.Request) { g1 = r.FormValue("q") }

func caller() { s5() }

func top() { caller() }

func other() { s4() }
`

// I-8: after the fourth round, the functions that read a cell still changing are limited, and so are the
// functions that call them, however far up.
func TestFix1ForcedCallersAreLimited(t *testing.T) {
	l := buildModule(t, "i8", map[string]string{"go.mod": fix1GoMod, "cases/i8limit/x.go": i8Src}, Budget{})
	if len(l.r.Limited) != 0 {
		t.Fatalf("limited by the build: %v %v", l.r.Limited, l.prog.Diagnostics)
	}
	p := "example.test/fix1/cases/i8limit."
	// C-1: s6 reads g5, which the forced s5 writes, so it is limited too.
	want := []string{p + "caller", p + "s5", p + "s6", p + "top"}
	if got := idsOf(l.res); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("limited = %v, want %v", got, want)
	}
}

const i8bSrc = `package i8reader

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

var g1, g2, g3, g4, g5 string

func s6() { db.Query(g5) } // @sink

func up1() { s6() }

func up2() { up1() }

func s5() { g5 = g4 }

func s4() { g4 = g3 }

func s3() { g3 = g2 }

func s2() { g2 = g1 }

func s1(r *http.Request) { g1 = r.FormValue("q") } // @src

func caller() { s5() }

func top() { caller() }
`

// C-1: after the pass limit, a function that reads a cell written by a forced function is not final either,
// and neither is any function that calls it. Each is listed as limited unless its flow was found.
func TestFix2ReadersOfForcedWritersAreLimited(t *testing.T) {
	l := buildModule(t, "i8b", map[string]string{"go.mod": fix1GoMod, "cases/i8reader/x.go": i8bSrc}, Budget{})
	if len(l.r.Limited) != 0 {
		t.Fatalf("limited by the build: %v %v", l.r.Limited, l.prog.Diagnostics)
	}
	p := "example.test/fix1/cases/i8reader."
	found := len(gotKeys(l.res, "cases/i8reader/")) > 0
	if found {
		return
	}
	listed := map[string]bool{}
	for _, id := range idsOf(l.res) {
		listed[id] = true
	}
	for _, fn := range []string{"s5", "caller", "top", "s6", "up1", "up2"} {
		if !listed[p+fn] {
			t.Errorf("%s is neither a flow nor listed as limited: %v", fn, idsOf(l.res))
		}
	}
}

// The chain of i8Src: s6 reads the cell written by the forced s5.
func TestFix2ChainReaderIsLimitedOrFound(t *testing.T) {
	l := buildModule(t, "i8c", map[string]string{"go.mod": fix1GoMod, "cases/i8limit/x.go": i8Src}, Budget{})
	if len(gotKeys(l.res, "cases/i8limit/")) > 0 {
		return
	}
	listed := false
	for _, id := range idsOf(l.res) {
		listed = listed || id == "example.test/fix1/cases/i8limit.s6"
	}
	if !listed {
		t.Errorf("s6 is neither a flow nor listed as limited: %v", idsOf(l.res))
	}
}
