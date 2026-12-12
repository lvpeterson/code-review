package taint

import (
	"sort"
	"strconv"
	"strings"
	"testing"
)

const r1FileA = `package r1init

var first = 1

var second = len("a")
`

const r1FileB = `package r1init

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

var Handler = func(w http.ResponseWriter, r *http.Request) {
	db.Query(r.FormValue("q"))
}

var n = len(r1Name())

func r1Name() string { return "x" }
`

func initEntries(lims []limitedKey) string {
	var out []string
	for _, l := range lims {
		if strings.HasSuffix(l.fn, ".init") {
			out = append(out, l.file+":"+l.span)
		}
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

type limitedKey struct{ fn, file, span string }

func keysOf(res *Result) []limitedKey {
	var out []limitedKey
	for _, lf := range res.Limited {
		out = append(out, limitedKey{lf.Function, lf.File, strconv.Itoa(lf.StartLine) + "-" + strconv.Itoa(lf.EndLine)})
	}
	return out
}

// Review fix I3: when the package initializer does not finish and the variables are in several files, every
// file's initialisers are listed, each with its own line range.
func TestFixR1InitListedPerFile(t *testing.T) {
	files := map[string]string{"go.mod": fix1GoMod, "cases/r1init/a.go": r1FileA, "cases/r1init/b.go": r1FileB}
	l := buildModule(t, "r1", files, Budget{})
	res := Run(l.r, l.tb, Budget{Steps: 1})
	got := initEntries(keysOf(res))
	want := "cases/r1init/a.go:3-5,cases/r1init/b.go:10-14"
	if got != want {
		t.Errorf("init entries = %q, want %q (limited %v)", got, want, keysOf(res))
	}
}

// The failure paths that list every declared function list every file's package-level initialisers too.
func TestFixR1LimitAllListsInitsPerFile(t *testing.T) {
	files := map[string]string{"go.mod": fix1GoMod, "cases/r1init/a.go": r1FileA, "cases/r1init/b.go": r1FileB}
	l := buildModule(t, "r1b", files, Budget{})
	out := LimitAll(l.r, Output{}, "analysis failed", "x")
	var ks []limitedKey
	for _, lf := range out.Limited {
		ks = append(ks, limitedKey{lf.Function, lf.File, strconv.Itoa(lf.StartLine) + "-" + strconv.Itoa(lf.EndLine)})
	}
	if got, want := initEntries(ks), "cases/r1init/a.go:3-5,cases/r1init/b.go:10-14"; got != want {
		t.Errorf("LimitAll init entries = %q, want %q", got, want)
	}
	fa := failedAll(l.r, "analysis failed", "x")
	ks = nil
	for _, lf := range fa.Limited {
		ks = append(ks, limitedKey{lf.Function, lf.File, strconv.Itoa(lf.StartLine) + "-" + strconv.Itoa(lf.EndLine)})
	}
	if got, want := initEntries(ks), "cases/r1init/a.go:3-5,cases/r1init/b.go:10-14"; got != want {
		t.Errorf("failedAll init entries = %q, want %q", got, want)
	}
}
