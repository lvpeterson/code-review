package taint

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
)

// ---- long helpers copying fields are analysed exactly (no widening) ----

const randFields = 40

// randSteps is more copies in one helper than the old widening bound of 512 labels allowed.
const randSteps = 572

// randCopyProg writes a module whose helpers copy fields of one struct into another in a random order (more
// copies than the old widening bound), and returns it with the flows that really happen, as (source line, sink
// line) pairs found by running the copies in order on field numbers.
func randCopyProg(seed int64) (src string, want [][2]int) {
	rng := rand.New(rand.NewSource(seed))
	var sb strings.Builder
	line := 1
	emit := func(format string, a ...any) int {
		s := fmt.Sprintf(format, a...)
		sb.WriteString(s)
		n := line
		line += strings.Count(s, "\n")
		return n
	}
	emit("package rnd\n\nimport (\n\t\"database/sql\"\n\t\"net/http\"\n)\n\nvar db *sql.DB\n\ntype T struct {\n")
	for i := 0; i < randFields; i++ {
		emit("\tF%d string\n", i)
	}
	emit("}\n\n")
	// each helper: dst.Fi = src.Fj, in order; track what each field of dst holds (a set of source field numbers)
	hold := func() []map[int]bool {
		h := make([]map[int]bool, randFields)
		for i := range h {
			h[i] = map[int]bool{i: true}
		}
		return h
	}
	const nfn = 3
	type step struct{ i, j int }
	steps := make([][]step, nfn)
	for f := 0; f < nfn; f++ {
		emit("func cp%d(src *T, dst *T) {\n", f)
		for k := 0; k < randSteps; k++ {
			st := step{rng.Intn(randFields), rng.Intn(randFields)}
			steps[f] = append(steps[f], st)
			emit("\tdst.F%d = src.F%d\n", st.i, st.j)
		}
		emit("}\n\n")
	}
	emit("func H(w http.ResponseWriter, r *http.Request) {\n\tvar a, b T\n")
	srcLine := map[int]int{}
	for f := 0; f < randFields; f++ {
		if rng.Intn(4) == 0 {
			srcLine[f] = emit("\ta.F%d = r.FormValue(\"k%d\")\n", f, f)
		}
	}
	which := rng.Intn(nfn)
	emit("\tcp%d(&a, &b)\n", which)
	// run the copies: b starts empty, a holds its own source fields
	a := hold()
	b := make([]map[int]bool, randFields)
	for i := range b {
		b[i] = map[int]bool{}
	}
	for _, st := range steps[which] {
		b[st.i] = map[int]bool{}
		for x := range a[st.j] {
			b[st.i][x] = true
		}
	}
	sinkLine := make([]int, randFields)
	for f := 0; f < randFields; f++ {
		sinkLine[f] = emit("\tdb.Query(b.F%d)\n", f)
	}
	emit("}\n")
	for f := 0; f < randFields; f++ {
		for x := range b[f] {
			if l, ok := srcLine[x]; ok {
				want = append(want, [2]int{l, sinkLine[f]})
			}
		}
	}
	return sb.String(), want
}

// In random programs that copy fields between structs through long helpers, every flow that really happens is
// found, and none is limited or unknown.
func TestRandomCopiesKeepEveryFlow(t *testing.T) {
	for seed := int64(1); seed <= 6; seed++ {
		src, want := randCopyProg(seed)
		l := buildModule(t, "rnd", map[string]string{"go.mod": fix1GoMod, "cases/rnd/x.go": src}, Budget{})
		if len(l.res.Limited) != 0 {
			t.Fatalf("seed %d: limited %v", seed, l.res.Limited)
		}
		got := map[[2]int]bool{}
		for _, f := range l.res.Flows {
			if f.Class == "sql" && strings.HasPrefix(f.Sink.File, "cases/rnd/") {
				got[[2]int{f.Source.Line, f.Sink.Line}] = true
			}
		}
		for _, w := range want {
			if !got[w] {
				t.Errorf("seed %d: flow from line %d to line %d lost", seed, w[0], w[1])
			}
		}
		if len(want) == 0 {
			t.Errorf("seed %d: program has no flow, the test checks nothing", seed)
		}
		if again := flowDump(t, Run(l.r, l.tb, Budget{})); again != flowDump(t, l.res) {
			t.Errorf("seed %d: run is not repeatable", seed)
		}
	}
}
