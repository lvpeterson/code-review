package taint

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"

	"golang.org/x/tools/go/ssa"
)

func paramLabel(o *Origin, cleaned ClassSet) *Label { return &Label{Origin: o, Cleaned: cleaned} }

// A set that holds too many parameter labels widens its biggest parameter: one whole-parameter label at the
// root, unknown and spread, and nothing cleaned. Other parameters and other origins are not touched.
func TestWidenReplacesTheBiggestParameter(t *testing.T) {
	fn := &ssa.Function{}
	root0 := &Origin{Kind: OriginParam, Fn: fn, Index: 0, key: "p0"}
	root0.root = root0
	sub0 := &Origin{Kind: OriginParam, Fn: fn, Index: 0, Sub: "f1", key: "p0f1", root: root0}
	root1 := &Origin{Kind: OriginParam, Fn: fn, Index: 1, key: "p1"}
	root1.root = root1
	src := &Origin{Kind: OriginSource, key: "s"}

	var s LabelSet
	s.Add("a", paramLabel(root1, 0))
	s.Add("a", &Label{Origin: src})
	for i := 0; i <= maxParamLabels; i++ {
		s.Add(fmt.Sprintf("p%d", i), paramLabel(sub0, bitPath))
	}
	if n := s.size(); n != 3 {
		t.Fatalf("size after widening = %d, want 3 (widened parameter 0, parameter 1, the source)", n)
	}
	var wide *Label
	s.each(func(p string, l *Label) {
		if l.Origin.Kind == OriginParam && l.Origin.Index == 0 {
			if p != "" {
				t.Errorf("widened label at %q, want the root", p)
			}
			wide = l
		}
	})
	if wide == nil || wide.Origin != root0 || !wide.ViaUnknown || !wide.spread || wide.Cleaned != 0 {
		t.Fatalf("widened label = %+v", wide)
	}
	// later labels of the parameter are absorbed; the set does not change
	if s.Add("zz", paramLabel(sub0, 0)) || s.size() != 3 {
		t.Errorf("a label of a widened parameter was added")
	}
	// the other parameter still takes labels
	if !s.Add("b", paramLabel(root1, bitPath)) || s.size() != 4 {
		t.Errorf("a label of another parameter was refused")
	}
}

// Merging a widened label into a set that holds detail replaces the detail.
func TestWidenedLabelReplacesDetailOnMerge(t *testing.T) {
	fn := &ssa.Function{}
	root := &Origin{Kind: OriginParam, Fn: fn, Index: 0, key: "p0"}
	root.root = root
	sub := &Origin{Kind: OriginParam, Fn: fn, Index: 0, Sub: "f1", key: "p0f1", root: root}
	var detail, wide LabelSet
	detail.Add("x", paramLabel(sub, 0))
	detail.Add("y", paramLabel(sub, bitPath))
	wide.Add("", &Label{Origin: root, ViaUnknown: true, spread: true})
	if !detail.join(&wide) || detail.size() != 1 {
		t.Fatalf("detail not replaced: size %d", detail.size())
	}
	if detail.join(&wide) {
		t.Errorf("joining the widened label twice changed the set")
	}
}

func bigCopySource(n int, sinkField int) string {
	var sb strings.Builder
	sb.WriteString("package big\n\nimport (\n\t\"database/sql\"\n\t\"net/http\"\n)\n\nvar db *sql.DB\n\ntype Big struct {\n")
	for i := 0; i < n; i++ {
		fmt.Fprintf(&sb, "\tF%d string\n", i)
	}
	sb.WriteString("}\n\nfunc fill(src *Big, dst *Big) {\n")
	for i := 0; i < n; i++ {
		fmt.Fprintf(&sb, "\tdst.F%d = src.F%d\n", i, i)
	}
	sb.WriteString("}\n\nfunc H(w http.ResponseWriter, r *http.Request) {\n\tvar a, b Big\n\ta.F7 = r.FormValue(\"q\") // @src\n\tfill(&a, &b)\n")
	fmt.Fprintf(&sb, "\tdb.Query(b.F%d) // @sink\n}\n", sinkField)
	return sb.String()
}

// A callee that copies more fields than the bound allows is widened. The flow it carries is not lost: it is
// found, as unknown, at the field it was really copied to and at any other field.
func TestWidenedCalleeKeepsTheFlow(t *testing.T) {
	for _, field := range []int{7, 300} {
		l := buildModule(t, "big", map[string]string{"go.mod": fix1GoMod, "cases/big/x.go": bigCopySource(maxParamLabels+40, field)}, Budget{})
		if len(l.res.Limited) != 0 {
			t.Fatalf("limited: %v", l.res.Limited)
		}
		m := l.marker["big"]
		found := false
		for _, k := range gotKeys(l.res, "cases/big/") {
			if strings.Contains(k, m["src"]) && strings.Contains(k, m["sink"]) && strings.HasPrefix(k, "sql") {
				found = true
				if !strings.Contains(k, "unknown=true") {
					t.Errorf("field %d: widened flow is firm: %s", field, k)
				}
			}
		}
		if !found {
			t.Errorf("field %d: flow lost, got %v", field, gotKeys(l.res, "cases/big/"))
		}
	}
}

func bigMidSource(n int) string {
	var sb strings.Builder
	sb.WriteString("package big\n\nimport (\n\t\"database/sql\"\n\t\"net/http\"\n)\n\nvar db *sql.DB\n\ntype Big struct {\n")
	for i := 0; i < n; i++ {
		fmt.Fprintf(&sb, "\tF%d string\n", i)
	}
	sb.WriteString("}\n\nfunc fill(src *Big, dst *Big) {\n")
	for i := 0; i < n; i++ {
		fmt.Fprintf(&sb, "\tdst.F%d = src.F%d\n", i, i)
	}
	sb.WriteString("}\n\nfunc mid(p *Big) string {\n\tvar b Big\n\tfill(p, &b)\n\treturn b.F300\n}\n\n")
	sb.WriteString("func H(w http.ResponseWriter, r *http.Request) {\n\tvar a Big\n\ta.F7 = r.FormValue(\"q\") // @src\n\tdb.Query(mid(&a)) // @sink\n}\n")
	return sb.String()
}

// A widened label that is read at one field of a value must not be narrowed to that field of the parameter: the
// data may have been copied there from anywhere.
func TestWidenedLabelIsNotNarrowedByARead(t *testing.T) {
	l := buildModule(t, "big", map[string]string{"go.mod": fix1GoMod, "cases/big/x.go": bigMidSource(maxParamLabels + 40)}, Budget{})
	m := l.marker["big"]
	found := false
	for _, k := range gotKeys(l.res, "cases/big/") {
		if strings.Contains(k, m["src"]) && strings.Contains(k, m["sink"]) && strings.HasPrefix(k, "sql") {
			found = true
		}
	}
	if !found {
		t.Errorf("flow lost, got %v", gotKeys(l.res, "cases/big/"))
	}
}

// ---- widening never loses a flow ----

const randFields = 40

// randCopyProg writes a module whose helpers copy fields of one struct into another in a random order (enough
// copies to pass the widening bound), and returns it with the flows that really happen, as (source line, sink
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
		for k := 0; k < maxParamLabels+60; k++ {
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

// Widening only makes flows less certain. In random programs that copy fields between structs through helpers
// wide enough to be widened, every flow that really happens is found.
func TestWidenNeverDropsAFlow(t *testing.T) {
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
