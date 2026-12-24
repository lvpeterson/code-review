package taint

import (
	"fmt"
	"math/rand"
	"testing"

	"golang.org/x/tools/go/ssa"
)

func randChain(r *rand.Rand, n int) *hop {
	var h *hop
	for i := 0; i < n; i++ {
		h = push(h, "f", r.Intn(3), "")
	}
	return h
}

// The length worked out ahead is the length of the chain that combine builds, for every mix of repeated hops and
// of chains at the bound.
func TestJoinedLen(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	a := &fa{}
	o := &Origin{Kind: OriginSource, key: "s"}
	for i := 0; i < 20000; i++ {
		m := &Label{Origin: o, hops: randChain(r, r.Intn(28))}
		l := &Label{Origin: o, hops: randChain(r, r.Intn(28))}
		rec := hopRec{"f", r.Intn(3), ""}
		if got, want := joinedLen(m.hops, rec, l.hops), a.combine(m, l, rec, nil).hops.length(); got != want {
			t.Fatalf("joinedLen(%d hops, %d hops) = %d, want %d", m.hops.length(), l.hops.length(), got, want)
		}
	}
}

// subst and the sink effects give the labels, and the chains, that combining every pair one by one gives.
func TestSubstSameAsEveryPair(t *testing.T) {
	r := rand.New(rand.NewSource(2))
	fn := &ssa.Function{}
	for round := 0; round < 300; round++ {
		w := newWorld(nil, nil, Budget{}, hooks{})
		a := &fa{w: w, sum: newSummary(0)}
		var origins []*Origin
		for i := 0; i < 3; i++ {
			origins = append(origins, &Origin{Kind: OriginParam, Fn: fn, key: fmt.Sprint("p", i)}, &Origin{Kind: OriginSource, key: fmt.Sprint("s", i)})
		}
		label := func(o *Origin) *Label {
			return &Label{Origin: o, Cleaned: ClassSet(r.Intn(4)), soft: ClassSet(r.Intn(2)), drop: ClassSet(r.Intn(2)),
				unclean: ClassSet(r.Intn(2)), ViaUnknown: r.Intn(2) == 0, Stub: r.Intn(4) == 0, hops: randChain(r, r.Intn(25))}
		}
		paths := []string{"", "f1", "f1/f2", "[]"}
		caller, callee := &LabelSet{}, &LabelSet{}
		for i := 0; i < 25; i++ {
			caller.Add(paths[r.Intn(4)], label(origins[r.Intn(len(origins))]))
			callee.Add(paths[r.Intn(4)], label(&Origin{Kind: OriginParam, Fn: fn, key: "q"}))
		}
		rec := hopRec{"f", 1, ""}
		want := &LabelSet{}
		callee.each(func(vp string, l *Label) {
			for _, pm := range a.readAtSub(caller, "") {
				want.Add(joinPath(vp, pm.path), a.combine(pm.l, l, rec, nil))
			}
		})
		sc := a.newSubst([]*LabelSet{caller}, rec)
		if got, exp := dumpSet(sc.subst(callee)), dumpSet(want); got != exp {
			t.Fatalf("round %d: subst\n%s\nwant\n%s", round, got, exp)
		}

		pts := []*SinkPoint{{Bit: 1, Arg: 1}, {Bit: 2, Arg: 2}}
		slow := &fa{w: newWorld(nil, nil, Budget{}, hooks{}), sum: newSummary(0)}
		callee.each(func(_ string, l *Label) {
			for _, pt := range pts {
				for _, pm := range a.readAtSub(caller, "") {
					if pm.l.Origin.Kind != OriginParam {
						continue // a flow needs a program: covered by the fixtures
					}
					slow.deliver(slow.combine(pm.l, l, rec, nil), pt, pm.path)
					sc.deliver(pm, l, pt)
				}
			}
		})
		if got, exp := dumpSinks(a.sum), dumpSinks(slow.sum); got != exp {
			t.Fatalf("round %d: sinks\n%s\nwant\n%s", round, got, exp)
		}
	}
}

func dumpLabel(l *Label) string {
	k := keyOf(l)
	s := fmt.Sprint(k.o.key, k.c, k.soft, k.drop, k.unc, k.flags)
	for _, h := range l.hops.forward() {
		s += fmt.Sprint(" ", h.line)
	}
	return s
}

func dumpSet(s *LabelSet) string {
	out := ""
	s.each(func(p string, l *Label) { out += p + "|" + dumpLabel(l) + "\n" })
	return out
}

func dumpSinks(s *Summary) string {
	out := ""
	for _, e := range s.sortedSinks() {
		out += fmt.Sprint(e.Pt.Bit, "|", dumpLabel(e.L), "\n")
	}
	return out
}
