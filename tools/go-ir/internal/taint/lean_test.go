package taint

import (
	"fmt"
	"go/types"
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

// pushAll is what joining two chains means: every hop of l pushed on m.
func pushAll(m *hop, rec hopRec, l *hop) string {
	h := push(m, rec.file, rec.line, rec.note)
	for _, x := range l.forward() {
		h = push(h, x.file, x.line, x.note)
	}
	return dumpHops(h)
}

func dumpHops(h *hop) string {
	s := fmt.Sprint(h.length(), ":")
	for _, x := range h.forward() {
		s += fmt.Sprint(" ", x.line)
	}
	return s
}

// A joined chain holds the hops that pushing them one by one gives, also when joined chains are joined again.
func TestJoinSameAsPush(t *testing.T) {
	r := rand.New(rand.NewSource(3))
	pool := []*hop{nil}
	for i := 0; i < 30000; i++ {
		m, l := pool[r.Intn(len(pool))], pool[r.Intn(len(pool))]
		rec := hopRec{"f", r.Intn(3), ""}
		want := pushAll(m, rec, l)
		h := joinHops(m, rec, l)
		if got := dumpHops(h); got != want || joinedLen(m, rec, l) != h.length() {
			t.Fatalf("joined %s (length ahead %d), want %s", got, joinedLen(m, rec, l), want)
		}
		if h.length() < 14 || r.Intn(8) == 0 {
			pool = append(pool, h)
		}
		if len(pool) > 400 {
			pool = pool[r.Intn(200):]
			pool[0] = nil
		}
	}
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

// readAtSub returns the labels of a parameter's contents at path sub, positioned relative to it.
func (a *fa) readAtSub(ls *LabelSet, sub string) []placed {
	var out []placed
	ls.each(func(q string, m *Label) {
		switch {
		case pathUnder(q, sub):
			out = append(out, placed{relTo(q, sub), m})
		case pathUnder(sub, q):
			out = append(out, placed{"", a.w.specialize(m, relTo(sub, q))})
		}
	})
	return out
}

// subst and the sink effects give the labels, with chains as short, that combining every pair one by one gives. Of
// two chains of one length either may be kept.
func TestSubstSameAsEveryPair(t *testing.T) {
	r := rand.New(rand.NewSource(2))
	fn := &ssa.Function{Signature: types.NewSignatureType(nil, nil, nil, nil, nil, false)}
	callee := &ssa.Function{Signature: fn.Signature}
	paths := []string{"", "f1", "f2", "f1/f2", "[]", "f1/f2/f3", "f1/f2/f4"}
	for round := 0; round < 400; round++ {
		w := newWorld(nil, nil, Budget{}, hooks{})
		a := &fa{w: w, sum: newSummary(0)}
		label := func(o *Origin) *Label {
			return &Label{Origin: o, Cleaned: ClassSet(r.Intn(4)), soft: ClassSet(r.Intn(2)), drop: ClassSet(r.Intn(2)),
				unclean: ClassSet(r.Intn(2)), ViaUnknown: r.Intn(3) == 0, Stub: r.Intn(4) == 0, hops: randChain(r, r.Intn(25))}
		}
		exp := []*LabelSet{{}, {}}
		out := &LabelSet{}
		sum := newSummary(0)
		pts := []*SinkPoint{{Bit: 1, Arg: 1, Pos: 1}, {Bit: 2, Arg: 2, Pos: 2}, {Bit: bitModelWrite, Arg: 3, Pos: 3}}
		for i := 0; i < 30; i++ {
			o := w.paramOrigin(fn, r.Intn(2), paths[r.Intn(len(paths))])
			if r.Intn(4) == 0 {
				o = w.intern(&Origin{Kind: OriginSource, key: fmt.Sprint("s", r.Intn(3))})
			}
			exp[r.Intn(2)].Add(paths[r.Intn(len(paths))], label(o))
			out.Add(paths[r.Intn(len(paths))], label(w.paramOrigin(callee, r.Intn(2), paths[r.Intn(len(paths))])))
			sum.addSink(label(w.paramOrigin(callee, r.Intn(2), paths[r.Intn(len(paths))])), pts[r.Intn(len(pts))])
		}
		rec := hopRec{"f", 1, ""}
		want := &LabelSet{}
		out.each(func(vp string, l *Label) {
			for _, pm := range a.readAtSub(exp[l.Origin.Index], l.Origin.Sub) {
				want.Add(joinPath(vp, pm.path), a.combine(pm.l, l, rec, nil))
			}
		})
		if got, exp := dumpSet(a.newSubst(exp, rec).subst(out)), dumpSet(want); got != exp {
			t.Fatalf("round %d: subst\n%s\nwant\n%s", round, got, exp)
		}

		for _, x := range exp { // a flow of a source needs a program: covered by the fixtures
			for p, b := range x.m {
				for k := range b {
					if k.o.Kind != OriginParam {
						delete(x.m[p], k)
					}
				}
			}
			x.ord = nil
		}
		slow := &fa{w: w, sum: newSummary(0)}
		for _, e := range sum.sortedSinks() {
			for _, pm := range a.readAtSub(exp[e.L.Origin.Index], e.L.Origin.Sub) {
				slow.deliver(slow.combine(pm.l, e.L, rec, nil), e.Pt, pm.path)
			}
		}
		a.newSubst(exp, rec).sinks(sum, nil, 2)
		if got, exp := dumpSinks(a.sum), dumpSinks(slow.sum); got != exp {
			t.Fatalf("round %d: sinks\n%s\nwant\n%s", round, got, exp)
		}
	}
}

func dumpLabel(l *Label) string {
	k := keyOf(l)
	s := fmt.Sprint(k.o.key, k.c, k.soft, k.drop, k.unc, k.flags)
	return s + fmt.Sprint(" ", l.hops.length())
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
