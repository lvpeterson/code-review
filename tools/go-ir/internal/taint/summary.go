package taint

import (
	"go/token"
	"go/types"
	"sort"

	"golang.org/x/tools/go/ssa"

	"github.com/appsec-review/go-ir/internal/tables"
)

// SinkPoint is one argument of one sink call (or conversion). It is interned per run, so compare by pointer.
type SinkPoint struct {
	API   string
	File  string
	Line  int
	Fn    *ssa.Function // the function that contains the call
	Pos   token.Pos
	Class string
	Bit   ClassSet
	// Arg is the catalog argument index (the variadic parameter index for -1); nil is not used.
	Arg int
	// When is the sink condition of the catalog row; Task 7 applies it.
	When string
	// Row is the catalog row.
	Row  tables.Row
	Stub bool
	// ByName is true for a sink chosen by the name of a function without a body (a repository call).
	ByName bool
	// NeedLow is true for an alloc sink where a negative value is dangerous too (a query limit: a negative limit
	// means no limit), so a proven upper bound needs a proven lower bound beside it.
	NeedLow bool
	// Val is the SSA value that reaches the sink (nil when it is not known: a query argument list passed on with
	// ...). The grade is judged once from it (alloc_prove.go).
	Val ssa.Value
	// Request is the net/http package when the argument is a whole *http.Request (class ssrf): only the parts that
	// decide its destination count (see request.go).
	Request *types.Package
	judged  bool
	bounds  bnd
	// Site is the call or conversion instruction and SSAArg the index of the argument among its operands.
	Site   ssa.Instruction
	SSAArg int
}

func ptLess(a, b *SinkPoint) bool {
	if a.File != b.File {
		return a.File < b.File
	}
	if a.Line != b.Line {
		return a.Line < b.Line
	}
	if a.Pos != b.Pos {
		return a.Pos < b.Pos
	}
	if a.Class != b.Class {
		return a.Class < b.Class
	}
	if a.Arg != b.Arg {
		return a.Arg < b.Arg
	}
	return a.API < b.API
}

// SinkEffect says: whatever the caller passes for the parameter of L reaches Pt.
type SinkEffect struct {
	L  *Label
	Pt *SinkPoint
}

type seKey struct {
	k  lkey
	pt *SinkPoint
}

// Summary is what a function does to taint, in terms of its own parameters (and free variables, which come
// after the parameters).
type Summary struct {
	// Results holds the labels of each result, by path.
	Results []LabelSet
	// Writes holds, per parameter index, the labels the function stores below the parameter's pointee.
	Writes map[int]*LabelSet
	// Globals holds the labels the function stores into package-level variables.
	Globals map[*ssa.Global]*LabelSet
	// Sinks holds the parameter-to-sink effects.
	Sinks map[seKey]*SinkEffect
	// ord is the sorted view of Sinks; nil when it is stale.
	ord []*SinkEffect
}

func newSummary(nres int) *Summary {
	return &Summary{Results: make([]LabelSet, nres), Writes: map[int]*LabelSet{},
		Globals: map[*ssa.Global]*LabelSet{}, Sinks: map[seKey]*SinkEffect{}}
}

func (s *Summary) addSink(l *Label, pt *SinkPoint) bool {
	if l.Origin.Kind != OriginParam || l.Cleaned&pt.Bit != 0 {
		return false
	}
	k := seKey{keyOf(l), pt}
	if old, ok := s.Sinks[k]; ok && old.L.hops.length() <= l.hops.length() {
		return false
	}
	s.Sinks[k] = &SinkEffect{L: l, Pt: pt}
	s.ord = nil
	return true
}

// merge adds everything of n and reports whether s changed.
func (s *Summary) merge(n *Summary) bool {
	changed := false
	for i := range n.Results {
		if i < len(s.Results) && s.Results[i].join(&n.Results[i]) {
			changed = true
		}
	}
	for p, ls := range n.Writes {
		d := s.Writes[p]
		if d == nil {
			d = &LabelSet{}
			s.Writes[p] = d
		}
		if d.join(ls) {
			changed = true
		}
	}
	for g, ls := range n.Globals {
		d := s.Globals[g]
		if d == nil {
			d = &LabelSet{}
			s.Globals[g] = d
		}
		if d.join(ls) {
			changed = true
		}
	}
	for k, e := range n.Sinks {
		if old, ok := s.Sinks[k]; !ok || e.L.hops.length() < old.L.hops.length() {
			s.Sinks[k] = e
			s.ord = nil
			changed = true
		}
	}
	return changed
}

func (s *Summary) sortedWrites() []int {
	out := make([]int, 0, len(s.Writes))
	for p := range s.Writes {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

func (s *Summary) sortedGlobals() []*ssa.Global {
	out := make([]*ssa.Global, 0, len(s.Globals))
	for g := range s.Globals {
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

func (s *Summary) sortedSinks() []*SinkEffect {
	if s.ord != nil {
		return s.ord
	}
	out := make([]*SinkEffect, 0, len(s.Sinks))
	for _, e := range s.Sinks {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Pt != b.Pt {
			return ptLess(a.Pt, b.Pt)
		}
		return lkeyLess(keyOf(a.L), keyOf(b.L))
	})
	s.ord = out
	return out
}
