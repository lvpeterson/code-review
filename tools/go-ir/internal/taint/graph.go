package taint

import (
	"sort"

	"golang.org/x/tools/go/ssa"
)

// Targets returns the functions with a body a call may reach, in a fixed order (the engine's own resolution).
func (r *Result) Targets(c ssa.CallInstruction) []*ssa.Function {
	if r == nil || r.w == nil || c == nil {
		return nil
	}
	var out []*ssa.Function
	for _, f := range r.w.siteOf(c).targets {
		if len(f.Blocks) > 0 {
			out = append(out, f)
		}
	}
	return out
}

// Callers returns the call instructions of the analysed functions that may reach fn, in a fixed order: by
// calling function, then by position in it. A function nobody is seen to call has none.
func (r *Result) Callers(fn *ssa.Function) []ssa.CallInstruction {
	if r == nil || r.w == nil {
		return nil
	}
	if r.callers == nil {
		r.callers = map[*ssa.Function][]ssa.CallInstruction{}
		for _, g := range r.w.nodes {
			for _, b := range g.Blocks {
				for _, in := range b.Instrs {
					c, ok := in.(ssa.CallInstruction)
					if !ok {
						continue
					}
					seen := map[*ssa.Function]bool{}
					for _, t := range r.w.siteOf(c).targets {
						if len(t.Blocks) > 0 && !seen[t] {
							seen[t] = true
							r.callers[t] = append(r.callers[t], c)
						}
					}
				}
			}
		}
		for _, cs := range r.callers {
			cs := cs
			sort.SliceStable(cs, func(i, j int) bool { return cs[i].Pos() < cs[j].Pos() })
		}
	}
	return r.callers[fn]
}
