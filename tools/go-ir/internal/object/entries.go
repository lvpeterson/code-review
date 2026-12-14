package object

import (
	"sort"

	"golang.org/x/tools/go/ssa"

	"github.com/appsec-review/go-ir/internal/facts"
)

const maxEntryFuncs = 64 // functions followed above the start of the flow

// entries lists the functions that can start a flow whose chains are all given: for each chain the function
// the flow's data comes in at, and every function above it over the callers of the module. It is nil when the
// list is not fully known: no chain, a function without a declaration, a function of the chains or above them
// that source without a built body names (it may call it), more than maxEntryFuncs functions.
func (fc *flowCtx) entries(chains [][]frame) (out []facts.FlowEntry) {
	defer func() {
		if rec := recover(); rec != nil {
			out = nil
		}
	}()
	if len(chains) == 0 {
		return nil
	}
	seen := map[*ssa.Function]bool{}
	var queue []*ssa.Function
	for _, ch := range chains {
		for _, f := range ch {
			if fc.inCutCode(f.fn) {
				return nil
			}
		}
		s := chainStart(ch)
		if s == nil {
			return nil
		}
		if !seen[s] {
			seen[s] = true
			queue = append(queue, s)
		}
	}
	called := map[string]bool{}
	for n := 0; n < len(queue); n++ {
		if len(queue) > maxEntryFuncs {
			return nil
		}
		fn := queue[n]
		id, _ := fc.c.r.DeclID(fn)
		if id == "" || fc.inCutCode(fn) {
			return nil
		}
		callers, external, ok := fc.realCallers(fn)
		if !ok {
			return nil
		}
		// A declaration and its literals share one id: it counts as called only when all of them are, and only
		// by functions of the module.
		isCalled := len(callers) > 0 && !external
		if prev, ok := called[id]; ok {
			isCalled = isCalled && prev
		}
		called[id] = isCalled
		// A literal can be run by code outside the module: whoever calls the function it is made in starts it.
		if p := fn.Parent(); p != nil {
			callers = append(callers, p)
		}
		for _, g := range callers {
			if !seen[g] {
				seen[g] = true
				queue = append(queue, g)
			}
		}
	}
	if len(queue) > maxEntryFuncs {
		return nil
	}
	ids := make([]string, 0, len(called))
	for id := range called {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		out = append(out, facts.FlowEntry{Function: id, Called: called[id]})
	}
	return out
}

// inCutCode reports whether source without a built body names fn, so that its callers are not all known.
func (fc *flowCtx) inCutCode(fn *ssa.Function) bool {
	return fn.Object() != nil && fc.c.r.NamedInCutCode(fn.Object().Name())
}

// realCallers lists the functions that call fn. A wrapper the compiler makes (a method value, a promoted or
// interface method) has no declaration: its callers stand for it. external is true when such a wrapper has no
// caller in the module, so something outside (a router) runs it. ok is false when the list is not fully known.
func (fc *flowCtx) realCallers(fn *ssa.Function) (out []*ssa.Function, external, ok bool) {
	seen := map[*ssa.Function]bool{fn: true}
	work := []*ssa.Function{fn}
	for n := 0; n < len(work); n++ {
		if len(work) > maxEntryFuncs {
			return nil, false, false
		}
		callers := fc.c.tr.Callers(work[n])
		if n > 0 && len(callers) == 0 {
			external = true
		}
		for _, k := range callers {
			g := k.Parent()
			if g == nil {
				return nil, false, false
			}
			id, _ := fc.c.r.DeclID(g)
			if id != "" || g.Synthetic == "" {
				out = append(out, g) // a function without an id that is no wrapper ends the walk in entries
				continue
			}
			if !seen[g] {
				seen[g] = true
				work = append(work, g)
			}
		}
	}
	return out, external, true
}

// chainStart is where a chain begins: the function a closure was made in, for the outermost closure frame
// whose parent is not a frame of the chain, else the top frame's function.
func chainStart(frames []frame) *ssa.Function {
	if len(frames) == 0 {
		return nil
	}
	for j := len(frames) - 1; j >= 0; j-- {
		if p := frames[j].fn.Parent(); p != nil && !inFrames(frames, p) {
			return p
		}
	}
	return frames[len(frames)-1].fn
}
