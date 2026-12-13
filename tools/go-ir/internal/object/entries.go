package object

import (
	"sort"

	"golang.org/x/tools/go/ssa"

	"github.com/appsec-review/go-ir/internal/facts"
)

const maxEntryFuncs = 64 // functions followed above the start of the flow

// entries lists the functions that can start a flow whose chains are all given: for each chain the function
// the flow's data comes in at, and every function above it over the callers of the module. It is nil when the
// list is not fully known: no chain, a function without a declaration, more than maxEntryFuncs functions.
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
		if id == "" {
			return nil
		}
		callers := fc.c.tr.Callers(fn)
		// a declaration and its literals share one id: it counts as called only when all of them are
		if prev, ok := called[id]; ok {
			called[id] = prev && len(callers) > 0
		} else {
			called[id] = len(callers) > 0
		}
		for _, k := range callers {
			g := k.Parent()
			if g == nil {
				return nil
			}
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
