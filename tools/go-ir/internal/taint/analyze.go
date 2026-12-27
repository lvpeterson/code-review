package taint

import (
	"fmt"
	"go/types"
	"sort"

	"golang.org/x/tools/go/ssa"
)

// fa is the analysis of one function in one round. It is built from scratch every time: callee summaries are
// the only state that carries over.
type fa struct {
	w      *world
	fn     *ssa.Function
	facts  map[ssa.Value]*Fact
	tuples map[ssa.Value][]*Fact
	heap   map[*Obj]*Fact
	objs   map[okey]*Obj
	gfacts map[*ssa.Global]*Fact
	gobjs  map[*ssa.Global]*Obj
	pobjs  []*Obj
	uobj   *Obj
	nextID int
	sum    *Summary
	rets   []*Fact
	guards map[ssa.Value][]guardEntry
	// forceVia makes every label that is delivered to a sink a flow at review level (a closure that was given to
	// a call without a body, see closureArgs).
	forceVia bool
	// followed: the arguments of the call without a body that closureArgs applied (main solve only).
	followed map[int][]int
	// built: the requests this function made with http.NewRequest, WithContext or Clone, or got from a call while it
	// writes to a URL (see request.go).
	built   map[*Obj]*types.Package
	urlSet  *bool // writesURL, read once
	empty   *Fact
	changed bool
	nparams int
}

type okey struct {
	v ssa.Value
	i int
}

func newFA(w *world, fn *ssa.Function) *fa {
	a := &fa{w: w, fn: fn, facts: map[ssa.Value]*Fact{}, tuples: map[ssa.Value][]*Fact{}, heap: map[*Obj]*Fact{},
		objs: map[okey]*Obj{}, gfacts: map[*ssa.Global]*Fact{}, gobjs: map[*ssa.Global]*Obj{}, empty: &Fact{}}
	a.uobj = &Obj{id: a.newID(), kind: objUnknown}
	nres := fn.Signature.Results().Len()
	a.sum = newSummary(nres)
	a.rets = make([]*Fact, nres)
	for i := range a.rets {
		a.rets[i] = &Fact{}
	}
	return a
}

func (a *fa) newID() int { a.nextID++; return a.nextID }

func (a *fa) allocObj(v ssa.Value, i int) *Obj {
	k := okey{v, i}
	o := a.objs[k]
	if o == nil {
		o = &Obj{id: a.newID(), kind: objAlloc}
		a.objs[k] = o
	}
	return o
}

func (a *fa) globalObj(g *ssa.Global) *Obj {
	o := a.gobjs[g]
	if o == nil {
		o = &Obj{id: a.newID(), kind: objGlobal, global: g}
		a.gobjs[g] = o
	}
	return o
}

func ptrFact(o *Obj) *Fact {
	f := &Fact{}
	f.addPtr("", Loc{o, ""})
	return f
}

// base returns the fact of a value without guards.
func (a *fa) base(v ssa.Value) *Fact {
	switch x := v.(type) {
	case *ssa.Const, *ssa.Function, *ssa.Builtin:
		return a.empty
	case *ssa.Global:
		f := a.gfacts[x]
		if f == nil {
			f = ptrFact(a.globalObj(x))
			a.gfacts[x] = f
		}
		return f
	}
	if f := a.facts[v]; f != nil {
		return f
	}
	return a.empty
}

// get returns the fact of a value as used in blk: guards that dominate the use clean it.
func (a *fa) get(v ssa.Value, blk *ssa.BasicBlock) *Fact {
	f := a.base(v)
	if len(a.guards) > 0 {
		if m := a.guardMask(v, blk); m != 0 {
			return f.cleaned(m)
		}
	}
	return f
}

func (a *fa) set(v ssa.Value, f *Fact) {
	if f.empty() {
		if a.facts[v] == nil {
			a.facts[v] = &Fact{}
		}
		return
	}
	if isNumericClean(v.Type()) {
		f = f.cleanedSoft(numericClean)
	}
	cur := a.facts[v]
	if cur == nil {
		cur = &Fact{}
		a.facts[v] = cur
	}
	if cur.join(f) {
		a.changed = true
	}
}

func (a *fa) setTuple(v ssa.Value, i int, f *Fact) {
	tt, ok := v.Type().(*types.Tuple)
	if !ok || i >= tt.Len() {
		return
	}
	ts := a.tuples[v]
	if ts == nil {
		ts = make([]*Fact, tt.Len())
		for j := range ts {
			ts[j] = &Fact{}
		}
		a.tuples[v] = ts
	}
	if !f.empty() && isNumericClean(tt.At(i).Type()) {
		f = f.cleanedSoft(numericClean)
	}
	if ts[i].join(f) {
		a.changed = true
	}
}

func (a *fa) tuple(v ssa.Value, i int) *Fact {
	if ts := a.tuples[v]; i < len(ts) {
		return ts[i]
	}
	return a.empty
}

// ---- heap ----

func (a *fa) cell(o *Obj) *Fact {
	h := a.heap[o]
	if h == nil {
		h = &Fact{}
		a.heap[o] = h
	}
	return h
}

// ptrsOf returns the locations a pointer-like value points to; a pointer with no known target points to the
// catch-all object.
func (a *fa) ptrsOf(f *Fact) []Loc {
	if locs := f.P[""].sorted(); len(locs) > 0 {
		return locs
	}
	return []Loc{{a.uobj, ""}}
}

// readLoc returns what is stored at a location, relative to it. Labels stored higher up cover it.
func (a *fa) readLoc(loc Loc) *Fact {
	return a.readLocOpt(loc, true)
}

func (a *fa) readLocOpt(loc Loc, cells bool) *Fact {
	out := &Fact{}
	if h := a.heap[loc.O]; h != nil {
		a.readFrom(out, h, loc.Path)
	}
	if cells && loc.O.kind == objGlobal {
		a.w.noteRead(loc.O.global, a.fn)
		if gc := a.w.gcells[loc.O.global]; gc != nil {
			gc.each(func(q string, l *Label) { a.readLabel(out, q, loc.Path, l) })
		}
	}
	return out
}

func (a *fa) readLabel(out *Fact, q, p string, l *Label) {
	switch {
	case pathUnder(q, p):
		out.L.Add(relTo(q, p), l)
	case pathUnder(p, q):
		out.L.Add("", a.w.specialize(l, relTo(p, q)))
	}
}

func (a *fa) readFrom(out *Fact, h *Fact, p string) {
	h.L.each(func(q string, l *Label) { a.readLabel(out, q, p, l) })
	for _, q := range h.ptrPaths() {
		if pathUnder(q, p) {
			for _, loc := range h.P[q].sorted() {
				out.addPtr(relTo(q, p), loc)
			}
		}
	}
}

// storeFact adds a fact below a location (a weak update: nothing is removed).
func (a *fa) storeFact(loc Loc, f *Fact) {
	if f.empty() {
		return
	}
	h := a.cell(loc.O)
	f.L.each(func(p string, l *Label) {
		if h.L.Add(joinPath(loc.Path, p), l) {
			a.changed = true
		}
	})
	for _, p := range f.ptrPaths() {
		for _, t := range f.P[p].sorted() {
			if h.addPtr(joinPath(loc.Path, p), t) {
				a.changed = true
			}
		}
	}
}

func (a *fa) storeLabels(loc Loc, ls *LabelSet) {
	if a.built[loc.O] == nil {
		a.storeFact(loc, &Fact{L: *ls})
		return
	}
	ls.each(func(p string, l *Label) { // a called function wrote it: decided by the place, as a store here is
		f := &Fact{}
		f.L.Add("", l)
		at := Loc{loc.O, joinPath(loc.Path, p)}
		a.storeFact(at, a.storedInRequest(at, f))
	})
}

// transparent records that a pointer loaded from memory of a parameter or a global points to the place it was
// loaded from: the memory behind such a pointer is named by the path from its root.
func (a *fa) transparent(out *Fact, loc Loc, t types.Type) {
	if t == nil || (loc.O.kind != objParam && loc.O.kind != objGlobal) {
		return
	}
	if pointerish(t) {
		out.addPtr("", loc)
		return
	}
	for _, p := range a.w.ptrPaths(t) {
		out.addPtr(p, Loc{loc.O, joinPath(loc.Path, p)})
	}
}

// strip returns the part of a fact at one step below it. A label that covers the whole value covers the step
// too; for a parameter's label the step becomes part of the origin.
func (a *fa) strip(f *Fact, step string) *Fact {
	out := &Fact{}
	if step == "" {
		out.L.join(&f.L)
		for _, p := range f.ptrPaths() {
			if p != "" {
				for _, loc := range f.P[p].sorted() {
					out.addPtr(p, loc)
				}
			}
		}
		return out
	}
	f.L.each(func(p string, l *Label) {
		switch {
		case p == "":
			out.L.Add("", a.w.specialize(l, step))
		case p == step:
			out.L.Add("", l)
		case pathUnder(p, step):
			out.L.Add(relTo(p, step), l)
		}
	})
	for _, p := range f.ptrPaths() {
		if p != "" && pathUnder(p, step) {
			for _, loc := range f.P[p].sorted() {
				out.addPtr(relTo(p, step), loc)
			}
		}
	}
	return out
}

// elem returns the value at a step below f, reading through the pointers of f when viaHeap is set.
func (a *fa) elem(f *Fact, step string, t types.Type, viaHeap bool) *Fact {
	out := a.strip(f, step)
	if !viaHeap {
		return out
	}
	for _, loc := range a.ptrsOf(f) {
		l2 := Loc{loc.O, joinPath(loc.Path, step)}
		out.join(a.readLoc(l2))
		a.transparent(out, l2, t)
	}
	return out
}

type visit struct {
	loc    Loc
	prefix string
}

// expand returns every label reachable from a fact, with the heap contents placed at the path of the pointer
// that leads to them.
func (a *fa) expand(f *Fact) *LabelSet { return a.expandOpt(f, true) }

func (a *fa) expandOpt(f *Fact, cells bool) *LabelSet {
	out := &LabelSet{}
	seen := map[visit]bool{}
	var walk func(f *Fact, prefix string)
	walk = func(f *Fact, prefix string) {
		f.L.each(func(p string, l *Label) { out.Add(joinPath(prefix, p), l) })
		for _, p := range f.ptrPaths() {
			pre := joinPath(prefix, p)
			for _, loc := range f.P[p].sorted() {
				v := visit{loc, pre}
				if seen[v] {
					continue
				}
				seen[v] = true
				walk(a.readLocOpt(loc, cells), pre)
			}
		}
	}
	walk(f, "")
	return out
}

// collapse returns a fact whose labels are all at the root: the value is tainted wherever the original was.
func (a *fa) collapse(f *Fact) *Fact {
	out := &Fact{}
	a.expand(f).each(func(_ string, l *Label) { out.L.Add("", l) })
	return out
}

// ---- running ----

func (a *fa) run() *Summary {
	a.buildGuards()
	a.initParams()
	converged := false
	for iter := 0; iter < 200; iter++ {
		a.changed = false
		for _, b := range a.fn.Blocks {
			for _, in := range b.Instrs {
				a.w.tick()
				a.eval(in, b)
			}
		}
		if !a.changed {
			converged = true
			break
		}
	}
	if !converged {
		panic(fmt.Sprintf("no fixpoint in %s", a.fn))
	}
	return a.finish()
}

func (a *fa) initParams() {
	fn := a.fn
	var vals []ssa.Value
	for _, p := range fn.Params {
		vals = append(vals, p)
	}
	for _, fv := range fn.FreeVars {
		vals = append(vals, fv)
	}
	a.nparams = len(fn.Params)
	for i, v := range vals {
		o := &Obj{id: a.newID(), kind: objParam, param: i}
		a.pobjs = append(a.pobjs, o)
		f := &Fact{}
		f.L.Add("", &Label{Origin: a.w.paramOrigin(fn, i, ""), Cleaned: a.w.baseClean()})
		if pointerish(v.Type()) {
			f.addPtr("", Loc{o, ""})
		} else {
			for _, p := range a.w.ptrPaths(v.Type()) {
				f.addPtr(p, Loc{o, p})
			}
		}
		a.set(v, f)
	}
}

// finish builds the summary from the facts at the fixpoint.
func (a *fa) finish() *Summary {
	for i, rf := range a.rets {
		a.sum.Results[i].join(a.expand(rf))
	}
	for i, o := range a.pobjs {
		ls := a.expandOpt(ptrFact(o), false)
		if !ls.empty() {
			a.sum.Writes[i] = ls
		}
	}
	gs := make([]*ssa.Global, 0, len(a.gobjs))
	for g := range a.gobjs {
		gs = append(gs, g)
	}
	sort.Slice(gs, func(i, j int) bool { return gs[i].String() < gs[j].String() })
	for _, g := range gs {
		ls := a.expandOpt(ptrFact(a.gobjs[g]), false)
		if !ls.empty() {
			a.sum.Globals[g] = ls
		}
	}
	return a.sum
}

// export lists the labels of every value for Values.
func (a *fa) export() map[ssa.Value][]Label {
	out := map[ssa.Value][]Label{}
	add := func(v ssa.Value, f *Fact) {
		if f.empty() {
			return
		}
		var ls []Label
		a.expand(f).each(func(p string, l *Label) {
			c := *l
			c.Path = p
			ls = append(ls, c)
		})
		if len(ls) > 0 {
			out[v] = ls
		}
	}
	for v, f := range a.facts {
		add(v, f)
	}
	return out
}

// partialGlobals is what a function that was stopped (see tooBig) had stored into package-level variables so far,
// as a summary that only holds those cells. A cell that is itself too big is left out: the function is limited.
func (a *fa) partialGlobals() *Summary {
	out := newSummary(0)
	gs := make([]*ssa.Global, 0, len(a.gobjs))
	for g := range a.gobjs {
		gs = append(gs, g)
	}
	sort.Slice(gs, func(i, j int) bool { return gs[i].String() < gs[j].String() })
	for _, g := range gs {
		atLimit(func() {
			if ls := a.expandOpt(ptrFact(a.gobjs[g]), false); !ls.empty() {
				out.Globals[g] = ls
			}
		})
	}
	return out
}
