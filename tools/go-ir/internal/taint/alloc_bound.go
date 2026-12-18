package taint

import (
	"go/token"
	"go/types"
	"strings"

	"golang.org/x/tools/go/ssa"
)

// Upper bounds on a struct field. A field is read with a new load every time (`p.Limit` twice is two SSA values),
// so a check of one load does not cover the next. This file tracks, per field, whether an upper bound is known at
// each load: a forward analysis over the blocks of one function in which
//
//   - the success edge of a comparison of a load of the field with a bound gives the bound,
//   - a store of a constant into the field gives it too (a clamp assignment),
//   - any other store into the field, or into the same field of another value of the struct type, takes it away,
//   - a call that is given a pointer to the struct takes it away, unless the callee leaves the field bounded on
//     every path to its return (a method that normalises the struct in place),
//   - a block is bounded at its start only when every edge into it is bounded.
//
// A struct whose address is captured by a closure, stored elsewhere or converted is not tracked. Calls that do not
// receive the struct are assumed not to change it.

// bndKey names a field below a root value (a local, a parameter or a pointer): the path is the chain of field
// steps, "f0" or "f2/f0" for a field of a field.
type bndKey struct {
	root ssa.Value
	path string
}

// bndState holds, for every load of one field, the bound known just before it.
type bndState struct {
	before map[ssa.Instruction]ClassSet
}

type clampKey struct {
	fn   *ssa.Function
	idx  int
	path string
}

func addrKey(v ssa.Value) (bndKey, bool) {
	fa, ok := v.(*ssa.FieldAddr)
	if !ok {
		return bndKey{}, false
	}
	step := fieldStep(fa.Field)
	if inner, ok := addrKey(fa.X); ok {
		return bndKey{inner.root, inner.path + "/" + step}, true
	}
	return bndKey{fa.X, step}, true
}

func valueKey(v ssa.Value) (bndKey, bool) {
	f, ok := v.(*ssa.Field)
	if !ok {
		return bndKey{}, false
	}
	step := fieldStep(f.Field)
	if inner, ok := valueKey(f.X); ok {
		return bndKey{inner.root, inner.path + "/" + step}, true
	}
	return bndKey{f.X, step}, true
}

// loadKey is the field a value reads: a load through the address of a field, or a field of a struct value.
func loadKey(in ssa.Instruction) (bndKey, bool) {
	switch x := in.(type) {
	case *ssa.UnOp:
		if x.Op == token.MUL {
			return addrKey(x.X)
		}
	case *ssa.Field:
		return valueKey(x)
	}
	return bndKey{}, false
}

// loadOwner returns the last field step of a load and the struct type that declares it.
func loadOwner(in ssa.Instruction) (int, types.Type, bool) {
	switch x := in.(type) {
	case *ssa.UnOp:
		if fa, ok := x.X.(*ssa.FieldAddr); ok {
			return fa.Field, deref(fa.X.Type()), true
		}
	case *ssa.Field:
		return x.Field, types.Unalias(x.X.Type()), true
	}
	return 0, nil, false
}

// buildBoundKeys lists the fields that some comparison checks, or that a callee leaves bounded, so that only they
// are tracked.
func (a *fa) buildBoundKeys() {
	a.calleeBoundKeys()
	for _, ats := range a.ifAtoms {
		for _, at := range ats {
			if at.mask&allocHard == 0 {
				continue
			}
			if in, ok := at.v.(ssa.Instruction); ok {
				if k, ok := loadKey(in); ok {
					if a.boundKeys == nil {
						a.boundKeys = map[bndKey]bool{}
					}
					a.boundKeys[k] = true
				}
			}
		}
	}
}

// calleeBoundKeys marks the fields of a value that is passed to a function that bounds them (a method that
// normalises its struct in place).
func (a *fa) calleeBoundKeys() {
	loads := map[bndKey]bool{}
	for _, b := range a.fn.Blocks {
		for _, in := range b.Instrs {
			if k, ok := loadKey(in); ok {
				loads[k] = true
			}
		}
	}
	if len(loads) == 0 {
		return
	}
	for _, b := range a.fn.Blocks {
		for _, in := range b.Instrs {
			c, ok := in.(ssa.CallInstruction)
			if !ok {
				continue
			}
			cc := c.Common()
			callee := cc.StaticCallee()
			if callee == nil || cc.IsInvoke() || len(callee.Blocks) == 0 {
				continue
			}
			for i, op := range cc.Args {
				ak, ok := addrKey(op)
				if !ok {
					ak = bndKey{op, ""}
				}
				for k := range loads {
					rel := ""
					switch {
					case k.root != ak.root:
						continue
					case ak.path == "":
						rel = k.path
					case strings.HasPrefix(k.path, ak.path+"/"):
						rel = k.path[len(ak.path)+1:]
					default:
						continue
					}
					if a.w.clampsField(callee, i, rel, 1) != 0 {
						if a.boundKeys == nil {
							a.boundKeys = map[bndKey]bool{}
						}
						a.boundKeys[k] = true
					}
				}
			}
		}
	}
}

// fieldClean cleans the value a load of a tracked field reads when an upper bound is known at the load.
func (a *fa) fieldClean(in ssa.Instruction, blk *ssa.BasicBlock, f *Fact) *Fact {
	if len(a.boundKeys) == 0 || f.empty() {
		return f
	}
	k, ok := loadKey(in)
	if !ok || !a.boundKeys[k] {
		return f
	}
	if st, ok := a.fields[k]; ok {
		if st == nil {
			return f
		}
		return f.cleaned(st.before[in])
	}
	if a.fields == nil {
		a.fields = map[bndKey]*bndState{}
	}
	r := a.newFieldRun(k)
	st := r.solve()
	a.fields[k] = st
	if st == nil {
		return f
	}
	return f.cleaned(st.before[in])
}

// fbRun is one field analysis over one function.
type fbRun struct {
	w     *world
	fn    *ssa.Function
	key   bndKey
	gens  map[*ssa.BasicBlock][]atom
	dyn   *fa // evaluates the checks of weak bounds; nil keeps only constant bounds
	depth int

	lastIdx int
	owner   types.Type
	aliases map[ssa.Value]bool
}

func (a *fa) newFieldRun(k bndKey) *fbRun {
	r := &fbRun{w: a.w, fn: a.fn, key: k, dyn: a, gens: map[*ssa.BasicBlock][]atom{}}
	for b, ats := range a.ifAtoms {
		for _, at := range ats {
			if in, ok := at.v.(ssa.Instruction); ok {
				if k2, ok := loadKey(in); ok && k2 == k {
					r.gens[b] = append(r.gens[b], at)
					r.setOwner(in)
				}
			}
		}
	}
	return r
}

func (r *fbRun) setOwner(in ssa.Instruction) {
	if idx, t, ok := loadOwner(in); ok {
		r.lastIdx, r.owner = idx, t
	}
}

// aliasesOf lists the root and the values made from it by conversions that keep the pointer (the interface a
// bind call takes). ok is false when the pointer goes somewhere the analysis cannot follow: a closure, a phi, a
// store, a channel, a go or defer statement.
func aliasesOf(root ssa.Value) (map[ssa.Value]bool, bool) {
	set := map[ssa.Value]bool{root: true}
	work := []ssa.Value{root}
	for len(work) > 0 && len(set) < 32 {
		v := work[len(work)-1]
		work = work[:len(work)-1]
		refs := v.Referrers()
		if refs == nil {
			continue
		}
		for _, in := range *refs {
			switch x := in.(type) {
			case *ssa.MakeClosure, *ssa.Phi, *ssa.Send, *ssa.Go, *ssa.Defer, *ssa.MapUpdate:
				return nil, false
			case *ssa.Store:
				if x.Val == v {
					return nil, false
				}
			case *ssa.MakeInterface, *ssa.ChangeInterface, *ssa.ChangeType, *ssa.Convert:
				if nv, ok := x.(ssa.Value); ok && !set[nv] {
					set[nv] = true
					work = append(work, nv)
				}
			}
		}
	}
	if len(work) > 0 {
		return nil, false
	}
	return set, true
}

// gen is what the edge from p to b proves.
func (r *fbRun) gen(p, b *ssa.BasicBlock) ClassSet {
	if len(p.Succs) != 2 || p.Succs[0] == p.Succs[1] {
		return 0
	}
	var m ClassSet
	for _, at := range r.gens[p] {
		if !((at.edge && p.Succs[0] == b) || (!at.edge && p.Succs[1] == b)) {
			continue
		}
		if at.dyn != nil && (r.dyn == nil || !at.dyn(r.dyn)) {
			continue
		}
		m |= at.mask & allocHard
	}
	return m
}

func (r *fbRun) transfer(in ssa.Instruction, state ClassSet) ClassSet {
	switch x := in.(type) {
	case *ssa.Store:
		if k, ok := addrKey(x.Addr); ok {
			switch {
			case k == r.key:
				if isIntConst(x.Val) {
					return allocHard
				}
				return 0
			case k.root == r.key.root && (strings.HasPrefix(r.key.path, k.path+"/") || strings.HasPrefix(k.path, r.key.path+"/")):
				return 0
			}
			if fa, ok := x.Addr.(*ssa.FieldAddr); ok && r.owner != nil && fa.Field == r.lastIdx && types.Identical(deref(fa.X.Type()), r.owner) {
				return 0 // the same field of another value of the struct type
			}
			return state
		}
		if x.Addr == r.key.root || types.Identical(x.Addr.Type(), r.key.root.Type()) {
			return 0 // *p = Page{...}, or a store through another pointer of the same type
		}
	case ssa.CallInstruction:
		return r.call(x, state)
	}
	return state
}

// call: a call that is given a pointer to the struct (or to the field's parent) may change the field.
func (r *fbRun) call(c ssa.CallInstruction, state ClassSet) ClassSet {
	cc := c.Common()
	if _, ok := cc.Value.(*ssa.Builtin); ok {
		return state
	}
	ops := make([]ssa.Value, 0, len(cc.Args)+1)
	if cc.IsInvoke() {
		ops = append(ops, cc.Value)
	}
	ops = append(ops, cc.Args...)
	for i, op := range ops {
		k, ok := addrKey(op)
		if !ok {
			k = bndKey{op, ""}
		}
		if !r.aliases[k.root] {
			continue
		}
		rel := ""
		switch {
		case k.path == "":
			rel = r.key.path
		case strings.HasPrefix(r.key.path, k.path+"/"):
			rel = r.key.path[len(k.path)+1:]
		default:
			continue
		}
		callee := cc.StaticCallee()
		if callee == nil || cc.IsInvoke() {
			return 0
		}
		return r.w.clampsField(callee, i, rel, r.depth+1)
	}
	return state
}

// solve runs the analysis and returns the bound known before each load of the field; nil when the struct is not
// tracked.
func (r *fbRun) solve() *bndState {
	al, ok := aliasesOf(r.key.root)
	if !ok {
		return nil
	}
	r.aliases = al
	in := map[*ssa.BasicBlock]ClassSet{}
	out := map[*ssa.BasicBlock]ClassSet{}
	for _, b := range r.fn.Blocks {
		if len(b.Preds) > 0 {
			in[b] = allocHard // optimistic: a loop back edge is judged by the fixpoint
		}
		out[b] = allocHard
	}
	flow := func(b *ssa.BasicBlock, st ClassSet) ClassSet {
		for _, i := range b.Instrs {
			st = r.transfer(i, st)
		}
		return st
	}
	for iter := 0; iter < 64; iter++ {
		changed := false
		for _, b := range r.fn.Blocks {
			if len(b.Preds) == 0 {
				in[b] = 0
			} else {
				m := allocHard
				for _, p := range b.Preds {
					m &= out[p] | r.gen(p, b)
				}
				in[b] = m
			}
			o := flow(b, in[b])
			if o != out[b] {
				out[b] = o
				changed = true
			}
		}
		if !changed {
			break
		}
	}
	st := &bndState{before: map[ssa.Instruction]ClassSet{}}
	for _, b := range r.fn.Blocks {
		s := in[b]
		for _, i := range b.Instrs {
			if k, ok := loadKey(i); ok && k == r.key {
				st.before[i] = s
			}
			if _, ok := i.(*ssa.Return); ok {
				st.before[i] = s
			}
			s = r.transfer(i, s)
		}
	}
	return st
}

// clampsField reports what a function proves about a field of its idx-th parameter when it returns: allocHard
// when every path to a return leaves the field bounded by a constant (it checked it, or set it).
func (w *world) clampsField(fn *ssa.Function, idx int, rel string, depth int) ClassSet {
	if depth > 3 || fn == nil || len(fn.Blocks) == 0 || idx >= len(fn.Params) {
		return 0
	}
	k := clampKey{fn, idx, rel}
	if w.clampMemo == nil {
		w.clampMemo = map[clampKey]ClassSet{}
	}
	if m, ok := w.clampMemo[k]; ok {
		return m
	}
	w.clampMemo[k] = 0
	r := &fbRun{w: w, fn: fn, key: bndKey{fn.Params[idx], rel}, gens: map[*ssa.BasicBlock][]atom{}, depth: depth}
	for _, b := range fn.Blocks {
		if len(b.Instrs) == 0 {
			continue
		}
		ifi, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
		if !ok {
			continue
		}
		for _, at := range pureAtoms(ifi.Cond) {
			if in, ok := at.v.(ssa.Instruction); ok {
				if k2, ok := loadKey(in); ok && k2 == r.key {
					r.gens[b] = append(r.gens[b], at)
					r.setOwner(in)
				}
			}
		}
	}
	if len(r.gens) == 0 && !hasConstStore(fn, r.key) {
		return 0
	}
	st := r.solve()
	if st == nil {
		return 0
	}
	m := allocHard
	seen := false
	for in, s := range st.before {
		if _, ok := in.(*ssa.Return); ok {
			m &= s
			seen = true
		}
	}
	if !seen {
		m = 0
	}
	w.clampMemo[k] = m
	return m
}

// hasConstStore reports whether the function stores a constant into the field.
func hasConstStore(fn *ssa.Function, key bndKey) bool {
	for _, b := range fn.Blocks {
		for _, in := range b.Instrs {
			if st, ok := in.(*ssa.Store); ok {
				if k, ok := addrKey(st.Addr); ok && k == key && isIntConst(st.Val) {
					return true
				}
			}
		}
	}
	return false
}
