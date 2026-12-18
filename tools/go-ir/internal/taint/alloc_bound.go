package taint

import (
	"go/token"
	"go/types"
	"reflect"
	"sort"
	"strings"

	"golang.org/x/tools/go/ssa"
)

// Upper bounds on a struct field or a captured variable. A field is read with a new load every time (`p.Limit`
// twice is two SSA values), so a check of one load does not cover the next. This file tracks, per field, how much
// is known about its upper bound at each load: a forward analysis over the blocks of one function in which
//
//   - the success edge of a comparison of a load of the field with a bound gives the bound,
//   - a store of a constant into the field gives it too (a clamp assignment),
//   - any other store into the field takes it away; a store into the same field of another value of the struct
//     type may do so (the bound is then only seen),
//   - a call that is given a pointer to the field or to the struct (directly, inside an interface, or as the
//     address of a field or of a parent) may write the field: the bound is then only seen, unless the callee
//     only reads it or leaves it bounded on every path to its return,
//   - for a struct that is not a plain local (a receiver, a global, a pointer loaded from memory) a call that
//     can store into the same field of the same struct type does the same,
//   - a block is bounded at its start only when every edge into it is bounded.
//
// The state of a field has three levels (the design rule of the alloc class): allocHard (proven), allocWeak (a
// bound was seen but not proven) and 0 (no bound). A struct whose address is stored elsewhere, sent, put in a phi
// or captured by a closure that writes it is not tracked: the field is then seen but not proven (allocWeak) when
// some comparison with a bound exists, else it has no bound.

// bndKey names a field below a root value (a local, a parameter or a pointer): the path is the chain of field
// steps, "f0" or "f2/f0" for a field of a field. A captured variable has the empty path.
type bndKey struct {
	root ssa.Value
	path string
}

// bndState holds, for every instruction that reads or passes on the field, the bound known just before it.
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

// slotKey is addrKey plus the variable that a closure captured (an Alloc of an integer): a key with no path.
func slotKey(v ssa.Value) (bndKey, bool) {
	if k, ok := addrKey(v); ok {
		return k, true
	}
	switch x := v.(type) {
	case *ssa.Alloc:
		if isIntegerType(deref(x.Type())) {
			return bndKey{x, ""}, true
		}
	case *ssa.FreeVar:
		if isIntegerType(deref(x.Type())) {
			return bndKey{x, ""}, true
		}
	}
	return bndKey{}, false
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

// loadKey is the field a value reads: a load through the address of a field (or of a captured variable), or a
// field of a struct value.
func loadKey(in ssa.Instruction) (bndKey, bool) {
	switch x := in.(type) {
	case *ssa.UnOp:
		if x.Op == token.MUL {
			return slotKey(x.X)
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

// killState is what a state becomes when the field may have been written by something that is not seen: a proven
// bound is only seen, no bound stays none.
func killState(s ClassSet) ClassSet { return s & bitAllocBound }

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

// fieldState is the analysis of one field of this function, run once per pass; nil when the struct is not
// tracked.
func (a *fa) fieldState(k bndKey) *bndState {
	if st, ok := a.fields[k]; ok {
		return st
	}
	if a.fields == nil {
		a.fields = map[bndKey]*bndState{}
	}
	st := a.newFieldRun(k).solve()
	a.fields[k] = st
	return st
}

// fieldClean grades the value a load of a tracked field reads: allocHard when an upper bound is proven at the
// load, allocWeak when a bound was seen but is not proven (the struct is not tracked, or something may have
// written the field after the check), and unchanged when there is no bound. A load of a whole struct is graded
// field by field (see cleanByKeys).
func (a *fa) fieldClean(in ssa.Instruction, blk *ssa.BasicBlock, f *Fact) *Fact {
	if f.empty() {
		return f
	}
	if tagBound(in) {
		// a validation tag with an upper limit on this field: that check is seen, never trusted as proof (the
		// bind call may not run, its error may not be handled, the tag may not be enforced for this binder)
		return a.fieldCleanTracked(in, blk, f).cleaned(allocWeak)
	}
	return a.fieldCleanTracked(in, blk, f)
}

// tagBound reports whether the load reads a numeric struct field whose binding or validate tag holds an upper
// limit (max, lte, lt, len, eq, oneof).
func tagBound(in ssa.Instruction) bool {
	var st *types.Struct
	idx := 0
	switch x := in.(type) {
	case *ssa.UnOp:
		fa, ok := x.X.(*ssa.FieldAddr)
		if !ok || x.Op != token.MUL {
			return false
		}
		st, _ = types.Unalias(deref(fa.X.Type())).Underlying().(*types.Struct)
		idx = fa.Field
	case *ssa.Field:
		st, _ = types.Unalias(x.X.Type()).Underlying().(*types.Struct)
		idx = x.Field
	}
	if st == nil || idx >= st.NumFields() || !isIntegerType(st.Field(idx).Type()) {
		return false
	}
	tag := reflect.StructTag(st.Tag(idx))
	for _, name := range []string{"binding", "validate"} {
		for _, part := range strings.FieldsFunc(tag.Get(name), func(r rune) bool { return r == ',' || r == '|' }) {
			switch strings.SplitN(part, "=", 2)[0] {
			case "max", "lte", "lt", "len", "eq", "oneof":
				return true
			}
		}
	}
	return false
}

func (a *fa) fieldCleanTracked(in ssa.Instruction, blk *ssa.BasicBlock, f *Fact) *Fact {
	k, ok := loadKey(in)
	if !ok {
		if u, isLoad := in.(*ssa.UnOp); isLoad && u.Op == token.MUL && len(a.boundKeys) > 0 {
			return a.cleanFact(in, u.X, f)
		}
		return f
	}
	if fv, isFV := k.root.(*ssa.FreeVar); isFV {
		return f.cleaned(a.w.freeVarBound(a.fn, fv, k.path))
	}
	if !a.boundKeys[k] {
		return f
	}
	st := a.fieldState(k)
	if st == nil {
		return f.cleaned(allocWeak)
	}
	return f.cleaned(st.before[in])
}

// relPath is the path below root that the pointer or struct value op stands for: "" for the root itself or a
// conversion of it, "f0/f1" for the address of a field. ok is false when op is not part of root.
func relPath(op, root ssa.Value) (string, bool) {
	for i := 0; i < 8; i++ {
		if op == root {
			return "", true
		}
		switch x := op.(type) {
		case *ssa.MakeInterface:
			op = x.X
		case *ssa.ChangeType:
			op = x.X
		case *ssa.ChangeInterface:
			op = x.X
		case *ssa.FieldAddr:
			if k, ok := addrKey(x); ok && k.root == root {
				return k.path, true
			}
			return "", false
		default:
			return "", false
		}
	}
	return "", false
}

// keyStates lists the tracked fields below the value op (sorted, so that a run is repeatable) with the path of
// each relative to op and the state known at instruction at.
type keyBound struct {
	path string
	mask ClassSet
}

func (a *fa) keyBounds(at ssa.Instruction, op ssa.Value) []keyBound {
	if len(a.boundKeys) == 0 {
		return nil
	}
	var keys []bndKey
	for k := range a.boundKeys {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].path != keys[j].path {
			return keys[i].path < keys[j].path
		}
		return keys[i].root.Name() < keys[j].root.Name()
	})
	var out []keyBound
	for _, k := range keys {
		rel, ok := relPath(op, k.root)
		if !ok || (rel != "" && k.path != rel && !strings.HasPrefix(k.path, rel+"/")) {
			continue
		}
		sub := k.path
		if rel != "" {
			sub = strings.TrimPrefix(strings.TrimPrefix(k.path, rel), "/")
		}
		st := a.fieldState(k)
		var m ClassSet
		if st == nil {
			m = allocWeak
		} else {
			m = st.before[at]
		}
		if m != 0 {
			out = append(out, keyBound{sub, m})
		}
	}
	return out
}

// cleanByKeys applies the bounds that are known for the fields of the struct op, at instruction at, to a set of
// labels placed relative to op: a whole struct that is loaded, passed on or returned carries the bound of its
// fields (the usual layout: parse into a struct, clamp, hand it to a function that uses it).
func (a *fa) cleanByKeys(at ssa.Instruction, op ssa.Value, ls *LabelSet) *LabelSet {
	kb := a.keyBounds(at, op)
	if len(kb) == 0 || ls.empty() {
		return ls
	}
	out := &LabelSet{}
	ls.each(func(p string, l *Label) {
		var m ClassSet
		for _, b := range kb {
			if b.path == "" || pathUnder(p, b.path) {
				m |= b.mask
			}
		}
		if m != 0 {
			l = l.withCleaned(m)
		}
		out.Add(p, l)
	})
	return out
}

func (a *fa) cleanFact(at ssa.Instruction, op ssa.Value, f *Fact) *Fact {
	ls := a.cleanByKeys(at, op, &f.L)
	if ls == &f.L {
		return f
	}
	return &Fact{L: *ls, P: f.P}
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
	// ptrs holds the values that point into the root: the root itself and its conversions (path "") and the
	// addresses of fields of it (the path of the field).
	ptrs map[ssa.Value]string
	// shared is true when the root is not a plain local: another function may write the field too.
	shared bool
	// failed is set when the analysis did not reach a fixpoint.
	failed bool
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

// sharedRoot reports whether the root of a field may be reached by code other than this function: a receiver or
// other pointer parameter, a package-level variable, a captured variable or a pointer loaded from memory.
func sharedRoot(root ssa.Value) bool {
	switch x := root.(type) {
	case *ssa.Alloc:
		return false
	case *ssa.Global, *ssa.FreeVar:
		return true
	case *ssa.Parameter:
		_, isPtr := types.Unalias(x.Type()).Underlying().(*types.Pointer)
		return isPtr
	case *ssa.UnOp:
		return x.Op == token.MUL
	case *ssa.FieldAddr, *ssa.IndexAddr, *ssa.Lookup:
		return true
	}
	return false
}

// pointersOf lists the values that point into root and the path each stands for. ok is false when a pointer to
// the field or its struct goes somewhere the analysis cannot follow: a store, a phi, a channel, a go or defer
// statement or a closure that may write it.
func pointersOf(root ssa.Value) (map[ssa.Value]string, bool) {
	set := map[ssa.Value]string{root: ""}
	if _, isPtr := types.Unalias(root.Type()).Underlying().(*types.Pointer); !isPtr {
		return set, true // a struct value: it cannot be written through a pointer
	}
	work := []ssa.Value{root}
	for len(work) > 0 && len(set) < 48 {
		v := work[len(work)-1]
		work = work[:len(work)-1]
		base := set[v]
		refs := v.Referrers()
		if refs == nil {
			continue
		}
		for _, in := range *refs {
			switch x := in.(type) {
			case *ssa.Phi, *ssa.Send, *ssa.MapUpdate, *ssa.Go, *ssa.Defer:
				return nil, false
			case *ssa.MakeClosure:
				for i, b := range x.Bindings {
					if b == v && !closureReadOnly(x, i) {
						return nil, false
					}
				}
			case *ssa.Store:
				if x.Val == v {
					// Put into the backing array of a variadic argument list: the list stands for the pointer.
					if ia, ok := x.Addr.(*ssa.IndexAddr); ok {
						if arr, ok := ia.X.(*ssa.Alloc); ok {
							if _, seen := set[arr]; !seen {
								set[arr] = base
								work = append(work, arr)
							}
							continue
						}
					}
					return nil, false
				}
			case *ssa.Slice:
				if x.X == v {
					if _, seen := set[x]; !seen {
						set[x] = base
						work = append(work, x)
					}
				}
			case *ssa.MakeInterface, *ssa.ChangeInterface, *ssa.ChangeType, *ssa.Convert, *ssa.TypeAssert:
				if nv, ok := x.(ssa.Value); ok {
					if _, seen := set[nv]; !seen {
						set[nv] = base
						work = append(work, nv)
					}
				}
			case *ssa.FieldAddr:
				if x.X == v {
					p := fieldStep(x.Field)
					if base != "" {
						p = base + "/" + p
					}
					if _, seen := set[x]; !seen {
						set[x] = p
						work = append(work, x)
					}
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
		m |= at.mask & (allocHard | bitAllocLow | paramBoundAll)
	}
	return m
}

func (r *fbRun) transfer(in ssa.Instruction, state ClassSet) ClassSet {
	switch x := in.(type) {
	case *ssa.Store:
		if k, ok := slotKey(x.Addr); ok {
			switch {
			case k == r.key:
				var low ClassSet
				if constAtLeast(x.Val, 0) {
					low = bitAllocLow
				}
				if isIntConst(x.Val) && smallConst(x.Val, r.w.allocMax()) {
					return allocHard | low
				}
				if isIntConst(x.Val) {
					return allocWeak | low
				}
				return 0
			case k.root == r.key.root && (strings.HasPrefix(r.key.path, k.path+"/") || strings.HasPrefix(k.path, r.key.path+"/")):
				return 0
			}
			if fa, ok := x.Addr.(*ssa.FieldAddr); ok && r.owner != nil && fa.Field == r.lastIdx && types.Identical(deref(fa.X.Type()), r.owner) {
				return killState(state) // the same field of another value of the struct type
			}
			return state
		}
		if r.key.path != "" {
			if x.Addr == r.key.root {
				return 0 // *p = Page{...}
			}
			if types.Identical(x.Addr.Type(), r.key.root.Type()) {
				return killState(state) // a store through another pointer of the same type
			}
		}
	case ssa.CallInstruction:
		return r.call(x, state)
	}
	return state
}

// call: a call that is given a pointer to the struct, to the field or to its parent may change the field; so may
// a call into code that stores into that field of that struct type when the struct is not a plain local.
func (r *fbRun) call(c ssa.CallInstruction, state ClassSet) ClassSet {
	cc := c.Common()
	if _, ok := cc.Value.(*ssa.Builtin); ok {
		return state
	}
	ops := callOperands(cc)
	for i, op := range ops {
		p, ok := r.ptrs[op]
		if !ok {
			continue
		}
		rel := ""
		switch {
		case p == "":
			rel = r.key.path
		case p == r.key.path:
			return killState(state) // a pointer to the field itself
		case strings.HasPrefix(r.key.path, p+"/"):
			rel = r.key.path[len(p)+1:]
		case strings.HasPrefix(p, r.key.path+"/") || r.key.path == "":
			return killState(state) // a pointer into the field
		default:
			continue // a sibling field
		}
		callee := cc.StaticCallee()
		if callee == nil || cc.IsInvoke() {
			if noWriteCall(c) {
				continue
			}
			return killState(state)
		}
		if len(callee.Blocks) == 0 {
			if noWriteCall(c) {
				continue
			}
			return killState(state)
		}
		if i < len(callee.Params) && readOnlyUses(callee.Params[i], 0) {
			continue
		}
		if m := r.w.clampsField(callee, i, rel, r.depth+1); m != 0 {
			return m
		}
		return killState(state)
	}
	if r.shared && r.owner != nil && r.w.callMayStore(c, r.owner, r.lastIdx) {
		return killState(state)
	}
	return state
}

// noWriteCall reports whether a call is to code known not to write through its arguments (printing, errors,
// string building).
func noWriteCall(c ssa.CallInstruction) bool {
	cc := c.Common()
	var fn *ssa.Function
	if cc.IsInvoke() {
		return false
	}
	fn = cc.StaticCallee()
	if fn == nil || fn.Pkg == nil || fn.Pkg.Pkg == nil {
		if fn != nil && fn.Object() != nil && fn.Object().Pkg() != nil {
			return pureWriterPkg(fn.Object().Pkg().Path(), fn.Name())
		}
		return false
	}
	return pureWriterPkg(fn.Pkg.Pkg.Path(), fn.Name())
}

func pureWriterPkg(pkg, name string) bool {
	switch pkg {
	case "fmt":
		return !strings.Contains(name, "scan") && !strings.Contains(name, "Scan")
	case "log", "log/slog", "errors", "strings", "strconv":
		return true
	}
	return false
}

// solve runs the analysis and returns the bound known before each load of the field and before each call; nil
// when the struct is not tracked or the analysis did not finish.
func (r *fbRun) solve() *bndState {
	ptrs, ok := pointersOf(r.key.root)
	if !ok {
		return nil
	}
	r.ptrs = ptrs
	r.shared = sharedRoot(r.key.root)
	in := map[*ssa.BasicBlock]ClassSet{}
	out := map[*ssa.BasicBlock]ClassSet{}
	top := allocHard | bitAllocLow | paramBoundAll
	for _, b := range r.fn.Blocks {
		if len(b.Preds) > 0 {
			in[b] = top // optimistic: a loop back edge is judged by the fixpoint
		}
		out[b] = top
	}
	flow := func(b *ssa.BasicBlock, st ClassSet) ClassSet {
		for _, i := range b.Instrs {
			st = r.transfer(i, st)
		}
		return st
	}
	// The state of a block only goes down (three levels, a few bits), so the sweeps end; the limit is a guard
	// that is never reached on a function that is analysed.
	limit := 4*len(r.fn.Blocks) + 16
	done := false
	for iter := 0; iter < limit; iter++ {
		changed := false
		for _, b := range r.fn.Blocks {
			if len(b.Preds) == 0 {
				in[b] = 0
			} else {
				m := top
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
			done = true
			break
		}
	}
	if !done {
		// Not finished: start from "not bounded" (no state) and list the function as limited.
		r.failed = true
		if r.w.forced != nil {
			r.w.forced[r.fn] = true
		}
		return nil
	}
	st := &bndState{before: map[ssa.Instruction]ClassSet{}}
	for _, b := range r.fn.Blocks {
		s := in[b]
		for _, i := range b.Instrs {
			switch x := i.(type) {
			case *ssa.Return, *ssa.MakeClosure, ssa.CallInstruction:
				st.before[i] = s
			case *ssa.UnOp:
				if x.Op == token.MUL {
					st.before[i] = s
				}
			case *ssa.Field:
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
		for _, at := range pureAtoms(ifi.Cond, w.allocMax()) {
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
	m := allocHard | bitAllocLow
	seen := false
	for in, s := range st.before {
		if _, ok := in.(*ssa.Return); ok {
			m &= s
			seen = true
		}
	}
	if !seen || m&allocHard != allocHard {
		m = 0 // only a proven bound counts: a callee that is not sure leaves the field as it was seen
	}
	w.clampMemo[k] = m
	return m
}

// hasConstStore reports whether the function stores a constant into the field.
func hasConstStore(fn *ssa.Function, key bndKey) bool {
	for _, b := range fn.Blocks {
		for _, in := range b.Instrs {
			if st, ok := in.(*ssa.Store); ok {
				if k, ok := slotKey(st.Addr); ok && k == key && isIntConst(st.Val) {
					return true
				}
			}
		}
	}
	return false
}

// ---- who else may write the field ----

type storeKey struct {
	fn  *ssa.Function
	typ string
	idx int
}

// callMayStore reports whether the call can reach a store into field idx of struct type owner: code of the
// program that stores a value into it, or a call without a body that is given a pointer to such a struct.
func (w *world) callMayStore(c ssa.CallInstruction, owner types.Type, idx int) bool {
	cc := c.Common()
	site := w.siteOf(c)
	for _, t := range site.targets {
		if len(t.Blocks) > 0 {
			if w.fnMayStore(t, owner, idx, 0) {
				return true
			}
		}
	}
	nobody := len(site.targets) == 0
	for _, t := range site.targets {
		nobody = nobody || len(t.Blocks) == 0
	}
	if nobody || site.ifaceUnknown {
		for _, op := range callOperands(cc) {
			if holdsType(op.Type(), owner, 0) {
				return true
			}
		}
	}
	return false
}

// holdsType reports whether a pointer type points at owner or at a struct that has owner below it.
func holdsType(t types.Type, owner types.Type, depth int) bool {
	t = types.Unalias(t)
	if p, ok := t.Underlying().(*types.Pointer); ok {
		t = types.Unalias(p.Elem())
	} else if _, isIface := t.Underlying().(*types.Interface); isIface {
		return true // an interface may hold a pointer to anything
	} else {
		return false
	}
	return structHolds(t, owner, depth)
}

func structHolds(t, owner types.Type, depth int) bool {
	if types.Identical(t, owner) {
		return true
	}
	if depth > 3 {
		return false
	}
	st, ok := t.Underlying().(*types.Struct)
	if !ok {
		return false
	}
	for i := 0; i < st.NumFields(); i++ {
		ft := types.Unalias(st.Field(i).Type())
		if structHolds(ft, owner, depth+1) {
			return true
		}
	}
	return false
}

// fnMayStore reports whether the function (or what it calls) stores a value that is not a constant into field
// idx of a struct of type owner, or stores a whole struct of that type.
func (w *world) fnMayStore(fn *ssa.Function, owner types.Type, idx, depth int) bool {
	if fn == nil || len(fn.Blocks) == 0 || depth > 4 {
		return false
	}
	k := storeKey{fn, owner.String(), idx}
	if w.storeMemo == nil {
		w.storeMemo = map[storeKey]bool{}
	}
	if v, ok := w.storeMemo[k]; ok {
		return v
	}
	w.storeMemo[k] = false
	res := false
	for _, b := range fn.Blocks {
		for _, in := range b.Instrs {
			switch x := in.(type) {
			case *ssa.Store:
				if fa, ok := x.Addr.(*ssa.FieldAddr); ok && fa.Field == idx && types.Identical(deref(fa.X.Type()), owner) {
					if !(isIntConst(x.Val) && smallConst(x.Val, w.allocMax())) {
						res = true
					}
				} else if p, ok := types.Unalias(x.Addr.Type()).Underlying().(*types.Pointer); ok && types.Identical(types.Unalias(p.Elem()), owner) {
					res = true
				}
			case ssa.CallInstruction:
				if _, ok := x.Common().Value.(*ssa.Builtin); ok {
					continue
				}
				if w.callMayStoreDepth(x, owner, idx, depth+1) {
					res = true
				}
			}
			if res {
				break
			}
		}
		if res {
			break
		}
	}
	w.storeMemo[k] = res
	return res
}

func (w *world) callMayStoreDepth(c ssa.CallInstruction, owner types.Type, idx, depth int) bool {
	site := w.siteOf(c)
	cc := c.Common()
	body := false
	for _, t := range site.targets {
		if len(t.Blocks) > 0 {
			body = true
			if w.fnMayStore(t, owner, idx, depth) {
				return true
			}
		}
	}
	if len(site.targets) == 0 || !body || site.ifaceUnknown {
		for _, op := range callOperands(cc) {
			if holdsType(op.Type(), owner, 0) && !noWriteCall(c) {
				return true
			}
		}
	}
	return false
}

// ---- reads only ----

// readOnlyUses reports whether every use of v (a pointer parameter or captured variable) only reads through it: a
// load, the address of a field that is read, a call to code that only reads it.
func readOnlyUses(v ssa.Value, depth int) bool {
	if depth > 3 {
		return false
	}
	refs := v.Referrers()
	if refs == nil {
		return true
	}
	for _, in := range *refs {
		switch x := in.(type) {
		case *ssa.UnOp:
			if x.Op != token.MUL {
				return false
			}
		case *ssa.FieldAddr:
			if !readOnlyUses(x, depth) {
				return false
			}
		case *ssa.DebugRef:
		case *ssa.MakeInterface, *ssa.ChangeInterface, *ssa.ChangeType:
			if !readOnlyUses(x.(ssa.Value), depth) {
				return false
			}
		case *ssa.MakeClosure:
			for i, b := range x.Bindings {
				if b == v && !closureReadOnlyDepth(x, i, depth+1) {
					return false
				}
			}
		case ssa.CallInstruction:
			cc := x.Common()
			callee := cc.StaticCallee()
			if _, isB := cc.Value.(*ssa.Builtin); isB {
				continue
			}
			ops := callOperands(cc)
			for i, op := range ops {
				if op != v {
					continue
				}
				if cc.IsInvoke() || callee == nil || len(callee.Blocks) == 0 || i >= len(callee.Params) {
					if !noWriteCall(x) {
						return false
					}
					continue
				}
				if !readOnlyUses(callee.Params[i], depth+1) {
					return false
				}
			}
			if cc.Value == v {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// closureReadOnly reports whether closure mc only reads its captured variable i.
func closureReadOnly(mc *ssa.MakeClosure, i int) bool { return closureReadOnlyDepth(mc, i, 0) }

func closureReadOnlyDepth(mc *ssa.MakeClosure, i, depth int) bool {
	fn, ok := mc.Fn.(*ssa.Function)
	if !ok || i >= len(fn.FreeVars) {
		return false
	}
	return readOnlyUses(fn.FreeVars[i], depth)
}

// ---- a captured variable inside the closure ----

type fvKey struct {
	fn   *ssa.Function
	idx  int
	path string
}

// freeVarBound is what is known about a captured variable (or a field of a captured struct) at the loads inside
// the closure fn: the weakest state at the places where the closure is made, when the closure only reads it and
// nothing writes it after the closure was made; else only a seen bound is kept.
func (w *world) freeVarBound(fn *ssa.Function, fv *ssa.FreeVar, path string) ClassSet {
	idx := -1
	for i, f := range fn.FreeVars {
		if f == fv {
			idx = i
		}
	}
	if idx < 0 {
		return 0
	}
	k := fvKey{fn, idx, path}
	if w.fvMemo == nil {
		w.fvMemo = map[fvKey]ClassSet{}
	}
	if m, ok := w.fvMemo[k]; ok {
		return m
	}
	w.fvMemo[k] = 0
	if w.closureSites == nil {
		w.closureSites = map[*ssa.Function][]*ssa.MakeClosure{}
		for _, g := range w.nodes {
			for _, b := range g.Blocks {
				for _, in := range b.Instrs {
					if mc, ok := in.(*ssa.MakeClosure); ok {
						if f, ok := mc.Fn.(*ssa.Function); ok {
							w.closureSites[f] = append(w.closureSites[f], mc)
						}
					}
				}
			}
		}
	}
	sites := w.closureSites[fn]
	if len(sites) == 0 {
		return 0
	}
	readOnly := readOnlyUses(fv, 0)
	m := allocHard | bitAllocLow
	seen := false
	for _, mc := range sites {
		if idx >= len(mc.Bindings) {
			return 0
		}
		b := mc.Bindings[idx]
		if _, isAlloc := b.(*ssa.Alloc); !isAlloc {
			if _, isFV := b.(*ssa.FreeVar); !isFV {
				return 0 // captured by value: the value itself carries what is known about it
			}
		}
		creator := mc.Parent()
		if creator == nil || len(creator.Blocks) == 0 {
			return 0
		}
		r := &fbRun{w: w, fn: creator, key: bndKey{b, path}, gens: map[*ssa.BasicBlock][]atom{}}
		for _, blk := range creator.Blocks {
			if len(blk.Instrs) == 0 {
				continue
			}
			ifi, ok := blk.Instrs[len(blk.Instrs)-1].(*ssa.If)
			if !ok {
				continue
			}
			for _, at := range pureAtoms(ifi.Cond, w.allocMax()) {
				if in, ok := at.v.(ssa.Instruction); ok {
					if k2, ok := loadKey(in); ok && k2 == r.key {
						r.gens[blk] = append(r.gens[blk], at)
						r.setOwner(in)
					}
				}
			}
		}
		st := r.solve()
		s := ClassSet(0)
		if st != nil {
			s = st.before[mc]
		} else if len(r.gens) > 0 {
			s = allocWeak // a bound was seen, but the variable is not followed
		}
		if !readOnly || storeAfter(mc, b) {
			s = killState(s)
		}
		m &= s
		seen = true
	}
	if !seen {
		m = 0
	}
	if m&allocHard != allocHard {
		m &= allocWeak
	}
	w.fvMemo[k] = m
	return m
}

// storeAfter reports whether a store into the variable b can run after the closure mc was made (in the same
// block after it, or in a block reachable from it).
func storeAfter(mc *ssa.MakeClosure, b ssa.Value) bool {
	refs := b.Referrers()
	if refs == nil {
		return false
	}
	reach := map[*ssa.BasicBlock]bool{}
	var walk func(blk *ssa.BasicBlock)
	walk = func(blk *ssa.BasicBlock) {
		for _, s := range blk.Succs {
			if !reach[s] {
				reach[s] = true
				walk(s)
			}
		}
	}
	walk(mc.Block())
	for _, in := range *refs {
		st, ok := in.(*ssa.Store)
		if !ok || st.Addr != b {
			if fa, isFA := in.(*ssa.FieldAddr); isFA && fa.X == b {
				for _, r2 := range *fa.Referrers() {
					if s2, ok := r2.(*ssa.Store); ok && s2.Addr == fa && storeFollows(mc, s2, reach) {
						return true
					}
				}
			}
			continue
		}
		if storeFollows(mc, st, reach) {
			return true
		}
	}
	return false
}

func storeFollows(mc *ssa.MakeClosure, st *ssa.Store, reach map[*ssa.BasicBlock]bool) bool {
	if reach[st.Block()] {
		return true
	}
	if st.Block() == mc.Block() {
		after := false
		for _, in := range mc.Block().Instrs {
			if in == ssa.Instruction(mc) {
				after = true
			}
			if in == ssa.Instruction(st) {
				return after
			}
		}
	}
	return false
}
