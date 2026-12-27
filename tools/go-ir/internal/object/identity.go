package object

import (
	"go/constant"
	"go/token"
	"go/types"
	"sort"
	"strings"
	"unicode"

	"golang.org/x/tools/go/ssa"

	"github.com/appsec-review/go-ir/internal/facts"
	"github.com/appsec-review/go-ir/internal/taint"
)

// The identity of an object_id flow says whether the request is tied to the caller's own identity on the path
// that reaches the data-access call. The answer is the least safe over every call chain the data can take to
// the call: none < unknown < compare < query. A check counts only when it is proven on that chain.

type level int

const (
	lvNone level = iota
	lvUnknown
	lvCompare
	lvQuery
)

func (l level) String() string {
	switch l {
	case lvQuery:
		return "query"
	case lvCompare:
		return "compare"
	case lvUnknown:
		return "unknown"
	}
	return "none"
}

const (
	maxFrames = 8  // callers followed above the sink function
	maxChains = 32 // call chains followed for one flow
	maxWalk   = 8  // depth of value walks
)

type kind int

const (
	kData  kind = iota // the id (or what was loaded with it)
	kIdent             // the caller's identity
)

// frame is one function of a call chain and the instruction in it through which the data goes on toward the
// sink: the sink call itself in the first frame, the call (or closure creation) that passes the data down in the
// others.
type frame struct {
	fn *ssa.Function
	at ssa.Instruction
}

// flowCtx is the analysis of one flow.
type flowCtx struct {
	c       *ctx
	f       *taint.Flow
	sink    ssa.CallInstruction
	fluent  []ssa.CallInstruction // the data-access calls chained with the sink, sink first
	write   bool                  // the data-access chain changes or deletes
	blocked bool                  // an Or or OrWhere call sits in the chain: identity in other calls proves nothing
	verCach map[verKey]bool
	roots   map[*ssa.Alloc][]ssa.CallInstruction // local variables a data-access call fills, with those calls
	split   bool                                 // the chain is not one expression: a call's result is used twice
	wide    bool                                 // fromLoaded also follows every value computed from the loaded object
	// loadedFail remembers the shallowest depth at which fromLoaded found nothing for a value: looking again
	// with less depth left cannot find more, so the walk is skipped. Without it a wide walk is exponential.
	loadedFail map[loadedKey]int
}

type loadedKey struct {
	at   ssa.Instruction
	i    int
	v    ssa.Value
	use  ssa.Instruction
	wide bool
}

type verKey struct {
	o   *taint.Origin
	use ssa.Instruction
}

// identityOf computes the identity value of an object_id flow. A failure to analyse gives none.
func (c *ctx) identityOf(f *taint.Flow) level {
	res, _ := c.identityEntries(f)
	return res
}

// identityEntries is identityOf and, for a none, the functions that can start the flow (nil when not fully known).
func (c *ctx) identityEntries(f *taint.Flow) (res level, entries []facts.FlowEntry) {
	defer func() {
		if rec := recover(); rec != nil {
			res, entries = lvNone, nil
		}
	}()
	site, ok := f.Site.(ssa.CallInstruction)
	if !ok || site == nil || f.SinkFn == nil || f.Origin == nil || site.Parent() != f.SinkFn {
		return lvNone, nil
	}
	fc := &flowCtx{c: c, f: f, sink: site, verCach: map[verKey]bool{}}
	fc.buildFluent()
	chains, truncated := fc.chains()
	if len(chains) == 0 {
		return lvNone, nil
	}
	res = lvQuery
	for _, ch := range chains {
		if l := fc.evalChain(ch); l < res {
			res = l
		}
	}
	if truncated && res > lvUnknown {
		res = lvUnknown
	}
	if res == lvNone && !truncated {
		entries = fc.entries(chains)
	}
	return res, entries
}

// ---- value and label helpers ----

func (c *ctx) labels(v ssa.Value) []taint.Label {
	if c.tr == nil || c.tr.Facts == nil || v == nil {
		return nil
	}
	return c.tr.Facts.Labels(v)
}

// argAt returns the value a call (or a closure creation) passes for parameter j of fn (free variables of a
// closure come after its parameters).
func argAt(k ssa.Instruction, fn *ssa.Function, j int) (ssa.Value, bool) {
	switch x := k.(type) {
	case *ssa.MakeClosure:
		idx := j - len(fn.Params)
		if idx >= 0 && idx < len(x.Bindings) {
			return x.Bindings[idx], true
		}
	case ssa.CallInstruction:
		cc := x.Common()
		if cc.IsInvoke() {
			if j == 0 {
				return cc.Value, true
			}
			j--
		}
		if j >= 0 && j < len(cc.Args) {
			return cc.Args[j], true
		}
	}
	return nil, false
}

// ---- call chains ----

// chains lists the call chains through which the flow's data reaches the sink call, from the sink function up
// to a function where the source label itself is present. Chains that never carry the data are not listed.
func (fc *flowCtx) chains() (out [][]frame, truncated bool) {
	start, ok := operand(fc.sink.Common(), fc.f.SSAArg)
	if !ok {
		return nil, false
	}
	var walk func(frames []frame, v ssa.Value)
	walk = func(frames []frame, v ssa.Value) {
		if len(out) >= maxChains {
			truncated = true
			return
		}
		fr := frames[len(frames)-1]
		direct := false
		params := map[int]bool{}
		for _, l := range fc.c.labels(v) {
			switch {
			case l.Origin == fc.f.Origin:
				direct = true
			case l.Origin.Kind == taint.OriginParam && l.Origin.Fn == fr.fn:
				params[l.Origin.Index] = true
			}
		}
		if direct {
			out = append(out, append([]frame(nil), frames...))
		}
		if len(params) == 0 {
			return
		}
		if len(frames) >= maxFrames {
			truncated = true
			return
		}
		idx := make([]int, 0, len(params))
		for j := range params {
			idx = append(idx, j)
		}
		sort.Ints(idx)
		for _, j := range idx {
			if j < len(fr.fn.Params) {
				for _, k := range fc.c.tr.Callers(fr.fn) {
					g := k.Parent()
					if g == nil || inFrames(frames, g) {
						continue
					}
					if av, ok := argAt(k, fr.fn, j); ok {
						walk(append(frames[:len(frames):len(frames)], frame{g, k}), av)
					}
				}
				continue
			}
			parent := fr.fn.Parent()
			if parent == nil || inFrames(frames, parent) {
				continue
			}
			for _, b := range parent.Blocks {
				for _, in := range b.Instrs {
					if mc, ok := in.(*ssa.MakeClosure); ok && mc.Fn == ssa.Value(fr.fn) {
						if av, ok := argAt(mc, fr.fn, j); ok {
							walk(append(frames[:len(frames):len(frames)], frame{parent, mc}), av)
						}
					}
				}
			}
		}
	}
	walk([]frame{{fn: fc.f.SinkFn, at: fc.sink}}, start)
	return out, truncated
}

func inFrames(frames []frame, g *ssa.Function) bool {
	for _, f := range frames {
		if f.fn == g {
			return true
		}
	}
	return false
}

// ---- relation of a value to the data, to the identity ----

// rel reports whether a value in frame i carries the flow's data (kData) or a verified identity (kIdent). A
// parameter label is followed up the chain through the call that passes it. use is the instruction where the
// value is used, for the check of a verified identity.
func (fc *flowCtx) rel(frames []frame, i int, v ssa.Value, k kind, use ssa.Instruction, depth int) bool {
	if v == nil || depth > maxFrames+1 {
		return false
	}
	if k == kData && fc.fromLoaded(frames, i, v, use, 0) {
		return true
	}
	// Many labels can name the same parameter (one per part of it): the argument is followed once.
	followed := map[int]bool{}
	for _, l := range fc.c.labels(v) {
		o := l.Origin
		switch o.Kind {
		case taint.OriginSource:
			if k == kData && o == fc.f.Origin {
				return true
			}
		case taint.OriginIdentity:
			// An identity that went through a call nobody can see into may be anything: it proves nothing.
			if k == kIdent && !l.ViaUnknown && fc.verified(o, use) {
				return true
			}
		case taint.OriginParam:
			if i+1 >= len(frames) || o.Fn != frames[i].fn {
				continue
			}
			if followed[o.Index] {
				continue
			}
			followed[o.Index] = true
			up := frames[i+1].at
			if av, ok := argAt(up, o.Fn, o.Index); ok && fc.rel(frames, i+1, av, k, up, depth+1) {
				return true
			}
		}
	}
	return false
}

// ---- the loaded object ----

// findRoots records the local variables a data-access call fills: an allocation passed (as a pointer, possibly
// inside an interface) to a call of the chain, or to any other call of the sink function that also takes the
// data (a load with the same id before a delete). The slice of a variadic argument list is not one.
func (fc *flowCtx) findRoots() {
	fc.roots = map[*ssa.Alloc][]ssa.CallInstruction{}
	add := func(call ssa.CallInstruction, skipRecv bool) {
		ops := operands(call.Common())
		if skipRecv && fc.c.calleeOf(call.Common()).hasRecv && len(ops) > 0 {
			ops = ops[1:]
		}
		for _, v := range ops {
			for {
				if mi, ok := v.(*ssa.MakeInterface); ok {
					v = mi.X
					continue
				}
				if ct, ok := v.(*ssa.ChangeType); ok {
					v = ct.X
					continue
				}
				break
			}
			if al, ok := v.(*ssa.Alloc); ok && al.Comment != "varargs" {
				fc.roots[al] = append(fc.roots[al], call)
			}
		}
	}
	inChain := map[ssa.CallInstruction]bool{}
	for _, call := range fc.fluent {
		inChain[call] = true
		add(call, true)
	}
	for _, b := range fc.f.SinkFn.Blocks {
		for _, in := range b.Instrs {
			call, ok := in.(ssa.CallInstruction)
			if !ok || inChain[call] {
				continue
			}
			if n := fc.c.calleeOf(call.Common()); !n.ok || fc.c.modPkgs[n.tpkg] {
				continue // a function with a body is followed elsewhere
			}
			for _, v := range operands(call.Common()) {
				if fc.hasDataLabel(v) {
					add(call, true)
					break
				}
			}
		}
	}
}

// hasDataLabel reports whether a value carries the label of the flow's source itself.
func (fc *flowCtx) hasDataLabel(v ssa.Value) bool {
	for _, l := range fc.c.labels(v) {
		if l.Origin == fc.f.Origin {
			return true
		}
	}
	return false
}

// fromLoaded reports whether v is made from the object the data-access call loaded: in the sink function, a
// value read from a variable the call filled (and read where the call can have run before it), or the call's
// result; in a caller, the result of the call that went down the chain. Anything else is not the loaded object.
func (fc *flowCtx) fromLoaded(frames []frame, i int, v ssa.Value, use ssa.Instruction, depth int) bool {
	if v == nil {
		return false
	}
	var at ssa.Instruction
	if i >= 0 && i < len(frames) {
		at = frames[i].at
	}
	k := loadedKey{at, i, v, use, fc.wide}
	if d, ok := fc.loadedFail[k]; ok && depth >= d {
		return false
	}
	if fc.fromLoadedWalk(frames, i, v, use, depth) {
		return true
	}
	if fc.loadedFail == nil {
		fc.loadedFail = map[loadedKey]int{}
	}
	if d, ok := fc.loadedFail[k]; !ok || depth < d {
		fc.loadedFail[k] = depth
	}
	return false
}

func (fc *flowCtx) fromLoadedWalk(frames []frame, i int, v ssa.Value, use ssa.Instruction, depth int) bool {
	limit := maxWalk
	if fc.wide {
		limit = maxWalk + 8
	}
	if v == nil || depth > limit {
		return false
	}
	if fc.roots == nil {
		fc.findRoots()
	}
	rec := func(x ssa.Value) bool { return fc.fromLoaded(frames, i, x, use, depth+1) }
	switch x := v.(type) {
	case *ssa.Alloc:
		if i == 0 {
			for _, call := range fc.roots[x] {
				if use == nil || reachable(call, use) {
					return true
				}
			}
		}
		return fc.wide && fc.allocDerived(frames, i, x, use, depth)
	case *ssa.Call:
		if i == 0 && ssa.CallInstruction(x) == fc.sink {
			return true
		}
		if i > 0 && ssa.CallInstruction(x) == frames[i].at {
			return true
		}
		if fc.wide {
			for _, o := range operands(x.Common()) {
				if rec(o) {
					return true
				}
			}
		}
		return false
	case *ssa.FieldAddr:
		return rec(x.X)
	case *ssa.Field:
		return rec(x.X)
	case *ssa.IndexAddr:
		return rec(x.X)
	case *ssa.Index:
		return rec(x.X)
	case *ssa.UnOp:
		return (x.Op == token.MUL || fc.wide) && rec(x.X)
	case *ssa.Convert:
		return rec(x.X)
	case *ssa.ChangeType:
		return rec(x.X)
	case *ssa.MakeInterface:
		return rec(x.X)
	case *ssa.Extract:
		return rec(x.Tuple)
	case *ssa.Slice:
		return rec(x.X)
	case *ssa.Phi:
		if len(x.Edges) == 0 {
			return false
		}
		for _, e := range x.Edges {
			if fc.wide {
				if rec(e) {
					return true
				}
			} else if !rec(e) {
				return false
			}
		}
		return !fc.wide
	case *ssa.BinOp:
		return fc.wide && (rec(x.X) || rec(x.Y))
	case *ssa.ChangeInterface:
		return fc.wide && rec(x.X)
	case *ssa.TypeAssert:
		return fc.wide && rec(x.X)
	case *ssa.Lookup:
		return fc.wide && (rec(x.X) || rec(x.Index))
	}
	return false
}

// allocDerived reports whether a local variable that is not filled by a data-access call holds something made
// from the loaded object: a value stored into it (or into one of its fields or elements), or a call that takes
// its address together with such a value.
func (fc *flowCtx) allocDerived(frames []frame, i int, al *ssa.Alloc, use ssa.Instruction, depth int) bool {
	var viaAddr func(a ssa.Value, d int) bool
	viaAddr = func(a ssa.Value, d int) bool {
		refs := a.Referrers()
		if refs == nil || d > 4 {
			return false
		}
		for _, r := range *refs {
			switch y := r.(type) {
			case *ssa.Store:
				if y.Addr == a && fc.fromLoaded(frames, i, y.Val, use, depth+1) {
					return true
				}
			case *ssa.FieldAddr:
				if viaAddr(y, d+1) {
					return true
				}
			case *ssa.IndexAddr:
				if viaAddr(y, d+1) {
					return true
				}
			case *ssa.Slice:
				if viaAddr(y, d+1) {
					return true
				}
			case ssa.CallInstruction:
				for _, o := range operands(y.Common()) {
					if o != a && fc.fromLoaded(frames, i, o, use, depth+1) {
						return true
					}
				}
			}
		}
		return false
	}
	return viaAddr(al, 0)
}

// ---- verified identity ----

// verified reports whether an identity origin counts at a use. An origin of a verified parse counts only where
// a check for success (err == nil, or token.Valid) of the parse dominates the use, in the function of the parse.
func (fc *flowCtx) verified(o *taint.Origin, use ssa.Instruction) bool {
	if o.VerifiedBy == "" {
		return true
	}
	if o.VerifiedBy != "err_or_valid" || o.At == nil || use == nil || o.At.Parent() != use.Parent() {
		return false
	}
	k := verKey{o, use}
	if v, ok := fc.verCach[k]; ok {
		return v
	}
	v := successDominates(o.At, use)
	fc.verCach[k] = v
	return v
}

// successDominates reports whether a branch on the success of the call (its error is nil, or the token it
// returned is valid) has a success edge that dominates the use.
func successDominates(call ssa.Instruction, use ssa.Instruction) bool {
	c, ok := call.(*ssa.Call)
	if !ok {
		return false
	}
	errs := map[ssa.Value]bool{}
	valid := map[ssa.Value]bool{} // pointers to a token whose Valid field is read
	tuple, isTuple := c.Type().(*types.Tuple)
	if !isTuple {
		if isErrorType(c.Type()) {
			errs[c] = true
		}
	} else {
		for _, r := range *c.Referrers() {
			e, ok := r.(*ssa.Extract)
			if !ok || e.Tuple != ssa.Value(c) || e.Index >= tuple.Len() {
				continue
			}
			if isErrorType(e.Type()) {
				errs[e] = true
			} else {
				valid[e] = true
			}
		}
	}
	for _, b := range c.Parent().Blocks {
		if len(b.Instrs) == 0 {
			continue
		}
		ifi, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
		if !ok || len(b.Succs) != 2 {
			continue
		}
		cond, flip := stripNot(ifi.Cond)
		succ := -1
		switch x := cond.(type) {
		case *ssa.BinOp:
			if x.Op != token.EQL && x.Op != token.NEQ {
				break
			}
			if (errs[x.X] && isNilConst(x.Y)) || (errs[x.Y] && isNilConst(x.X)) {
				if x.Op == token.EQL {
					succ = 0
				} else {
					succ = 1
				}
			}
		case *ssa.UnOp:
			if x.Op == token.MUL {
				if fa, ok := x.X.(*ssa.FieldAddr); ok && valid[fa.X] && fieldNamed(fa, "Valid") {
					succ = 0
				}
			}
		case *ssa.Field:
			if valid[x.X] && fieldNamedF(x, "Valid") {
				succ = 0
			}
		}
		if succ < 0 {
			continue
		}
		if flip {
			succ = 1 - succ
		}
		if edgeDom(b, succ, use) {
			return true
		}
	}
	return false
}

func stripNot(v ssa.Value) (ssa.Value, bool) {
	flip := false
	for {
		u, ok := v.(*ssa.UnOp)
		if !ok || u.Op != token.NOT {
			return v, flip
		}
		flip = !flip
		v = u.X
	}
}

func isNilConst(v ssa.Value) bool {
	c, ok := v.(*ssa.Const)
	return ok && c.IsNil()
}

func structOf(t types.Type) *types.Struct {
	t = types.Unalias(t)
	if p, ok := t.(*types.Pointer); ok {
		t = types.Unalias(p.Elem())
	}
	s, _ := t.Underlying().(*types.Struct)
	return s
}

func fieldNamed(fa *ssa.FieldAddr, name string) bool {
	st := structOf(fa.X.Type())
	return st != nil && fa.Field < st.NumFields() && st.Field(fa.Field).Name() == name && isBool(st.Field(fa.Field).Type())
}

func fieldNamedF(f *ssa.Field, name string) bool {
	st := structOf(f.X.Type())
	return st != nil && f.Field < st.NumFields() && st.Field(f.Field).Name() == name && isBool(st.Field(f.Field).Type())
}

func isBool(t types.Type) bool {
	b, ok := types.Unalias(t).Underlying().(*types.Basic)
	return ok && b.Info()&types.IsBoolean != 0
}

// ---- control flow helpers ----

func indexIn(in ssa.Instruction) int {
	for i, x := range in.Block().Instrs {
		if x == in {
			return i
		}
	}
	return -1
}

// edgeDom reports whether the edge from b to its successor idx dominates the use: every path to the use goes
// through that edge.
func edgeDom(b *ssa.BasicBlock, idx int, use ssa.Instruction) bool {
	if idx < 0 || idx >= len(b.Succs) || use == nil || use.Block() == nil {
		return false
	}
	s := b.Succs[idx]
	if len(b.Succs) == 2 && b.Succs[1-idx] == s {
		return false
	}
	if !s.Dominates(use.Block()) {
		return false
	}
	for _, p := range s.Preds {
		if p != b && !s.Dominates(p) {
			return false
		}
	}
	return true
}

// blocksFrom returns the blocks the code from start can run in (start included).
func blocksFrom(start *ssa.BasicBlock) map[*ssa.BasicBlock]bool {
	seen := map[*ssa.BasicBlock]bool{start: true}
	work := []*ssa.BasicBlock{start}
	for len(work) > 0 {
		b := work[len(work)-1]
		work = work[:len(work)-1]
		for _, s := range b.Succs {
			if !seen[s] {
				seen[s] = true
				work = append(work, s)
			}
		}
	}
	return seen
}

// leavesWithout reports whether the unequal side (bad) of a compare leaves the function without sharing any
// code with the equal side (ok), and without reaching the call through which the data goes on (at). Two sides
// that merge again are not a guard, whatever each of them does before.
func leavesWithout(bad, ok *ssa.BasicBlock, at ssa.Instruction) bool {
	if bad == ok || at == nil || at.Block() == nil {
		return false
	}
	badSide, okSide := blocksFrom(bad), blocksFrom(ok)
	if badSide[at.Block()] {
		return false
	}
	for b := range badSide {
		if okSide[b] {
			return false
		}
	}
	return true
}

// reachable reports whether r can run after at.
func reachable(at, r ssa.Instruction) bool {
	ab, rb := at.Block(), r.Block()
	if ab == nil || rb == nil {
		return true
	}
	if ab == rb && indexIn(at) < indexIn(r) {
		return true
	}
	seen := map[*ssa.BasicBlock]bool{}
	work := append([]*ssa.BasicBlock(nil), ab.Succs...)
	for len(work) > 0 {
		b := work[len(work)-1]
		work = work[:len(work)-1]
		if seen[b] {
			continue
		}
		seen[b] = true
		if b == rb {
			return true
		}
		work = append(work, b.Succs...)
	}
	return false
}

// ---- the data-access chain ----

func receiver(c ssa.CallInstruction) ssa.Value {
	v, _ := operand(c.Common(), 0)
	return v
}

// buildFluent finds the calls chained with the sink call: the calls that produced its receiver (back, through
// plain values only), and the calls in the same block that take its result as their receiver (forward).
func (fc *flowCtx) buildFluent() {
	seen := map[ssa.CallInstruction]bool{fc.sink: true}
	fc.fluent = []ssa.CallInstruction{fc.sink}
	back := fc.sink
	for len(fc.fluent) < 24 {
		pc, ok := receiver(back).(*ssa.Call)
		if !ok || seen[pc] || (!pc.Common().IsInvoke() && pc.Common().StaticCallee() == nil) {
			break
		}
		seen[pc] = true
		fc.fluent = append(fc.fluent, pc)
		back = pc
	}
	fwd := fc.sink
	for len(fc.fluent) < 24 {
		v, ok := fwd.(ssa.Value)
		if !ok {
			break
		}
		var next ssa.CallInstruction
		for _, r := range *v.Referrers() {
			cc, ok := r.(ssa.CallInstruction)
			if !ok || seen[cc] || cc.Block() != fc.sink.Block() {
				continue
			}
			if rv := receiver(cc); rv == v {
				next = cc
				break
			}
		}
		if next == nil {
			break
		}
		seen[next] = true
		fc.fluent = append(fc.fluent, next)
		fwd = next
	}
	inChain := map[ssa.Instruction]bool{}
	for _, call := range fc.fluent {
		inChain[call] = true
		if call.Block() != fc.sink.Block() {
			fc.split = true
		}
	}
	for _, call := range fc.fluent {
		v, ok := call.(ssa.Value)
		if !ok || v.Referrers() == nil {
			continue
		}
		uses, next := 0, 0
		for _, r := range *v.Referrers() {
			if _, dbg := r.(*ssa.DebugRef); dbg {
				continue
			}
			uses++
			if inChain[r] {
				next++
			}
		}
		if next > 0 && uses != 1 {
			fc.split = true
		}
	}
	for _, call := range fc.fluent {
		n := fc.c.calleeOf(call.Common())
		name := n.name
		if n.ok && isOrName(name) {
			fc.blocked = true
		}
		if n.ok && writeCall(n, call) {
			fc.write = true
		}
	}
	// a flow whose sink is not an identifiable call is treated as a write: the stricter rule
	if !fc.c.calleeOf(fc.sink.Common()).ok {
		fc.write = true
	}
}

func isOrName(name string) bool {
	switch name {
	case "Or", "OrWhere", "OrNot", "Not":
		return true
	}
	return false
}

// writeCall reports whether a data-access call changes or deletes data (or may: SQL text that is not a
// constant SELECT).
func writeCall(n callee, call ssa.CallInstruction) bool {
	switch n.pkg {
	case "database/sql", "github.com/jmoiron/sqlx", "github.com/jackc/pgx", "github.com/jackc/pgx/v4", "github.com/jackc/pgx/v5",
		"github.com/jackc/pgxpool", "github.com/jackc/pgx/pgxpool", "github.com/jackc/pgx/v4/pgxpool", "github.com/jackc/pgx/v5/pgxpool":
		if strings.HasPrefix(n.name, "Exec") || strings.HasPrefix(n.name, "MustExec") || strings.HasPrefix(n.name, "NamedExec") {
			return true
		}
		for _, v := range call.Common().Args {
			if s, ok := constStr(v); ok {
				ls := strings.ToLower(strings.TrimLeftFunc(s, unicode.IsSpace))
				if strings.HasPrefix(ls, "select") || strings.HasPrefix(ls, "with") {
					return false
				}
				return true
			}
		}
		if strings.HasPrefix(n.name, "Query") || strings.HasPrefix(n.name, "Get") || strings.HasPrefix(n.name, "Select") {
			return true // the text is not a constant: it may change data
		}
		return false
	}
	for _, p := range []string{"Delete", "Remove", "Update", "Save", "Create", "Insert", "Upsert", "Replace", "Exec", "Drop", "BulkWrite",
		"Set", "Put", "Patch", "Write", "Store", "FindOneAndUpdate", "FindOneAndDelete", "FindOneAndReplace", "Truncate", "Clear", "Add", "Append"} {
		if strings.HasPrefix(n.name, p) {
			return true
		}
	}
	return false
}

func constStr(v ssa.Value) (string, bool) {
	for {
		switch x := v.(type) {
		case *ssa.MakeInterface:
			v = x.X
			continue
		case *ssa.ChangeType:
			v = x.X
			continue
		}
		break
	}
	c, ok := v.(*ssa.Const)
	if !ok || c.Value == nil || c.Value.Kind() != constant.String {
		return "", false
	}
	return constant.StringVal(c.Value), true
}

// ---- evaluating one chain ----

func (fc *flowCtx) evalChain(frames []frame) level {
	q := fc.queryHit(frames)
	if q == qFilter {
		return lvQuery
	}
	best := lvNone
	if q == qMaybe {
		best = lvUnknown
	}
	for i := range frames {
		if l := fc.evalFrame(frames, i); l > best {
			best = l
		}
	}
	// Weak evidence of a check the analysis does not follow: a finding becomes a review, nothing more.
	if best == lvNone && fc.weakEvidence(frames) {
		best = lvUnknown
	}
	return best
}

// qhit is what the data-access call (and the calls chained with it) say about the identity.
type qhit int

const (
	qNone   qhit = iota // no identity value reaches the calls
	qMaybe              // an identity value reaches a call, but not provably in a filter
	qFilter             // an identity value is provably in a filter condition of the query
)

// queryHit: an identity value reaches the data-access call (or a call chained with it). It counts as a query
// only where it is provably a filter: a placeholder in the WHERE clause of a constant SQL text. An identity that is a value written by the statement,
// rides in a context, or sits where nothing proves a filter gives qMaybe.
func (fc *flowCtx) queryHit(frames []frame) qhit {
	best := qNone
	for n, call := range fc.fluent {
		nd := fc.c.calleeOf(call.Common())
		if n > 0 && (fc.blocked || isOrName(nd.name)) {
			continue
		}
		ops := operands(call.Common())
		if nd.hasRecv && len(ops) > 0 {
			ops = ops[1:] // the receiver is the chain itself
		}
		for k, v := range ops {
			if !fc.rel(frames, 0, v, kIdent, call, 0) {
				continue
			}
			if !fc.blocked && !fc.split && !isContextType(v.Type()) && fc.filterOperand(frames, call, nd, ops, k) {
				return qFilter
			}
			best = qMaybe
		}
	}
	return best
}

// isContextType reports whether a type has the method set of a context.Context.
func isContextType(t types.Type) bool {
	if t == nil {
		return false
	}
	ms := types.NewMethodSet(t)
	for _, m := range []string{"Deadline", "Done", "Err", "Value"} {
		if ms.Lookup(nil, m) == nil {
			return false
		}
	}
	return true
}

func isSQLPkg(p string) bool {
	switch p {
	case "database/sql", "github.com/jmoiron/sqlx", "github.com/jackc/pgx", "github.com/jackc/pgx/v4", "github.com/jackc/pgx/v5",
		"github.com/jackc/pgxpool", "github.com/jackc/pgx/pgxpool", "github.com/jackc/pgx/v4/pgxpool", "github.com/jackc/pgx/v5/pgxpool":
		return true
	}
	return false
}

// filterOperand reports whether operand k of a data-access call (receiver excluded) is provably a filter
// condition of the statement.
func (fc *flowCtx) filterOperand(frames []frame, call ssa.CallInstruction, nd callee, ops []ssa.Value, k int) bool {
	switch {
	case strings.Contains(nd.pkg, "gorm"):
		return false // a gorm query never proves an owner filter: the result is unknown
	case isSQLPkg(nd.pkg):
		return fc.sqlFilter(frames, call, ops, k)
	}
	return false
}

func isStringish(v ssa.Value) bool {
	for {
		switch x := v.(type) {
		case *ssa.MakeInterface:
			v = x.X
			continue
		case *ssa.ChangeType:
			v = x.X
			continue
		}
		break
	}
	b, ok := types.Unalias(v.Type()).Underlying().(*types.Basic)
	return ok && b.Info()&types.IsString != 0
}

// sqlFilter: operand k carries an identity into a statement whose text is a constant: it must be a placeholder in
// the WHERE clause.
func (fc *flowCtx) sqlFilter(frames []frame, call ssa.CallInstruction, ops []ssa.Value, k int) bool {
	qi := -1
	var q string
	for j, v := range ops {
		if s, ok := constStr(v); ok {
			qi, q = j, s
			break
		}
	}
	if qi < 0 || k <= qi {
		return false
	}
	lq := asciiLower(q)
	toks, ok := placeholders(lq)
	if !ok {
		return false
	}
	inWhere := func(j int) bool { return placeholderInWhere(lq, toks, j) }
	v := ops[k]
	if sl, ok := v.(*ssa.Slice); ok {
		al, ok := sl.X.(*ssa.Alloc)
		if !ok || al.Comment != "varargs" {
			return false
		}
		elems, ok := indexedElements(al)
		if !ok {
			return false
		}
		hit := false
		for j, e := range elems {
			for {
				if mi, ok := e.(*ssa.MakeInterface); ok {
					e = mi.X
					continue
				}
				break
			}
			if fc.rel(frames, 0, e, kIdent, call, 0) {
				if !inWhere(j) {
					return false
				}
				hit = true
			}
		}
		return hit
	}
	return inWhere(k - qi - 1)
}

// indexedElements returns the values stored into the constant-indexed elements of a variadic argument array.
func indexedElements(al *ssa.Alloc) (map[int]ssa.Value, bool) {
	out := map[int]ssa.Value{}
	for _, r := range *al.Referrers() {
		switch x := r.(type) {
		case *ssa.IndexAddr:
			c, ok := x.Index.(*ssa.Const)
			if !ok || c.Value == nil || c.Value.Kind() != constant.Int {
				return nil, false
			}
			n, _ := constant.Int64Val(c.Value)
			for _, rr := range *x.Referrers() {
				st, ok := rr.(*ssa.Store)
				if !ok || st.Addr != ssa.Value(x) {
					return nil, false
				}
				out[int(n)] = st.Val
			}
		case *ssa.Slice:
		default:
			return nil, false
		}
	}
	return out, true
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

func isWordByte(c byte) bool {
	return c == '_' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z')
}

// findWord returns the index of the first whole-word occurrence of w in s (both lower case), or -1.
func findWord(s, w string) int {
	for from := 0; from <= len(s)-len(w); {
		p := strings.Index(s[from:], w)
		if p < 0 {
			return -1
		}
		p += from
		if (p == 0 || !isWordByte(s[p-1])) && (p+len(w) == len(s) || !isWordByte(s[p+len(w)])) {
			return p
		}
		from = p + 1
	}
	return -1
}

type placeholder struct{ pos, n int } // n is the argument index

// placeholders lists the positional placeholders (? and $n) of a lower-case SQL text outside quotes. It reports
// false when the text has named placeholders, whose arguments cannot be told.
func placeholders(q string) ([]placeholder, bool) {
	var out []placeholder
	var quote byte
	nq := 0
	for i := 0; i < len(q); i++ {
		c := q[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"', '`':
			quote = c
		case '?':
			out = append(out, placeholder{i, nq})
			nq++
		case '$':
			j, n := i+1, 0
			for j < len(q) && q[j] >= '0' && q[j] <= '9' {
				n = n*10 + int(q[j]-'0')
				j++
			}
			if j == i+1 || n == 0 {
				return nil, false
			}
			out = append(out, placeholder{i, n - 1})
		case '@':
			return nil, false
		case ':':
			if i+1 < len(q) && q[i+1] == ':' {
				i++
			} else if i+1 < len(q) && (q[i+1] == '_' || (q[i+1] >= 'a' && q[i+1] <= 'z')) {
				return nil, false
			}
		}
	}
	return out, true
}

// allConjuncts reports whether a condition text (lower case) is a list of conjuncts joined by AND, each exactly
// column = placeholder. Anything else (OR, NOT, XOR, ||, comparisons other than =, IN, LIKE, subqueries,
// parentheses, functions) is not.
func allConjuncts(c string) bool {
	c = strings.TrimSpace(c)
	if c == "" {
		return false
	}
	for {
		p := findWord(c, "and")
		part := c
		if p >= 0 {
			part = c[:p]
		}
		if !isColumnEqPlaceholder(strings.TrimSpace(part)) {
			return false
		}
		if p < 0 {
			return true
		}
		c = c[p+len("and"):]
	}
}

func isColumnEqPlaceholder(s string) bool {
	i := 0
	for i < len(s) && (isWordByte(s[i]) || s[i] == '.') {
		i++
	}
	if i == 0 || (s[0] >= '0' && s[0] <= '9') {
		return false
	}
	rest := strings.TrimSpace(s[i:])
	if !strings.HasPrefix(rest, "=") {
		return false
	}
	rest = strings.TrimSpace(rest[1:])
	if rest == "?" {
		return true
	}
	if len(rest) < 2 || rest[0] != '$' {
		return false
	}
	for _, ch := range []byte(rest[1:]) {
		if ch < '0' || ch > '9' {
			return false
		}
	}
	return true
}

// placeholderInWhere: argument j is used (everywhere it is used) in the WHERE clause of the text, and that clause
// (up to an optional LIMIT n) is a list of column = placeholder conjuncts. The text has one WHERE.
func placeholderInWhere(q string, toks []placeholder, j int) bool {
	q = strings.TrimSpace(strings.TrimRight(strings.TrimSpace(q), ";"))
	w := findWord(q, "where")
	if w < 0 || findWord(q[w+len("where"):], "where") >= 0 {
		return false
	}
	if strings.ContainsAny(q, "#\\[") || strings.Contains(q, "--") || strings.Contains(q, "/*") {
		return false // a comment, an escape or a bracket identifier can hide quote marks from the scan: not plain
	}
	if !plainHead(q[:w]) {
		return false
	}
	start, end := w+len("where"), len(q)
	if p := findWord(q[start:], "limit"); p >= 0 {
		num := strings.TrimSpace(q[start+p+len("limit"):])
		for _, ch := range []byte(num) {
			if ch < '0' || ch > '9' {
				return false
			}
		}
		if num == "" {
			return false
		}
		end = start + p
	}
	if !allConjuncts(q[start:end]) {
		return false
	}
	found := false
	for _, t := range toks {
		if t.n != j {
			continue
		}
		if t.pos < start || t.pos >= end {
			return false
		}
		found = true
	}
	return found
}

// evalFrame looks at the comparisons and calls of one function of the chain.
func (fc *flowCtx) evalFrame(frames []frame, i int) level {
	fr := frames[i]
	best := lvNone
	releases := fc.releases(frames, i)
	for _, b := range fr.fn.Blocks {
		if len(b.Instrs) == 0 || len(b.Succs) != 2 {
			continue
		}
		ifi, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
		if !ok {
			continue
		}
		a, bb, equalOnTrue, ok := parseCompare(ifi.Cond)
		if !ok {
			continue
		}
		if !((fc.rel(frames, i, a, kIdent, ifi, 0) && fc.rel(frames, i, bb, kData, ifi, 0)) ||
			(fc.rel(frames, i, bb, kIdent, ifi, 0) && fc.rel(frames, i, a, kData, ifi, 0))) {
			continue
		}
		okIdx := 1
		if equalOnTrue {
			okIdx = 0
		}
		if fc.checkValid(frames, i, b, okIdx, releases) {
			return lvCompare
		}
		best = lvUnknown
	}
	if best < lvUnknown && fc.callBranched(frames, i) {
		best = lvUnknown
	}
	return best
}

// checkValid applies the rules of a compare: the unequal side leaves without reaching the equal side, and the
// equal edge comes before everything that releases the object (and, for a change or delete, before the sink).
func (fc *flowCtx) checkValid(frames []frame, i int, b *ssa.BasicBlock, okIdx int, releases []ssa.Instruction) bool {
	at := frames[i].at
	if !leavesWithout(b.Succs[1-okIdx], b.Succs[okIdx], at) {
		return false
	}
	if fc.write && !edgeDom(b, okIdx, at) {
		return false
	}
	if !fc.write && i > 0 && !edgeDom(b, okIdx, at) {
		// the data was handed to a callee: the check after the call counts only when nothing below released
		// or changed the object (a return to the caller is how it comes back)
		for j := 0; j < i; j++ {
			for _, r := range fc.releases(frames, j) {
				if _, isRet := r.(*ssa.Return); !isRet && reachable(frames[j].at, r) {
					return false
				}
			}
		}
	}
	for _, r := range releases {
		if r != at && reachable(at, r) && !edgeDom(b, okIdx, r) {
			return false
		}
	}
	return true
}

// parseCompare reads a branch condition that compares two values for equality: the operands, and whether the
// condition is true when they are equal.
func parseCompare(cond ssa.Value) (a, b ssa.Value, equalOnTrue bool, ok bool) {
	v, flip := stripNot(cond)
	switch x := v.(type) {
	case *ssa.BinOp:
		if x.Op != token.EQL && x.Op != token.NEQ {
			return nil, nil, false, false
		}
		if call, k, isCall := constTimeCompare(x); isCall {
			cc := call.Common()
			if len(cc.Args) != 2 {
				return nil, nil, false, false
			}
			a, b = cc.Args[0], cc.Args[1]
			equalOnTrue = (x.Op == token.EQL) == (k == 1)
		} else {
			a, b = x.X, x.Y
			equalOnTrue = x.Op == token.EQL
		}
	case *ssa.Call:
		cc := x.Common()
		sc := cc.StaticCallee()
		if sc == nil || len(cc.Args) != 2 || sc.Pkg == nil {
			return nil, nil, false, false
		}
		switch sc.Pkg.Pkg.Path() + "." + sc.Name() {
		case "strings.EqualFold", "bytes.Equal", "reflect.DeepEqual", "slices.Equal", "bytes.EqualFold":
			a, b, equalOnTrue = cc.Args[0], cc.Args[1], true
		default:
			return nil, nil, false, false
		}
	default:
		return nil, nil, false, false
	}
	if flip {
		equalOnTrue = !equalOnTrue
	}
	return a, b, equalOnTrue, true
}

// constTimeCompare recognises subtle.ConstantTimeCompare(a, b) == 1 (or 0).
func constTimeCompare(x *ssa.BinOp) (*ssa.Call, int64, bool) {
	for _, p := range [][2]ssa.Value{{x.X, x.Y}, {x.Y, x.X}} {
		call, ok := p[0].(*ssa.Call)
		k, ok2 := p[1].(*ssa.Const)
		if !ok || !ok2 || k.Value == nil || k.Value.Kind() != constant.Int {
			continue
		}
		sc := call.Common().StaticCallee()
		if sc == nil || sc.Pkg == nil || sc.Pkg.Pkg.Path() != "crypto/subtle" || sc.Name() != "ConstantTimeCompare" {
			continue
		}
		n, exact := constant.Int64Val(k.Value)
		if exact && (n == 0 || n == 1) {
			return call, n, true
		}
	}
	return nil, 0, false
}

// callBranched: a call that takes both an identity value and the data, and whose result decides a branch.
func (fc *flowCtx) callBranched(frames []frame, i int) bool {
	fr := frames[i]
	skip := map[ssa.CallInstruction]bool{}
	if i == 0 {
		for _, c := range fc.fluent {
			skip[c] = true
		}
	}
	for _, b := range fr.fn.Blocks {
		for _, in := range b.Instrs {
			c, ok := in.(*ssa.Call)
			if !ok || skip[c] || ssa.Instruction(c) == fr.at {
				continue
			}
			hasID, hasData := false, false
			for _, v := range operands(c.Common()) {
				hasID = hasID || fc.rel(frames, i, v, kIdent, c, 0)
				hasData = hasData || fc.rel(frames, i, v, kData, c, 0)
			}
			if hasID && hasData && branchedOn(c, 0) {
				return true
			}
		}
	}
	return false
}

// branchedOn reports whether the value (or something computed from it a few steps on) is a branch condition.
func branchedOn(v ssa.Value, depth int) bool {
	if depth > 4 || v.Referrers() == nil {
		return false
	}
	for _, r := range *v.Referrers() {
		switch x := r.(type) {
		case *ssa.If:
			return true
		case *ssa.Extract, *ssa.UnOp, *ssa.BinOp, *ssa.Phi, *ssa.Convert, *ssa.ChangeType:
			if val, ok := x.(ssa.Value); ok && branchedOn(val, depth+1) {
				return true
			}
		}
	}
	return false
}

// ---- release points ----

// releases lists the instructions of frame i that can hand the loaded object (or anything made from it) on:
// a return that carries it, a call that may write it to a response or change it, a closure that captures it.
func (fc *flowCtx) releases(frames []frame, i int) []ssa.Instruction {
	fr := frames[i]
	skip := map[ssa.Instruction]bool{fr.at: true}
	if i == 0 {
		for _, c := range fc.fluent {
			skip[c] = true
		}
	}
	var out []ssa.Instruction
	for _, b := range fr.fn.Blocks {
		for _, in := range b.Instrs {
			if skip[in] {
				continue
			}
			switch x := in.(type) {
			case *ssa.Return:
				for _, r := range x.Results {
					if !isErrorType(r.Type()) && fc.relRelease(frames, i, r, x, 0) {
						out = append(out, x)
						break
					}
				}
			case *ssa.MakeClosure:
				for _, bv := range x.Bindings {
					if fc.relRelease(frames, i, bv, x, 0) {
						out = append(out, x)
						break
					}
				}
			case ssa.CallInstruction:
				if !fc.releasingCall(x) {
					continue
				}
				for k, v := range operands(x.Common()) {
					if k == 0 && fc.libraryHandle(x, v) {
						continue
					}
					if fc.relRelease(frames, i, v, in, 0) {
						out = append(out, in)
						break
					}
				}
			}
		}
	}
	return out
}

// libraryHandle reports whether v is the receiver of a method call and a value of a named type of a library
// (a request context, a response writer, a database handle) whose only link to the data is through labels an
// unknown call left on it. Such a handle is not the loaded object, so a call on it hands nothing on.
func (fc *flowCtx) libraryHandle(c ssa.CallInstruction, v ssa.Value) bool {
	if !fc.c.calleeOf(c.Common()).hasRecv {
		return false
	}
	t := v.Type()
	if p, ok := types.Unalias(t).(*types.Pointer); ok {
		t = p.Elem()
	}
	n, ok := types.Unalias(t).(*types.Named)
	if !ok || n.Obj().Pkg() == nil || fc.c.modPkgs[n.Obj().Pkg()] {
		return false
	}
	ls := fc.c.labels(v)
	for _, l := range ls {
		if l.Origin == fc.f.Origin && !l.ViaUnknown {
			return false // the data itself, not a trace of it
		}
	}
	return true
}

// relRelease reports whether a value carries the data in a way that matters when it is handed on: an error and
// a message made from one do not, and the elements of a map or slice literal are looked at one by one.
func (fc *flowCtx) relRelease(frames []frame, i int, v ssa.Value, use ssa.Instruction, depth int) bool {
	if v == nil || depth > maxWalk {
		return false
	}
	for {
		switch x := v.(type) {
		case *ssa.MakeInterface:
			v = x.X
			continue
		case *ssa.ChangeType:
			v = x.X
			continue
		case *ssa.ChangeInterface:
			v = x.X
			continue
		}
		break
	}
	if isErrorType(v.Type()) {
		return false
	}
	if call, ok := v.(*ssa.Call); ok {
		cc := call.Common()
		if cc.IsInvoke() && cc.Method.Name() == "Error" && len(cc.Args) == 0 && isErrorType(cc.Value.Type()) {
			return false
		}
	}
	switch x := v.(type) {
	case *ssa.MakeMap:
		if x.Referrers() != nil {
			for _, r := range *x.Referrers() {
				if mu, ok := r.(*ssa.MapUpdate); ok && mu.Map == ssa.Value(x) {
					if fc.relRelease(frames, i, mu.Value, use, depth+1) || fc.relRelease(frames, i, mu.Key, use, depth+1) {
						return true
					}
				} else if !ok {
					return fc.relWide(frames, i, v, use) // the map goes elsewhere: take its labels
				}
			}
			return false
		}
	case *ssa.Slice:
		if al, ok := x.X.(*ssa.Alloc); ok && al.Referrers() != nil {
			if elems, ok := arrayElements(al); ok {
				for _, e := range elems {
					if fc.relRelease(frames, i, e, use, depth+1) {
						return true
					}
				}
				return false
			}
		}
	}
	return fc.relWide(frames, i, v, use)
}

// relWide is rel for the data with every value computed from the loaded object counted as the object: a struct
// literal, a pointer to one, the result of a call that takes it, a sum of strings. Handing such a value on is a
// release (more releases only make a check harder to prove, never easier).
func (fc *flowCtx) relWide(frames []frame, i int, v ssa.Value, use ssa.Instruction) bool {
	old := fc.wide
	fc.wide = true
	defer func() { fc.wide = old }()
	return fc.rel(frames, i, v, kData, use, 0)
}

// arrayElements returns the values stored into the elements of a local array (a variadic argument list or a
// slice literal). It reports false when the array is used in any other way.
func arrayElements(al *ssa.Alloc) ([]ssa.Value, bool) {
	var out []ssa.Value
	for _, r := range *al.Referrers() {
		switch x := r.(type) {
		case *ssa.IndexAddr:
			for _, rr := range *x.Referrers() {
				st, ok := rr.(*ssa.Store)
				if !ok || st.Addr != ssa.Value(x) {
					return nil, false
				}
				out = append(out, st.Val)
			}
		case *ssa.Slice:
		default:
			return nil, false
		}
	}
	return out, true
}

// releasingCall reports whether a call may write what it is given to a response, store it or change it. A call
// of a function with a body is followed by the analysis, but what it does with the data is out of sight here,
// so it counts. The standard library counts only where the catalog knows a response write or a serializer;
// logging and plain value functions do not.
func (fc *flowCtx) releasingCall(c ssa.CallInstruction) bool {
	cc := c.Common()
	if _, ok := cc.Value.(*ssa.Builtin); ok {
		return false
	}
	if len(fc.c.tr.Targets(c)) > 0 {
		return true
	}
	n := fc.c.calleeOf(cc)
	if !n.ok {
		return true
	}
	t := &fc.c.t.Taint
	for _, row := range t.MatchAll("sinks", n.pkg, n.recv, n.name) {
		switch row.Class {
		case "log":
			return false
		case "xss_html", "xss_context", "xss_text_template", "xss_write", "template", "redirect":
			return true
		}
	}
	if len(t.MatchAll("serializers", n.pkg, n.recv, n.name)) > 0 || len(t.MatchAll("persist", n.pkg, n.recv, n.name)) > 0 {
		return true
	}
	if !fc.c.modPkgs[n.tpkg] && fc.c.r.IsStandard(n.pkg) {
		return false
	}
	return true
}

// ---- the object_id flow ----

// objectID turns an object_id engine flow into a fact, or nil when its source is not an id.
func (c *ctx) objectID(f *taint.Flow) []*facts.Flow {
	if !c.idSource(f) {
		return nil
	}
	lv, entries := c.identityEntries(f)
	id := lv.String()
	// A bound body names the field the sink argument is read from, one flow per field.
	var named []string
	if f.Source.Name == nil && f.Origin != nil && (f.Origin.Bind || strings.Contains(f.Source.API, "Body")) {
		for _, bf := range c.boundFields(f) {
			// The id-like name is the one shown: AccountID `json:"account"` is AccountID. When neither is
			// id-like the name stays null.
			if isIDName(bf.display) {
				named = append(named, bf.display)
			} else {
				for _, n := range bf.names {
					if isIDName(n) {
						named = append(named, n)
						break
					}
				}
			}
		}
	}
	if len(named) == 0 {
		ff := c.base(f)
		ff.Identity = &id
		ff.Entries = entries
		return []*facts.Flow{ff}
	}
	var out []*facts.Flow
	for _, n := range named {
		n := n
		ff := c.base(f)
		ff.Source.Name = &n
		ff.Identity = &id
		ff.Entries = entries
		out = append(out, ff)
	}
	return out
}

func anyIDName(names []string) bool {
	for _, n := range names {
		if isIDName(n) {
			return true
		}
	}
	return false
}

// boundField is a struct field a sink argument is read from: the name it is shown by (its json or other tag name
// when it has one, else the field name) and every name it goes by.
type boundField struct {
	display string
	names   []string
}

// boundFields lists the fields the sink argument of a flow is read from, sorted by display name. It is empty when
// the argument is not made of plain field reads (see boundFieldNames).
func (c *ctx) boundFields(f *taint.Flow) []boundField {
	byDisp := map[string]boundField{}
	_, complete := c.boundWalk(f, func(t types.Type, idx int) {
		st := structOf(t)
		if st == nil || idx < 0 || idx >= st.NumFields() {
			return
		}
		set := map[string]bool{}
		addFieldNames(set, t, idx)
		disp := st.Field(idx).Name()
		tag := st.Tag(idx)
		for _, key := range []string{"json", "form", "uri", "query", "param", "params", "xml", "yaml", "mapstructure", "header"} {
			if v, ok := lookupTag(tag, key); ok {
				if name := strings.Split(v, ",")[0]; name != "" && name != "-" {
					disp = name
					break
				}
			}
		}
		byDisp[disp] = boundField{display: disp, names: sortedKeys(set)}
	})
	if !complete {
		return nil
	}
	keys := make([]string, 0, len(byDisp))
	for k := range byDisp {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]boundField, 0, len(keys))
	for _, k := range keys {
		out = append(out, byDisp[k])
	}
	return out
}

// base copies the parts of an engine flow every object fact has.
func (c *ctx) base(f *taint.Flow) *facts.Flow {
	hops := make([]facts.Hop, len(f.Hops))
	copy(hops, f.Hops)
	return &facts.Flow{Class: f.Class, Source: f.Source, Sink: f.Sink, Hops: hops, Resolution: f.Resolution, ViaUnknown: f.ViaUnknown}
}

// ---- id-like names ----

// isIDName reports whether a name is id-like (see taint.IsIDName).
func isIDName(name string) bool { return taint.IsIDName(name) }

// idSource decides whether a flow's source is an id: a path parameter, or a named value or bound field whose
// name is id-like. A source whose name cannot be told is kept.
func (c *ctx) idSource(f *taint.Flow) bool {
	o := f.Origin
	if o == nil {
		return true
	}
	if o.ObjectID {
		return true
	}
	if f.Source.Name != nil {
		return isIDName(*f.Source.Name)
	}
	if o.Bind {
		names, complete := c.boundFieldNames(f)
		if complete && len(names) > 0 {
			for _, n := range names {
				if isIDName(n) {
					return true
				}
			}
			return false
		}
		return true
	}
	api := strings.ToLower(f.Source.API)
	return !strings.Contains(api, "header") && !strings.Contains(api, "cookie")
}

// boundFieldNames collects the names (and tag names) of the struct fields a sink argument is read from. It is
// complete only when every value that makes up the argument is a constant, a field read or a call without a
// body of such values; any other value makes it incomplete.
func (c *ctx) boundFieldNames(f *taint.Flow) (names []string, complete bool) {
	set := map[string]bool{}
	_, complete = c.boundWalk(f, func(t types.Type, idx int) { addFieldNames(set, t, idx) })
	if !complete {
		return nil, false
	}
	return sortedKeys(set), true
}

// boundWalk walks the values the sink argument of a flow is made of and calls rec for every struct field read
// among them. It is complete only when every value is a constant, a field read or a call without a body of such
// values.
func (c *ctx) boundWalk(f *taint.Flow, rec func(t types.Type, idx int)) (_ struct{}, complete bool) {
	site, ok := f.Site.(ssa.CallInstruction)
	if !ok || site == nil {
		return struct{}{}, false
	}
	v, ok := operand(site.Common(), f.SSAArg)
	if !ok {
		return struct{}{}, false
	}
	complete = true
	seen := map[ssa.Value]bool{}
	var walk func(v ssa.Value, depth int)
	walk = func(v ssa.Value, depth int) {
		if v == nil || !complete {
			return
		}
		if depth > maxWalk+4 || seen[v] {
			if depth > maxWalk+4 {
				complete = false
			}
			return
		}
		seen[v] = true
		switch x := v.(type) {
		case *ssa.Const:
		case *ssa.FieldAddr:
			rec(x.X.Type(), x.Field)
		case *ssa.Field:
			rec(x.X.Type(), x.Field)
		case *ssa.UnOp:
			if x.Op == token.MUL {
				if al, ok := x.X.(*ssa.Alloc); ok {
					for _, r := range *al.Referrers() {
						if st, ok := r.(*ssa.Store); ok && st.Addr == ssa.Value(al) {
							walk(st.Val, depth+1)
						}
					}
					return
				}
			}
			walk(x.X, depth+1)
		case *ssa.Convert:
			walk(x.X, depth+1)
		case *ssa.ChangeType:
			walk(x.X, depth+1)
		case *ssa.MakeInterface:
			walk(x.X, depth+1)
		case *ssa.ChangeInterface:
			walk(x.X, depth+1)
		case *ssa.TypeAssert:
			walk(x.X, depth+1)
		case *ssa.Extract:
			walk(x.Tuple, depth+1)
		case *ssa.Phi:
			for _, e := range x.Edges {
				walk(e, depth+1)
			}
		case *ssa.BinOp:
			walk(x.X, depth+1)
			walk(x.Y, depth+1)
		case *ssa.Slice:
			if al, ok := x.X.(*ssa.Alloc); ok {
				if elems, ok := arrayElements(al); ok {
					for _, e := range elems {
						walk(e, depth+1)
					}
					return
				}
			}
			complete = false
		case *ssa.Call:
			cc := x.Common()
			if sc := cc.StaticCallee(); sc != nil && len(sc.Blocks) == 0 {
				for _, a := range operands(cc) {
					walk(a, depth+1)
				}
				return
			}
			complete = false
		default:
			complete = false
		}
	}
	walk(v, 0)
	return struct{}{}, complete
}

// addFieldNames records the name and the tag names of field idx of the struct behind t.
func addFieldNames(set map[string]bool, t types.Type, idx int) {
	st := structOf(t)
	if st == nil || idx < 0 || idx >= st.NumFields() {
		return
	}
	set[st.Field(idx).Name()] = true
	tag := st.Tag(idx)
	for _, key := range []string{"json", "form", "uri", "query", "param", "params", "xml", "yaml", "mapstructure", "header"} {
		if v, ok := lookupTag(tag, key); ok {
			if name := strings.Split(v, ",")[0]; name != "" && name != "-" {
				set[name] = true
			}
		}
	}
}

// blankQuotes replaces every quoted segment of a SQL text by one letter. It reports false when a quote is not
// closed.
func blankQuotes(s string) (string, bool) {
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '\'' && c != '"' && c != '`' {
			sb.WriteByte(c)
			continue
		}
		j := strings.IndexByte(s[i+1:], c)
		if j < 0 {
			return "", false
		}
		sb.WriteByte('q')
		i += j + 1
	}
	return sb.String(), true
}

// isSQLKeyword: a word that may not be a table name or an alias: it starts a join, a set operation or a clause.
func isSQLKeyword(t string) bool {
	switch t {
	case "join", "left", "right", "inner", "outer", "cross", "full", "natural", "union", "intersect", "except", "where",
		"on", "using", "group", "order", "limit", "select", "from", "lateral", "for", "offset", "having", "window", "fetch",
		"set", "as", "with", "returning", "only", "values":
		return true
	}
	return false
}

func isIdent(t string) bool {
	if t == "" || (t[0] >= '0' && t[0] <= '9') || isSQLKeyword(t) {
		return false
	}
	for i := 0; i < len(t); i++ {
		if !isWordByte(t[i]) && t[i] != '.' {
			return false
		}
	}
	return true
}

// plainHead reports whether the text before the WHERE (lower case) is exactly SELECT <columns> FROM <table>
// [alias], UPDATE <table> SET <assignments> or DELETE FROM <table>: one table, no join of any kind, no set
// operation, no subquery, no second statement. Anything else (WITH, UNION, a comma between tables, UPDATE ...
// FROM, DELETE ... USING, a parenthesis) is not plain.
func plainHead(head string) bool {
	if strings.ContainsAny(head, "#\\[") || strings.Contains(head, "--") || strings.Contains(head, "/*") {
		return false
	}
	h, ok := blankQuotes(strings.TrimSpace(head))
	if !ok || strings.ContainsAny(h, "();") || strings.Contains(h, "--") || strings.Contains(h, "/*") {
		return false
	}
	banned := func(s string, words ...string) bool {
		for _, w := range words {
			if findWord(s, w) >= 0 {
				return true
			}
		}
		return false
	}
	switch {
	case strings.HasPrefix(h, "select ") || strings.HasPrefix(h, "select\t") || strings.HasPrefix(h, "select\n"):
		rest := h[len("select"):]
		f := findWord(rest, "from")
		if f < 0 {
			return false
		}
		cols, tail := rest[:f], rest[f+len("from"):]
		if strings.TrimSpace(cols) == "" || strings.ContainsAny(cols, "?$@:") ||
			banned(cols, "select", "from", "union", "intersect", "except", "join", "where", "with") {
			return false
		}
		t := strings.Fields(tail)
		switch len(t) {
		case 1:
			return isIdent(t[0])
		case 2:
			return isIdent(t[0]) && isIdent(t[1])
		case 3:
			return isIdent(t[0]) && t[1] == "as" && isIdent(t[2])
		}
		return false
	case strings.HasPrefix(h, "update"):
		t := strings.Fields(h[len("update"):])
		if len(t) < 3 || !isIdent(t[0]) || t[1] != "set" {
			return false
		}
		set := strings.Join(t[2:], " ")
		return !banned(set, "from", "join", "using", "select", "union", "intersect", "except", "with", "where")
	case strings.HasPrefix(h, "delete"):
		t := strings.Fields(h)
		return len(t) == 3 && t[0] == "delete" && t[1] == "from" && isIdent(t[2])
	}
	return false
}
