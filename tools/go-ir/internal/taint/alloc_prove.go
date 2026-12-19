package taint

import (
	"go/constant"
	"go/token"
	"go/types"
	"reflect"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/appsec-review/go-ir/internal/facts"
)

// The grade of an alloc flow is decided AT THE SINK, from the SSA value that reaches it. An SSA value never changes
// after it is made, so the proof needs no reasoning about aliases, escapes, closures or loops. The label only says
// that the number comes from the request (bitAlloc).
//
//   - CLEAR (no flow): provenSmall(v), and for a query limit also provenNonNegative(v). The shapes that prove a
//     value are listed in of(); everything else (a load, arithmetic, an interface value) proves nothing.
//   - SEEN (REVIEW, low): not CLEAR, and a limit check was seen on the way of the flow (allocSeen).
//   - NONE: neither. The flow is reported as it is.

const maxProofSteps = 3000

// bnd says what is proven of a value: hi that it is at most alloc_max_bound, lo that it is not negative.
type bnd struct{ hi, lo bool }

func (b bnd) and(o bnd) bnd { return bnd{b.hi && o.hi, b.lo && o.lo} }
func (b bnd) or(o bnd) bnd  { return bnd{b.hi || o.hi, b.lo || o.lo} }

// usePt is where a value is used: inside blk, or on the edge from -> blk (the operand of a phi).
type usePt struct{ blk, from *ssa.BasicBlock }

// pframe is a call whose parameters stand for its arguments while the result of the callee is judged.
type pframe struct {
	fn     *ssa.Function
	args   []ssa.Value
	site   ssa.Instruction
	parent *pframe
}

type prover struct {
	w     *world
	max   int64
	steps int
	// open lists the phis and parameters that are being judged: coming back to one is not a proof.
	open map[ssa.Value]bool
}

// allocBounds is what is proven of the value that reaches the alloc sink pt; it is judged once.
func (w *world) allocBounds(pt *SinkPoint) bnd {
	if pt.judged {
		return pt.bounds
	}
	pt.judged = true
	if pt.Val == nil {
		return bnd{}
	}
	p := &prover{w: w, max: w.allocMax(), open: map[ssa.Value]bool{}}
	var u usePt
	// A point that was moved to the user call of synthetic code has a value of another function: no dominance.
	if pt.Site != nil && valFn(pt.Val) == pt.Site.Parent() {
		u.blk = pt.Site.Block()
	}
	func() {
		defer func() {
			if recover() != nil {
				pt.bounds = bnd{}
			}
		}()
		pt.bounds = p.of(pt.Val, u, nil, 0)
	}()
	return pt.bounds
}

// allocClear reports whether the sink needs no flow: the upper bound is proven, and the lower one where a
// negative value is dangerous too.
func (w *world) allocClear(pt *SinkPoint) bool {
	b := w.allocBounds(pt)
	return b.hi && (!pt.NeedLow || b.lo)
}

func valFn(v ssa.Value) *ssa.Function {
	switch x := v.(type) {
	case *ssa.Parameter:
		return x.Parent()
	case *ssa.FreeVar:
		return x.Parent()
	case ssa.Instruction:
		return x.Parent()
	}
	return nil
}

// typeMax is the largest value of an integer type (as a float to keep 64 bit types simple); ok is false for other types.
func typeBits(t types.Type) (bits int, signed, ok bool) {
	b, isB := types.Unalias(t).Underlying().(*types.Basic)
	if !isB || b.Info()&types.IsInteger == 0 {
		return 0, false, false
	}
	sz := (&types.StdSizes{WordSize: 8, MaxAlign: 8}).Sizeof(b)
	return int(sz) * 8, b.Info()&types.IsUnsigned == 0, true
}

// byType is what the type of an integer value alone proves: an unsigned value is not negative; a value of 16 bits
// or fewer is at most 65535.
func (p *prover) byType(t types.Type) bnd {
	bits, signed, ok := typeBits(t)
	if !ok {
		return bnd{}
	}
	max := int64(1)<<uint(bits-1) - 1
	if !signed && bits <= 32 {
		max = int64(1)<<uint(bits) - 1
	}
	if bits >= 64 {
		max = int64(^uint64(0) >> 1)
	}
	return bnd{hi: max <= p.max, lo: !signed}
}

// holds reports whether an integer type can hold every value from 0 to the bound.
func (p *prover) holds(t types.Type) bool {
	bits, signed, ok := typeBits(t)
	if !ok {
		return false
	}
	if signed {
		bits--
	}
	return bits >= 62 || int64(1)<<uint(bits)-1 >= p.max
}

// of judges v at a use. fr binds the parameters of the function being read to the arguments of one call.
func (p *prover) of(v ssa.Value, u usePt, fr *pframe, depth int) bnd {
	if v == nil {
		return bnd{}
	}
	p.steps++
	if p.steps > maxProofSteps {
		return bnd{}
	}
	if mi, ok := v.(*ssa.MakeInterface); ok { // a number passed as an interface value (a query argument)
		return p.of(mi.X, usePt{blk: mi.Block()}, fr, depth)
	}
	if !isIntegerType(v.Type()) {
		return bnd{}
	}
	r := p.byType(v.Type())
	if c, ok := v.(*ssa.Const); ok {
		return r.or(p.constBnd(c))
	}
	r = r.or(p.structural(v, u, fr, depth))
	if !(r.hi && r.lo) {
		h, l := p.checked(v, u, fr)
		r = r.or(bnd{h, l})
	}
	return r
}

func (p *prover) constBnd(c *ssa.Const) bnd {
	if c.Value == nil || c.Value.Kind() != constant.Int {
		return bnd{}
	}
	n, exact := constant.Int64Val(c.Value)
	if !exact {
		return bnd{hi: constant.Sign(c.Value) < 0, lo: constant.Sign(c.Value) >= 0}
	}
	return bnd{hi: n <= p.max, lo: n >= 0}
}

func (p *prover) structural(v ssa.Value, u usePt, fr *pframe, depth int) bnd {
	switch x := v.(type) {
	case *ssa.Phi:
		if p.open[x] {
			// Coming back to an open phi is not a proof: the way back may go through another call of the same
			// function (the phi has other arguments there) or through a conversion that needs both bits.
			return bnd{}
		}
		p.open[x] = true
		defer delete(p.open, x)
		r := bnd{true, true}
		for i, e := range x.Edges {
			var pred *ssa.BasicBlock
			if i < len(x.Block().Preds) {
				pred = x.Block().Preds[i]
			}
			eu := usePt{blk: x.Block(), from: pred}
			if pred == nil {
				eu = usePt{}
			}
			r = r.and(p.of(e, eu, fr, depth))
			if !r.hi && !r.lo {
				break
			}
		}
		return r
	case *ssa.Convert:
		return p.convert(x, u, fr, depth)
	case *ssa.ChangeType:
		return p.of(x.X, p.at(x, u), fr, depth)
	case *ssa.Parameter:
		return p.param(x, fr, depth)
	case *ssa.Call:
		return p.call(x, 0, u, fr, depth)
	case *ssa.Extract:
		if c, ok := x.Tuple.(*ssa.Call); ok {
			return p.call(c, x.Index, u, fr, depth)
		}
	}
	return bnd{}
}

// at is the use of an operand of the instruction in.
func (p *prover) at(in ssa.Instruction, _ usePt) usePt { return usePt{blk: in.Block()} }

// convert: an integer conversion that cannot change the value, given what is proven of it.
func (p *prover) convert(x *ssa.Convert, u usePt, fr *pframe, depth int) bnd {
	if !isIntegerType(x.X.Type()) {
		return bnd{}
	}
	in := p.of(x.X, p.at(x, u), fr, depth)
	fb, fs, _ := typeBits(x.X.Type())
	tb, ts, _ := typeBits(x.Type())
	if in.hi && in.lo && p.holds(x.Type()) {
		return bnd{true, true} // in [0, max]: the target type holds all of it
	}
	switch {
	case fs && ts && tb >= fb:
		return in // a signed value widens: it keeps its value
	case !fs && !ts && tb >= fb:
		return in
	case !fs && ts && tb > fb:
		return in
	}
	return bnd{} // narrowing, or a sign change of a value not proven in range: only the type remains
}

// param judges a parameter: the argument of the call being read, or, for a function that is only called
// directly, every argument of every caller.
func (p *prover) param(x *ssa.Parameter, fr *pframe, depth int) bnd {
	idx := -1
	for i, q := range x.Parent().Params {
		if q == x {
			idx = i
		}
	}
	if idx < 0 {
		return bnd{}
	}
	if fr != nil && fr.fn == x.Parent() {
		if idx >= len(fr.args) {
			return bnd{}
		}
		return p.of(fr.args[idx], usePt{blk: fr.site.Block()}, fr.parent, depth)
	}
	fn := x.Parent()
	if depth >= 3 || p.open[x] || !p.w.onlyDirect(fn) {
		return bnd{}
	}
	sites := p.w.index().callers[fn]
	if len(sites) == 0 {
		return bnd{}
	}
	p.open[x] = true
	defer delete(p.open, x)
	r := bnd{true, true}
	for _, s := range sites {
		cc := s.Common()
		if len(cc.Args) != len(fn.Params) {
			return bnd{}
		}
		r = r.and(p.of(cc.Args[idx], usePt{blk: s.Block()}, nil, depth+1))
		if !r.hi && !r.lo {
			return bnd{}
		}
	}
	return r
}

// call judges min and max, and the result of a module function called directly.
func (p *prover) call(c *ssa.Call, idx int, u usePt, fr *pframe, depth int) bnd {
	cc := c.Common()
	if b, ok := cc.Value.(*ssa.Builtin); ok {
		if (b.Name() != "min" && b.Name() != "max") || idx != 0 || len(cc.Args) == 0 {
			return bnd{}
		}
		var rs []bnd
		for _, a := range cc.Args {
			rs = append(rs, p.of(a, usePt{blk: c.Block()}, fr, depth))
		}
		if b.Name() == "min" { // the smaller one: any argument that is at most the bound, all must be non-negative
			r := bnd{false, true}
			for _, x := range rs {
				r = bnd{r.hi || x.hi, r.lo && x.lo}
			}
			return r
		}
		r := bnd{true, false}
		for _, x := range rs {
			r = bnd{r.hi && x.hi, r.lo || x.lo}
		}
		return r
	}
	if cc.IsInvoke() {
		return bnd{}
	}
	g := cc.StaticCallee()
	if g == nil || len(g.Blocks) == 0 || depth >= 3 || len(cc.Args) != len(g.Params) || !p.w.moduleFn(g) {
		return bnd{}
	}
	for f := fr; f != nil; f = f.parent {
		if f.fn == g {
			return bnd{} // a recursive call
		}
	}
	nf := &pframe{fn: g, args: cc.Args, site: c, parent: fr}
	r := bnd{true, true}
	found := false
	for _, b := range g.Blocks {
		for _, in := range b.Instrs {
			ret, ok := in.(*ssa.Return)
			if !ok {
				continue
			}
			found = true
			if idx >= len(ret.Results) {
				return bnd{}
			}
			r = r.and(p.of(ret.Results[idx], usePt{blk: b}, nf, depth+1))
			if !r.hi && !r.lo {
				return bnd{}
			}
		}
	}
	if !found {
		return bnd{}
	}
	return r
}

// constOf is the value of an integer constant, or of the parameter that stands for one in this call.
func (p *prover) constOf(v ssa.Value, fr *pframe) (int64, bool, bool) {
	for i := 0; i < 8; i++ {
		if par, ok := v.(*ssa.Parameter); ok && fr != nil && fr.fn == par.Parent() {
			idx := -1
			for j, q := range fr.fn.Params {
				if q == par {
					idx = j
				}
			}
			if idx < 0 || idx >= len(fr.args) {
				return 0, false, false
			}
			v, fr = fr.args[idx], fr.parent
			continue
		}
		break
	}
	// A conversion of a constant has the value of the constant only when that is not negative and the target type
	// holds it: -1 converted to an unsigned type is the largest value of the type.
	for {
		if ct, isCT := v.(*ssa.ChangeType); isCT {
			v = ct.X
			continue
		}
		break
	}
	if cv, isCv := v.(*ssa.Convert); isCv {
		c, isC := cv.X.(*ssa.Const)
		if !isC || c.Value == nil || c.Value.Kind() != constant.Int || constant.Sign(c.Value) < 0 {
			return 0, false, false
		}
		bits, signed, okT := typeBits(cv.Type())
		if !okT {
			return 0, false, false
		}
		if signed {
			bits--
		}
		if m, exactM := constant.Int64Val(c.Value); !exactM || (bits < 62 && m > int64(1)<<uint(bits)-1) {
			return 0, false, false
		}
		v = c
	}
	if c, isC := v.(*ssa.Const); !isC || c.Value == nil {
		return 0, false, false
	}
	n, exact, ok := constVal(v)
	return n, exact, ok
}

func flipCmp(op token.Token) token.Token {
	switch op {
	case token.LSS:
		return token.GTR
	case token.LEQ:
		return token.GEQ
	case token.GTR:
		return token.LSS
	case token.GEQ:
		return token.LEQ
	}
	return op
}

func negCmp(op token.Token) token.Token {
	switch op {
	case token.LSS:
		return token.GEQ
	case token.LEQ:
		return token.GTR
	case token.GTR:
		return token.LEQ
	case token.GEQ:
		return token.LSS
	}
	return op
}

// relBound is what `v op k` proves about v.
func (p *prover) relBound(op token.Token, k int64, exact bool) bnd {
	if !exact {
		return bnd{}
	}
	switch op {
	case token.LSS:
		return bnd{hi: k-1 <= p.max}
	case token.LEQ:
		return bnd{hi: k <= p.max}
	case token.GTR:
		return bnd{lo: k >= -1}
	case token.GEQ:
		return bnd{lo: k >= 0}
	}
	return bnd{}
}

// checked looks for a branch that compares THIS value with a constant and whose edge holds at the use.
func (p *prover) checked(v ssa.Value, u usePt, fr *pframe) (hi, lo bool) {
	if u.blk == nil {
		return
	}
	refs := v.Referrers()
	if refs == nil {
		return
	}
	for _, r := range *refs {
		c, ok := r.(*ssa.BinOp)
		if !ok || c.X == c.Y {
			continue
		}
		var op token.Token
		var k ssa.Value
		switch {
		case c.X == v:
			op, k = c.Op, c.Y
		case c.Y == v:
			op, k = flipCmp(c.Op), c.X
		default:
			continue
		}
		if op != token.LSS && op != token.LEQ && op != token.GTR && op != token.GEQ {
			continue
		}
		kv, exact, ok := p.constOf(k, fr)
		if !ok {
			continue
		}
		for _, br := range branchesOf(c, false, nil) {
			b := br.ifi.Block()
			if len(b.Succs) != 2 || b.Succs[0] == b.Succs[1] {
				continue
			}
			for side := 0; side < 2; side++ {
				trueEdge := (side == 0) != br.neg
				o := op
				if !trueEdge {
					o = negCmp(op)
				}
				got := p.relBound(o, kv, exact)
				if (got.hi || got.lo) && edgeDominates(b, b.Succs[side], u) {
					hi = hi || got.hi
					lo = lo || got.lo
				}
			}
		}
	}
	return
}

type branch struct {
	ifi *ssa.If
	neg bool
}

// branchesOf lists the ifs that branch on the condition c, through any number of negations.
func branchesOf(c ssa.Value, neg bool, out []branch) []branch {
	refs := c.Referrers()
	if refs == nil {
		return out
	}
	for _, r := range *refs {
		switch x := r.(type) {
		case *ssa.If:
			if x.Cond == c {
				out = append(out, branch{x, neg})
			}
		case *ssa.UnOp:
			if x.Op == token.NOT && len(out) < 16 {
				out = branchesOf(x, !neg, out)
			}
		}
	}
	return out
}

// edgeDominates reports whether the use is only reached over the edge b -> t: t has no other way in and
// dominates the use (or the use is that edge, as the operand of a phi in t).
func edgeDominates(b, t *ssa.BasicBlock, u usePt) bool {
	if u.from != nil && u.from == b && u.blk == t {
		return true
	}
	at := u.blk
	if u.from != nil {
		at = u.from // a phi operand is used at the end of its predecessor
	}
	if at == nil || len(t.Preds) != 1 || t.Preds[0] != b {
		return false
	}
	return t.Dominates(at)
}

// ---- the callers of a function ----

// allocIndex is built once per solve: the direct calls of every module function, and the functions that may be
// called in another way.
type allocIndex struct {
	callers map[*ssa.Function][]ssa.CallInstruction
	escapes map[*ssa.Function]bool
	iface   map[*types.Named]bool
	mod     map[*ssa.Function]bool
}

func (w *world) index() *allocIndex {
	if w.ix != nil {
		return w.ix
	}
	ix := &allocIndex{callers: map[*ssa.Function][]ssa.CallInstruction{}, escapes: map[*ssa.Function]bool{},
		iface: map[*types.Named]bool{}, mod: map[*ssa.Function]bool{}}
	for _, fn := range w.r.Funcs {
		ix.mod[fn] = true
	}
	var markType func(t types.Type, seen int)
	markType = func(t types.Type, seen int) {
		if seen > 4 {
			return
		}
		if pt, ok := types.Unalias(t).(*types.Pointer); ok {
			t = pt.Elem()
		}
		if n, ok := types.Unalias(t).(*types.Named); ok {
			ix.iface[n] = true
		}
		if st, ok := types.Unalias(t).Underlying().(*types.Struct); ok {
			for i := 0; i < st.NumFields(); i++ {
				if st.Field(i).Embedded() {
					markType(st.Field(i).Type(), seen+1)
				}
			}
		}
	}
	// a function that is used as a value (not the callee of a call) can be called with any argument
	escape := func(f *ssa.Function) {
		ix.escapes[f] = true
		if f.Synthetic != "" { // a bound method or a method expression: what it calls escapes with it
			for _, b := range f.Blocks {
				for _, in := range b.Instrs {
					if c, ok := in.(ssa.CallInstruction); ok {
						if g := c.Common().StaticCallee(); g != nil {
							ix.escapes[g] = true
						}
					}
				}
			}
		}
	}
	for _, fn := range w.r.Funcs {
		for _, b := range fn.Blocks {
			for _, in := range b.Instrs {
				if mi, ok := in.(*ssa.MakeInterface); ok {
					markType(mi.X.Type(), 0)
				}
				callee := ssa.Value(nil)
				if c, ok := in.(ssa.CallInstruction); ok {
					cc := c.Common()
					callee = cc.Value
					if !cc.IsInvoke() {
						if g := cc.StaticCallee(); g != nil {
							ix.callers[g] = append(ix.callers[g], c)
							if g.Synthetic != "" && !ix.mod[g] { // a method expression: the wrapper calls the method
								escape(g)
							}
						}
					}
				}
				var ops []*ssa.Value
				for _, op := range in.Operands(ops) {
					if op == nil || *op == nil {
						continue
					}
					if f, ok := (*op).(*ssa.Function); ok && ssa.Value(f) != callee {
						escape(f)
					}
				}
			}
		}
	}
	w.ix = ix // only when complete: a partial caller list would prove too much
	return ix
}

func (w *world) moduleFn(f *ssa.Function) bool { return w.index().mod[f] }

// onlyDirect reports whether every call of fn is a direct call the index knows: not an anonymous function, not
// a function used as a value, not a method of a type that is converted to an interface, not named in code that
// was not built.
func (w *world) onlyDirect(fn *ssa.Function) bool {
	ix := w.index()
	if fn.Parent() != nil || fn.Synthetic != "" || !ix.mod[fn] || ix.escapes[fn] || w.r.NamedInCutCode(fn.Name()) {
		return false
	}
	if recv := fn.Signature.Recv(); recv != nil {
		t := recv.Type()
		if pt, ok := types.Unalias(t).(*types.Pointer); ok {
			t = pt.Elem()
		}
		if n, ok := types.Unalias(t).(*types.Named); ok && ix.iface[n] {
			return false
		}
	}
	return true
}

// ---- SEEN ----

// allocEvidence is what a function (with its closures) shows of a limit check on an alloc value.
type allocEvidence struct {
	seen   bool
	big    int64 // the largest constant that is compared with such a value and is too large to be a bound
	fields map[allocField]bool
}

type allocField struct {
	typ  string
	name string
}

type fnSpan struct {
	from, to int
	fn       *ssa.Function
}

func rootFn(fn *ssa.Function) *ssa.Function {
	for fn != nil && fn.Parent() != nil {
		fn = fn.Parent()
	}
	return fn
}

func (w *world) tainted(fn *ssa.Function, v ssa.Value) bool {
	for _, l := range w.vals[fn][v] {
		if l.Cleaned&bitAlloc == 0 {
			return true
		}
	}
	return false
}

func checkPrefixes() []string { return []string{"validate", "check", "clamp", "normalize", "sanitize"} }

func (w *world) evidence(root *ssa.Function) *allocEvidence {
	if e := w.evid[root]; e != nil {
		return e
	}
	e := &allocEvidence{fields: map[allocField]bool{}}
	if w.evid == nil {
		w.evid = map[*ssa.Function]*allocEvidence{}
	}
	w.evid[root] = e
	max := w.allocMax()
	var visit func(fn *ssa.Function)
	visit = func(fn *ssa.Function) {
		_, listed := w.vals[fn]
		note := func(vs ...ssa.Value) {
			tainted := !listed // a function that was stopped has no facts: anything may be tainted
			for _, v := range vs {
				if v != nil && w.tainted(fn, v) {
					tainted = true
				}
				if k, ok := fieldKeyOf(v); ok {
					e.fields[k] = true
				}
			}
			if !tainted {
				return
			}
			e.seen = true
			for _, v := range vs {
				if n, exact, ok := constVal(v); ok && ((exact && n > max) || (!exact && constant.Sign(unwrapConst(v).(*ssa.Const).Value) > 0)) {
					if !exact {
						n = int64(^uint64(0) >> 1)
					}
					if n > e.big {
						e.big = n
					}
				}
			}
		}
		for _, b := range fn.Blocks {
			for _, in := range b.Instrs {
				switch x := in.(type) {
				case *ssa.BinOp:
					switch x.Op {
					case token.LSS, token.LEQ, token.GTR, token.GEQ:
						if isIntegerType(x.X.Type()) {
							note(x.X, x.Y)
						}
					}
				case *ssa.UnOp:
					// a field with a binding or validate tag that names a bound, read from a request value
					if fa, ok := x.X.(*ssa.FieldAddr); ok && x.Op == token.MUL && tagHasBound(structOf(fa.X.Type()), fa.Field) &&
						(!listed || w.tainted(fn, x)) {
						e.seen = true
					}
				case *ssa.Field:
					if tagHasBound(structOf(x.X.Type()), x.Field) && (!listed || w.tainted(fn, x)) {
						e.seen = true
					}
				case ssa.CallInstruction:
					cc := x.Common()
					if bi, ok := cc.Value.(*ssa.Builtin); ok {
						if bi.Name() == "min" || bi.Name() == "max" {
							note(cc.Args...)
						}
						continue
					}
					if w.helperChecks(fn, listed, x) {
						e.seen = true
					}
					name := ""
					if cc.IsInvoke() {
						name = cc.Method.Name()
					} else if g := cc.StaticCallee(); g != nil {
						name = g.Name()
						if g.Pkg != nil && g.Pkg.Pkg.Path() == "math" && (name == "Min" || name == "Max") {
							note(cc.Args...)
							continue
						}
					}
					ln := strings.ToLower(name)
					for _, pre := range checkPrefixes() {
						if strings.HasPrefix(ln, pre) {
							vs := callOperands(cc)
							tainted := !listed
							for _, v := range vs {
								if w.tainted(fn, v) {
									tainted = true
								}
							}
							if tainted {
								e.seen = true
							}
							break
						}
					}
				}
			}
		}
		for _, af := range fn.AnonFuncs {
			visit(af)
		}
	}
	visit(root)
	return e
}

// helperChecks reports whether the call hands an alloc value (or a struct that holds one) to a function of the module
// that compares that parameter, or a field of it, in order or with min and max, and the result of the call is used
// in a branch or is a number that flows on. It only makes a flow SEEN, never CLEAR: the helper may check anything.
func (w *world) helperChecks(fn *ssa.Function, listed bool, c ssa.CallInstruction) bool {
	cc := c.Common()
	if cc.IsInvoke() {
		return false
	}
	g := cc.StaticCallee()
	if g == nil || len(g.Blocks) == 0 || len(cc.Args) != len(g.Params) || !w.moduleFn(g) {
		return false
	}
	call, isVal := c.(ssa.Value) // go and defer have no result
	if !isVal {
		return false
	}
	for i, a := range cc.Args {
		if !(!listed || w.tainted(fn, a)) {
			continue
		}
		if paramCompared(g, g.Params[i]) && resultUsed(call) {
			return true
		}
	}
	return false
}

// paramCompared: the parameter, or a field read from it, is an operand of an ordered comparison or of min or max.
func paramCompared(g *ssa.Function, par *ssa.Parameter) bool {
	derived := map[ssa.Value]bool{par: true}
	for changed, rounds := true, 0; changed && rounds < 8; rounds++ {
		changed = false
		for _, b := range g.Blocks {
			for _, in := range b.Instrs {
				if st, isSt := in.(*ssa.Store); isSt { // a parameter copied into a local
					if derived[st.Val] && !derived[st.Addr] {
						derived[st.Addr] = true
						changed = true
					}
					continue
				}
				v, ok := in.(ssa.Value)
				if !ok || derived[v] {
					continue
				}
				from := ssa.Value(nil)
				switch x := in.(type) {
				case *ssa.Convert:
					from = x.X
				case *ssa.ChangeType:
					from = x.X
				case *ssa.Field:
					from = x.X
				case *ssa.FieldAddr:
					from = x.X
				case *ssa.UnOp:
					if x.Op == token.MUL {
						from = x.X
					}
				}
				if from != nil && derived[from] {
					derived[v] = true
					changed = true
				}
			}
		}
	}
	for _, b := range g.Blocks {
		for _, in := range b.Instrs {
			switch x := in.(type) {
			case *ssa.BinOp:
				switch x.Op {
				case token.LSS, token.LEQ, token.GTR, token.GEQ:
					if isIntegerType(x.X.Type()) && (derived[x.X] || derived[x.Y]) {
						return true
					}
				}
			case ssa.CallInstruction:
				cc := x.Common()
				name := ""
				if bi, ok := cc.Value.(*ssa.Builtin); ok {
					name = bi.Name()
				} else if s := cc.StaticCallee(); s != nil && s.Pkg != nil && s.Pkg.Pkg.Path() == "math" {
					name = strings.ToLower(s.Name())
				}
				if name == "min" || name == "max" {
					for _, a := range cc.Args {
						if derived[a] {
							return true
						}
					}
				}
			}
		}
	}
	return false
}

// resultUsed: the result of a call is used in a branch (through a negation, a comparison, a conversion or a phi), or
// it is a number that something else reads.
func resultUsed(call ssa.Value) bool {
	var vals []ssa.Value
	if _, tuple := call.Type().(*types.Tuple); tuple {
		for _, r := range *call.Referrers() {
			if ex, ok := r.(*ssa.Extract); ok {
				vals = append(vals, ex)
			}
		}
	} else {
		vals = []ssa.Value{call}
	}
	var reach func(v ssa.Value, depth int) bool
	reach = func(v ssa.Value, depth int) bool {
		if depth > 4 || v.Referrers() == nil {
			return false
		}
		for _, r := range *v.Referrers() {
			switch x := r.(type) {
			case *ssa.If:
				return true
			case *ssa.DebugRef:
			case ssa.Value:
				if isIntegerType(v.Type()) && depth == 0 {
					return true // a number that something else reads
				}
				switch x.(type) {
				case *ssa.UnOp, *ssa.BinOp, *ssa.Phi, *ssa.Convert, *ssa.ChangeType, *ssa.Extract:
					if reach(x, depth+1) {
						return true
					}
				}
			case *ssa.Return, *ssa.Store, ssa.CallInstruction:
				if isIntegerType(v.Type()) && depth == 0 {
					return true
				}
			}
		}
		return false
	}
	for _, v := range vals {
		if reach(v, 0) {
			return true
		}
	}
	return false
}

// fieldKeyOf names the struct field a value is read from: a load of a field address or a field of a value.
func fieldKeyOf(v ssa.Value) (allocField, bool) {
	for i := 0; i < 8 && v != nil; i++ {
		switch x := v.(type) {
		case *ssa.Convert:
			v = x.X
		case *ssa.ChangeType:
			v = x.X
		case *ssa.UnOp:
			if x.Op != token.MUL {
				return allocField{}, false
			}
			fa, ok := x.X.(*ssa.FieldAddr)
			if !ok {
				return allocField{}, false
			}
			return keyOfField(fa.X.Type(), fa.Field)
		case *ssa.Field:
			return keyOfField(x.X.Type(), x.Field)
		default:
			return allocField{}, false
		}
	}
	return allocField{}, false
}

func keyOfField(t types.Type, i int) (allocField, bool) {
	if pt, ok := types.Unalias(t).Underlying().(*types.Pointer); ok {
		t = pt.Elem()
	}
	st, ok := types.Unalias(t).Underlying().(*types.Struct)
	if !ok || i < 0 || i >= st.NumFields() {
		return allocField{}, false
	}
	return allocField{types.TypeString(t, nil), st.Field(i).Name()}, true
}

// fieldKeysOf lists the fields a value is read from, through the arguments of the direct callers of a parameter.
func (w *world) fieldKeysOf(v ssa.Value, depth int, out map[allocField]ssa.Value) {
	if v == nil || depth > 3 {
		return
	}
	if k, ok := fieldKeyOf(v); ok {
		out[k] = v
		return
	}
	switch x := v.(type) {
	case *ssa.Convert:
		w.fieldKeysOf(x.X, depth, out)
	case *ssa.ChangeType:
		w.fieldKeysOf(x.X, depth, out)
	case *ssa.Phi:
		for _, e := range x.Edges {
			w.fieldKeysOf(e, depth+1, out)
		}
	case *ssa.Parameter:
		fn := x.Parent()
		for i, q := range fn.Params {
			if q != x {
				continue
			}
			for _, s := range w.index().callers[fn] {
				if args := s.Common().Args; len(args) == len(fn.Params) {
					w.fieldKeysOf(args[i], depth+1, out)
				}
			}
		}
	}
}

// tagBound reports whether a binding or validate tag of the field names a bound.
func (w *world) tagBound(k allocField, from ssa.Value) bool {
	var st *types.Struct
	switch x := from.(type) {
	case *ssa.UnOp:
		if fa, ok := x.X.(*ssa.FieldAddr); ok {
			st = structOf(fa.X.Type())
			return tagHasBound(st, fa.Field)
		}
	case *ssa.Field:
		return tagHasBound(structOf(x.X.Type()), x.Field)
	}
	return false
}

func structOf(t types.Type) *types.Struct {
	if pt, ok := types.Unalias(t).Underlying().(*types.Pointer); ok {
		t = pt.Elem()
	}
	st, _ := types.Unalias(t).Underlying().(*types.Struct)
	return st
}

func tagHasBound(st *types.Struct, i int) bool {
	if st == nil || i < 0 || i >= st.NumFields() {
		return false
	}
	tag := st.Tag(i)
	for _, key := range []string{"binding", "validate"} {
		v := reflect.StructTag(tag).Get(key)
		for _, tok := range []string{"max=", "lte=", "lt=", "min=", "gte=", "gt=", "len=", "oneof="} {
			if strings.Contains(v, tok) {
				return true
			}
		}
	}
	return false
}

// pathFns lists the functions on the way of a flow: where the number is read, the functions of its hops and the
// function of the sink.
func (w *world) pathFns(f *Flow, hops []facts.Hop) []*ssa.Function {
	var out []*ssa.Function
	seen := map[*ssa.Function]bool{}
	add := func(fn *ssa.Function) {
		if fn = rootFn(fn); fn != nil && !seen[fn] {
			seen[fn] = true
			out = append(out, fn)
		}
	}
	if f.Origin != nil && f.Origin.At != nil {
		add(f.Origin.At.Parent())
	}
	add(f.SinkFn)
	if w.spans == nil {
		w.spans = map[string][]fnSpan{}
		for _, fn := range w.r.Funcs {
			if fn.Syntax() == nil {
				continue
			}
			from := w.r.Prog.Fset.PositionFor(fn.Syntax().Pos(), false)
			to := w.r.Prog.Fset.PositionFor(fn.Syntax().End(), false)
			file := w.r.Rel(from.Filename)
			w.spans[file] = append(w.spans[file], fnSpan{from.Line, to.Line, fn})
		}
	}
	for _, h := range hops {
		for _, s := range w.spans[h.File] {
			if h.Line < s.from || h.Line > s.to {
				continue
			}
			add(s.fn)
			// a hop at a call is the way into the callee, whose own lines are not hops
			for _, blk := range s.fn.Blocks {
				for _, in := range blk.Instrs {
					if c, ok := in.(ssa.CallInstruction); ok && in.Pos().IsValid() &&
						w.r.Prog.Fset.PositionFor(in.Pos(), false).Line == h.Line {
						if g := c.Common().StaticCallee(); g != nil && w.moduleFn(g) {
							add(g)
						}
					}
				}
			}
		}
	}
	return out
}

// finishAlloc gives every alloc flow its grade, from the final facts of the solve (so it does not depend on the
// order in which functions were analysed): the bounds are judged at the sink, the limit checks seen on the way.
func (w *world) finishAlloc() {
	for _, f := range w.flows {
		pt := f.pt
		if pt == nil {
			continue
		}
		b := w.allocBounds(pt)
		if b.hi {
			f.ViaUnknown, f.Detail = true, detailAllocNegative
			continue
		}
		seen, big := w.allocSeen(f, pt, w.apaths[flowKey{f.Origin, pt}])
		switch {
		case seen && big > 0:
			f.ViaUnknown, f.Detail = true, detailAllocLarge+strconvI(big)
		case seen:
			f.ViaUnknown, f.Detail = true, detailAllocSeen
		}
	}
}

// recordPath keeps the hops of one way a number reaches an alloc sink: a flow is SEEN only when every way is.
func (w *world) recordPath(k flowKey, l *Label) {
	var hops []facts.Hop
	key := ""
	for _, h := range l.hops.forward() {
		hops = append(hops, facts.Hop{File: h.file, Line: h.line, Note: h.note})
		key += h.file + ":" + strconvI(int64(h.line)) + ";"
	}
	if w.apaths == nil {
		w.apaths = map[flowKey][]allocPath{}
	}
	ps := w.apaths[k]
	if len(ps) >= 24 {
		return
	}
	for _, p := range ps {
		if p.key == key {
			return
		}
	}
	w.apaths[k] = append(ps, allocPath{key, hops})
}

type allocPath struct {
	key  string
	hops []facts.Hop
}

// allocSeen reports whether a limit check was seen on every way of the flow, and the largest constant that such a
// check compares with when it is too large to be a bound.
func (w *world) allocSeen(f *Flow, pt *SinkPoint, paths []allocPath) (seen bool, big int64) {
	keys := map[allocField]ssa.Value{}
	w.fieldKeysOf(pt.Val, 0, keys)
	tag := false
	for k, v := range keys {
		if w.tagBound(k, v) {
			tag = true
		}
	}
	if len(paths) == 0 {
		paths = []allocPath{{}}
	}
	for _, p := range paths {
		one := tag
		for _, fn := range w.pathFns(f, p.hops) {
			e := w.evidence(fn)
			if e.seen {
				one = true
				if e.big > big {
					big = e.big
				}
			}
			for k := range keys {
				if e.fields[k] {
					one = true
				}
			}
		}
		if !one {
			return false, 0
		}
	}
	return true, big
}
