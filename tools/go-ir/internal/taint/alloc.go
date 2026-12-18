package taint

import (
	"go/constant"
	"go/token"
	"go/types"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/appsec-review/go-ir/internal/tables"
)

// The class alloc (GO-RES-004): a request number used as a query limit or an allocation size. Numbers keep the
// taint of this class (strconv.Atoi, conversions and arithmetic do not clean it); only a PROVEN UPPER bound does:
//
//   - a comparison of the value with a constant on the edge where it holds (n <= C, n < C), or on the other
//     edge of n > C or n >= C. A lower bound (n < 1) or an equality test is no upper bound. The check must be on
//     the value that is used: a changed value is a new SSA value and is not covered;
//   - min(n, C) and math.Min(x, C) with a constant C;
//   - a clamp assignment (if n > C { n = C }), which is the same comparison seen on the edge of a phi;
//   - the same checks on a struct field (alloc_bound.go).
//
// A bound that is not a constant and is not request data (cfg.MaxLimit) only lowers the flow to via_unknown
// (bitAllocBound alone). A bound that is itself request data cleans nothing.

const whenLimitArg = "limit_arg"

// ---- the comparison atoms ----

// defaultAllocMax is the largest constant that counts as an upper bound (table value alloc_max_bound): a bound
// of two billion is not a bound on an allocation or a result set.
const defaultAllocMax = 1000000

func isIntConst(v ssa.Value) bool {
	c, ok := unwrapConst(v).(*ssa.Const)
	return ok && c.Value != nil && c.Value.Kind() == constant.Int
}

func isNumConst(v ssa.Value) bool {
	c, ok := unwrapConst(v).(*ssa.Const)
	return ok && c.Value != nil && (c.Value.Kind() == constant.Int || c.Value.Kind() == constant.Float)
}

// constVal is the value of an integer constant operand; exact is false when it does not fit an int64.
func constVal(v ssa.Value) (val int64, exact, ok bool) {
	c, isC := unwrapConst(v).(*ssa.Const)
	if !isC || c.Value == nil || c.Value.Kind() != constant.Int {
		return 0, false, false
	}
	n, ex := constant.Int64Val(c.Value)
	return n, ex, true
}

// smallConst reports whether v is an integer constant that is a usable upper bound: at most max.
func smallConst(v ssa.Value, max int64) bool {
	if c, ok := unwrapConst(v).(*ssa.Const); ok && c.Value != nil && c.Value.Kind() == constant.Float {
		f, _ := constant.Float64Val(c.Value)
		return f <= float64(max)
	}
	n, exact, ok := constVal(v)
	return ok && exact && n <= max
}

// constAtLeast reports whether v is an integer constant >= lo.
func constAtLeast(v ssa.Value, lo int64) bool {
	n, exact, ok := constVal(v)
	if !ok {
		return false
	}
	if !exact {
		c := unwrapConst(v).(*ssa.Const)
		return constant.Sign(c.Value) > 0 // too large for an int64, and positive
	}
	return n >= lo
}

func (w *world) allocMax() int64 {
	if w != nil && w.t != nil && w.t.Taint.AllocMaxBound > 0 {
		return int64(w.t.Taint.AllocMaxBound)
	}
	return defaultAllocMax
}

// widens reports whether `to(x) <= C` proves `x <= C` for the integer conversion from -> to: the converted value
// is at least as large as x, and a negative x does not turn into a small value.
func widens(from, to types.Type) bool {
	fb, ok1 := types.Unalias(from).Underlying().(*types.Basic)
	tb, ok2 := types.Unalias(to).Underlying().(*types.Basic)
	if !ok1 || !ok2 || fb.Info()&types.IsInteger == 0 || tb.Info()&types.IsInteger == 0 {
		return false
	}
	sz := types.StdSizes{WordSize: 8, MaxAlign: 8}
	fs, ts := sz.Sizeof(fb), sz.Sizeof(tb)
	fSigned, tSigned := fb.Info()&types.IsUnsigned == 0, tb.Info()&types.IsUnsigned == 0
	switch {
	case ts > fs:
		return true
	case ts == fs:
		return !(!fSigned && tSigned) // an unsigned value turned into a signed one of the same size may wrap
	}
	return false
}

// widensLow is widens for a lower bound: a signed value turned into an unsigned one proves nothing about its sign.
func widensLow(from, to types.Type) bool {
	if !widens(from, to) {
		return false
	}
	return !(isSignedInt(from) && isUnsignedInt(to))
}

func isUnsignedInt(t types.Type) bool {
	b, ok := types.Unalias(t).Underlying().(*types.Basic)
	return ok && b.Info()&types.IsInteger != 0 && b.Info()&types.IsUnsigned != 0
}

func isSignedInt(t types.Type) bool {
	b, ok := types.Unalias(t).Underlying().(*types.Basic)
	return ok && b.Info()&types.IsInteger != 0 && b.Info()&types.IsUnsigned == 0
}

// boundRoots lists v and the values a check of v also proves a bound of: the values it was converted from by
// conversions that keep the data, and by integer conversions that only widen. low asks for the roots of a lower
// bound.
func boundRoots(v ssa.Value, low bool) []ssa.Value {
	out := withUnwrapped(v)
	for i := 0; i < len(out); i++ {
		if cv, ok := out[i].(*ssa.Convert); ok {
			if (!low && widens(cv.X.Type(), cv.Type())) || (low && widensLow(cv.X.Type(), cv.Type())) {
				out = append(out, withUnwrapped(cv.X)...)
			}
		}
	}
	return out
}

// boundCtx says how a comparison with a bound that is not a small constant is judged.
type boundCtx struct {
	max int64
	// weak makes the dyn check of a bound that is not a constant; nil keeps only the atoms of constant bounds.
	weak func(bound ssa.Value) func(*fa) bool
	// param gives the paramBound bit when the bound is a parameter of the function being summarised.
	param func(bound ssa.Value) ClassSet
}

// boundAtoms: a comparison of an integer with an upper or a lower bound. v <= bound holds on the success edge. A
// small constant bound proves it (allocHard); any other bound only for the review level (allocWeak): a constant
// that is too large, or a value that is not request data. A lower bound (v >= 0) is bitAllocLow.
func (a *fa) boundAtoms(c *ssa.BinOp) []atom {
	return boundAtomsOf(c, boundCtx{
		max: a.w.allocMax(),
		weak: func(bound ssa.Value) func(*fa) bool {
			return func(a *fa) bool { return !a.requestControlled(a.base(bound)) }
		},
		param: a.paramBit,
	})
}

// paramBit is the paramBound bit of a value that is parameter k of the function being summarised.
func (a *fa) paramBit(v ssa.Value) ClassSet {
	for _, u := range withUnwrapped(v) {
		if p, ok := u.(*ssa.Parameter); ok {
			for i, q := range a.fn.Params {
				if q == p && i < 8 {
					return paramBound0 << uint(i)
				}
			}
		}
	}
	return 0
}

// boundAtomsOf builds the atoms of a comparison.
func boundAtomsOf(c *ssa.BinOp, ctx boundCtx) []atom {
	if !isIntegerType(c.X.Type()) {
		return nil
	}
	var out []atom
	add := func(v, bound ssa.Value, edge bool) {
		if isNumConst(v) {
			return
		}
		for _, u := range boundRoots(v, false) {
			switch {
			case isIntConst(bound) && smallConst(bound, ctx.max):
				out = append(out, atom{v: u, mask: allocHard, edge: edge})
			case isIntConst(bound):
				out = append(out, atom{v: u, mask: allocWeak, edge: edge}) // a constant that is not a usable bound
			case ctx.weak != nil:
				m := allocWeak
				if ctx.param != nil {
					m |= ctx.param(bound)
				}
				out = append(out, atom{v: u, mask: m, edge: edge, dyn: ctx.weak(bound)})
			}
		}
	}
	// low: on that edge v >= k (v > k when strict) with k a constant that makes v non-negative.
	low := func(v, k ssa.Value, edge, strict bool) {
		if isNumConst(v) || !isIntConst(k) {
			return
		}
		need := int64(0)
		if strict {
			need = -1
		}
		if !constAtLeast(k, need) {
			return
		}
		for _, u := range boundRoots(v, true) {
			out = append(out, atom{v: u, mask: bitAllocLow, edge: edge})
		}
	}
	switch c.Op {
	case token.GTR, token.GEQ: // x > y: on the false edge x <= y, on the true edge y < x
		add(c.X, c.Y, false)
		add(c.Y, c.X, true)
		low(c.X, c.Y, true, c.Op == token.GTR)
		low(c.Y, c.X, false, c.Op == token.GEQ)
	case token.LSS, token.LEQ:
		add(c.X, c.Y, true)
		add(c.Y, c.X, false)
		low(c.Y, c.X, true, c.Op == token.LSS)
		low(c.X, c.Y, false, c.Op == token.LEQ)
	}
	return out
}

// pureAtoms are the atoms of a condition that need no taint facts: constant upper bounds, under negation.
func pureAtoms(cond ssa.Value, max int64) []atom {
	switch c := cond.(type) {
	case *ssa.UnOp:
		if c.Op == token.NOT {
			inner := pureAtoms(c.X, max)
			for i := range inner {
				inner[i].edge = !inner[i].edge
			}
			return inner
		}
	case *ssa.BinOp:
		if c.Op == token.LSS || c.Op == token.LEQ || c.Op == token.GTR || c.Op == token.GEQ {
			return boundAtomsOf(c, boundCtx{max: max})
		}
	}
	return nil
}

// edgeMask is what the edge pred -> succ (an operand of a phi in succ) proves about v: the check at the end of
// pred holds on that edge, which a block-level guard cannot see when the edge goes straight to the merge block.
func (a *fa) edgeMask(v ssa.Value, pred, succ *ssa.BasicBlock) ClassSet {
	if pred == nil || len(pred.Succs) != 2 || pred.Succs[0] == pred.Succs[1] {
		return 0
	}
	var m ClassSet
	for _, at := range a.ifAtoms[pred] {
		if at.v != v || at.mask&(allocHard|bitAllocLow) == 0 {
			continue
		}
		if (at.edge && pred.Succs[0] == succ) || (!at.edge && pred.Succs[1] == succ) {
			if at.dyn == nil || at.dyn(a) {
				m |= at.mask & (allocHard | bitAllocLow | paramBoundAll)
			}
		}
	}
	return m
}

// requestControlled reports whether a request (or identity) value may be in the fact. A parameter of the
// function being summarised is not: a caller that passes a constant for it makes it a fixed bound.
func (a *fa) requestControlled(f *Fact) bool {
	if f.empty() {
		return false
	}
	found := false
	a.expand(f).each(func(_ string, l *Label) {
		if l.Origin.Kind != OriginParam {
			found = true
		}
	})
	return found
}

// minBound is what min(args...) proves: a small constant argument bounds the result for good; an argument that
// is not request data (or a constant that is too large) does so for the review level only.
func (a *fa) minBound(vals []ssa.Value, facts []*Fact) ClassSet {
	var weak ClassSet
	max := a.w.allocMax()
	for i, v := range vals {
		if isNumConst(v) {
			if smallConst(v, max) {
				return allocHard
			}
			weak |= allocWeak
			continue
		}
		if i < len(facts) && !a.requestControlled(facts[i]) {
			weak |= allocWeak | a.paramBit(v)
		}
	}
	return weak
}

// maxLow is what max(args...) proves about the sign: a constant argument >= 0 makes the result non-negative.
func maxLow(vals []ssa.Value) ClassSet {
	for _, v := range vals {
		if constAtLeast(v, 0) {
			return bitAllocLow
		}
	}
	return 0
}

// ---- make ----

// makeSink checks the length, capacity, reserve or size operand of a make.
func (a *fa) makeSink(in ssa.Instruction, disp int, v ssa.Value, blk *ssa.BasicBlock) {
	if v == nil {
		return
	}
	pt := a.w.sinkPoint(a.fn, in, tables.Row{Class: "alloc", When: whenAlways}, bitAlloc, "make", disp, -1, false)
	a.checkSink(pt, a.get(v, blk))
}

// ---- results that measure data or are bounded by an argument ----

// resultBound is what a call without a body proves about its numeric results: the size or position of data that
// is already in memory (strings.Count, bytes.Index, utf8.RuneCount, a Len method) is bounded by that data, and
// math.Min with a constant is a clamp.
func (a *fa) resultBound(c ssa.CallInstruction, id calleeID, args []*Fact) ClassSet {
	if !id.ok {
		return 0
	}
	switch id.pkg {
	case "strings", "bytes", "unicode/utf8":
		return allocHard
	case "math":
		if id.recv == "" && id.name == "Min" {
			cc := c.Common()
			if !cc.IsInvoke() {
				return a.minBound(cc.Args, args)
			}
		}
	}
	if id.hasRecv && id.nparams == 0 && (id.name == "Len" || id.name == "Cap") {
		return allocHard
	}
	return 0
}

// ---- SQL LIMIT placeholders ----

// limitRef is the argument that is the row count of one LIMIT clause of a constant query.
type limitRef struct {
	known bool
	idx   int // the 0-based argument index when known
}

// maskSQL blanks the text of string literals, quoted identifiers and comments, so that a LIMIT or a ? inside
// them is not read as one.
func maskSQL(q string) string {
	b := []byte(q)
	i := 0
	for i < len(b) {
		switch {
		case b[i] == '\'' || b[i] == '"' || b[i] == '`':
			quote := b[i]
			j := i + 1
			for j < len(b) {
				if b[j] == quote {
					if j+1 < len(b) && b[j+1] == quote {
						j += 2
						continue
					}
					break
				}
				j++
			}
			for k := i; k <= j && k < len(b); k++ {
				b[k] = ' '
			}
			i = j + 1
		case b[i] == '-' && i+1 < len(b) && b[i+1] == '-':
			for i < len(b) && b[i] != '\n' {
				b[i] = ' '
				i++
			}
		case b[i] == '/' && i+1 < len(b) && b[i+1] == '*':
			j := i + 2
			for j+1 < len(b) && !(b[j] == '*' && b[j+1] == '/') {
				j++
			}
			for k := i; k < j+2 && k < len(b); k++ {
				b[k] = ' '
			}
			i = j + 2
		default:
			i++
		}
	}
	return string(b)
}

// limitRefs finds the row count argument of every LIMIT clause of the query that is not a literal number. A
// clause whose argument position cannot be worked out (a named parameter, an expression) is a ref that is not
// known. ok is false when the query has no such clause.
func limitRefs(query string) (refs []limitRef) {
	reLimit := regexp.MustCompile(`(?i)\bLIMIT\b`)
	reTok := regexp.MustCompile(`^\s*(\?|\$[0-9]+|[0-9]+|[A-Za-z_@:$][A-Za-z0-9_]*|\()`)
	m := maskSQL(query)
	for _, loc := range reLimit.FindAllStringIndex(m, -1) {
		rest := m[loc[1]:]
		first := reTok.FindStringSubmatch(rest)
		if first == nil {
			refs = append(refs, limitRef{})
			continue
		}
		tokAt := loc[1] + strings.Index(rest, first[1])
		tok, end := first[1], tokAt+len(first[1])
		// MySQL: LIMIT offset, count
		if tail := strings.TrimLeft(m[end:], " \t\r\n"); strings.HasPrefix(tail, ",") {
			after := strings.TrimLeft(tail[1:], " \t\r\n")
			if second := reTok.FindStringSubmatch(after); second != nil {
				at := len(m) - len(after)
				tok, tokAt = second[1], at
			} else {
				refs = append(refs, limitRef{})
				continue
			}
		}
		switch {
		case tok == "?":
			refs = append(refs, limitRef{true, strings.Count(m[:tokAt], "?")})
		case tok[0] == '$' && len(tok) > 1 && tok[1] >= '0' && tok[1] <= '9':
			n, err := strconv.Atoi(tok[1:])
			if err != nil || n < 1 {
				refs = append(refs, limitRef{})
			} else {
				refs = append(refs, limitRef{true, n - 1})
			}
		case tok[0] >= '0' && tok[0] <= '9':
			// a literal row count
		case strings.EqualFold(tok, "ALL") || strings.EqualFold(tok, "NULL"):
		default:
			refs = append(refs, limitRef{})
		}
	}
	return refs
}

// operandOf returns the operand at a position of a call: the receiver first for an interface call, the
// arguments after it.
func operandOf(cc *ssa.CallCommon, pos int) (ssa.Value, bool) {
	if cc.IsInvoke() {
		if pos == 0 {
			return cc.Value, true
		}
		pos--
	}
	if pos >= 0 && pos < len(cc.Args) {
		return cc.Args[pos], true
	}
	return nil, false
}

// applyLimitArg: row.QueryArg is the constant query and row.Args[0] the variadic parameter of its arguments.
// The argument at the LIMIT placeholder is the sink; a value bound to another placeholder is not. A query that
// has a LIMIT whose argument cannot be told (a named parameter, an argument list passed on with ...) keeps every
// argument as a flow at the review level.
func (a *fa) applyLimitArg(c ssa.CallInstruction, id calleeID, row tables.Row, args []*Fact, off int) {
	if row.QueryArg == nil || len(row.Args) != 1 {
		return
	}
	cc := c.Common()
	qv, ok := operandOf(cc, off+*row.QueryArg)
	if !ok {
		return
	}
	query, ok := constString(qv)
	if !ok {
		return
	}
	refs := limitRefs(query)
	if len(refs) == 0 {
		return
	}
	vidx := row.Args[0]
	if vidx < 0 {
		if !id.variadic {
			return
		}
		vidx = id.nparams - 1
	}
	vpos := off + vidx
	if vpos >= len(args) {
		return
	}
	vv, _ := operandOf(cc, vpos)
	var elems []ssa.Value
	lit := false
	if vv != nil {
		elems, lit = sliceElems(vv)
	}
	blk := c.(ssa.Instruction).Block()
	for _, ref := range refs {
		if ref.known && lit && ref.idx < len(elems) {
			pt := a.w.sinkPoint(a.fn, c, row, bitAlloc, id.api, ref.idx, vpos, id.stub)
			a.checkSink(pt, a.withSign(a.get(elems[ref.idx], blk), elems[ref.idx]))
			continue
		}
		pt := a.w.sinkPoint(a.fn, c, row, bitAlloc, id.api, vidx, vpos, id.stub)
		a.checkSink(pt, a.collapse(args[vpos]).withFlags(true, false))
	}
}

const (
	// detailAllocSeen: an upper-bound check was seen on the value but it is not proven.
	detailAllocSeen = "alloc_bound_seen"
	// detailAllocNegative: the upper bound is proven, a lower bound of a query limit is not.
	detailAllocNegative = "alloc_negative_limit"
)

// allocReview reports whether a label that reaches an alloc sink is a flow at review level for its bounds.
func allocReview(l *Label, pt *SinkPoint) bool {
	return pt.Bit == bitAlloc && l.Cleaned&allocHard != 0
}

// withSign adds the lower bound that the type of an unsigned sink value gives.
func (a *fa) withSign(f *Fact, v ssa.Value) *Fact {
	for _, u := range withUnwrapped(v) {
		if u != nil && isUnsignedInt(u.Type()) {
			return f.cleaned(bitAllocLow)
		}
	}
	return f
}

// ---- operations that can turn a bounded number into a large one ----

// mapLabels returns a copy of the fact whose labels are changed by fn.
func (f *Fact) mapLabels(fn func(*Label) *Label) *Fact {
	if f.empty() {
		return f
	}
	out := &Fact{P: f.P}
	f.L.each(func(p string, l *Label) { out.L.Add(p, fn(l)) })
	return out
}

// demoted returns a copy whose upper bound is no longer proven (a seen bound stays): the value was turned into
// something a bound of its old value does not cover. With low the lower bound goes too.
func (f *Fact) demoted(low bool) *Fact {
	c := bitAlloc
	if low {
		c |= bitAllocLow
	}
	return f.mapLabels(func(l *Label) *Label { return l.withUncleaned(c) })
}

// demotedUnlessLow demotes the labels that have no proven lower bound: the signed-to-unsigned conversion, the
// negation and the XOR of a value that may be negative.
func (f *Fact) demotedUnlessLow() *Fact {
	return f.mapLabels(func(l *Label) *Label {
		// A parameter label counts too: the caller's bound is not covered by what this function does with it.
		if (l.Cleaned&bitAlloc != 0 || l.Origin.Kind == OriginParam) && l.Cleaned&bitAllocLow == 0 {
			return l.withUncleaned(bitAlloc)
		}
		return l
	})
}

// withoutLow returns a copy whose lower bound is no longer proven.
func (f *Fact) withoutLow() *Fact {
	return f.mapLabels(func(l *Label) *Label { return l.withUncleaned(bitAllocLow) })
}

// allocArith applies what a binary operation does to the bounds of its operands. Sums and products keep them;
// a difference with a variable on the right, the difference of two variables, an unsigned difference (it wraps)
// and an XOR do not.
func (a *fa) allocArith(in *ssa.BinOp, f *Fact) *Fact {
	if f.empty() {
		return f
	}
	neg := func(v ssa.Value) bool {
		n, exact, ok := constVal(v)
		return ok && (n < 0 || !exact && constant.Sign(unwrapConst(v).(*ssa.Const).Value) < 0)
	}
	switch in.Op {
	case token.SUB:
		if !isNumConst(in.Y) || isUnsignedInt(in.Type()) {
			return f.demoted(true)
		}
		if n, _, ok := constVal(in.Y); !ok || n > 0 {
			return f.withoutLow()
		}
	case token.XOR:
		return f.demotedUnlessLow().withoutLow()
	case token.OR, token.AND_NOT:
		return f.withoutLow()
	case token.ADD, token.MUL:
		if neg(in.X) || neg(in.Y) {
			return f.withoutLow()
		}
	}
	return f
}

// callOperands lists the operands of a call as the parameters of its callee see them: the receiver first.
func callOperands(cc *ssa.CallCommon) []ssa.Value {
	if cc.IsInvoke() {
		return append([]ssa.Value{cc.Value}, cc.Args...)
	}
	return cc.Args
}

// resolveParamBound settles the "bounded by parameter k" bits a callee put on a label: a small constant passed for
// that parameter proves the bound (allocHard); a parameter of this function becomes a bit of its own; anything
// else leaves the bound as seen but not proven. m is the label the caller passed.
func (a *fa) resolveParamBound(n, m *Label, lpb ClassSet, ops []ssa.Value, exp []*LabelSet) *Label {
	cl := (n.Cleaned &^ paramBoundAll) | (m.Cleaned & paramBoundAll)
	max := a.w.allocMax()
	proven, request, n1 := false, 0, 0
	for k := 0; k < 8; k++ {
		if lpb&(paramBound0<<uint(k)) == 0 || k >= len(ops) {
			continue
		}
		n1++
		switch {
		case smallConst(ops[k], max):
			cl |= allocHard
			proven = true
		case k < len(exp) && labelsRequest(exp[k]):
			request++ // the bound is request data: it bounds nothing
		default:
			cl |= a.paramBit(ops[k])
		}
	}
	if !proven && n1 > 0 && request == n1 && n.Cleaned&bitAlloc == 0 && m.Cleaned&allocHard == 0 {
		cl &^= bitAllocBound // every bound is request data and nothing else was seen
	}
	if cl == n.Cleaned {
		return n
	}
	r := *n
	r.Cleaned = cl
	return &r
}

// labelsRequest reports whether a set of labels holds request (or identity) data.
func labelsRequest(ls *LabelSet) bool {
	found := false
	ls.each(func(_ string, l *Label) {
		if l.Origin.Kind != OriginParam {
			found = true
		}
	})
	return found
}
