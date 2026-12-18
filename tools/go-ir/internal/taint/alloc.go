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

func isIntConst(v ssa.Value) bool {
	c, ok := unwrapConst(v).(*ssa.Const)
	return ok && c.Value != nil && c.Value.Kind() == constant.Int
}

func isNumConst(v ssa.Value) bool {
	c, ok := unwrapConst(v).(*ssa.Const)
	return ok && c.Value != nil && (c.Value.Kind() == constant.Int || c.Value.Kind() == constant.Float)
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

// boundRoots lists v and the values a check of v also proves a bound of: the values it was converted from by
// conversions that keep the data, and by integer conversions that only widen.
func boundRoots(v ssa.Value) []ssa.Value {
	out := withUnwrapped(v)
	for i := 0; i < len(out); i++ {
		if cv, ok := out[i].(*ssa.Convert); ok && widens(cv.X.Type(), cv.Type()) {
			out = append(out, withUnwrapped(cv.X)...)
		}
	}
	return out
}

// boundAtoms: a comparison of an integer with an upper bound. v <= bound holds on the success edge. A constant
// bound proves it (allocHard); another bound does so only for the review level (allocWeak) and only while it is
// not request data.
func (a *fa) boundAtoms(c *ssa.BinOp) []atom {
	return boundAtomsOf(c, func(bound ssa.Value) func(*fa) bool {
		return func(a *fa) bool { return !a.requestControlled(a.base(bound)) }
	})
}

// boundAtomsOf builds the atoms of a comparison. weak makes the dyn check of a bound that is not a constant; nil
// keeps only the atoms of constant bounds.
func boundAtomsOf(c *ssa.BinOp, weak func(bound ssa.Value) func(*fa) bool) []atom {
	if !isIntegerType(c.X.Type()) {
		return nil
	}
	var out []atom
	add := func(v, bound ssa.Value, edge bool) {
		if isNumConst(v) {
			return
		}
		for _, u := range boundRoots(v) {
			switch {
			case isIntConst(bound):
				out = append(out, atom{v: u, mask: allocHard, edge: edge})
			case weak != nil:
				out = append(out, atom{v: u, mask: allocWeak, edge: edge, dyn: weak(bound)})
			}
		}
	}
	switch c.Op {
	case token.GTR, token.GEQ: // x > y: on the false edge x <= y, on the true edge y < x
		add(c.X, c.Y, false)
		add(c.Y, c.X, true)
	case token.LSS, token.LEQ:
		add(c.X, c.Y, true)
		add(c.Y, c.X, false)
	}
	return out
}

// pureAtoms are the atoms of a condition that need no taint facts: constant upper bounds, under negation.
func pureAtoms(cond ssa.Value) []atom {
	switch c := cond.(type) {
	case *ssa.UnOp:
		if c.Op == token.NOT {
			inner := pureAtoms(c.X)
			for i := range inner {
				inner[i].edge = !inner[i].edge
			}
			return inner
		}
	case *ssa.BinOp:
		if c.Op == token.LSS || c.Op == token.LEQ || c.Op == token.GTR || c.Op == token.GEQ {
			return boundAtomsOf(c, nil)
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
		if at.v != v || at.mask&allocHard == 0 {
			continue
		}
		if (at.edge && pred.Succs[0] == succ) || (!at.edge && pred.Succs[1] == succ) {
			if at.dyn == nil || at.dyn(a) {
				m |= at.mask & allocHard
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

// minBound is what min(args...) proves: a constant argument bounds the result for good, an argument that is
// not request data does so for the review level.
func (a *fa) minBound(vals []ssa.Value, facts []*Fact) ClassSet {
	weak := false
	for i, v := range vals {
		if isNumConst(v) {
			return allocHard
		}
		if i < len(facts) && !a.requestControlled(facts[i]) {
			weak = true
		}
	}
	if weak {
		return allocWeak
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
			a.checkSink(pt, a.get(elems[ref.idx], blk))
			continue
		}
		pt := a.w.sinkPoint(a.fn, c, row, bitAlloc, id.api, vidx, vpos, id.stub)
		a.checkSink(pt, a.collapse(args[vpos]).withFlags(true, false))
	}
}
