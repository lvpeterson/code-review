package taint

import (
	"go/constant"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/appsec-review/go-ir/internal/tables"
)

// The class alloc (GO-RES-004): a request number used as a query limit or an allocation size. Numbers keep the
// taint of this class (strconv.Atoi, conversions and arithmetic do not clean it). The grade of a flow is decided at
// the sink from the SSA value that reaches it (alloc_prove.go): CLEAR, SEEN or NONE.

const whenLimitArg = "limit_arg"

// defaultAllocMax is the largest constant that counts as an upper bound (table value alloc_max_bound): a bound
// of two billion is not a bound on an allocation or a result set.
const defaultAllocMax = 1000000

// constVal is the value of an integer constant operand; exact is false when it does not fit an int64.
func constVal(v ssa.Value) (val int64, exact, ok bool) {
	c, isC := unwrapConst(v).(*ssa.Const)
	if !isC || c.Value == nil || c.Value.Kind() != constant.Int {
		return 0, false, false
	}
	n, ex := constant.Int64Val(c.Value)
	return n, ex, true
}

func (w *world) allocMax() int64 {
	if w != nil && w.t != nil && w.t.Taint.AllocMaxBound > 0 {
		return int64(w.t.Taint.AllocMaxBound)
	}
	return defaultAllocMax
}

func strconvI(n int64) string { return strconv.FormatInt(n, 10) }

// ---- make ----

// makeSink checks the length, capacity, reserve or size operand of a make.
func (a *fa) makeSink(in ssa.Instruction, disp int, v ssa.Value, blk *ssa.BasicBlock) {
	if v == nil || !a.w.alloc {
		return
	}
	pt := a.w.sinkPoint(a.fn, in, tables.Row{Class: "alloc", When: whenAlways}, bitAlloc, "make", disp, -1, false)
	if pt.Val == nil {
		pt.Val = v
	}
	a.checkSink(pt, a.get(v, blk))
}

// ---- results that measure data ----

// resultBound is what a call without a body proves about its numeric results: the size or position of data that
// is already in memory (strings.Count, bytes.Index, utf8.RuneCount, a Len method) is bounded by that data. Such a
// result is not a request number.
func (a *fa) resultBound(id calleeID) ClassSet {
	if !a.w.alloc || !id.ok {
		return 0
	}
	switch id.pkg {
	case "strings", "bytes", "unicode/utf8":
		return bitAlloc
	}
	if id.hasRecv && id.nparams == 0 && (id.name == "Len" || id.name == "Cap") {
		return bitAlloc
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
	if !a.w.alloc {
		return
	}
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
	// one clause that cannot be placed makes every clause unplaced: they could share one sink point
	for _, ref := range refs {
		if !ref.known {
			lit = false
		}
	}
	for _, ref := range refs {
		if ref.known && lit && ref.idx < len(elems) {
			pt := a.w.sinkPoint(a.fn, c, row, bitAlloc, id.api, ref.idx, vpos, id.stub)
			if pt.Val == nil {
				pt.Val = elems[ref.idx]
			}
			a.checkSink(pt, a.get(elems[ref.idx], blk))
			continue
		}
		pt := a.w.sinkPoint(a.fn, c, row, bitAlloc, id.api, vidx, vpos, id.stub)
		a.checkSink(pt, a.collapse(args[vpos]).withFlags(true, false))
	}
}

const (
	// detailAllocSeen: a limit check was seen on the way of the value but it is not proven.
	detailAllocSeen = "alloc_bound_seen"
	// detailAllocLarge (followed by the constant): the check that was seen compares with a constant that is larger
	// than alloc_max_bound.
	detailAllocLarge = "alloc_bound_large:"
	// detailAllocNegative: the upper bound is proven, a lower bound of a query limit is not.
	detailAllocNegative = "alloc_negative_limit"
)

// callOperands lists the operands of a call as the parameters of its callee see them: the receiver first.
func callOperands(cc *ssa.CallCommon) []ssa.Value {
	if cc.IsInvoke() {
		return append([]ssa.Value{cc.Value}, cc.Args...)
	}
	return cc.Args
}
