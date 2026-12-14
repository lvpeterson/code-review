package object

import (
	"fmt"
	"go/token"
	"go/types"
	"sort"
	"strings"
	"unicode"

	"golang.org/x/tools/go/ssa"

	"github.com/appsec-review/go-ir/internal/taint"
)

// Weak evidence of an ownership or administrator check. A chain that evalChain finds no identity on is still
// reported as unknown (a REVIEW) when the code has a check the analysis does not follow:
//
//	W1  a helper of the module that takes the data and ties it to an identity, and whose result decides a branch;
//	W2  the caller's id read from a row that was loaded with the caller's identity, compared with the data or
//	    used in the data-access call;
//	W3  an administrator check: a branch on a bool named for administrators that carries an identity, whose
//	    failing side leaves without reaching the call, or compares the data with an identity itself.
//
// This evidence only turns none into unknown. It never proves a compare or a query.

const maxHelperDepth = 3 // nested helpers followed below the first one

// weakEvidence reports whether any frame of the chain has weak evidence. A failure to analyse gives false (the
// answer stays none, as it was).
func (fc *flowCtx) weakEvidence(frames []frame) (res bool) {
	defer func() {
		if rec := recover(); rec != nil {
			res = false
		}
	}()
	for i := range frames {
		if fc.weakHelper(frames, i) || fc.weakCallerRow(frames, i) || fc.weakAdmin(frames, i) {
			return true
		}
	}
	return false
}

// ---- labels ----

// hasIdentityLabel reports whether a value carries an identity origin. A label that went through a call nobody
// can see into counts only when viaUnknown is true.
func (fc *flowCtx) hasIdentityLabel(v ssa.Value, viaUnknown bool) bool {
	for _, l := range fc.c.labels(v) {
		if l.Origin.Kind == taint.OriginIdentity && (viaUnknown || !l.ViaUnknown) {
			return true
		}
	}
	return false
}

// paramLabel reports whether a value carries a label of parameter pi of fn (or any parameter of idParams).
func (fc *flowCtx) paramLabel(v ssa.Value, fn *ssa.Function, pi int, idParams map[int]bool) bool {
	for _, l := range fc.c.labels(v) {
		o := l.Origin
		if o.Kind != taint.OriginParam || o.Fn != fn {
			continue
		}
		if pi >= 0 && o.Index == pi {
			return true
		}
		if idParams[o.Index] && o.Index != pi {
			return true
		}
	}
	return false
}

func boolOrError(t types.Type) bool {
	if tup, ok := t.(*types.Tuple); ok {
		for i := 0; i < tup.Len(); i++ {
			if isBool(tup.At(i).Type()) || isErrorType(tup.At(i).Type()) {
				return true
			}
		}
		return false
	}
	return isBool(t) || isErrorType(t)
}

// moduleCallee returns the function a call statically reaches when it has a body in the module.
func (fc *flowCtx) moduleCallee(cc *ssa.CallCommon) *ssa.Function {
	if cc.IsInvoke() {
		return nil
	}
	sc := cc.StaticCallee()
	if sc == nil || len(sc.Blocks) == 0 {
		return nil
	}
	if fc.c.funcs[sc] {
		return sc
	}
	if o := sc.Origin(); o != nil && fc.c.funcs[o] {
		return o
	}
	return nil
}

// ---- W1: an ownership helper ----

func (fc *flowCtx) weakHelper(frames []frame, i int) bool {
	fr := frames[i]
	skip := map[ssa.CallInstruction]bool{}
	if i == 0 {
		for _, c := range fc.fluent {
			skip[c] = true
		}
	}
	for _, b := range fr.fn.Blocks {
		for _, in := range b.Instrs {
			call, ok := in.(*ssa.Call)
			if !ok || skip[call] || in == fr.at {
				continue
			}
			cc := call.Common()
			callee := fc.moduleCallee(cc)
			if callee == nil || !boolOrError(call.Type()) || !branchedOn(call, 0) {
				continue
			}
			idArgs := map[int]bool{}
			for j, a := range cc.Args {
				if fc.hasIdentityLabel(a, true) {
					idArgs[j] = true
				}
			}
			for j, a := range cc.Args {
				if j >= len(callee.Params) || !fc.rel(frames, i, a, kData, call, 0) {
					continue
				}
				if fc.tiesToIdentity(callee, j, idArgs, 0, map[string]bool{}) {
					return true
				}
			}
		}
	}
	return false
}

// tiesToIdentity reports whether the body of fn compares a value carrying parameter pi with an identity: a
// value with an identity label, or one carrying a parameter of idParams (which the caller passes an identity
// for). The comparison may be branched on or returned. A nested helper that is given the parameter is followed
// to maxHelperDepth.
func (fc *flowCtx) tiesToIdentity(fn *ssa.Function, pi int, idParams map[int]bool, depth int, seen map[string]bool) bool {
	if depth > maxHelperDepth {
		return false
	}
	ids := make([]int, 0, len(idParams))
	for j := range idParams {
		ids = append(ids, j)
	}
	sort.Ints(ids)
	key := fmt.Sprintf("%p/%d/%v", fn, pi, ids)
	if seen[key] {
		return false
	}
	seen[key] = true
	isID := func(v ssa.Value) bool { return fc.hasIdentityLabel(v, true) || fc.paramLabel(v, fn, -1, idParams) }
	for _, b := range fn.Blocks {
		for _, in := range b.Instrs {
			v, ok := in.(ssa.Value)
			if !ok {
				continue
			}
			switch x := in.(type) {
			case *ssa.BinOp, *ssa.Call:
				if a, bb, _, ok := parseCompare(v); ok && v.Referrers() != nil && len(*v.Referrers()) > 0 {
					if (fc.paramLabel(a, fn, pi, nil) && isID(bb)) || (fc.paramLabel(bb, fn, pi, nil) && isID(a)) {
						return true
					}
				}
				if call, ok := x.(*ssa.Call); ok {
					callee := fc.moduleCallee(call.Common())
					if callee == nil {
						continue
					}
					nextID := map[int]bool{}
					var carried []int
					for j, a := range call.Common().Args {
						if j >= len(callee.Params) {
							break
						}
						if fc.paramLabel(a, fn, pi, nil) {
							carried = append(carried, j)
						}
						if isID(a) {
							nextID[j] = true
						}
					}
					for _, j := range carried {
						if fc.tiesToIdentity(callee, j, nextID, depth+1, seen) {
							return true
						}
					}
				}
			}
		}
	}
	return false
}

// ---- W2: the caller's id from a loaded row ----

func (fc *flowCtx) weakCallerRow(frames []frame, i int) bool {
	fr := frames[i]
	for _, b := range fr.fn.Blocks {
		if len(b.Instrs) == 0 || len(b.Succs) != 2 {
			continue
		}
		ifi, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
		if !ok {
			continue
		}
		a, bb, _, ok := parseCompare(ifi.Cond)
		if !ok {
			continue
		}
		if (fc.callerRow(frames, i, a, ifi, 0) && fc.rel(frames, i, bb, kData, ifi, 0)) ||
			(fc.callerRow(frames, i, bb, ifi, 0) && fc.rel(frames, i, a, kData, ifi, 0)) {
			return true
		}
	}
	if i != 0 {
		return false
	}
	for n, call := range fc.fluent {
		nd := fc.c.calleeOf(call.Common())
		if n > 0 && (fc.blocked || isOrName(nd.name)) {
			continue
		}
		ops := operands(call.Common())
		if nd.hasRecv && len(ops) > 0 {
			ops = ops[1:]
		}
		for _, v := range ops {
			elems := []ssa.Value{v}
			if sl, ok := v.(*ssa.Slice); ok {
				if al, ok := sl.X.(*ssa.Alloc); ok && al.Comment == "varargs" {
					elems = elems[:0]
					if m, ok := indexedElements(al); ok {
						for _, e := range m {
							elems = append(elems, e)
						}
					}
				}
			}
			for _, e := range elems {
				if fc.callerRow(frames, 0, e, call, 0) {
					return true
				}
			}
		}
	}
	return false
}

// callerRow reports whether a value in frame i is the caller's id read from a loaded row, directly or as a
// parameter the chain passes it down in.
func (fc *flowCtx) callerRow(frames []frame, i int, v ssa.Value, use ssa.Instruction, depth int) bool {
	if v == nil || depth > maxFrames+1 {
		return false
	}
	if fc.callerRowField(frames, i, v) {
		return true
	}
	followed := map[int]bool{}
	for _, l := range fc.c.labels(v) {
		o := l.Origin
		if o.Kind != taint.OriginParam || i+1 >= len(frames) || o.Fn != frames[i].fn || followed[o.Index] {
			continue
		}
		followed[o.Index] = true
		up := frames[i+1].at
		if av, ok := argAt(up, o.Fn, o.Index); ok && fc.callerRow(frames, i+1, av, up, depth+1) {
			return true
		}
	}
	return false
}

// callerRowField: v is an id-like field read from the result of a call (or a variable a call filled) that took
// an identity as an operand, while neither v nor any operand of that call carries the flow's data.
func (fc *flowCtx) callerRowField(frames []frame, i int, v ssa.Value) bool {
	for {
		switch x := v.(type) {
		case *ssa.MakeInterface:
			v = x.X
			continue
		case *ssa.ChangeType:
			v = x.X
			continue
		case *ssa.Convert:
			v = x.X
			continue
		}
		break
	}
	var base ssa.Value
	name := ""
	switch x := v.(type) {
	case *ssa.UnOp:
		fa, ok := x.X.(*ssa.FieldAddr)
		if x.Op != token.MUL || !ok {
			return false
		}
		name, base = fieldName(fa.X.Type(), fa.Field), fa.X
	case *ssa.Field:
		name, base = fieldName(x.X.Type(), x.Field), x.X
	default:
		return false
	}
	if name == "" || !isIDName(name) {
		return false
	}
	if fc.hasDataAnywhere(frames, i, v, nil) {
		return false
	}
	for _, call := range fc.loadingCalls(base, 0) {
		cc := call.Common()
		ops := operands(cc)
		skipFirst := cc.IsInvoke() || fc.c.calleeOf(cc).hasRecv
		ok := false
		bad := false
		for k, o := range ops {
			// any request value, of any origin, makes the row one the caller may not own
			if fc.hasDataAnywhere(frames, i, o, call) || fc.hasRequestLabel(frames, i, o, 0) {
				bad = true
			}
			if k == 0 && skipFirst {
				continue // the receiver is a handle, not a key
			}
			for _, e := range keyElems(o) {
				if isKeyType(e.Type()) && fc.rel(frames, i, e, kIdent, call, 0) {
					ok = true
				}
			}
		}
		if ok && !bad && !fc.hasDataAnywhere(frames, i, v, call) {
			return true
		}
	}
	return false
}

// keyElems lists the values an operand stands for: the elements of a variadic list, else the operand with
// interface conversions undone.
func keyElems(v ssa.Value) []ssa.Value {
	if sl, ok := v.(*ssa.Slice); ok {
		if al, ok := sl.X.(*ssa.Alloc); ok && al.Comment == "varargs" {
			var out []ssa.Value
			if m, ok := indexedElements(al); ok {
				keys := make([]int, 0, len(m))
				for k := range m {
					keys = append(keys, k)
				}
				sort.Ints(keys)
				for _, k := range keys {
					out = append(out, keyElems(m[k])...)
				}
			}
			return out
		}
	}
	for {
		switch x := v.(type) {
		case *ssa.MakeInterface:
			v = x.X
			continue
		case *ssa.ChangeType:
			v = x.X
			continue
		}
		return []ssa.Value{v}
	}
}

// isKeyType: a value that can be an id: a string, an integer, a byte array or a byte slice (a uuid is one).
// A handle, a context or any pointer, interface or struct is not.
func isKeyType(t types.Type) bool {
	switch u := t.Underlying().(type) {
	case *types.Basic:
		return u.Info()&(types.IsString|types.IsInteger) != 0
	case *types.Array:
		return isByte(u.Elem())
	case *types.Slice:
		return isByte(u.Elem())
	}
	return false
}

func isByte(t types.Type) bool {
	b, ok := t.Underlying().(*types.Basic)
	return ok && b.Kind() == types.Byte
}

// hasRequestLabel reports whether a value carries a label of any request source, directly or through the
// parameters the chain passes it down in.
func (fc *flowCtx) hasRequestLabel(frames []frame, i int, v ssa.Value, depth int) bool {
	if v == nil || depth > maxFrames+1 {
		return false
	}
	followed := map[int]bool{}
	for _, l := range fc.c.labels(v) {
		o := l.Origin
		switch o.Kind {
		case taint.OriginSource:
			return true
		case taint.OriginParam:
			if i+1 >= len(frames) || o.Fn != frames[i].fn || followed[o.Index] {
				continue
			}
			followed[o.Index] = true
			up := frames[i+1].at
			if av, ok := argAt(up, o.Fn, o.Index); ok && fc.hasRequestLabel(frames, i+1, av, depth+1) {
				return true
			}
		}
	}
	return false
}

// hasDataAnywhere reports whether a value carries the flow's data: its label, or what the sink loaded.
func (fc *flowCtx) hasDataAnywhere(frames []frame, i int, v ssa.Value, use ssa.Instruction) bool {
	return fc.hasDataLabel(v) || fc.rel(frames, i, v, kData, use, 0)
}

func fieldName(t types.Type, idx int) string {
	st := structOf(t)
	if st == nil || idx < 0 || idx >= st.NumFields() {
		return ""
	}
	return st.Field(idx).Name()
}

// loadingCalls finds the calls that produced the row v is read from: the call whose result it is (or a tuple
// element of), or the calls a local variable was passed to.
func (fc *flowCtx) loadingCalls(v ssa.Value, depth int) []ssa.CallInstruction {
	if v == nil || depth > 6 {
		return nil
	}
	switch x := v.(type) {
	case *ssa.Extract:
		if c, ok := x.Tuple.(*ssa.Call); ok {
			return []ssa.CallInstruction{c}
		}
	case *ssa.Call:
		return []ssa.CallInstruction{x}
	case *ssa.FieldAddr:
		return fc.loadingCalls(x.X, depth+1)
	case *ssa.Field:
		return fc.loadingCalls(x.X, depth+1)
	case *ssa.UnOp:
		if x.Op == token.MUL {
			return fc.loadingCalls(x.X, depth+1)
		}
	case *ssa.ChangeType:
		return fc.loadingCalls(x.X, depth+1)
	case *ssa.Alloc:
		var out []ssa.CallInstruction
		refs := x.Referrers()
		if refs == nil {
			return nil
		}
		for _, r := range *refs {
			switch y := r.(type) {
			case ssa.CallInstruction:
				for _, o := range operands(y.Common()) {
					if o == ssa.Value(x) {
						out = append(out, y)
						break
					}
				}
			case *ssa.MakeInterface:
				if yr := y.Referrers(); yr != nil {
					for _, rr := range *yr {
						if c, ok := rr.(ssa.CallInstruction); ok {
							out = append(out, c)
						}
					}
				}
			}
		}
		return out
	}
	return nil
}

// ---- W3: an administrator check in code ----

func isAdminWord(w string) bool {
	switch w {
	case "admin", "administrator", "superuser", "sysadmin", "superadmin":
		return true
	}
	return false
}

// hasAdminWord reports whether a name has the word admin (or administrator, superuser, sysadmin, superadmin),
// words split at an underscore, a hyphen or a lower-to-upper camel boundary.
func hasAdminWord(name string) bool {
	var cur []rune
	flush := func() bool {
		w := strings.ToLower(string(cur))
		cur = cur[:0]
		return isAdminWord(w)
	}
	rs := []rune(name)
	for i, r := range rs {
		if r == '_' || r == '-' {
			if flush() {
				return true
			}
			continue
		}
		if i > 0 && unicode.IsUpper(r) && (unicode.IsLower(rs[i-1]) || unicode.IsDigit(rs[i-1])) {
			if flush() {
				return true
			}
		}
		cur = append(cur, r)
	}
	return flush()
}

// adminNamed reports whether a bool read is named for administrators: the function it calls, the field it
// reads, or a constant key it is looked up by.
func adminNamed(v ssa.Value, depth int) bool {
	if v == nil || depth > 6 {
		return false
	}
	switch x := v.(type) {
	case *ssa.Call:
		cc := x.Common()
		if cc.IsInvoke() {
			if hasAdminWord(cc.Method.Name()) {
				return true
			}
		} else if sc := cc.StaticCallee(); sc != nil && hasAdminWord(sc.Name()) {
			return true
		}
		for _, a := range operands(cc) {
			if s, ok := constStr(a); ok && hasAdminWord(s) {
				return true
			}
		}
	case *ssa.Extract:
		return adminNamed(x.Tuple, depth+1)
	case *ssa.TypeAssert:
		return adminNamed(x.X, depth+1)
	case *ssa.UnOp:
		return adminNamed(x.X, depth+1)
	case *ssa.FieldAddr:
		return hasAdminWord(fieldName(x.X.Type(), x.Field)) || adminNamed(x.X, depth+1)
	case *ssa.Field:
		return hasAdminWord(fieldName(x.X.Type(), x.Field)) || adminNamed(x.X, depth+1)
	case *ssa.Lookup:
		if s, ok := constStr(x.Index); ok && hasAdminWord(s) {
			return true
		}
		return adminNamed(x.X, depth+1)
	case *ssa.MakeInterface:
		return adminNamed(x.X, depth+1)
	case *ssa.ChangeType:
		return adminNamed(x.X, depth+1)
	case *ssa.Convert:
		return adminNamed(x.X, depth+1)
	}
	return false
}

func (fc *flowCtx) weakAdmin(frames []frame, i int) bool {
	fr := frames[i]
	releases := fc.releases(frames, i)
	for _, b := range fr.fn.Blocks {
		if len(b.Instrs) == 0 || len(b.Succs) != 2 {
			continue
		}
		ifi, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
		if !ok {
			continue
		}
		cond, flip := stripNot(ifi.Cond)
		if !isBool(cond.Type()) || !fc.hasIdentityLabel(cond, false) || !adminNamed(cond, 0) {
			continue
		}
		adminIdx := 0
		if flip {
			adminIdx = 1
		}
		bad, good := b.Succs[1-adminIdx], b.Succs[adminIdx]
		if fc.checkValid(frames, i, b, adminIdx, releases) {
			return true
		}
		if bad != good && fc.compareBelow(frames, i, bad) {
			return true
		}
	}
	return false
}

// compareBelow reports whether a block (and the blocks only it leads to) compares the data with an identity.
func (fc *flowCtx) compareBelow(frames []frame, i int, start *ssa.BasicBlock) bool {
	for _, b := range frames[i].fn.Blocks {
		if !start.Dominates(b) || len(b.Instrs) == 0 || len(b.Succs) != 2 {
			continue
		}
		ifi, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
		if !ok {
			continue
		}
		a, bb, _, ok := parseCompare(ifi.Cond)
		if !ok {
			continue
		}
		if (fc.rel(frames, i, a, kIdent, ifi, 0) && fc.rel(frames, i, bb, kData, ifi, 0)) ||
			(fc.rel(frames, i, bb, kIdent, ifi, 0) && fc.rel(frames, i, a, kData, ifi, 0)) ||
			(fc.callerRow(frames, i, a, ifi, 0) && fc.rel(frames, i, bb, kData, ifi, 0)) ||
			(fc.callerRow(frames, i, bb, ifi, 0) && fc.rel(frames, i, a, kData, ifi, 0)) {
			return true
		}
	}
	return false
}
