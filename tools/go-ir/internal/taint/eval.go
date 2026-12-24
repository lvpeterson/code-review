package taint

import (
	"go/token"
	"go/types"
	"strconv"

	"golang.org/x/tools/go/ssa"
)

func (a *fa) eval(in ssa.Instruction, blk *ssa.BasicBlock) {
	switch in := in.(type) {
	case *ssa.Alloc:
		a.set(in, ptrFact(a.allocObj(in, 0)))
	case *ssa.MakeSlice:
		a.makeSink(in, 0, in.Len, blk)
		if in.Cap != in.Len {
			a.makeSink(in, 1, in.Cap, blk)
		}
		a.set(in, ptrFact(a.allocObj(in, 0)))
	case *ssa.MakeMap:
		if in.Reserve != nil {
			a.makeSink(in, 0, in.Reserve, blk)
		}
		a.set(in, ptrFact(a.allocObj(in, 0)))
	case *ssa.MakeChan:
		a.makeSink(in, 0, in.Size, blk)
		a.set(in, ptrFact(a.allocObj(in, 0)))
	case *ssa.MakeClosure:
		o := a.allocObj(in, 0)
		for i, b := range in.Bindings {
			a.storeFact(Loc{o, "fv" + strconv.Itoa(i)}, a.get(b, blk))
		}
		a.set(in, ptrFact(o))
	case *ssa.Phi:
		for i, e := range in.Edges {
			var pred *ssa.BasicBlock
			if i < len(blk.Preds) {
				pred = blk.Preds[i]
			}
			a.set(in, a.get(e, pred))
		}
	case *ssa.Call:
		a.evalCall(in, blk)
	case *ssa.Go:
		a.evalCall(in, blk)
	case *ssa.Defer:
		a.evalCall(in, blk)
	case *ssa.BinOp:
		switch in.Op {
		case token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ:
			// a comparison yields a bool, which carries no data
		case token.SHL, token.SHR:
			a.set(in, a.get(in.X, blk))
		default:
			f := &Fact{}
			f.join(a.get(in.X, blk))
			f.join(a.get(in.Y, blk))
			a.set(in, f)
		}
	case *ssa.UnOp:
		switch in.Op {
		case token.MUL:
			a.set(in, a.elem(a.get(in.X, blk), "", in.Type(), true))
		case token.ARROW:
			ch := a.get(in.X, blk)
			if in.CommaOk {
				a.setTuple(in, 0, a.elem(ch, "[]", tupleElem(in.Type(), 0), true))
			} else {
				a.set(in, a.elem(ch, "[]", in.Type(), true))
			}
		default:
			a.set(in, a.get(in.X, blk))
		}
	case *ssa.ChangeType:
		x := a.get(in.X, blk)
		a.convSink(in, in.X, x)
		a.set(in, x)
	case *ssa.Convert:
		x := a.get(in.X, blk)
		a.convSink(in, in.X, x)
		if isIntegerType(in.X.Type()) && !isNumericClean(in.Type()) {
			x = x.restored() // an integer turned back into a byte, rune or text carries the taint again
		}
		_, toSlice := types.Unalias(in.Type()).Underlying().(*types.Slice)
		_, fromSlice := types.Unalias(in.X.Type()).Underlying().(*types.Slice)
		switch {
		case isStringType(in.Type()) && fromSlice:
			a.set(in, a.collapse(x))
		case toSlice && isStringType(in.X.Type()):
			o := a.allocObj(in, 0)
			a.storeFact(Loc{o, "[]"}, a.collapse(x))
			a.set(in, ptrFact(o))
		default:
			a.set(in, x)
		}
	case *ssa.MultiConvert:
		a.set(in, a.get(in.X, blk))
	case *ssa.ChangeInterface:
		a.set(in, a.get(in.X, blk))
	case *ssa.SliceToArrayPointer:
		a.set(in, a.get(in.X, blk))
	case *ssa.MakeInterface:
		a.set(in, a.get(in.X, blk))
	case *ssa.Slice:
		a.set(in, a.get(in.X, blk))
	case *ssa.TypeAssert:
		x := a.get(in.X, blk)
		if in.CommaOk {
			a.setTuple(in, 0, x)
		} else {
			a.set(in, x)
		}
	case *ssa.Extract:
		a.set(in, a.tuple(in.Tuple, in.Index))
	case *ssa.Field:
		out := a.strip(a.get(in.X, blk), fieldStep(in.Field))
		a.fieldSource(in, in.X, in.Field, out)
		a.set(in, out)
	case *ssa.FieldAddr:
		x := a.get(in.X, blk)
		step := fieldStep(in.Field)
		out := a.strip(x, step)
		for _, loc := range x.P[""].sorted() {
			out.addPtr("", Loc{loc.O, joinPath(loc.Path, step)})
		}
		a.fieldSource(in, in.X, in.Field, out)
		a.set(in, out)
	case *ssa.Index:
		a.set(in, a.strip(a.get(in.X, blk), "[]"))
	case *ssa.IndexAddr:
		x := a.get(in.X, blk)
		out := a.strip(x, "[]")
		for _, loc := range x.P[""].sorted() {
			out.addPtr("", Loc{loc.O, joinPath(loc.Path, "[]")})
		}
		a.set(in, out)
	case *ssa.Lookup:
		_, isMap := types.Unalias(in.X.Type()).Underlying().(*types.Map)
		x := a.get(in.X, blk)
		keyed := isMap && isKeyedMapType(in.X.Type())
		if in.CommaOk {
			f := a.elem(x, "[]", tupleElem(in.Type(), 0), isMap)
			if keyed {
				f = a.keyed(f, in.Index)
			}
			a.setTuple(in, 0, f)
		} else {
			f := a.elem(x, "[]", in.Type(), isMap)
			if keyed {
				f = a.keyed(f, in.Index)
			}
			a.set(in, f)
		}
	case *ssa.Range:
		a.set(in, a.get(in.X, blk))
	case *ssa.Next:
		it := a.get(in.Iter, blk)
		if in.IsString {
			a.setTuple(in, 2, a.elem(it, "[]", nil, false))
		} else {
			a.setTuple(in, 1, a.elem(it, "[k]", tupleElem(in.Type(), 1), true))
			a.setTuple(in, 2, a.elem(it, "[]", tupleElem(in.Type(), 2), true))
		}
	case *ssa.Select:
		k := 2
		for _, st := range in.States {
			ch := a.get(st.Chan, blk)
			if st.Dir == types.SendOnly {
				x := a.get(st.Send, blk)
				for _, loc := range a.ptrsOf(ch) {
					a.storeFact(Loc{loc.O, joinPath(loc.Path, "[]")}, x)
				}
				continue
			}
			a.setTuple(in, k, a.elem(ch, "[]", tupleElem(in.Type(), k), true))
			k++
		}
	case *ssa.Store:
		addr, val := a.get(in.Addr, blk), a.get(in.Val, blk)
		for _, loc := range a.ptrsOf(addr) {
			a.storeFact(loc, a.storedInRequest(loc, val))
		}
	case *ssa.MapUpdate:
		m := a.get(in.Map, blk)
		k, v := a.get(in.Key, blk), a.get(in.Value, blk)
		for _, loc := range a.ptrsOf(m) {
			a.storeFact(Loc{loc.O, joinPath(loc.Path, "[]")}, v)
			a.storeFact(Loc{loc.O, joinPath(loc.Path, "[k]")}, k)
		}
	case *ssa.Send:
		ch, x := a.get(in.Chan, blk), a.get(in.X, blk)
		for _, loc := range a.ptrsOf(ch) {
			a.storeFact(Loc{loc.O, joinPath(loc.Path, "[]")}, x)
		}
	case *ssa.Return:
		res := a.fn.Signature.Results()
		for i, r := range in.Results {
			if i >= len(a.rets) {
				break
			}
			f := a.get(r, blk)
			if i < res.Len() && isNumericClean(res.At(i).Type()) {
				f = f.cleanedSoft(numericClean)
			}
			if a.rets[i].join(f) {
				a.changed = true
			}
		}
	}
}

// tupleElem is the type of element i of a tuple type, or nil.
func tupleElem(t types.Type, i int) types.Type {
	if tt, ok := t.(*types.Tuple); ok && i < tt.Len() {
		return tt.At(i).Type()
	}
	return nil
}

// fieldSource adds the label of a catalog source that reads a field (such as (*http.Request).URL).
func (a *fa) fieldSource(in ssa.Instruction, base ssa.Value, field int, out *Fact) {
	n := namedOf(base.Type())
	if n == nil || n.Obj().Pkg() == nil {
		return
	}
	pkg, recv := n.Obj().Pkg().Path(), n.Obj().Name()
	name := fieldName(base.Type(), field)
	if name == "" {
		return
	}
	var rows []int
	all := a.w.t.Taint.MatchAll("sources", pkg, recv, name)
	for i, r := range all {
		if r.Yields == "field" {
			rows = append(rows, i)
		}
	}
	if len(rows) == 0 {
		return
	}
	if pkg == "net/http" && recv == "Request" && a.fromNewRequest(base, 0) {
		return // a request this function built to send is not a request from a client
	}
	outgoing := pkg == "net/http" && recv == "Request" && a.fromResponseRequest(base, 0)
	api := "(" + n.Obj().Pkg().Name() + "." + recv + ")." + name
	if _, isPtr := types.Unalias(base.Type()).(*types.Pointer); isPtr {
		api = "(*" + n.Obj().Pkg().Name() + "." + recv + ")." + name
	}
	stub := a.w.r.Stubbed[n.Obj().Pkg()]
	for _, i := range rows {
		row := all[i]
		if outgoing {
			row.Kind = "outbound"
		}
		out.L.Add("", a.w.sourceLabel(row.Kind, api, in, a.fn, nil, stub, row))
	}
}

// fromResponseRequest reports whether a *http.Request value is, on every path, the Request field of an
// http.Response. That request is the one the client sent (the last one, after redirects): what is read from it is
// outbound data, not data from a client of this server.
//
// That holds only while the program never stores a request into that field (a literal, an assignment, through an
// embedded struct): a response built around the request of a client carries incoming data. One such store anywhere
// in the program turns the rule off for the whole program (see responseRequestStored).
func (a *fa) fromResponseRequest(v ssa.Value, depth int) bool {
	if depth > 8 || v == nil || a.w.responseRequestStored() {
		return false
	}
	isField := func(t types.Type, i int) bool {
		n := namedOf(t)
		return n != nil && n.Obj().Pkg() != nil && n.Obj().Pkg().Path() == "net/http" && n.Obj().Name() == "Response" &&
			fieldName(t, i) == "Request"
	}
	switch x := v.(type) {
	case *ssa.UnOp:
		if f, ok := x.X.(*ssa.FieldAddr); ok && x.Op == token.MUL {
			return isField(f.X.Type(), f.Field)
		}
	case *ssa.Field:
		return isField(x.X.Type(), x.Field)
	case *ssa.ChangeType:
		return a.fromResponseRequest(x.X, depth+1)
	case *ssa.Phi:
		for _, e := range x.Edges {
			if !a.fromResponseRequest(e, depth+1) {
				return false
			}
		}
		return len(x.Edges) > 0
	}
	return false
}

// fromNewRequest reports whether a *http.Request value is, on every path, one that http.NewRequest* built in
// this function or in a function it calls (possibly passed through WithContext or Clone).
func (a *fa) fromNewRequest(v ssa.Value, depth int) bool { return a.newRequest(v, depth, nil) }

// newRequest is fromNewRequest for a value of any function: param decides a parameter of it.
func (a *fa) newRequest(v ssa.Value, depth int, param func(*ssa.Parameter) bool) bool {
	if depth > 8 {
		return false
	}
	switch x := v.(type) {
	case *ssa.Extract:
		if call, ok := x.Tuple.(*ssa.Call); ok {
			return a.isNewRequest(call, x.Index, depth, param)
		}
	case *ssa.Call:
		return a.isNewRequest(x, 0, depth, param)
	case *ssa.Parameter:
		return param != nil && param(x)
	case *ssa.Phi:
		for _, e := range x.Edges {
			if !a.newRequest(e, depth+1, param) {
				return false
			}
		}
		return len(x.Edges) > 0
	}
	return false
}

func (a *fa) isNewRequest(call *ssa.Call, i, depth int, param func(*ssa.Parameter) bool) bool {
	sc := call.Call.StaticCallee()
	if sc == nil {
		return false
	}
	id := a.w.identify(sc)
	if !id.ok || id.pkg != "net/http" {
		r := a.w.returnsNewRequest(a, sc, i)
		if !r.ok {
			return false
		}
		for _, j := range r.params {
			if j >= len(call.Call.Args) || !a.newRequest(call.Call.Args[j], depth+1, param) {
				return false
			}
		}
		return true
	}
	switch {
	case i != 0:
		return false
	case id.recv == "" && (id.name == "NewRequest" || id.name == "NewRequestWithContext"):
		return true
	case id.recv == "Request" && (id.name == "WithContext" || id.name == "Clone") && len(call.Call.Args) > 0:
		return a.newRequest(call.Call.Args[0], depth+1, param)
	}
	return false
}

// newRequestResult: a result of a function is a request built by http.NewRequest* on every path (nil beside an error
// is fine), given that these parameters are.
type newRequestResult struct {
	ok     bool
	params []int
}

type resultKey struct {
	fn *ssa.Function
	i  int
}

// returnsNewRequest reads result i of f once. A function that is being read (recursion) proves nothing.
func (w *world) returnsNewRequest(a *fa, f *ssa.Function, i int) newRequestResult {
	k := resultKey{f, i}
	if r, ok := w.newReqs[k]; ok {
		return r
	}
	if w.newReqs == nil {
		w.newReqs = map[resultKey]newRequestResult{}
	}
	w.newReqs[k] = newRequestResult{}
	if i >= f.Signature.Results().Len() || !isRequestType(f.Signature.Results().At(i).Type()) {
		return newRequestResult{}
	}
	var r newRequestResult
	seen := map[int]bool{}
	for _, b := range f.Blocks {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || i >= len(ret.Results) {
			continue
		}
		if c, isConst := ret.Results[i].(*ssa.Const); isConst && c.IsNil() {
			continue
		}
		r.ok = a.newRequest(ret.Results[i], 0, func(p *ssa.Parameter) bool {
			for j, q := range f.Params {
				if p == q && !seen[j] {
					seen[j] = true
					r.params = append(r.params, j)
				}
			}
			return true
		})
		if !r.ok {
			return newRequestResult{}
		}
	}
	w.newReqs[k] = r
	return r
}

// convSink checks a conversion to a catalog conversion type (such as template.JS) as a sink.
func (a *fa) convSink(in ssa.Value, x ssa.Value, f *Fact) {
	n, ok := types.Unalias(in.Type()).(*types.Named)
	if !ok || n.Obj().Pkg() == nil || f.empty() {
		return
	}
	rows := a.w.t.Taint.MatchAll("conversions", n.Obj().Pkg().Path(), "", n.Obj().Name())
	for _, r := range rows {
		bit := classBit(r.Class)
		if bit == 0 {
			continue
		}
		api := n.Obj().Pkg().Path() + "." + n.Obj().Name()
		pt := a.w.sinkPoint(a.fn, in.(ssa.Instruction), r, bit, api, 0, 0, a.w.r.Stubbed[n.Obj().Pkg()])
		a.checkSink(pt, f)
	}
}

// responseRequestStored reports whether any function of the program stores something other than nil into the
// Request field of an http.Response. It looks at every function once.
func (w *world) responseRequestStored() bool {
	if w.respStored != 0 {
		return w.respStored > 0
	}
	w.respStored = -1
	seen := map[*ssa.Function]bool{}
	var fns []*ssa.Function
	for _, fn := range w.r.Funcs {
		fns = append(fns, fn)
	}
	fns = append(fns, w.nodes...)
	for _, fn := range fns {
		if fn == nil || seen[fn] {
			continue
		}
		seen[fn] = true
		for _, b := range fn.Blocks {
			for _, in := range b.Instrs {
				if w.storesResponseRequest(in) {
					w.respStored = 1
					return true
				}
			}
		}
	}
	return false
}

// storesResponseRequest reports whether an instruction may put a request into the Request field of an
// http.Response: any use of the address of that field other than a direct load or a nil store (an argument, a
// stored pointer, a phi, a closure binding), a call of http.ReadResponse with a request, or a conversion between
// http.Response (or a pointer to it) and another type, which gives another type's field the same memory.
func (w *world) storesResponseRequest(in ssa.Instruction) bool {
	switch x := in.(type) {
	case *ssa.FieldAddr:
		if !isResponseRequestField(x.X.Type(), x.Field) {
			return false
		}
		for _, r := range *x.Referrers() {
			switch u := r.(type) {
			case *ssa.UnOp:
				if u.Op == token.MUL && u.X == ssa.Value(x) {
					continue
				}
			case *ssa.Store:
				if c, isConst := u.Val.(*ssa.Const); isConst && c.IsNil() && u.Addr == ssa.Value(x) {
					continue
				}
			}
			return true
		}
	case *ssa.ChangeType:
		return isResponseType(x.X.Type()) != isResponseType(x.Type()) ||
			(isResponseType(x.X.Type()) && !types.Identical(x.X.Type(), x.Type()))
	case *ssa.Call:
		if sc := x.Call.StaticCallee(); sc != nil && sc.Pkg != nil && sc.Pkg.Pkg.Path() == "net/http" && sc.Name() == "ReadResponse" &&
			sc.Signature.Recv() == nil {
			if len(x.Call.Args) < 2 {
				return true
			}
			c, isConst := x.Call.Args[1].(*ssa.Const)
			return !(isConst && c.IsNil())
		}
	}
	return false
}

// isResponseType reports whether t is http.Response or a pointer to it.
func isResponseType(t types.Type) bool {
	if p, ok := types.Unalias(t).(*types.Pointer); ok {
		t = p.Elem()
	}
	n, ok := types.Unalias(t).(*types.Named)
	return ok && n.Obj().Pkg() != nil && n.Obj().Pkg().Path() == "net/http" && n.Obj().Name() == "Response"
}

func isResponseRequestField(t types.Type, i int) bool {
	n := namedOf(t)
	return n != nil && n.Obj().Pkg() != nil && n.Obj().Pkg().Path() == "net/http" && n.Obj().Name() == "Response" &&
		fieldName(t, i) == "Request"
}

// ---- keyed reads: the name of what a lookup by a constant key reads ----

// keySpec is what a key argument is: a constant string (c), or the parameter number p (1-based) of the function
// being analysed, or neither.
type keySpec struct {
	c *string
	p uint8
}

func (a *fa) keySpecOf(v ssa.Value) keySpec {
	if s, ok := constString(v); ok {
		return keySpec{c: &s}
	}
	for {
		switch x := v.(type) {
		case *ssa.ChangeType:
			v = x.X
			continue
		case *ssa.MakeInterface:
			v = x.X
			continue
		case *ssa.Parameter:
			for i, p := range a.fn.Params {
				if p == x && i < 250 {
					return keySpec{p: uint8(i + 1)}
				}
			}
		}
		return keySpec{}
	}
}

// argKeys lists the key spec of every argument of a call, in the order of the callee's parameters.
func (a *fa) argKeys(c ssa.CallInstruction, n int) []keySpec {
	cc := c.Common()
	out := make([]keySpec, n)
	off := 0
	if cc.IsInvoke() {
		off = 1
	}
	for i, x := range cc.Args {
		if i+off < n {
			out[i+off] = a.keySpecOf(x)
		}
	}
	return out
}

// keyOfLabel is the key a label of a callee was read by, in the caller's terms: the constant itself, or what the
// caller passed for the key parameter.
func keyOfLabel(l *Label, keys []keySpec) keySpec {
	if l.kc != "" {
		s := l.kc
		return keySpec{c: &s}
	}
	if i := int(l.kp) - 1; i >= 0 && i < len(keys) {
		return keys[i]
	}
	return keySpec{}
}

// applyKey puts a key on a label that has none: a source label with a constant key gets the name; a parameter
// label keeps the constant until a caller applies it to a source; a key that is a parameter of the function
// being analysed stays pending (kp). A label that was read by a key already, or has a name, is left as it is.
// With no usable key the label stays unnamed. A constant key that is not id-like (an outer "filter" around
// data that holds an id of another name) names nothing: the flow stays, with a null name.
func (w *world) applyKey(l *Label, k keySpec) {
	l.kc, l.kp = "", 0
	switch {
	case k.c != nil && *k.c != "" && IsIDName(*k.c):
		if l.Origin.Kind == OriginSource {
			l.Origin = w.namedOrigin(l.Origin, *k.c)
		} else if l.Origin.Kind == OriginParam {
			l.kc = *k.c
		}
	case k.p != 0 && (l.Origin.Kind == OriginSource || l.Origin.Kind == OriginParam):
		l.kp = k.p
	}
}

// applyKeyOf resolves the key of the callee's label l on the label nl that combine made from the caller's label
// m: m must not be named or keyed already.
func (w *world) applyKeyOf(nl, l *Label, keys []keySpec) {
	if (l.kc == "" && l.kp == 0) || nl.kc != "" || nl.kp != 0 || nl.Origin.Name != nil {
		return
	}
	w.applyKey(nl, keyOfLabel(l, keys))
}

// keyed gives the labels of a value read from a request by a key the name of that key: the key is a constant, or
// a parameter that a caller may make constant. Labels that have a name already, and labels of other origins, are
// left alone; so is everything when the key is neither.
func (a *fa) keyed(f *Fact, key ssa.Value) *Fact {
	if f.empty() {
		return f
	}
	ks := a.keySpecOf(key)
	if ks.c == nil && ks.p == 0 {
		return f
	}
	out := &Fact{P: f.P}
	f.L.each(func(p string, l *Label) {
		if (l.Origin.Kind != OriginSource && l.Origin.Kind != OriginParam) || l.Origin.Name != nil || l.kp != 0 || l.kc != "" {
			out.L.Add(p, l)
			return
		}
		n := *l
		a.w.applyKey(&n, ks)
		out.L.Add(p, &n)
	})
	return out
}

// isKeyedMapType reports whether a map type holds request data by key: url.Values, http.Header, MIMEHeader.
func isKeyedMapType(t types.Type) bool {
	n := namedOf(t)
	if n == nil || n.Obj().Pkg() == nil {
		return false
	}
	switch n.Obj().Pkg().Path() + "." + n.Obj().Name() {
	case "net/url.Values", "net/http.Header", "net/textproto.MIMEHeader":
		return true
	}
	return false
}
