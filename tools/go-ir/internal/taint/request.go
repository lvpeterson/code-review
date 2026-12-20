package taint

import (
	"go/types"

	"golang.org/x/tools/go/ssa"
)

// Outgoing requests. Where a *http.Request is sent is decided by its URL and Host alone, so data that only reaches
// the body (or the method, a header, the context) is no ssrf. http.NewRequest, WithContext and Clone keep the parts
// of a request at their fields; the sinks that take a whole request look at the part a label sits in. What a later
// step mixes again (a path cut at maxDepth, a propagator that takes the request apart) is undecided: the label
// carries bitReqPart, and at a request sink it is a flow for review.

// bitReqPart is a pseudo class: the label went into a part of a request that does not decide its destination.
const bitReqPart ClassSet = 1 << 20

// requestField returns the index and type of a field of http.Request, or -1 when there is none.
func requestField(pkg *types.Package, name string) (int, types.Type) {
	if pkg == nil || pkg.Scope().Lookup("Request") == nil {
		return -1, nil
	}
	return structField(pkg.Scope().Lookup("Request").Type(), name)
}

func structField(t types.Type, name string) (int, types.Type) {
	if p, ok := t.Underlying().(*types.Pointer); ok {
		t = p.Elem()
	}
	st, ok := t.Underlying().(*types.Struct)
	if !ok {
		return -1, nil
	}
	for i := 0; i < st.NumFields(); i++ {
		if st.Field(i).Name() == name {
			return i, st.Field(i).Type()
		}
	}
	return -1, nil
}

// requestStep returns the step of a field of http.Request, or "" (the whole request) when there is none.
func requestStep(pkg *types.Package, name string) string {
	if i, _ := requestField(pkg, name); i >= 0 {
		return fieldStep(i)
	}
	return ""
}

// besideHost reports whether path is a field of the URL of a request that cannot change the host it names (the path,
// the query).
func besideHost(pkg *types.Package, path string) bool {
	i, t := requestField(pkg, "URL")
	if i < 0 || path == fieldStep(i) || !pathUnder(path, fieldStep(i)) {
		return false
	}
	for _, name := range []string{"Scheme", "Opaque", "Host"} {
		if j, _ := structField(t, name); j < 0 || pathUnder(path, joinPath(fieldStep(i), fieldStep(j))) {
			return false
		}
	}
	return true
}

// isRequestType reports whether t is http.Request or a pointer to it.
func isRequestType(t types.Type) bool {
	n := namedOf(t)
	return n != nil && n.Obj().Pkg() != nil && n.Obj().Pkg().Path() == "net/http" && n.Obj().Name() == "Request"
}

// destination reports whether a label at path of an *http.Request may decide where the request goes: it covers the
// whole request, or sits in the URL or the Host.
func destination(pkg *types.Package, path string) bool {
	if path == "" {
		return true
	}
	for _, name := range []string{"URL", "Host"} {
		if step := requestStep(pkg, name); step == "" || pathUnder(path, step) {
			return true
		}
	}
	return false
}

// requestBuilder applies the calls that make a request out of its parts or out of another request. They write to
// none of their arguments. It reports whether the call is one of them.
func (a *fa) requestBuilder(c ssa.CallInstruction, id calleeID, args []*Fact, argTypes []types.Type, res []*Fact) bool {
	if id.pkg != "net/http" || len(res) == 0 {
		return false
	}
	whole := func(f *Fact) *Fact { return a.restoreFor(a.collapse(f), argTypes).withFlags(false, id.stub) }
	part := func(field string, f *Fact) {
		f = whole(f)
		if !a.w.alloc {
			f = f.cleaned(bitReqPart)
		}
		step := requestStep(id.tpkg, field)
		f.L.each(func(_ string, l *Label) { res[0].L.Add(step, l) })
	}
	switch {
	case id.recv == "" && (id.name == "NewRequest" && len(args) == 3 || id.name == "NewRequestWithContext" && len(args) == 4):
		if len(args) == 4 {
			part("ctx", args[0])
			args = args[1:]
		}
		part("Method", args[0])
		part("Body", args[2])
		res[0].join(whole(args[1]).uncleaned(bitReqPart)) // a body read back and used as a URL is in the URL now
		for _, r := range res[1:] {                       // the error names a bad method or URL
			r.join(whole(args[0]))
			r.join(whole(args[1]))
		}
	case id.recv == "Request" && (id.name == "WithContext" || id.name == "Clone") && len(args) == 2:
		from := &Fact{L: *a.expand(args[0])}
		from = a.restoreFor(from, argTypes).withFlags(false, id.stub)
		res[0].L.join(&from.L)
		part("ctx", args[1])
	default:
		return false
	}
	a.requestURL(c, id, args)
	return true
}

// requestURL gives the new request a URL to write to: a later req.URL.Host = x is kept at that place of the request.
// WithContext copies the pointer, so the two requests share one URL.
func (a *fa) requestURL(c ssa.CallInstruction, id calleeID, args []*Fact) {
	call, ok := c.(*ssa.Call)
	step := requestStep(id.tpkg, "URL")
	if !ok || step == "" {
		return
	}
	o := a.allocObj(call, 1) // the object materialize gives the first result
	at := &Fact{}
	at.addPtr(step, Loc{o, step})
	if id.name == "WithContext" {
		for _, loc := range a.elem(args[0], step, nil, true).P[""].sorted() {
			at.addPtr(step, loc)
		}
	}
	a.storeFact(Loc{o, ""}, at)
	if a.built == nil {
		a.built = map[*Obj]*types.Package{}
	}
	a.built[o] = id.tpkg
}

// storedInRequest marks what is written to the path or query of a request this function built: it does not change
// the host, and is no ssrf at the sinks that take the request.
func (a *fa) storedInRequest(loc Loc, val *Fact) *Fact {
	if pkg := a.built[loc.O]; pkg != nil && !a.w.alloc && besideHost(pkg, loc.Path) {
		return val.cleaned(bitReqPart)
	}
	return val
}

// readsBuiltURL: the call is a method of the URL of a request this function built, at loc. Every method of url.URL but
// UnmarshalBinary only reads it, so req.URL.Query() must not spread the query over the whole URL.
func (a *fa) readsBuiltURL(c ssa.CallInstruction, loc Loc) bool {
	if a.built[loc.O] == nil {
		return false
	}
	sc := c.Common().StaticCallee()
	if sc == nil {
		return false
	}
	id := a.w.identify(sc)
	return id.pkg == "net/url" && id.recv == "URL" && id.name != "UnmarshalBinary"
}

// requestLabel decides a label at a sink that takes a whole *http.Request. It returns nil for data that is known to
// sit outside the destination.
func requestLabel(pt *SinkPoint, l *Label, path string) *Label {
	if !destination(pt.Request, path) {
		return nil
	}
	switch {
	case l.Cleaned&bitReqPart == 0:
	case path == "":
		return l.withFlags(true, false)
	case besideHost(pt.Request, path):
		return nil // written there by the function that built the request, see storedInRequest
	}
	return l
}

// requestPkg returns the net/http package when argument pos of a call is a *http.Request.
func requestPkg(c ssa.CallInstruction, pos int) *types.Package {
	v, ok := operandOf(c.Common(), pos)
	if !ok || !isRequestType(v.Type()) {
		return nil
	}
	return namedOf(v.Type()).Obj().Pkg()
}
