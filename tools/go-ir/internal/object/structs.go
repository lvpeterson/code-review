package object

import (
	"go/token"
	"go/types"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/appsec-review/go-ir/internal/facts"
	"github.com/appsec-review/go-ir/internal/taint"
)

const (
	structLevels = 3 // levels of structs below a used struct that are listed
	valueLevels  = 3 // levels of maps, slices and interfaces followed from a serialized value
)

func lookupTag(tag, key string) (string, bool) { return reflect.StructTag(tag).Lookup(key) }

// ---- model_write ----

// modelWrite turns a model_write engine flow into a fact, or nil when the source is not a whole object.
func (c *ctx) modelWrite(f *taint.Flow) *facts.Flow {
	if !c.wholeSource(f) {
		return nil
	}
	site, ok := f.Site.(ssa.CallInstruction)
	if !ok || site == nil {
		return nil
	}
	ff := c.base(f)
	v, ok := operand(site.Common(), f.SSAArg)
	if !ok {
		ff.ViaUnknown = true
		return ff
	}
	id, st := c.persistType(v, 0)
	switch st {
	case typeSkip:
		return nil
	case typeFound:
		ff.Type = &id
	default:
		ff.ViaUnknown = true
	}
	// A column list in the same call chain (gorm Select or Omit) may restrict what is written: undecided.
	fc := &flowCtx{c: c, sink: site}
	fc.buildFluent()
	for _, call := range fc.fluent {
		switch c.calleeOf(call.Common()).name {
		case "Select", "Omit":
			ff.ViaUnknown = true
		}
	}
	return ff
}

// wholeSource reports whether the source of a model_write flow can stand for a whole object: a bind target, or
// a value that is not a plain scalar (a map, a struct, a body).
func (c *ctx) wholeSource(f *taint.Flow) bool {
	o := f.Origin
	if o == nil || o.Bind || o.At == nil {
		return true
	}
	var t types.Type
	switch x := o.At.(type) {
	case *ssa.Call:
		if tt, ok := x.Type().(*types.Tuple); ok {
			for i := 0; i < tt.Len(); i++ {
				if !isErrorType(tt.At(i).Type()) {
					t = tt.At(i).Type()
					break
				}
			}
		} else {
			t = x.Type()
		}
	case ssa.Value:
		t = x.Type()
		if p, ok := types.Unalias(t).(*types.Pointer); ok {
			t = p.Elem()
		}
	}
	if t == nil {
		return true
	}
	return !isScalar(t)
}

// isScalar reports whether a type is a basic value or a slice of them (a string, a number, []string), but not
// []byte (a raw body).
func isScalar(t types.Type) bool {
	switch u := types.Unalias(t).Underlying().(type) {
	case *types.Basic:
		return true
	case *types.Slice:
		if b, ok := types.Unalias(u.Elem()).Underlying().(*types.Basic); ok {
			return b.Kind() != types.Byte
		}
	}
	return false
}

const (
	typeFound = iota
	typeSkip
	typeUnknown
)

// persistType finds the type written by a persist call: a struct id, or "map". A value that is not an object
// (a string, a number) is skipped; an interface whose value cannot be seen is unknown.
func (c *ctx) persistType(v ssa.Value, depth int) (string, int) {
	if v == nil || depth > maxWalk {
		return "", typeUnknown
	}
	t := v.Type()
	for {
		switch u := types.Unalias(t).(type) {
		case *types.Pointer:
			t = u.Elem()
			continue
		}
		switch u := types.Unalias(t).Underlying().(type) {
		case *types.Slice:
			t = u.Elem()
			continue
		case *types.Array:
			t = u.Elem()
			continue
		}
		break
	}
	switch u := types.Unalias(t).Underlying().(type) {
	case *types.Map:
		return "map", typeFound
	case *types.Struct:
		if n, ok := types.Unalias(t).(*types.Named); ok {
			return structID(n), typeFound
		}
		return "", typeUnknown
	case *types.Basic:
		return "", typeSkip
	case *types.Interface:
		_ = u
		switch x := v.(type) {
		case *ssa.MakeInterface:
			return c.persistType(x.X, depth+1)
		case *ssa.ChangeInterface:
			return c.persistType(x.X, depth+1)
		case *ssa.Phi:
			id, st := "", typeSkip
			for k, e := range x.Edges {
				eid, est := c.persistType(e, depth+1)
				if est == typeUnknown {
					return "", typeUnknown
				}
				if est == typeSkip {
					continue
				}
				if k > 0 && st == typeFound && eid != id {
					return "", typeUnknown
				}
				id, st = eid, typeFound
			}
			return id, st
		}
	}
	return "", typeUnknown
}

// ---- structs and responses ----

// structInfo is what the scan of the calls learns about one struct.
type structInfo struct {
	named     *types.Named
	persisted bool
	formats   map[string]bool
}

// scan is the state of the walk over every call of the module.
type scan struct {
	c         *ctx
	roots     map[string]*structInfo
	persisted map[string]bool // struct ids that reach a persist or data-access call
	responses map[string]facts.Response
	unknown   int // serialized values whose struct could not be seen
}

// structsAndResponses reads every call of every module function once.
func (c *ctx) structsAndResponses() ([]facts.Struct, []facts.Response, []string) {
	s := &scan{c: c, roots: map[string]*structInfo{}, persisted: map[string]bool{}, responses: map[string]facts.Response{}}
	for _, fn := range c.r.Funcs {
		for _, b := range fn.Blocks {
			for _, in := range b.Instrs {
				if call, ok := in.(ssa.CallInstruction); ok {
					s.call(fn, call)
				}
			}
		}
	}
	structs := s.buildStructs()
	var resp []facts.Response
	for _, k := range sortedKeys(s.responses) {
		resp = append(resp, s.responses[k])
	}
	sort.SliceStable(resp, func(i, j int) bool {
		a, b := resp[i], resp[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.API != b.API {
			return a.API < b.API
		}
		return strOrEmpty(a.Type) < strOrEmpty(b.Type)
	})
	var notes []string
	if s.unknown > 0 {
		notes = append(notes, errf("response values of unknown struct type: %d call(s)", s.unknown))
	}
	return structs, resp, notes
}

func (s *scan) call(fn *ssa.Function, call ssa.CallInstruction) {
	cc := call.Common()
	n := s.c.calleeOf(cc)
	if !n.ok {
		return
	}
	t := &s.c.t.Taint
	// bind calls: the pointee of the argument is filled from the request
	for _, row := range t.MatchAll("sources", n.pkg, n.recv, n.name) {
		if row.Kind != "request" || !strings.HasPrefix(row.Yields, "arg:") {
			continue
		}
		k, err := strconv.Atoi(row.Yields[4:])
		if err != nil {
			continue
		}
		off := 0
		if n.hasRecv {
			off = 1
		}
		if v, ok := operand(cc, off+k); ok {
			named, _ := s.c.followStructs(v)
			for _, nm := range named {
				s.addRoot(nm, bindFormat(n))
			}
		}
	}
	for _, row := range t.MatchAll("persist", n.pkg, n.recv, n.name) {
		for _, v := range argValues(cc, n, row.Args) {
			named, _ := s.c.followStructs(v)
			for _, nm := range named {
				s.addRoot(nm, "")
				s.persisted[structID(nm)] = true
			}
		}
	}
	if len(t.MatchAll("data_access", n.pkg, n.recv, n.name)) > 0 || len(t.MatchAll("persist", n.pkg, n.recv, n.name)) > 0 {
		for _, v := range operands(cc) {
			named, _ := s.c.followStructs(v)
			for _, nm := range named {
				s.persisted[structID(nm)] = true
			}
		}
	}
	for _, row := range t.MatchAll("serializers", n.pkg, n.recv, n.name) {
		for _, v := range argValues(cc, n, row.Args) {
			named, unresolved := s.c.followStructs(v)
			if unresolved {
				// a value whose struct cannot be named (an interface parameter, an any field, a type
				// parameter): one response with a null type per call site, so a rule can judge it
				s.unknown++
				s.addResponse(fn, call, n, nil)
			}
			for _, nm := range named {
				s.addRoot(nm, "")
				s.addResponse(fn, call, n, nm)
			}
		}
	}
}

func (s *scan) addRoot(n *types.Named, format string) {
	if o := n.Origin(); o != nil {
		n = o
	}
	id := structID(n)
	si := s.roots[id]
	if si == nil {
		si = &structInfo{named: n, formats: map[string]bool{}}
		s.roots[id] = si
	}
	if format != "" {
		si.formats[format] = true
	}
}

// addResponse records a response; nm is nil when the type of the value cannot be named.
func (s *scan) addResponse(fn *ssa.Function, call ssa.CallInstruction, n callee, nm *types.Named) {
	file, line := s.c.point(call)
	var tp *string
	id := ""
	if nm != nil {
		id = structID(nm)
		tp = &id
	}
	key := file + "|" + errf("%08d", line) + "|" + n.api + "|" + id
	fid, cl := s.c.declPoint(fn)
	res := "type"
	if n.stub {
		res = "name"
	}
	s.responses[key] = facts.Response{API: n.api, File: file, Line: line, Function: fid, ClosureLine: cl, Type: tp, Resolution: res}
}

// bindFormat names the encoding a bind call reads, from its package and name.
func bindFormat(n callee) string {
	name := strings.ToLower(n.name)
	pkg := strings.ToLower(n.pkg)
	has := func(s string) bool { return strings.Contains(name, s) || strings.Contains(pkg, s) }
	switch {
	case has("json"):
		return "json"
	case has("xml"):
		return "xml"
	case has("yaml"):
		return "yaml"
	case has("toml"):
		return "toml"
	case has("msgpack"):
		return "msgpack"
	case strings.Contains(name, "uri") || strings.Contains(name, "param") || strings.Contains(name, "path"):
		return "uri"
	case strings.Contains(name, "query"):
		return "query"
	case strings.Contains(name, "header"):
		return "header"
	case strings.Contains(name, "form"):
		return "form"
	}
	return "any"
}

// formatTags lists the struct tags a bind of the format honours. A field is hidden from the bind only when every
// one of them is "-".
func formatTags(format string) []string {
	switch format {
	case "json", "xml", "yaml", "toml", "msgpack", "form", "header":
		return []string{format}
	case "query":
		return []string{"form", "query"}
	case "uri":
		return []string{"uri", "param", "params"}
	}
	return []string{"json", "xml", "yaml", "toml", "msgpack", "form"}
}

// followStructs finds the struct types a value stands for, through pointers, slices, arrays, maps, interfaces
// and map or slice literals (up to valueLevels of them). unresolved is true when an interface or other value
// hid a type that could not be seen.
func (c *ctx) followStructs(v ssa.Value) (out []*types.Named, unresolved bool) {
	set := map[string]*types.Named{}
	seen := map[ssa.Value]bool{}
	var follow func(v ssa.Value, depth int)
	follow = func(v ssa.Value, depth int) {
		if v == nil || seen[v] {
			return
		}
		seen[v] = true
		if depth > valueLevels {
			unresolved = true
			return
		}
		if c.hiddenField(v.Type()) {
			unresolved = true
		}
		if !c.staticStructs(v.Type(), set) {
			return
		}
		switch x := v.(type) {
		case *ssa.MakeInterface:
			follow(x.X, depth)
		case *ssa.ChangeInterface:
			follow(x.X, depth)
		case *ssa.ChangeType:
			follow(x.X, depth)
		case *ssa.Convert:
			follow(x.X, depth)
		case *ssa.Phi:
			for _, e := range x.Edges {
				follow(e, depth)
			}
		case *ssa.MakeMap:
			if x.Referrers() == nil || c.contentsEscape(x, 0) {
				unresolved = true
				return
			}
			for _, r := range *x.Referrers() {
				switch m := r.(type) {
				case *ssa.MapUpdate:
					if m.Map == ssa.Value(x) {
						follow(m.Value, depth+1)
					}
				}
			}
		case *ssa.Slice:
			al, ok := x.X.(*ssa.Alloc)
			if !ok || c.contentsEscape(x, 0) {
				unresolved = true
				return
			}
			elems, ok := arrayElements(al)
			if !ok {
				unresolved = true
				return
			}
			for _, e := range elems {
				follow(e, depth+1)
			}
		default:
			unresolved = true
		}
	}
	follow(v, 0)
	ids := make([]string, 0, len(set))
	for id := range set {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		out = append(out, set[id])
	}
	return out, unresolved
}

// contentsEscape reports whether a map or slice value may be changed, or its contents read by someone else, in a
// way the walk of its literal cannot see: it is passed to a call that is not a serializer or a read-only builtin,
// stored, captured by a closure, sent, returned, placed inside another value, or used in any other way that is
// not a plain read. Writing an element in place (a map update or an indexed store) and passing it to a
// serializer, directly or through a conversion to an interface, are the quiet uses.
func (c *ctx) contentsEscape(v ssa.Value, depth int) bool {
	if depth > maxWalk {
		return true
	}
	refs := v.Referrers()
	if refs == nil {
		return false
	}
	for _, r := range *refs {
		switch x := r.(type) {
		case *ssa.DebugRef:
		case *ssa.Lookup:
			// a map value read out may be a container that is changed behind the walk's back
			if mutableType(x.Type()) && c.aliasMutates(x, depth+1) {
				return true
			}
		case *ssa.Range:
			if c.aliasMutates(x, depth+1) {
				return true
			}
		case *ssa.MapUpdate:
			if x.Key == v {
				return true
			}
			if x.Value == v {
				// put inside a literal that is written in place: the outer value's own uses decide, and the
				// walk of the outer value looks at what the inner one holds
				if _, lit := x.Map.(*ssa.MakeMap); !lit || c.contentsEscape(x.Map, depth+1) {
					return true
				}
			}
		case *ssa.Store:
			// put into an element of a local array literal (a slice literal's element)
			if x.Val != v || !c.arrayLiteralQuiet(x.Addr, depth+1) {
				return true
			}
		case *ssa.MakeInterface:
			if c.contentsEscape(x, depth+1) {
				return true
			}
		case *ssa.ChangeType:
			if c.contentsEscape(x, depth+1) {
				return true
			}
		case *ssa.ChangeInterface:
			if c.contentsEscape(x, depth+1) {
				return true
			}
		case *ssa.Convert:
			if c.contentsEscape(x, depth+1) {
				return true
			}
		case *ssa.Phi:
			if c.contentsEscape(x, depth+1) {
				return true
			}
		case *ssa.Slice:
			// the slice of a local array: its own uses are looked at by the caller; a slice of a slice
			if _, isAlloc := x.X.(*ssa.Alloc); !isAlloc && c.contentsEscape(x, depth+1) {
				return true
			}
		case *ssa.IndexAddr:
			// a write through the slice or array pointer is not seen by the walk of the literal, unless the
			// value written is plain; reads are quiet
			if x.X == v && c.indexAddrWrites(x, depth+1) {
				return true
			}
		case *ssa.Field, *ssa.FieldAddr, *ssa.Index:
		case ssa.CallInstruction:
			if !c.readOnlyUse(x, v) {
				return true
			}
		default:
			return true
		}
	}
	return false
}

// arrayLiteralQuiet reports whether a store address is an element of a local array whose every slice is quiet:
// the way the elements of a slice literal such as []gin.H{{"a": 1}} are written.
func (c *ctx) arrayLiteralQuiet(addr ssa.Value, depth int) bool {
	ia, ok := addr.(*ssa.IndexAddr)
	if !ok {
		return false
	}
	al, ok := ia.X.(*ssa.Alloc)
	if !ok || al.Referrers() == nil {
		return false
	}
	for _, r := range *al.Referrers() {
		switch x := r.(type) {
		case *ssa.DebugRef, *ssa.IndexAddr:
		case *ssa.Slice:
			if c.contentsEscape(x, depth+1) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// indexAddrWrites reports whether an element address of a slice is used to write a value that cannot be named
// (anything but a constant, a number, a string, an error), or in any way but a load.
func (c *ctx) indexAddrWrites(ia *ssa.IndexAddr, depth int) bool {
	refs := ia.Referrers()
	if refs == nil {
		return false
	}
	for _, r := range *refs {
		switch x := r.(type) {
		case *ssa.DebugRef:
		case *ssa.UnOp:
			if x.Op != token.MUL {
				return true
			}
			if mutableType(x.Type()) && c.aliasMutates(x, depth+1) {
				return true
			}
		case *ssa.Store:
			if x.Addr != ssa.Value(ia) || !plainValue(x.Val) {
				return true
			}
		default:
			return true
		}
	}
	return false
}

// plainValue reports whether a stored value holds nothing a response could leak: a constant, a basic value
// (also converted to an interface) or an error.
func plainValue(v ssa.Value) bool {
	switch x := v.(type) {
	case *ssa.Const:
		return true
	case *ssa.MakeInterface:
		if _, ok := x.X.(*ssa.Const); ok {
			return true
		}
		_, basic := types.Unalias(x.X.Type()).Underlying().(*types.Basic)
		return basic
	case *ssa.ChangeInterface:
		return isErrorType(x.X.Type())
	}
	return isErrorType(v.Type())
}

// mutableType reports whether a value of the type may be a container whose contents can be changed through the
// value: a map, a slice, a pointer, a channel, an interface other than error, or an aggregate of them.
func mutableType(t types.Type) bool {
	return mutableTypeDepth(t, 0)
}

func mutableTypeDepth(t types.Type, depth int) bool {
	t = types.Unalias(t)
	if depth > 3 {
		return true
	}
	if isErrorType(t) {
		return false
	}
	switch u := t.Underlying().(type) {
	case *types.Map, *types.Slice, *types.Pointer, *types.Chan, *types.Interface:
		return true
	case *types.Array:
		return mutableTypeDepth(u.Elem(), depth+1)
	case *types.Struct:
		for i := 0; i < u.NumFields(); i++ {
			if mutableTypeDepth(u.Field(i).Type(), depth+1) {
				return true
			}
		}
	case *types.Tuple:
		for i := 0; i < u.Len(); i++ {
			if mutableTypeDepth(u.At(i).Type(), depth+1) {
				return true
			}
		}
	}
	return false
}

// aliasMutates reports whether a container read out of another one (a map lookup, an element load, a range
// value) is written to, stored, or handed to a call that is not a read-only one: a change the walk of the
// outer literal cannot see.
func (c *ctx) aliasMutates(v ssa.Value, depth int) bool {
	if depth > maxWalk {
		return true
	}
	refs := v.Referrers()
	if refs == nil {
		return false
	}
	for _, r := range *refs {
		switch x := r.(type) {
		case *ssa.DebugRef:
		case *ssa.MapUpdate:
			return true
		case *ssa.Store:
			return true
		case *ssa.IndexAddr:
			if x.X == v && c.indexAddrWrites(x, depth+1) {
				return true
			}
		case *ssa.Lookup, *ssa.UnOp, *ssa.TypeAssert, *ssa.Extract, *ssa.Next, *ssa.MakeInterface, *ssa.ChangeType,
			*ssa.ChangeInterface, *ssa.Convert, *ssa.Phi, *ssa.Field, *ssa.Index, *ssa.Slice:
			if val, ok := r.(ssa.Value); ok && mutableType(val.Type()) && c.aliasMutates(val, depth+1) {
				return true
			}
		case ssa.CallInstruction:
			if !c.readOnlyUse(x, v) {
				return true
			}
		default:
			return true
		}
	}
	return false
}

// readOnlyUse reports whether a call that receives a map or slice only reads it: a serializer of the catalog, a
// log call, or the builtins len, cap and delete.
func (c *ctx) readOnlyUse(call ssa.CallInstruction, v ssa.Value) bool {
	cc := call.Common()
	if _, isGo := call.(*ssa.Go); isGo {
		return false
	}
	if b, ok := cc.Value.(*ssa.Builtin); ok {
		switch b.Name() {
		case "len", "cap", "delete", "print", "println":
			return true
		}
		return false
	}
	if cc.IsInvoke() && cc.Value == v {
		return false
	}
	n := c.calleeOf(cc)
	if !n.ok {
		return false
	}
	t := &c.t.Taint
	if len(t.MatchAll("serializers", n.pkg, n.recv, n.name)) > 0 {
		return true
	}
	for _, row := range t.MatchAll("sinks", n.pkg, n.recv, n.name) {
		if row.Class == "log" {
			return true
		}
	}
	return false
}

// staticStructs adds the module structs a type stands for (through pointers, slices, arrays, maps and
// channels) and reports whether the type is an interface, or holds interfaces, whose value must be looked at.
func (c *ctx) staticStructs(t types.Type, set map[string]*types.Named) bool {
	need := false
	seen := map[types.Type]bool{}
	var walk func(t types.Type, depth int)
	walk = func(t types.Type, depth int) {
		t = types.Unalias(t)
		if seen[t] || depth > 6 {
			return
		}
		seen[t] = true
		if n, ok := t.(*types.Named); ok {
			if _, isStruct := n.Underlying().(*types.Struct); isStruct {
				if c.modPkgs[n.Obj().Pkg()] {
					o := n
					if oo := n.Origin(); oo != nil {
						o = oo
					}
					set[structID(o)] = o
				}
				// a generic envelope stands for what it is instantiated with
				if targs := n.TypeArgs(); targs != nil {
					for i := 0; i < targs.Len(); i++ {
						walk(targs.At(i), depth+1)
					}
				}
				return
			}
		}
		switch u := t.Underlying().(type) {
		case *types.Struct: // an anonymous struct
			for i := 0; i < u.NumFields(); i++ {
				walk(u.Field(i).Type(), depth+1)
			}
		case *types.Pointer:
			walk(u.Elem(), depth+1)
		case *types.Slice:
			walk(u.Elem(), depth+1)
		case *types.Array:
			walk(u.Elem(), depth+1)
		case *types.Map:
			walk(u.Elem(), depth+1)
		case *types.Chan:
			walk(u.Elem(), depth+1)
		case *types.Interface:
			if !isErrorType(t) { // an error holds no stored struct
				need = true
			}
		}
	}
	walk(t, 0)
	return need
}

// hiddenField reports whether a struct reachable from t (a module struct, an anonymous struct or a generic
// instance, down to structLevels levels) has a field whose type is an interface other than error, or a type
// parameter: the value in it cannot be named, so a stored struct may travel inside it. An interface that is
// t itself or the element of a plain container is not looked at here: the value walk of followStructs
// follows those.
func (c *ctx) hiddenField(t types.Type) bool {
	// every named type is visited once per way of reaching it (as a field or not), whatever its underlying
	// kind: recursive maps, slices, pointers, functions, channels, interfaces and generic instances end here.
	// steps is the backstop for instances that are new every time.
	type visit struct {
		n       *types.Named
		inField bool
	}
	seen := map[visit]bool{}
	steps := 0
	var walk func(t types.Type, inField bool, depth int) bool
	structHidden := func(st *types.Struct, depth int) bool {
		if depth > structLevels {
			return false
		}
		for i := 0; i < st.NumFields(); i++ {
			if walk(st.Field(i).Type(), true, depth+1) {
				return true
			}
		}
		return false
	}
	walk = func(t types.Type, inField bool, depth int) bool {
		t = types.Unalias(t)
		if steps++; steps > 20000 {
			return true
		}
		switch x := t.(type) {
		case *types.TypeParam:
			return inField
		case *types.Named:
			if st, ok := x.Underlying().(*types.Struct); ok {
				// the standard library is exempt (time.Time and the like), by the loader's word; a struct of
				// the module or of any other package is followed
				if pk := x.Obj().Pkg(); pk == nil || (!c.modPkgs[pk] && c.r.IsStandard(pk.Path())) || seen[visit{x, false}] {
					return false
				}
				seen[visit{x, false}] = true
				return structHidden(st, depth)
			}
			if k := (visit{x, inField}); seen[k] {
				return false
			} else {
				seen[k] = true
			}
			if _, ok := x.Underlying().(*types.Interface); ok {
				return inField && !isErrorType(t)
			}
			return walk(x.Underlying(), inField, depth)
		case *types.Struct:
			return structHidden(x, depth)
		case *types.Interface:
			return inField && !isErrorType(t)
		case *types.Pointer:
			return walk(x.Elem(), inField, depth)
		case *types.Slice:
			return walk(x.Elem(), inField, depth)
		case *types.Array:
			return walk(x.Elem(), inField, depth)
		case *types.Map:
			return walk(x.Elem(), inField, depth)
		case *types.Chan:
			return walk(x.Elem(), inField, depth)
		}
		return false
	}
	return walk(t, false, 0)
}

// buildStructs lists the roots and the structs their fields refer to, three levels down.
func (s *scan) buildStructs() []facts.Struct {
	level := map[string]int{}
	infos := map[string]*structInfo{}
	var order []string
	var visit func(n *types.Named, depth int, formats map[string]bool)
	visit = func(n *types.Named, depth int, formats map[string]bool) {
		if o := n.Origin(); o != nil {
			n = o
		}
		id := structID(n)
		si := infos[id]
		if si == nil {
			si = &structInfo{named: n, formats: map[string]bool{}}
			infos[id] = si
			order = append(order, id)
		}
		grew := false
		for f := range formats {
			if !si.formats[f] {
				si.formats[f] = true
				grew = true
			}
		}
		if d, seen := level[id]; seen && d <= depth && !grew {
			return
		} else if !seen || depth < d {
			level[id] = depth
		}
		if depth >= structLevels {
			return
		}
		st, ok := n.Underlying().(*types.Struct)
		if !ok {
			return
		}
		for i := 0; i < st.NumFields(); i++ {
			set := map[string]*types.Named{}
			s.c.staticStructs(st.Field(i).Type(), set)
			for _, id2 := range sortedKeys(set) {
				visit(set[id2], depth+1, si.formats)
			}
		}
	}
	for _, id := range sortedKeys(s.roots) {
		visit(s.roots[id].named, 0, s.roots[id].formats)
	}
	var out []facts.Struct
	for _, id := range sortedKeys(infos) {
		out = append(out, s.structFact(infos[id]))
	}
	return out
}

func (s *scan) structFact(si *structInfo) facts.Struct {
	n := si.named
	st := n.Underlying().(*types.Struct)
	file, line := s.c.r.Position(n.Obj().Pos())
	fs := facts.Struct{ID: structID(n), Name: n.Obj().Name(), File: file, Line: line, Resolution: "type", Fields: []facts.StructField{}}
	persisted := s.persisted[fs.ID]
	formats := si.formats
	if len(formats) == 0 {
		formats = map[string]bool{"json": true}
	}
	for i := 0; i < st.NumFields(); i++ {
		fld := st.Field(i)
		tag := st.Tag(i)
		sf := facts.StructField{Name: fld.Name(), Embedded: fld.Anonymous()}
		if v, ok := lookupTag(tag, "json"); ok {
			name := strings.Split(v, ",")[0]
			switch {
			case v == "-":
				sf.JSONHidden = true
			case name != "":
				nm := name
				sf.JSON = &nm
			}
		}
		sf.BindingHidden = bindingHidden(tag, formats)
		set := map[string]*types.Named{}
		s.c.staticStructs(fld.Type(), set)
		if ids := sortedKeys(set); len(ids) > 0 {
			ref := ids[0]
			sf.TypeRef = &ref
		}
		for _, key := range []string{"gorm", "db", "bson"} {
			if _, ok := lookupTag(tag, key); ok {
				persisted = true
			}
		}
		if fld.Anonymous() && isGormModel(fld.Type()) {
			persisted = true
		}
		if s.fromStub(fld.Type()) {
			fs.Resolution = "name"
		}
		fs.Fields = append(fs.Fields, sf)
	}
	fs.Persisted = persisted
	return fs
}

// bindingHidden reports whether a field is proven out of reach of every bind that uses the struct: binding:"-",
// or "-" in every tag the binds honour.
func bindingHidden(tag string, formats map[string]bool) bool {
	if v, ok := lookupTag(tag, "binding"); ok && v == "-" {
		return true
	}
	for _, f := range sortedKeys(formats) {
		for _, name := range formatTags(f) {
			if v, ok := lookupTag(tag, name); !ok || v != "-" {
				return false
			}
		}
	}
	return true
}

func isGormModel(t types.Type) bool {
	n, ok := types.Unalias(t).(*types.Named)
	if !ok || n.Obj().Pkg() == nil || n.Obj().Name() != "Model" {
		return false
	}
	switch n.Obj().Pkg().Path() {
	case "gorm.io/gorm", "github.com/jinzhu/gorm":
		return true
	}
	return false
}

// fromStub reports whether a field type comes from a bundled stub package (a type found by name only).
func (s *scan) fromStub(t types.Type) bool {
	found := false
	seen := map[types.Type]bool{}
	var walk func(t types.Type, depth int)
	walk = func(t types.Type, depth int) {
		t = types.Unalias(t)
		if seen[t] || depth > 6 || found {
			return
		}
		seen[t] = true
		if n, ok := t.(*types.Named); ok && n.Obj().Pkg() != nil && s.c.r.Stubbed[n.Obj().Pkg()] {
			found = true
			return
		}
		switch u := t.Underlying().(type) {
		case *types.Pointer:
			walk(u.Elem(), depth+1)
		case *types.Slice:
			walk(u.Elem(), depth+1)
		case *types.Array:
			walk(u.Elem(), depth+1)
		case *types.Map:
			walk(u.Elem(), depth+1)
		}
	}
	walk(t, 0)
	return found
}

func strOrEmpty(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
