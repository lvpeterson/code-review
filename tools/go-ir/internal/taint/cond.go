package taint

import (
	"go/constant"
	"go/token"
	"go/types"
	"path"
	"regexp"
	"strings"

	"golang.org/x/tools/go/ssa"
)

// Sink conditions (the `when` column of the catalog). The engine reports a flow for every sink position a tainted
// value reaches; Emit then asks, per flow, whether the condition of the row PROVES that the sink does not apply.
// A condition removes a flow only on proof. Whatever cannot be decided keeps the flow, with the detail or
// via_unknown that tells the reader why.

// decision is the outcome of one condition for one flow.
type decision struct {
	drop   bool
	detail string // "", "shell" or "content_type_unknown"
	via    bool   // set via_unknown
}

const (
	detailShell   = "shell"
	detailCTUnk   = "content_type_unknown"
	whenAlways    = "always"
	whenString    = "string_only"
	whenHTMLResp  = "html_response"
	whenWriter    = "response_writer"
	whenShell     = "shell_aware"
	whenIface     = "interface_target"
	whenNoSQL     = "nosql_filter"
	whenLocation  = "location_header"
	whenMapKeys   = "map_keys"
	whenSelectCol = "select_columns"
)

// condCtx is one flow's call site.
type condCtx struct {
	w    *world
	e    *emitter
	f    *Flow
	call ssa.CallInstruction
	cc   *ssa.CallCommon
	id   calleeID
	off  int // 1 when the callee has a receiver (it is position 0 of the call's operands)
	root wroot
}

// site finds the call a flow's sink sits at, and checks that it is a call of the sink API itself. A sink whose
// point was moved to the user's call of a wrapper (a bound method, a thunk) is not: its conditions cannot be
// read from the arguments.
func (e *emitter) site(f *Flow) (*condCtx, bool) {
	call, ok := f.Site.(ssa.CallInstruction)
	if !ok || call == nil {
		return nil, false
	}
	cc := call.Common()
	var id calleeID
	switch {
	case cc.IsInvoke():
		id = e.w.identifyObj(cc.Method)
	case cc.StaticCallee() != nil:
		id = e.w.identify(cc.StaticCallee())
	default:
		return nil, false
	}
	if !id.ok || id.api != f.Sink.API {
		// A write through an interface that resolved to a concrete writer (a gzip.Writer behind an io.Writer): the
		// sink is the concrete method, the call is the interface call with the same operands.
		if !(cc.IsInvoke() && f.When == whenWriter && id.ok && id.name == f.Row.Name) {
			return nil, false
		}
	}
	c := &condCtx{w: e.w, e: e, f: f, call: call, cc: cc, id: id}
	if id.hasRecv {
		c.off = 1
	}
	if call.Parent() != f.SinkFn && f.SinkFn != nil {
		return nil, false
	}
	return c, true
}

// operand returns the value at an operand position of the call (the receiver first, for a method).
func (c *condCtx) operand(pos int) (ssa.Value, bool) {
	if c.cc.IsInvoke() {
		if pos == 0 {
			return c.cc.Value, true
		}
		if pos-1 < len(c.cc.Args) {
			return c.cc.Args[pos-1], true
		}
		return nil, false
	}
	if pos >= 0 && pos < len(c.cc.Args) {
		return c.cc.Args[pos], true
	}
	return nil, false
}

// arg returns the argument at a catalog position (0-based, receiver excluded).
func (c *condCtx) arg(p int) (ssa.Value, bool) {
	if p < 0 {
		return nil, false
	}
	return c.operand(c.off + p)
}

// recv returns the receiver of a method call.
func (c *condCtx) recv() (ssa.Value, bool) {
	if !c.id.hasRecv {
		return nil, false
	}
	return c.operand(0)
}

// variadicElems returns the arguments of a variadic parameter. ok is false when the slice is not a literal
// list built at the call (it is passed on with `...`, or modified elsewhere).
func (c *condCtx) variadicElems(p int) ([]ssa.Value, bool) {
	v, ok := c.arg(p)
	if !ok {
		return nil, false
	}
	return sliceElems(v)
}

// sliceElems lists the elements of a slice built as a literal: an array allocated at the call, every element
// stored once with a constant index, and nothing else using the array.
func sliceElems(v ssa.Value) ([]ssa.Value, bool) {
	if k, ok := v.(*ssa.Const); ok {
		if k.IsNil() {
			return nil, true
		}
		return nil, false
	}
	sl, ok := v.(*ssa.Slice)
	if !ok || sl.Low != nil || sl.High != nil || sl.Max != nil {
		return nil, false
	}
	al, ok := sl.X.(*ssa.Alloc)
	if !ok {
		return nil, false
	}
	arr, ok := types.Unalias(al.Type()).(*types.Pointer)
	if !ok {
		return nil, false
	}
	at, ok := types.Unalias(arr.Elem()).Underlying().(*types.Array)
	if !ok || at.Len() < 0 || at.Len() > 64 {
		return nil, false
	}
	elems := make([]ssa.Value, at.Len())
	for _, r := range *al.Referrers() {
		switch x := r.(type) {
		case *ssa.Slice:
			if x != sl {
				// a second slice of the same array: the array may be shared
				return nil, false
			}
		case *ssa.IndexAddr:
			k, ok := x.Index.(*ssa.Const)
			if !ok || k.Value == nil || k.Value.Kind() != constant.Int {
				return nil, false
			}
			i64, exact := constant.Int64Val(k.Value)
			if !exact || i64 < 0 || int(i64) >= len(elems) {
				return nil, false
			}
			for _, rr := range *x.Referrers() {
				st, ok := rr.(*ssa.Store)
				if !ok || st.Addr != ssa.Value(x) || elems[i64] != nil {
					if _, dbg := rr.(*ssa.DebugRef); dbg {
						continue
					}
					return nil, false
				}
				elems[i64] = st.Val
			}
		case *ssa.DebugRef:
		default:
			return nil, false
		}
	}
	for _, e := range elems {
		if e == nil {
			return nil, false
		}
	}
	return elems, true
}

// ---- types of interface values ----

func isInterfaceType(t types.Type) bool {
	_, ok := types.Unalias(t).Underlying().(*types.Interface)
	return ok
}

// dynTypes lists the concrete types an interface-typed value may hold, when every way it is made is visible.
// A value whose type is not an interface is its own concrete type.
func dynTypes(v ssa.Value, depth int) ([]types.Type, bool) {
	if depth > 8 || v == nil {
		return nil, false
	}
	switch x := v.(type) {
	case *ssa.MakeInterface:
		return []types.Type{x.X.Type()}, true
	case *ssa.ChangeInterface:
		return dynTypes(x.X, depth+1)
	case *ssa.ChangeType:
		if !isInterfaceType(x.Type()) {
			return []types.Type{x.Type()}, true
		}
		return dynTypes(x.X, depth+1)
	case *ssa.Const:
		if x.IsNil() {
			return nil, true
		}
	case *ssa.Phi:
		var out []types.Type
		for _, e := range x.Edges {
			ts, ok := dynTypes(e, depth+1)
			if !ok {
				return nil, false
			}
			out = append(out, ts...)
		}
		return out, true
	}
	if !isInterfaceType(v.Type()) {
		return []types.Type{v.Type()}, true
	}
	return nil, false
}

func deref(t types.Type) types.Type {
	t = types.Unalias(t)
	for {
		p, ok := t.(*types.Pointer)
		if !ok {
			return t
		}
		t = types.Unalias(p.Elem())
	}
}

// mayBeString reports whether a value of the type could be, or hold, SQL text: a string (named or not), a pointer
// to one, bytes or runes, or an interface that could hold any of these.
func mayBeString(t types.Type) bool {
	t = deref(t)
	switch u := t.Underlying().(type) {
	case *types.Basic:
		return u.Info()&types.IsString != 0
	case *types.Interface:
		return true
	case *types.Slice:
		if b, ok := types.Unalias(u.Elem()).Underlying().(*types.Basic); ok {
			return b.Kind() == types.Uint8 || b.Kind() == types.Int32
		}
	}
	return false
}

// ---- string_only ----

// stringOnly: the sink applies when the first condition argument (the SQL text) is a string, or an interface
// whose value is not provably something else.
func (c *condCtx) stringOnly() decision {
	row := c.f.Row
	if len(row.Args) == 0 {
		return decision{}
	}
	p := row.Args[0]
	if p < 0 {
		if !c.id.variadic {
			return decision{}
		}
		p = c.id.nparams - 1
	}
	v, ok := c.arg(p)
	if !ok {
		return decision{}
	}
	if c.id.variadic && p == c.id.nparams-1 {
		elems, ok := sliceElems(v)
		if !ok || len(elems) == 0 {
			return decision{}
		}
		v = elems[0]
	}
	ts, ok := dynTypes(v, 0)
	if !ok || len(ts) == 0 {
		return decision{}
	}
	for _, t := range ts {
		if mayBeString(t) || isGormClause(t) {
			return decision{}
		}
	}
	return decision{drop: true}
}

// isGormClause: a value from gorm's clause package (Expr, NamedExpr, ...) carries SQL text in a string field.
func isGormClause(t types.Type) bool {
	n, ok := types.Unalias(deref(t)).(*types.Named)
	if !ok || n.Obj().Pkg() == nil {
		return false
	}
	return strings.HasPrefix(n.Obj().Pkg().Path(), "gorm.io/gorm/clause")
}

// ---- map_keys ----

// mapKeys (SetMap): only the keys are SQL text. The flow is dropped when the map is a literal whose keys are all
// constants: the tainted data is in the values, which are bound.
func (c *condCtx) mapKeys() decision {
	v, ok := c.arg(c.f.SSAArg - c.off)
	if !ok {
		return decision{}
	}
	m := unwrapMap(v)
	mm, ok := m.(*ssa.MakeMap)
	if !ok {
		return decision{}
	}
	for _, r := range *mm.Referrers() {
		switch x := r.(type) {
		case *ssa.MapUpdate:
			if x.Map != ssa.Value(mm) {
				return decision{}
			}
			if _, ok := constString(x.Key); !ok {
				return decision{}
			}
		case *ssa.Lookup, *ssa.DebugRef:
		case *ssa.ChangeType:
			if !onlyThisCall(x, c.call) {
				return decision{}
			}
		case ssa.CallInstruction:
			if ssa.Instruction(x) != ssa.Instruction(c.call) {
				return decision{}
			}
		default:
			return decision{}
		}
	}
	return decision{drop: true}
}

func unwrapMap(v ssa.Value) ssa.Value {
	for {
		switch x := v.(type) {
		case *ssa.ChangeType:
			v = x.X
		case *ssa.MakeInterface:
			v = x.X
		default:
			return v
		}
	}
}

// onlyThisCall reports whether every use of v is the call (through conversions that only rename its type).
func onlyThisCall(v ssa.Value, call ssa.CallInstruction) bool {
	for _, r := range *v.Referrers() {
		switch x := r.(type) {
		case *ssa.DebugRef:
		case *ssa.ChangeType:
			if !onlyThisCall(x, call) {
				return false
			}
		case *ssa.MakeInterface:
			if !onlyThisCall(x, call) {
				return false
			}
		case ssa.CallInstruction:
			if ssa.Instruction(x) != ssa.Instruction(call) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// ---- select_columns ----

func namedPlaceholder() *regexp.Regexp { return regexp.MustCompile(`@[A-Za-z_][A-Za-z0-9_]*`) }

// selectColumns (gorm Select, variadic arguments): the arguments are bound values, not column names, only when
// the first argument is a constant string with placeholders for all of them. Anything else keeps the flow.
func (c *condCtx) selectColumns() decision {
	q, ok := c.arg(0)
	if !ok {
		return decision{}
	}
	s, ok := constString(q)
	if !ok {
		return decision{}
	}
	if namedPlaceholder().MatchString(s) {
		return decision{drop: true}
	}
	n := strings.Count(s, "?")
	if n == 0 || !c.id.variadic {
		return decision{}
	}
	elems, ok := c.variadicElems(c.id.nparams - 1)
	if !ok || len(elems) != n {
		return decision{}
	}
	return decision{drop: true}
}

// ---- shell_aware ----

func shellNames(k string) bool {
	switch k {
	case "sh", "bash", "cmd", "powershell", "pwsh":
		return true
	}
	return false
}

func shellProgram(name string) bool {
	name = strings.ReplaceAll(name, "\\", "/")
	base := strings.ToLower(path.Base(name))
	base = strings.TrimSuffix(base, ".exe")
	return shellNames(base)
}

func shellFlag(s string) bool {
	switch strings.ToLower(s) {
	case "-c", "/c", "-command":
		return true
	}
	return false
}

// shellAware never removes a flow: a tainted program name or argument is an injection whatever the program is.
// It labels the flow `shell` when the program is a shell run with a constant -c, /c or -Command followed by an
// argument that is not a constant.
func (c *condCtx) shellAware() decision {
	row := c.f.Row
	if len(row.Args) == 0 || !c.id.variadic {
		return decision{}
	}
	namePos := row.Args[0]
	if namePos < 0 {
		return decision{}
	}
	nv, ok := c.arg(namePos)
	if !ok {
		return decision{}
	}
	name, ok := constString(nv)
	if !ok || !shellProgram(name) {
		return decision{}
	}
	elems, ok := c.variadicElems(c.id.nparams - 1)
	if !ok {
		return decision{}
	}
	flag := false
	for _, e := range elems {
		s, isConst := constString(e)
		if flag && !isConst {
			return decision{detail: detailShell}
		}
		if isConst && shellFlag(s) {
			flag = true
		}
	}
	return decision{}
}

// ---- location_header ----

// locationHeader: the redirect class only applies to the Location header. A constant key that is not Location
// removes the flow; a key that is not a constant may be Location, so the flow stays, marked via_unknown.
func (c *condCtx) locationHeader() decision {
	row := c.f.Row
	if row.KeyArg == nil {
		return decision{via: true}
	}
	kv, ok := c.arg(*row.KeyArg)
	if !ok {
		return decision{via: true}
	}
	k, ok := constString(kv)
	if !ok {
		return decision{via: true}
	}
	if strings.EqualFold(strings.TrimSpace(k), "location") {
		return decision{}
	}
	return decision{drop: true}
}

// ---- response_writer ----

// otherWriters are the standard types that write somewhere else than to a client and cannot wrap another writer.
func otherWriters(k string) bool {
	switch k {
	case "os.File", "bytes.Buffer", "strings.Builder":
		return true
	}
	// a hash: hash.Hash and the digests of the crypto packages
	if strings.HasPrefix(k, "hash.") || strings.HasPrefix(k, "hash/") {
		return true
	}
	for _, p := range []string{"crypto/md5.", "crypto/sha1.", "crypto/sha256.", "crypto/sha512.", "crypto/sha3.", "crypto/hmac."} {
		if strings.HasPrefix(k, p) {
			return true
		}
	}
	return false
}

func provablyOtherWriter(t types.Type) bool {
	n, ok := deref(t).(*types.Named)
	if !ok || n.Obj().Pkg() == nil {
		return false
	}
	return otherWriters(n.Obj().Pkg().Path() + "." + n.Obj().Name())
}

func isDiscard(v ssa.Value) bool {
	u, ok := v.(*ssa.UnOp)
	if !ok || u.Op != token.MUL {
		return false
	}
	g, ok := u.X.(*ssa.Global)
	return ok && g.Pkg != nil && (g.Pkg.Pkg.Path() == "io" || g.Pkg.Pkg.Path() == "io/ioutil") && g.Name() == "Discard"
}

// writerIsRecv, as the writer_arg of a row, says the row writes to its receiver (a wrapped writer such as a
// gzip.Writer, or any io.Writer) and not to an argument.
const writerIsRecv = -1

// writerValue returns the value a row writes to: the writer argument, or the receiver.
func (c *condCtx) writerValue() (ssa.Value, bool) {
	row := c.f.Row
	if row.WriterArg == nil {
		return nil, false
	}
	if *row.WriterArg == writerIsRecv {
		return c.recv()
	}
	return c.arg(*row.WriterArg)
}

// wrapsWriter lists the functions that make a writer that writes to their first argument.
func wrapsWriter(pkg, name string) bool {
	switch pkg {
	case "bufio":
		return name == "NewWriter" || name == "NewWriterSize"
	case "text/tabwriter":
		return name == "NewWriter"
	case "compress/gzip", "compress/zlib":
		return name == "NewWriter" || name == "NewWriterLevel" || name == "NewWriterLevelDict"
	case "compress/flate":
		return name == "NewWriter" || name == "NewWriterDict"
	}
	return false
}

// unwrapWriter follows the constructors that make a writer around another (bufio.NewWriter(f)) and the
// conversions to an interface, and returns the innermost writer; the value itself when it is none of them.
func unwrapWriter(v ssa.Value) ssa.Value {
	for i := 0; i < 8; i++ {
		switch x := v.(type) {
		case *ssa.MakeInterface:
			v = x.X
			continue
		case *ssa.ChangeInterface:
			v = x.X
			continue
		case *ssa.ChangeType:
			v = x.X
			continue
		case *ssa.Call:
			cc := x.Common()
			if sc := cc.StaticCallee(); sc != nil && sc.Pkg != nil && sc.Signature.Recv() == nil && len(cc.Args) > 0 &&
				wrapsWriter(sc.Pkg.Pkg.Path(), sc.Name()) {
				v = cc.Args[0]
				continue
			}
		}
		return v
	}
	return v
}

// responseShaped reports whether a type has the methods of an http.ResponseWriter.
func responseShaped(t types.Type) bool {
	ms := types.NewMethodSet(t)
	if _, isIface := t.Underlying().(*types.Interface); !isIface {
		ms = types.NewMethodSet(types.NewPointer(t))
	}
	for _, n := range []string{"Header", "Write", "WriteHeader"} {
		found := false
		for i := 0; i < ms.Len(); i++ {
			if ms.At(i).Obj().Name() == n {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// writerDecision decides the response_writer condition: false only when the writer is provably a file, buffer,
// builder or hash (or io.Discard). A row without a writer argument writes to its receiver, which is a response
// writer by definition. A row that writes to its receiver (a wrapped writer, any io.Writer) is firm when the
// writer is made from a response writer of the function, and unknown (via_unknown) otherwise: it may hold one.
func (c *condCtx) writerDecision() decision {
	row := c.f.Row
	if row.WriterArg == nil {
		return decision{}
	}
	v, ok := c.writerValue()
	if !ok {
		return decision{}
	}
	if isDiscard(v) || provablyOtherWriter(v.Type()) {
		return decision{drop: true}
	}
	// A writer made around another one (bufio, gzip, tabwriter) writes where that one writes: a file stays a file.
	if inner := unwrapWriter(v); inner != v {
		if isDiscard(inner) || provablyOtherWriter(inner.Type()) {
			return decision{drop: true}
		}
		if ts, ok := dynTypes(inner, 0); ok && len(ts) > 0 {
			other := true
			for _, t := range ts {
				if !provablyOtherWriter(t) {
					other = false
				}
			}
			if other {
				return decision{drop: true}
			}
		}
	}
	ts, ok := dynTypes(v, 0)
	if ok && len(ts) > 0 {
		other := true
		for _, t := range ts {
			if !provablyOtherWriter(t) {
				other = false
			}
		}
		if other {
			return decision{drop: true}
		}
	}
	if *row.WriterArg != writerIsRecv && !(row.Pkg == "io" && row.Recv == nil && strings.HasPrefix(row.Name, "Copy")) && row.Name != "WriteTo" {
		return decision{}
	}
	if r, ok := rootOf(v, 0); ok && responseShaped(r.base.Type()) {
		return decision{}
	}
	return decision{via: true}
}

// ---- interface_target ----

// customDecoder reports whether the type (or a pointer to it) has its own decoding code.
func customDecoder(t types.Type) bool {
	if n, ok := types.Unalias(t).(*types.Named); ok && n.Obj().Pkg() != nil {
		switch n.Obj().Pkg().Path() {
		case "time", "math/big", "net", "net/netip", "net/url":
			return false // value types whose decoders only parse text into themselves
		}
	}
	for _, name := range []string{"GobDecode", "UnmarshalBinary", "UnmarshalText", "UnmarshalYAML"} {
		obj, _, _ := types.LookupFieldOrMethod(types.NewPointer(t), true, nil, name)
		if _, ok := obj.(*types.Func); ok {
			return true
		}
	}
	return false
}

// hasInterface reports whether a value of the type can hold an interface-typed value at any depth, or has code of
// its own that decodes it (which cannot be judged).
func hasInterface(t types.Type, seen map[types.Type]bool) bool {
	t = types.Unalias(t)
	if seen[t] {
		return false
	}
	seen[t] = true
	if n, ok := t.(*types.Named); ok && customDecoder(n) {
		return true
	}
	switch u := t.Underlying().(type) {
	case *types.Interface, *types.TypeParam:
		return true
	case *types.Struct:
		for i := 0; i < u.NumFields(); i++ {
			if hasInterface(u.Field(i).Type(), seen) {
				return true
			}
		}
	case *types.Pointer:
		return hasInterface(u.Elem(), seen)
	case *types.Slice:
		return hasInterface(u.Elem(), seen)
	case *types.Array:
		return hasInterface(u.Elem(), seen)
	case *types.Map:
		return hasInterface(u.Key(), seen) || hasInterface(u.Elem(), seen)
	}
	return false
}

// interfaceTarget decides a decode sink. The gob and yaml readers can build arbitrary types only into
// interface-typed values. A target that cannot be determined is a match, marked via_unknown. A yaml flow is
// via_unknown whenever it stays: whether the decoded value reaches a type switch is not decided here.
func (c *condCtx) interfaceTarget() decision {
	row := c.f.Row
	yaml := strings.Contains(row.Pkg, "yaml")
	keep := decision{via: yaml}
	if row.TargetArg == nil {
		return decision{via: true}
	}
	v, ok := c.arg(*row.TargetArg)
	if !ok {
		return decision{via: true}
	}
	ts, ok := dynTypes(v, 0)
	if !ok || len(ts) == 0 {
		return decision{via: true}
	}
	for _, t := range ts {
		if hasInterface(t, map[types.Type]bool{}) {
			return keep
		}
	}
	return decision{drop: true}
}
