package taint

import (
	"go/token"
	"go/types"
	"strings"

	"golang.org/x/tools/go/ssa"
)

// html_response: whether the response that carries the tainted text may be rendered as HTML.
//
// The write is dropped only when the same function sets a constant, non-HTML content type with `Header().Set`
// (or the framework's equivalent) on every path before the write, nothing between could change it, and nothing
// wrote to the response before it was set. A content type set in another function, a type that is not a
// constant, a response passed on to code that could set it, or a response that is not a parameter of this
// function all leave the flow, with detail content_type_unknown (or null when a constant HTML type is seen).

// ctClass is the class of a constant content type.
type ctClass int

const (
	ctOther ctClass = iota // a constant that is neither known to be harmless nor HTML: not provable
	ctPlain                // a type a browser does not render as a document
	ctHTML                 // text/html, anything xml or svg: scripts can run
)

func harmlessTypes(k string) bool {
	switch k {
	case "application/json", "text/plain", "application/octet-stream", "text/csv", "application/pdf", "image/png", "image/jpeg", "image/gif", "image/webp", "text/css", "application/javascript", "text/javascript", "application/zip", "application/x-www-form-urlencoded":
		return true
	}
	return false
}

func classifyType(s string) ctClass {
	m := strings.ToLower(s)
	if i := strings.IndexByte(m, ';'); i >= 0 {
		m = m[:i]
	}
	m = strings.TrimSpace(m)
	switch {
	case m == "":
		return ctOther
	case strings.Contains(m, "html"), strings.Contains(m, "xml"), strings.Contains(m, "svg"):
		return ctHTML
	case harmlessTypes(m), strings.HasSuffix(m, "+json"):
		return ctPlain
	}
	return ctOther
}

// fiberExt maps the argument of fiber's Type(ext) to a content type.
func fiberExt(ext string) string {
	switch strings.ToLower(strings.TrimPrefix(ext, ".")) {
	case "html", "htm":
		return "text/html"
	case "json":
		return "application/json"
	case "text", "txt":
		return "text/plain"
	case "css":
		return "text/css"
	case "js":
		return "application/javascript"
	case "png":
		return "image/png"
	case "jpg", "jpeg":
		return "image/jpeg"
	case "gif":
		return "image/gif"
	case "pdf":
		return "application/pdf"
	case "xml":
		return "application/xml"
	case "svg":
		return "image/svg+xml"
	}
	return ""
}

// wroot names a response object: a parameter or captured variable of the function, and the fields below it.
type wroot struct {
	base ssa.Value
	path string
}

// related reports whether two roots may name overlapping memory: one is the other, or sits inside it.
func (a wroot) related(b wroot) bool {
	if a.base != b.base {
		return false
	}
	return a.path == b.path || strings.HasPrefix(a.path, b.path+".") || strings.HasPrefix(b.path, a.path+".") ||
		a.path == "" || b.path == ""
}

func accessorNames(k string) bool {
	switch k {
	case "Header", "Response", "Writer", "ResponseWriter":
		return true
	}
	return false
}

// rootOf finds what response object a value is, or is a part of: through conversions, field reads and the
// accessor methods that give back the same response (Header(), Response(), a fluent call).
func rootOf(v ssa.Value, depth int) (wroot, bool) {
	if depth > 12 || v == nil {
		return wroot{}, false
	}
	switch x := v.(type) {
	case *ssa.Parameter, *ssa.FreeVar:
		return wroot{base: v}, true
	case *ssa.MakeInterface:
		return rootOf(x.X, depth+1)
	case *ssa.ChangeInterface:
		return rootOf(x.X, depth+1)
	case *ssa.ChangeType:
		return rootOf(x.X, depth+1)
	case *ssa.TypeAssert:
		return rootOf(x.X, depth+1)
	case *ssa.FieldAddr:
		r, ok := rootOf(x.X, depth+1)
		if !ok {
			return r, false
		}
		if k := fieldKey(x.X.Type(), x.Field); !accessorNames(k) {
			r.path += "." + k
		}
		return r, true
	case *ssa.Field:
		r, ok := rootOf(x.X, depth+1)
		if !ok {
			return r, false
		}
		if k := fieldKey(x.X.Type(), x.Field); !accessorNames(k) {
			r.path += "." + k
		}
		return r, true
	case *ssa.UnOp:
		if x.Op != token.MUL {
			return wroot{}, false
		}
		if fv, ok := x.X.(*ssa.FreeVar); ok {
			// a variable captured by reference: its value is what the closure sees
			return wroot{base: fv, path: "*"}, true
		}
		return rootOf(x.X, depth+1)
	case *ssa.Extract:
		if call, ok := x.Tuple.(*ssa.Call); ok && x.Index == 0 {
			return rootOf(call, depth+1)
		}
	case *ssa.Call:
		cc := x.Common()
		if sc := cc.StaticCallee(); sc != nil && sc.Pkg != nil && sc.Signature.Recv() == nil && len(cc.Args) > 0 &&
			wrapsWriter(sc.Pkg.Pkg.Path(), sc.Name()) {
			return rootOf(cc.Args[0], depth+1) // gzip.NewWriter(w) writes to w
		}
		recv, name, ok := callRecv(cc)
		if !ok {
			return wroot{}, false
		}
		same := false
		if cc.Signature().Results().Len() == 1 {
			same = types.Identical(types.Unalias(cc.Signature().Results().At(0).Type()), types.Unalias(recv.Type()))
		}
		if accessorNames(name) || same {
			return rootOf(recv, depth+1)
		}
	}
	return wroot{}, false
}

func fieldKey(t types.Type, i int) string {
	t = deref(t)
	if st, ok := t.Underlying().(*types.Struct); ok && i >= 0 && i < st.NumFields() {
		return st.Field(i).Name()
	}
	return "?"
}

// callRecv returns the receiver of a method call and the method's name.
func callRecv(cc *ssa.CallCommon) (ssa.Value, string, bool) {
	if cc.IsInvoke() {
		return cc.Value, cc.Method.Name(), true
	}
	fn := cc.StaticCallee()
	if fn == nil || fn.Signature.Recv() == nil || len(cc.Args) == 0 {
		return nil, "", false
	}
	return cc.Args[0], fn.Name(), true
}

// ---- the analysis of one write ----

type opKind int

const (
	opIgnore  opKind = iota // reads, accessors, changes to other headers
	opCommit                // writes to the response or hands it to code known not to change its content type
	opUnknown               // anything that could change the content type in a way not visible here
	opSetter                // a Set of Content-Type with a constant value (class in ctVal)
)

type respOp struct {
	in    ssa.Instruction
	kind  opKind
	class ctClass
}

// stdCommit reports whether a call is to a standard-library function known to write to a response, or to wrap it,
// without ever changing its headers. The package must be one the loader did not take from the scanned modules and
// not a bundled stub: the shape of the import path says nothing (a module may be called `myapp`). Any other call
// that receives the response, its header map or a value made from them is unknown.
func (e *emitter) stdCommit(id calleeID, cc *ssa.CallCommon) bool {
	if !e.stdCommitName(id) {
		return false
	}
	return argsCannotRunUserCode(id, cc)
}

func (e *emitter) stdCommitName(id calleeID) bool {
	if id.stub || id.hasRecv {
		return false
	}
	for _, sp := range e.r.Packages {
		if sp.Pkg != nil && sp.Pkg.Path() == id.pkg {
			return false
		}
	}
	switch id.pkg {
	case "fmt":
		switch id.name {
		case "Fprint", "Fprintf", "Fprintln", "Sprint", "Sprintf", "Sprintln", "Errorf":
			return true
		}
	case "io":
		switch id.name {
		case "WriteString", "Copy", "CopyN", "CopyBuffer":
			return true
		}
	case "bufio", "compress/gzip", "compress/zlib", "compress/flate", "text/tabwriter":
		return wrapsWriter(id.pkg, id.name)
	case "encoding/json", "encoding/xml":
		return id.name == "NewEncoder" || id.name == "Marshal" || id.name == "MarshalIndent"
	case "strconv", "strings", "bytes":
		return true
	}
	return false
}

// writerArgs is how many leading arguments of an allowlisted function are the writer (the response itself or a
// writer made from it). Every other argument must be of a type that cannot run user code.
func writerArgs(id calleeID) int {
	switch id.pkg {
	case "fmt":
		if strings.HasPrefix(id.name, "Fprint") {
			return 1
		}
	case "io":
		if id.name == "WriteString" || id.name == "Copy" || id.name == "CopyN" || id.name == "CopyBuffer" {
			return 1
		}
	case "bufio", "compress/gzip", "compress/zlib", "compress/flate", "text/tabwriter":
		if wrapsWriter(id.pkg, id.name) {
			return 1
		}
	case "encoding/json", "encoding/xml":
		if id.name == "NewEncoder" {
			return 1
		}
	}
	return 0
}

// argsCannotRunUserCode is true when every argument after the writer is a basic value or []byte (a type with no
// methods), so the call cannot reach a String, Error, MarshalJSON, Read or similar user method. A variadic ...any
// is followed into the values stored in it. Anything else (interface, error, struct, pointer, map, func, other
// slice) is treated as able to run user code.
func argsCannotRunUserCode(id calleeID, cc *ssa.CallCommon) bool {
	if cc == nil || cc.IsInvoke() {
		return false
	}
	for i, a := range cc.Args {
		if i < writerArgs(id) {
			continue
		}
		if !plainArg(a) {
			return false
		}
	}
	return true
}

func plainType(t types.Type) bool {
	if n, ok := t.(*types.Named); ok && n.NumMethods() > 0 {
		return false
	}
	switch u := t.Underlying().(type) {
	case *types.Basic:
		return u.Kind() != types.UnsafePointer && u.Info()&types.IsUntyped == 0
	case *types.Slice:
		b, ok := u.Elem().Underlying().(*types.Basic)
		return ok && b.Kind() == types.Byte
	}
	return false
}

func plainArg(v ssa.Value) bool {
	if sl, ok := v.Type().Underlying().(*types.Slice); ok {
		if _, isIface := sl.Elem().Underlying().(*types.Interface); isIface {
			return plainVariadic(v)
		}
	}
	return plainType(v.Type())
}

// plainVariadic checks the ...any slice a variadic call builds: nil, or an array filled only by stores of
// basic values converted to an interface.
func plainVariadic(v ssa.Value) bool {
	if c, ok := v.(*ssa.Const); ok {
		return c.IsNil()
	}
	sl, ok := v.(*ssa.Slice)
	if !ok {
		return false
	}
	al, ok := sl.X.(*ssa.Alloc)
	if !ok {
		return false
	}
	for _, r := range *al.Referrers() {
		switch r := r.(type) {
		case *ssa.Slice, *ssa.DebugRef:
		case *ssa.IndexAddr:
			for _, rr := range *r.Referrers() {
				switch rr := rr.(type) {
				case *ssa.DebugRef:
				case *ssa.Store:
					mi, ok := rr.Val.(*ssa.MakeInterface)
					if rr.Addr != ssa.Value(r) || !ok || !plainType(mi.X.Type()) {
						return false
					}
				default:
					return false
				}
			}
		default:
			return false
		}
	}
	return true
}

// benignHTTP are net/http functions that cannot make a response HTML.
func benignHTTP(k string) bool {
	switch k {
	case "Error", "NotFound", "SetCookie", "StatusText":
		return true
	}
	return false
}

// benignMethods are response methods that write or change the status but never the content type.
func benignMethods(k string) bool {
	switch k {
	case "Write", "WriteString", "Writef", "WriteHeader", "WriteHeaderNow", "Flush":
		return true
	}
	return false
}

// quietMethods do not write and do not touch headers.
func quietMethods(k string) bool {
	switch k {
	case "Status", "Written", "Size":
		return true
	}
	return false
}

// classifyCall decides what a call that touches the response does to its content type.
func (c *condCtx) classifyCall(ci ssa.CallInstruction) respOp {
	op := respOp{in: ci, kind: opUnknown}
	cc := ci.Common()
	var id calleeID
	switch {
	case cc.IsInvoke():
		id = c.w.identifyObj(cc.Method)
	case cc.StaticCallee() != nil:
		id = c.w.identify(cc.StaticCallee())
	}
	if _, isCall := ci.(*ssa.Call); !isCall {
		return op // go and defer: the call runs at another time
	}
	if !id.ok {
		return op
	}
	// the setter must act on the very response the write goes to
	if recv, _, ok := callRecv(cc); ok {
		if r, ok := rootOf(recv, 0); ok && !(r.base == c.root.base && r.path == c.root.path) {
			if id.name == "Set" || id.name == "Header" || id.name == "Type" || id.name == "Add" || id.name == "Del" {
				return op
			}
		}
	}
	// reads of the request and accessors
	if accessorNames(id.name) && len(cc.Args) <= 1 && cc.Signature().Params().Len() == 0 {
		op.kind = opIgnore
		return op
	}
	if len(c.e.t.Taint.MatchAll("sources", id.pkg, id.recv, id.name)) > 0 {
		op.kind = opIgnore
		return op
	}
	switch {
	case id.pkg == "net/http" && id.recv == "Header":
		return c.headerCall(op, id, cc, 0)
	case id.pkg == "net/http" && id.recv == "ResponseWriter":
		switch id.name {
		case "Header":
			op.kind = opIgnore
		case "Write", "WriteHeader":
			op.kind = opCommit
		}
		return op
	case id.pkg == "net/http" && id.recv == "" && benignHTTP(id.name):
		op.kind = opCommit
		return op
	case id.pkg == "net/http" && id.recv == "Flusher":
		op.kind = opCommit
		return op
	case strings.HasPrefix(id.pkg, "net/http"):
		return op
	case strings.HasPrefix(id.pkg, "github.com/gin-gonic/gin") && id.recv == "Context" && id.name == "Header":
		return c.headerCall(op, id, cc, 0)
	case strings.HasPrefix(id.pkg, "github.com/gofiber/fiber") && id.name == "Set" && id.hasRecv:
		return c.headerCall(op, id, cc, 0)
	case strings.HasPrefix(id.pkg, "github.com/gofiber/fiber") && id.name == "Type" && id.hasRecv:
		return c.fiberType(op, id, cc)
	case c.e.stdCommit(id, cc):
		op.kind = opCommit
		return op
	case id.hasRecv && quietMethods(id.name) && (strings.Contains(id.pkg, "gin-gonic/gin") || strings.Contains(id.pkg, "labstack/echo") ||
		strings.Contains(id.pkg, "gofiber/fiber")):
		op.kind = opIgnore
		return op
	case id.hasRecv && benignMethods(id.name) && (strings.Contains(id.pkg, "gin-gonic/gin") || strings.Contains(id.pkg, "labstack/echo") ||
		strings.Contains(id.pkg, "gofiber/fiber")):
		op.kind = opCommit
		return op
	}
	return op
}

// headerCall handles Set, Add and Del of a header (key at catalog position keyPos).
func (c *condCtx) headerCall(op respOp, id calleeID, cc *ssa.CallCommon, keyPos int) respOp {
	off := 0
	if !cc.IsInvoke() && id.hasRecv {
		off = 1
	}
	args := cc.Args
	if off+keyPos >= len(args) {
		return op
	}
	switch id.name {
	case "Get", "Values", "Clone":
		op.kind = opIgnore
		return op
	}
	key, ok := constString(args[off+keyPos])
	if !ok {
		return op // may be Content-Type
	}
	if !strings.EqualFold(strings.TrimSpace(key), "content-type") {
		op.kind = opIgnore
		return op
	}
	if id.name != "Set" && !(id.name == "Header" || id.name == "Set") {
		return op // Add or Del of Content-Type: the final value is not known
	}
	if off+keyPos+1 >= len(args) {
		return op
	}
	val, ok := constString(args[off+keyPos+1])
	if !ok {
		return op
	}
	op.kind, op.class = opSetter, classifyType(val)
	return op
}

func (c *condCtx) fiberType(op respOp, id calleeID, cc *ssa.CallCommon) respOp {
	if len(cc.Args) < 2 {
		return op
	}
	ext, ok := constString(cc.Args[1])
	if !ok {
		return op
	}
	mt := fiberExt(ext)
	if mt == "" {
		return op
	}
	op.kind, op.class = opSetter, classifyType(mt)
	return op
}

// touches reports whether an instruction passes the response (or a part of it) on.
func touches(in ssa.Instruction, r wroot) bool {
	var ops []*ssa.Value
	ops = in.Operands(ops)
	for _, p := range ops {
		if p == nil || *p == nil {
			continue
		}
		if o, ok := rootOf(*p, 0); ok && o.related(r) {
			return true
		}
	}
	return false
}

// passThrough lists instructions that only convert or read: they hand the response to nobody.
func passThrough(in ssa.Instruction) bool {
	switch x := in.(type) {
	case *ssa.MakeInterface, *ssa.ChangeInterface, *ssa.ChangeType, *ssa.TypeAssert, *ssa.FieldAddr, *ssa.Field,
		*ssa.DebugRef, *ssa.Extract, *ssa.Convert, *ssa.If, *ssa.Jump, *ssa.Return, *ssa.BinOp, *ssa.Lookup:
		return true
	case *ssa.UnOp:
		return x.Op == token.MUL
	}
	return false
}

// htmlResponse decides the html_response condition of a flow.
func (c *condCtx) htmlResponse() decision {
	unknown := decision{detail: detailCTUnk}
	if _, ok := c.call.(*ssa.Call); !ok {
		return unknown
	}
	intrinsic, intrinsicUnknown := c.intrinsicType()
	if intrinsic == ctHTML {
		return decision{}
	}
	var rv ssa.Value
	if c.f.Row.WriterArg != nil {
		rv, _ = c.writerValue()
	} else {
		rv, _ = c.recv()
	}
	root, ok := rootOf(rv, 0)
	if !ok {
		return unknown
	}
	c.root = root
	// the write itself is a std call that formats its arguments: a Stringer, error or Marshaler among them
	// may run user code that sets the type
	if sc, ok := c.call.(*ssa.Call); ok && sc.Common().StaticCallee() != nil {
		id := c.w.identify(sc.Common().StaticCallee())
		if id.ok && c.e.stdCommitName(id) && !argsCannotRunUserCode(id, sc.Common()) {
			return unknown
		}
	}
	fn := c.call.Parent()
	if fn == nil || len(fn.Blocks) == 0 {
		return unknown
	}
	sb := c.call.Block()
	sIdx := indexIn(sb, c.call)
	canReach := blocksReaching(sb)

	var ops []respOp
	for _, b := range fn.Blocks {
		for i, in := range b.Instrs {
			if in == ssa.Instruction(c.call) {
				continue
			}
			precedes := false
			switch {
			case b == sb:
				precedes = i < sIdx || canReach[sb]
			default:
				precedes = canReach[b]
			}
			if !precedes || !touches(in, root) {
				continue
			}
			switch x := in.(type) {
			case ssa.CallInstruction:
				ops = append(ops, c.classifyCall(x))
			case *ssa.Store:
				// the response written into memory, or the variable that holds it overwritten
				ops = append(ops, respOp{in: in, kind: opUnknown})
			default:
				if !passThrough(in) {
					ops = append(ops, respOp{in: in, kind: opUnknown})
				}
			}
		}
	}
	var setters []respOp
	for _, o := range ops {
		switch o.kind {
		case opUnknown:
			return unknown
		case opSetter:
			setters = append(setters, o)
		}
	}
	sawHTML, sawOther := intrinsic == ctHTML, false
	for _, s := range setters {
		switch s.class {
		case ctHTML:
			sawHTML = true
		case ctOther:
			sawOther = true
		}
	}
	if sawHTML {
		return decision{}
	}
	if sawOther || intrinsicUnknown || len(setters) == 0 {
		return unknown
	}
	// Every setter is a harmless type. It must run on every path to the write, and the response must not have
	// been written to before the first of them, or the type was already fixed.
	if c.setBeforeEveryWrite(fn, ops, sb, canReach) {
		return decision{drop: true}
	}
	return unknown
}

// setBeforeEveryWrite walks every path from the entry of the function to the write: each must pass a setter, and
// none may write to the response before it does.
func (c *condCtx) setBeforeEveryWrite(fn *ssa.Function, ops []respOp, sb *ssa.BasicBlock, canReach map[*ssa.BasicBlock]bool) bool {
	kind := map[ssa.Instruction]opKind{}
	for _, o := range ops {
		kind[o.in] = o.kind
	}
	type state struct {
		b    *ssa.BasicBlock
		seen bool
	}
	visited := map[state]bool{}
	var walk func(b *ssa.BasicBlock, seen bool) bool
	walk = func(b *ssa.BasicBlock, seen bool) bool {
		if visited[state{b, seen}] {
			return true
		}
		visited[state{b, seen}] = true
		for _, in := range b.Instrs {
			if in == ssa.Instruction(c.call) {
				if !seen {
					return false
				}
				continue
			}
			switch kind[in] {
			case opSetter:
				seen = true
			case opCommit:
				if !seen {
					return false
				}
			}
		}
		for _, next := range b.Succs {
			if next == sb || canReach[next] {
				if !walk(next, seen) {
					return false
				}
			}
		}
		return true
	}
	return walk(fn.Blocks[0], false)
}

// intrinsicType reads the content type the API itself sets, for the calls that take one (or are HTML by
// definition). The frameworks set it only when no header was set before, so a harmless constant proves nothing:
// only an HTML one is used (flow kept), and a type that is not constant makes the write undecided.
func (c *condCtx) intrinsicType() (class ctClass, unknownType bool) {
	pkg, name := c.id.pkg, c.id.name
	idx := -1
	switch {
	case strings.HasPrefix(pkg, "github.com/gin-gonic/gin") && name == "Data":
		idx = 1
	case strings.HasPrefix(pkg, "github.com/gin-gonic/gin") && name == "DataFromReader":
		idx = 2
	case strings.HasPrefix(pkg, "github.com/labstack/echo") && (name == "Blob" || name == "Stream"):
		idx = 1
	case strings.HasPrefix(pkg, "github.com/labstack/echo") && (name == "HTML" || name == "HTMLBlob"):
		return ctHTML, false
	default:
		return ctOther, false
	}
	v, ok := c.arg(idx)
	if !ok {
		return ctOther, true
	}
	s, ok := constString(v)
	if !ok {
		return ctOther, true
	}
	if classifyType(s) == ctHTML {
		return ctHTML, false
	}
	return ctPlain, false
}

func indexIn(b *ssa.BasicBlock, in ssa.Instruction) int {
	for i, x := range b.Instrs {
		if x == in {
			return i
		}
	}
	return -1
}

// blocksReaching returns the blocks from which b can be reached by one or more edges (b itself when it is in a
// cycle).
func blocksReaching(b *ssa.BasicBlock) map[*ssa.BasicBlock]bool {
	seen := map[*ssa.BasicBlock]bool{}
	work := append([]*ssa.BasicBlock(nil), b.Preds...)
	for len(work) > 0 {
		x := work[len(work)-1]
		work = work[:len(work)-1]
		if seen[x] {
			continue
		}
		seen[x] = true
		work = append(work, x.Preds...)
	}
	return seen
}
