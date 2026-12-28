// Package watch emits the four fact kinds of schema v3 that the configuration and code rules read: calls
// that match a watch.calls row, composite literals and field assignments of a watch.types type, ==/!=
// comparisons with a credential-like name on one side, and constant strings stored under such a name.
//
// It walks the syntax of every package variant once (after a cheap first sweep that finds the package
// variables that are assigned after their declaration), with the type information the loader kept. A
// callee or type that did not resolve is still matched by import path plus name and marked
// resolution "name": nothing watched is skipped because a type is missing.
package watch

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"os"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/tools/go/packages"

	"github.com/appsec-review/go-ir/internal/facts"
	"github.com/appsec-review/go-ir/internal/load"
	"github.com/appsec-review/go-ir/internal/tables"
)

type varInit struct {
	expr ast.Expr
	info *types.Info
}

type runner struct {
	prog    *load.Program
	w       *tables.Watch
	inits   map[token.Pos]varInit // package-level or local variable -> its initialiser
	mutated map[token.Pos]bool    // variables (package-level and local) assigned, incremented or address-taken anywhere
	passed  map[token.Pos]bool    // package-level variables that are an argument of an unwatched call or a first argument of copy/append/delete/clear
	secret  map[string]bool       // name -> is_secret_name, cached
	decls   map[*ast.FuncDecl]string

	calls []facts.Call
	comps []facts.Composite
	cmps  []facts.Compare
	asg   []facts.Assign
}

// fileCtx is one source file under the walk.
type fileCtx struct {
	r       *runner
	info    *types.Info
	pkgPath string
	rel     string
	src     []byte
	tf      *token.File
	file    *ast.File
	imports map[string]string // local name -> import path, built when a name has no type information
	dots    []string          // paths of dot imports

	litVars   map[types.Object]litInfo  // variables initialised from a watched composite literal
	declTypes map[types.Object]ast.Expr // declared or literal type expression of variables, built on first use
}

// litInfo is the watched type a variable was initialised with.
type litInfo struct{ pkg, name, res string }

type fileRef struct {
	f         *ast.File
	pkg       *packages.Package
	name      string
	generated bool
}

// Run extracts the watch facts of a loaded program.
func Run(prog *load.Program, t *tables.Tables) (calls []facts.Call, comps []facts.Composite, cmps []facts.Compare, asg []facts.Assign) {
	r := &runner{prog: prog, w: &t.Watch, inits: map[token.Pos]varInit{}, mutated: map[token.Pos]bool{}, passed: map[token.Pos]bool{},
		secret: map[string]bool{}, decls: map[*ast.FuncDecl]string{}}
	refs := r.files()
	for _, ref := range refs {
		r.sweep(ref)
	}
	for _, ref := range refs {
		if !ref.generated {
			r.walk(ref)
		}
	}
	sortBy(r.calls, func(c facts.Call) (string, int) { return c.File, c.Line })
	sortBy(r.comps, func(c facts.Composite) (string, int) { return c.File, c.Line })
	sortBy(r.cmps, func(c facts.Compare) (string, int) { return c.File, c.Line })
	sortBy(r.asg, func(c facts.Assign) (string, int) { return c.File, c.Line })
	return r.calls, r.comps, r.cmps, r.asg
}

func sortBy[T any](s []T, key func(T) (string, int)) {
	sort.SliceStable(s, func(i, j int) bool {
		fi, li := key(s[i])
		fj, lj := key(s[j])
		if fi != fj {
			return fi < fj
		}
		return li < lj
	})
}

// files lists the source files of the module once each, plain variants first: test files, files under
// testdata and vendor directories are left out (the loader leaves out the directories already).
func (r *runner) files() []fileRef {
	var out []fileRef
	seen := map[string]bool{}
	for _, p := range r.prog.Variants() {
		for _, f := range p.Syntax {
			tf := r.prog.Fset.File(f.Pos())
			if tf == nil || r.prog.TestFiles[tf.Name()] || seen[tf.Name()] {
				continue
			}
			rel := r.prog.Rel(tf.Name())
			if strings.HasSuffix(rel, "_test.go") || hasSegment(rel, "testdata") || hasSegment(rel, "vendor") {
				continue
			}
			seen[tf.Name()] = true
			out = append(out, fileRef{f: f, pkg: p, name: tf.Name(), generated: ast.IsGenerated(f)})
		}
	}
	return out
}

func hasSegment(rel, seg string) bool {
	for _, p := range strings.Split(rel, "/") {
		if p == seg {
			return true
		}
	}
	return false
}

func infoOf(p *packages.Package) *types.Info {
	if p.TypesInfo == nil {
		return &types.Info{}
	}
	return p.TypesInfo
}

// sweep records the package-level variable initialisers of a file and every package-level variable that
// is assigned, incremented, ranged over or address-taken (an element or field of it counts).
func (r *runner) newFileCtx(ref fileRef, readSrc bool) *fileCtx {
	fc := &fileCtx{r: r, info: infoOf(ref.pkg), pkgPath: ref.pkg.PkgPath, rel: r.prog.Rel(ref.name),
		tf: r.prog.Fset.File(ref.f.Pos()), file: ref.f, litVars: map[types.Object]litInfo{}}
	if readSrc {
		fc.src, _ = os.ReadFile(ref.name)
	}
	for _, spec := range ref.f.Imports {
		if spec.Name != nil && spec.Name.Name == "." {
			if p, err := strconv.Unquote(spec.Path.Value); err == nil {
				fc.dots = append(fc.dots, p)
			}
		}
	}
	return fc
}

func (r *runner) sweep(ref fileRef) {
	info := infoOf(ref.pkg)
	fc := r.newFileCtx(ref, false)
	for _, d := range ref.f.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok || gd.Tok != token.VAR {
			continue
		}
		for _, sp := range gd.Specs {
			vs := sp.(*ast.ValueSpec)
			if len(vs.Values) != len(vs.Names) {
				continue
			}
			for i, n := range vs.Names {
				if v, ok := info.Defs[n].(*types.Var); ok {
					r.inits[v.Pos()] = varInit{expr: vs.Values[i], info: info}
				}
			}
		}
	}
	ast.Inspect(ref.f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			if x.Tok == token.DEFINE && len(x.Lhs) == len(x.Rhs) {
				for i, l := range x.Lhs {
					if id, ok := l.(*ast.Ident); ok {
						if v, ok := info.Defs[id].(*types.Var); ok {
							r.inits[v.Pos()] = varInit{expr: x.Rhs[i], info: info}
						}
					}
				}
			}
			for _, l := range x.Lhs {
				r.markRoot(info, l, r.mutated)
			}
		case *ast.ValueSpec: // a local "var" declaration (the package-level ones are read above)
			if len(x.Values) == len(x.Names) {
				for i, n := range x.Names {
					if v, ok := info.Defs[n].(*types.Var); ok {
						r.inits[v.Pos()] = varInit{expr: x.Values[i], info: info}
					}
				}
			}
		case *ast.IncDecStmt:
			r.markRoot(info, x.X, r.mutated)
		case *ast.CallExpr:
			fc.markPassed(x)
		case *ast.UnaryExpr:
			if x.Op == token.AND {
				r.markRoot(info, x.X, r.mutated)
			}
		case *ast.RangeStmt:
			if x.Tok == token.ASSIGN {
				if x.Key != nil {
					r.markRoot(info, x.Key, r.mutated)
				}
				if x.Value != nil {
					r.markRoot(info, x.Value, r.mutated)
				}
			}
		}
		return true
	})
}

func (r *runner) markRoot(info *types.Info, e ast.Expr, set map[token.Pos]bool) {
	for {
		switch x := e.(type) {
		case *ast.ParenExpr:
			e = x.X
		case *ast.IndexExpr:
			e = x.X
		case *ast.StarExpr:
			e = x.X
		case *ast.SliceExpr:
			e = x.X
		case *ast.SelectorExpr:
			if id, ok := x.X.(*ast.Ident); ok {
				if _, isPkg := info.Uses[id].(*types.PkgName); isPkg {
					r.markObj(info.Uses[x.Sel], set)
					return
				}
			}
			e = x.X
		case *ast.Ident:
			r.markObj(info.Uses[x], set)
			return
		default:
			return
		}
	}
}

func (r *runner) markObj(o types.Object, set map[token.Pos]bool) {
	if v, ok := o.(*types.Var); ok && !v.IsField() && v.Pkg() != nil {
		set[v.Pos()] = true
	}
}

// markPassed records the package variables a call may write through: an argument of a call that is not a
// watched call (a conversion and the read-only builtins do not count), the first argument of
// copy/append/delete/clear, and the receiver of a method call. Only slice, map, pointer and array
// variables care (see lit): a string, number or bool is a value.
func (fc *fileCtx) markPassed(x *ast.CallExpr) {
	r, info := fc.r, fc.info
	fun := unparen(x.Fun)
	if tv, ok := info.Types[fun]; ok && tv.IsType() {
		return
	}
	switch fun.(type) {
	case *ast.ArrayType, *ast.MapType, *ast.ChanType, *ast.InterfaceType, *ast.FuncType, *ast.StructType, *ast.StarExpr:
		return
	}
	if id, ok := fun.(*ast.Ident); ok {
		switch info.Uses[id].(type) {
		case *types.TypeName:
			return
		case *types.Builtin, nil:
			switch id.Name {
			case "copy", "append", "delete", "clear":
				if len(x.Args) > 0 {
					r.markRoot(info, x.Args[0], r.passed)
				}
				return
			case "len", "cap", "make", "new", "min", "max", "panic", "print", "println", "recover", "complex", "real", "imag", "close":
				return
			}
		}
	}
	if name := calleeName(x.Fun); name != "" && r.w.HasCallName(name) {
		for _, k := range fc.callees(x.Fun) {
			if _, hit := r.w.Call(k.pkg, k.recv, k.name); hit && !writesArgs(k) {
				return
			}
		}
	}
	for _, a := range x.Args {
		r.markRoot(info, a, r.passed)
	}
	if sel, ok := fun.(*ast.SelectorExpr); ok {
		r.markRoot(info, sel.X, r.passed)
	}
}

// writesArgs is true for a watched function that stores into its argument (the others only read it).
func writesArgs(k callee) bool {
	return k.recv == "" && (k.pkg == "crypto/rand" && k.name == "Read" || k.pkg == "io" && k.name == "ReadFull")
}

// walk emits the facts of one file.
func (r *runner) walk(ref fileRef) {
	fc := r.newFileCtx(ref, true)
	var stack []ast.Node
	ast.Inspect(ref.f, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		stack = append(stack, n)
		switch x := n.(type) {
		case *ast.CallExpr:
			fc.call(stack, x)
		case *ast.SelectorExpr:
			fc.funcValue(stack, x)
		case *ast.Ident:
			fc.funcValue(stack, x)
		case *ast.CompositeLit:
			fc.composite(stack, x)
		case *ast.AssignStmt:
			fc.assignStmt(stack, x)
		case *ast.BinaryExpr:
			fc.compare(stack, x)
		case *ast.ValueSpec:
			fc.valueSpec(stack, x)
		case *ast.KeyValueExpr:
			fc.fieldInit(stack, x)
		}
		return true
	})
}

func (fc *fileCtx) line(p token.Pos) int { return fc.r.prog.Fset.PositionFor(p, false).Line }

// where names the function a node is in and the line of the innermost function literal around it.
func (fc *fileCtx) where(stack []ast.Node) (fid *string, closure *int) {
	for i := len(stack) - 1; i >= 0; i-- {
		switch x := stack[i].(type) {
		case *ast.FuncLit:
			if closure == nil {
				l := fc.line(x.Pos())
				closure = &l
			}
		case *ast.FuncDecl:
			id, ok := fc.r.decls[x]
			if !ok {
				id = fc.r.prog.DeclID(fc.pkgPath, x)
				fc.r.decls[x] = id
			}
			return &id, closure
		}
	}
	return nil, closure
}

func (fc *fileCtx) isSecret(name string) bool {
	if v, ok := fc.r.secret[name]; ok {
		return v
	}
	v := fc.r.w.IsSecretName(name)
	fc.r.secret[name] = v
	return v
}

func (fc *fileCtx) anySecret(names []string) bool {
	for _, n := range names {
		if fc.isSecret(n) {
			return true
		}
	}
	return false
}

// importPath is the path a package name identifier stands for: from the type information, else from the
// file's imports.
func (fc *fileCtx) importPath(id *ast.Ident) (string, bool) {
	switch o := fc.info.Uses[id].(type) {
	case *types.PkgName:
		if o.Imported() != nil {
			return o.Imported().Path(), true
		}
	case nil:
		if fc.imports == nil {
			fc.imports = map[string]string{}
			for _, spec := range fc.file.Imports {
				p, err := strconv.Unquote(spec.Path.Value)
				if err != nil || p == "" {
					continue
				}
				name := defaultName(p)
				if spec.Name != nil {
					name = spec.Name.Name
				}
				if name != "_" && name != "." {
					fc.imports[name] = p
				}
			}
		}
		p, ok := fc.imports[id.Name]
		return p, ok
	}
	return "", false
}

// defaultName guesses the package name an import path declares, for imports that did not resolve.
func defaultName(p string) string {
	parts := strings.Split(p, "/")
	n := parts[len(parts)-1]
	if len(parts) > 1 && tables.IsVersionElement(n) {
		n = parts[len(parts)-2]
	}
	if i := strings.LastIndex(n, ".v"); i > 0 {
		n = n[:i]
	}
	n = strings.TrimSuffix(strings.TrimPrefix(n, "go-"), "-go")
	return strings.ReplaceAll(n, "-", "_")
}

// calleeOf names what a call or function value invokes the way the catalog does: the import path, the receiver type name
// ("" for a function) and the name. res is "type" for a resolved function and "name" when only the import
// and the selector name are known. ok is false for anything else (a conversion, a closure variable, a
// method of an unresolved type).
func (fc *fileCtx) calleeOf(fun ast.Expr) (pkg, recv, name, res string, ok bool) {
	fun = unparen(fun)
	switch x := fun.(type) {
	case *ast.IndexExpr:
		fun = x.X
	case *ast.IndexListExpr:
		fun = x.X
	}
	var id *ast.Ident
	var sel *ast.SelectorExpr
	switch f := fun.(type) {
	case *ast.Ident:
		id = f
	case *ast.SelectorExpr:
		sel, id = f, f.Sel
	default:
		return
	}
	switch o := fc.info.Uses[id].(type) {
	case *types.Func:
		if o.Origin() != nil {
			o = o.Origin()
		}
		if o.Pkg() == nil {
			return
		}
		sig, _ := o.Type().(*types.Signature)
		if sig != nil && sig.Recv() != nil {
			t := sig.Recv().Type()
			if p, isPtr := types.Unalias(t).(*types.Pointer); isPtr {
				t = p.Elem()
			}
			n, isNamed := types.Unalias(t).(*types.Named)
			if !isNamed {
				return
			}
			recv = n.Obj().Name()
		}
		return o.Pkg().Path(), recv, o.Name(), "type", true
	case nil:
		if sel != nil {
			if x, isIdent := sel.X.(*ast.Ident); isIdent {
				if p, found := fc.importPath(x); found {
					return p, "", id.Name, "name", true
				}
			}
			return
		}
		for _, p := range fc.dots {
			if _, found := fc.r.w.Call(p, "", id.Name); found {
				return p, "", id.Name, "name", true
			}
		}
	}
	return
}

// callee is one API a call or function value may stand for.
type callee struct{ pkg, recv, name, res string }

// callee is calleeOf for a call.
func (fc *fileCtx) callee(c *ast.CallExpr) (pkg, recv, name, res string, ok bool) {
	return fc.calleeOf(c.Fun)
}

// callees lists the APIs a function expression stands for: the one calleeOf resolves, or, for a method
// of a receiver whose type did not resolve, every watch.calls method row with that method name (and the
// receiver type name, when the declaration of the receiver shows it), resolution "name" -- the by-name
// fallback of the taint matcher.
func (fc *fileCtx) callees(fun ast.Expr) []callee {
	if pkg, recv, name, res, ok := fc.calleeOf(fun); ok {
		return []callee{{pkg, recv, name, res}}
	}
	fun = unparen(fun)
	switch x := fun.(type) {
	case *ast.IndexExpr:
		fun = x.X
	case *ast.IndexListExpr:
		fun = x.X
	}
	sel, ok := unparen(fun).(*ast.SelectorExpr)
	if !ok || fc.info.Uses[sel.Sel] != nil {
		return nil
	}
	if id, isID := unparen(sel.X).(*ast.Ident); isID {
		if _, isPkg := fc.importPath(id); isPkg {
			return nil
		}
	}
	if t := fc.typeOf(sel.X); t != nil && !invalidBehindPointers(t) && !hasInvalidEmbedded(t, 0) {
		return nil // the receiver resolved and has no unresolved embedded type: a method it does not have is not a watched one
	}
	recvName, qualified := fc.declaredTypeName(sel.X)
	// The declared name narrows the rows only when it is the receiver of some row with this method name;
	// a bare local alias or type name (`type Sess = pkg.Session`) tells nothing, so every row stays. A
	// package-qualified name (`*pkg.Other`) is a real type name and always narrows.
	narrow := qualified && recvName != ""
	for _, row := range fc.r.w.Calls {
		if row.Name == sel.Sel.Name && row.Recv != nil && recvName != "" && *row.Recv == recvName {
			narrow = true
		}
	}
	var out []callee
	for _, row := range fc.r.w.Calls {
		if row.Name != sel.Sel.Name || row.Recv == nil || *row.Recv == "" || (narrow && *row.Recv != recvName) {
			continue
		}
		out = append(out, callee{row.Pkg, *row.Recv, row.Name, "name"})
	}
	return out
}

// hasInvalidEmbedded is true for a struct type (or pointer to one) with an embedded field whose type did
// not resolve, directly or through nested embedded structs: a promoted method through it is unknown.
func hasInvalidEmbedded(t types.Type, depth int) bool {
	if depth > 8 {
		return false
	}
	for {
		p, ok := types.Unalias(t).(*types.Pointer)
		if !ok {
			break
		}
		t = p.Elem()
	}
	st, ok := t.Underlying().(*types.Struct)
	if !ok {
		return false
	}
	for i := 0; i < st.NumFields(); i++ {
		if f := st.Field(i); f.Embedded() && (invalidBehindPointers(f.Type()) || hasInvalidEmbedded(f.Type(), depth+1)) {
			return true
		}
	}
	return false
}

// invalidBehindPointers is true for a type that is, or points to, the checker's invalid type (the type of
// `&pkg.T{}` when pkg did not resolve).
func invalidBehindPointers(t types.Type) bool {
	for {
		switch x := types.Unalias(t).(type) {
		case *types.Pointer:
			t = x.Elem()
		case *types.Basic:
			return x.Kind() == types.Invalid
		default:
			return false
		}
	}
}

// declaredTypeName is the type name the source gives a receiver expression whose type did not resolve:
// the declared type of a variable or parameter, or the type of a composite literal. "" when unknown.
func (fc *fileCtx) declaredTypeName(e ast.Expr) (string, bool) {
	e = unparen(e)
	if u, ok := e.(*ast.UnaryExpr); ok && u.Op == token.AND {
		e = unparen(u.X)
	}
	var te ast.Expr
	switch x := e.(type) {
	case *ast.CompositeLit:
		te = x.Type
	case *ast.Ident:
		if fc.declTypes == nil {
			fc.buildDeclTypes()
		}
		o := fc.info.Uses[x]
		if o == nil {
			o = fc.info.Defs[x]
		}
		te = fc.declTypes[o]
	}
	for te != nil {
		switch t := te.(type) {
		case *ast.ParenExpr:
			te = t.X
		case *ast.StarExpr:
			te = t.X
		case *ast.SelectorExpr:
			return t.Sel.Name, true
		case *ast.Ident:
			return t.Name, false
		default:
			return "", false
		}
	}
	return "", false
}

// buildDeclTypes maps the variables and parameters of the file to the type expression of their
// declaration, or of the composite literal they are initialised with.
func (fc *fileCtx) buildDeclTypes() {
	fc.declTypes = map[types.Object]ast.Expr{}
	put := func(id *ast.Ident, te ast.Expr) {
		if id == nil || te == nil {
			return
		}
		if o := fc.info.Defs[id]; o != nil {
			fc.declTypes[o] = te
		}
	}
	fields := func(fl *ast.FieldList) {
		if fl == nil {
			return
		}
		for _, f := range fl.List {
			for _, n := range f.Names {
				put(n, f.Type)
			}
		}
	}
	litType := func(e ast.Expr) ast.Expr {
		e = unparen(e)
		if u, ok := e.(*ast.UnaryExpr); ok && u.Op == token.AND {
			e = unparen(u.X)
		}
		if cl, ok := e.(*ast.CompositeLit); ok {
			return cl.Type
		}
		return nil
	}
	ast.Inspect(fc.file, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncDecl:
			fields(x.Recv)
			fields(x.Type.Params)
		case *ast.FuncLit:
			fields(x.Type.Params)
		case *ast.ValueSpec:
			for i, id := range x.Names {
				if x.Type != nil {
					put(id, x.Type)
				} else if i < len(x.Values) && len(x.Values) == len(x.Names) {
					put(id, litType(x.Values[i]))
				}
			}
		case *ast.AssignStmt:
			if x.Tok == token.DEFINE && len(x.Lhs) == len(x.Rhs) {
				for i, l := range x.Lhs {
					if id, ok := l.(*ast.Ident); ok {
						put(id, litType(x.Rhs[i]))
					}
				}
			}
		}
		return true
	})
}

// resultTypes lists the result types of a call, or nil when they are unknown.
func (fc *fileCtx) resultTypes(c *ast.CallExpr) ([]types.Type, bool) {
	t := fc.typeOf(c)
	if t == nil {
		return nil, false
	}
	if tup, ok := t.(*types.Tuple); ok {
		out := make([]types.Type, tup.Len())
		for i := range out {
			out[i] = tup.At(i).Type()
		}
		return out, true
	}
	return []types.Type{t}, true
}

func isErrorType(t types.Type) bool {
	return types.Identical(types.Unalias(t), types.Universe.Lookup("error").Type())
}

func isBlank(e ast.Expr) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == "_"
}

// call emits a call fact for a call that matches a watch.calls row (one per row when the receiver is
// unresolved and several rows match by name).
func (fc *fileCtx) call(stack []ast.Node, c *ast.CallExpr) {
	name := calleeName(c.Fun)
	if name == "" || !fc.r.w.HasCallName(name) {
		return
	}
	for _, k := range fc.callees(c.Fun) {
		if _, matched := fc.r.w.Call(k.pkg, k.recv, k.name); matched {
			fc.emitCall(stack, c, c, k, callLine(c))
		}
	}
}

// funcValue emits a call fact for a watched function or method named in a position that is not a call
// (`f := rand.Read`, `parse := jwt.Parse`): the call happens through the value where the walk cannot
// follow, so the fact has no arguments and resolution "name" and every rule reports it for review.
func (fc *fileCtx) funcValue(stack []ast.Node, e ast.Expr) {
	name := calleeName(e)
	if name == "" || !fc.r.w.HasCallName(name) || len(stack) < 2 {
		return
	}
	pos := e.Pos()
	if sel, ok := e.(*ast.SelectorExpr); ok {
		pos = sel.Sel.Pos()
	}
	if id, ok := e.(*ast.Ident); ok {
		if fc.info.Defs[id] != nil {
			return
		}
		if p, isSel := stack[len(stack)-2].(*ast.SelectorExpr); isSel && p.Sel == id {
			return // the selector holds it
		}
	}
	child := ast.Node(e)
	for i := len(stack) - 2; i >= 0; i-- {
		switch p := stack[i].(type) {
		case *ast.ParenExpr:
			child = p
			continue
		case *ast.IndexExpr:
			if p.X == child {
				child = p
				continue
			}
		case *ast.IndexListExpr:
			if p.X == child {
				child = p
				continue
			}
		case *ast.CallExpr:
			if p.Fun == child {
				return // a call: call() has it
			}
		}
		break
	}
	for _, k := range fc.callees(e) {
		if _, matched := fc.r.w.Call(k.pkg, k.recv, k.name); matched {
			k.res = "name"
			fc.emitCall(stack, e, nil, k, pos)
		}
	}
}

// emitCall emits one call fact. c is nil for a function value, which has no arguments and no result to
// inspect.
func (fc *fileCtx) emitCall(stack []ast.Node, node ast.Expr, c *ast.CallExpr, k callee, pos token.Pos) {
	pkg, recv := k.pkg, k.recv
	cf := facts.Call{Name: k.name, Resolution: k.res, File: fc.rel, Line: fc.line(pos), Args: []facts.Value{}}
	cf.Pkg = &pkg
	if recv != "" {
		cf.Recv = &recv
	}
	var results []types.Type
	known, hasError := false, false
	if c != nil {
		for _, a := range c.Args {
			cf.Args = append(cf.Args, fc.value(a))
		}
		results, known = fc.resultTypes(c)
		for _, t := range results {
			hasError = hasError || isErrorType(t)
		}
	}
	dropped := false
	var lhs []ast.Expr
	var parent ast.Node
	if len(stack) >= 2 {
		parent = stack[len(stack)-2]
		for i := len(stack) - 2; i >= 0; i-- { // look through parentheses
			if _, isParen := stack[i].(*ast.ParenExpr); !isParen {
				parent = stack[i]
				break
			}
		}
	}
	switch p := parent.(type) {
	case *ast.ExprStmt:
		dropped = c != nil
	case *ast.GoStmt:
		dropped, cf.InGo = c != nil, c != nil
	case *ast.DeferStmt:
		dropped, cf.Deferred = c != nil, c != nil
	case *ast.AssignStmt:
		if len(p.Rhs) == 1 && unparen(p.Rhs[0]) == node {
			lhs = p.Lhs
		}
	case *ast.ValueSpec:
		if len(p.Values) == 1 && unparen(p.Values[0]) == node {
			for _, n := range p.Names {
				lhs = append(lhs, n)
			}
		}
	}
	for _, l := range lhs {
		cf.AssignedTo = append(cf.AssignedTo, fc.text(l))
	}
	switch {
	case c == nil:
	case dropped:
		cf.ErrorIgnored = hasError || !known // an unknown result list may hold an error
	case len(lhs) > 0 && known && len(lhs) == len(results):
		for i, l := range lhs {
			cf.ErrorIgnored = cf.ErrorIgnored || (isBlank(l) && isErrorType(results[i]))
		}
	case len(lhs) > 0 && known:
		all := true
		for _, l := range lhs {
			all = all && isBlank(l)
		}
		cf.ErrorIgnored = all && hasError
	case len(lhs) > 0:
		cf.ErrorIgnored = isBlank(lhs[len(lhs)-1])
	}
	cf.Function, cf.ClosureLine = fc.where(stack)
	fc.r.calls = append(fc.r.calls, cf)
}

// calleeName is the name a call ends in, "" when it is not a plain or selected name.
func calleeName(fun ast.Expr) string {
	switch x := unparen(fun).(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		return x.Sel.Name
	case *ast.IndexExpr:
		return calleeName(x.X)
	case *ast.IndexListExpr:
		return calleeName(x.X)
	}
	return ""
}

// callLine is where a call is reported: the called name, so a call split over lines points at its name.
func callLine(c *ast.CallExpr) token.Pos {
	if sel, ok := unparen(c.Fun).(*ast.SelectorExpr); ok {
		return sel.Sel.Pos()
	}
	return c.Pos()
}

// namedOf returns the named type of t, looking through pointers.
func namedOf(t types.Type) *types.Named {
	for t != nil {
		t = types.Unalias(t)
		switch x := t.(type) {
		case *types.Pointer:
			t = x.Elem()
		case *types.Named:
			return x
		default:
			return nil
		}
	}
	return nil
}

// watchedType decides whether a composite literal is of a watched type (or a map with credential-like
// keys, decided later) and names it.
func (fc *fileCtx) watchedType(cl *ast.CompositeLit) (pkg, name, res string, isMap, ok bool) {
	if t := fc.typeOf(cl); t != nil {
		if n := namedOf(t); n != nil && n.Obj().Pkg() != nil {
			if _, hit := fc.r.w.Type(n.Obj().Pkg().Path(), n.Obj().Name()); hit {
				return n.Obj().Pkg().Path(), n.Obj().Name(), "type", false, true
			}
			return
		}
		if m, isM := types.Unalias(t).Underlying().(*types.Map); isM {
			if b, isB := types.Unalias(m.Key()).Underlying().(*types.Basic); isB && b.Info()&types.IsString != 0 {
				return "", "map", "type", true, true
			}
		}
		return
	}
	switch x := cl.Type.(type) {
	case *ast.SelectorExpr:
		if id, isID := x.X.(*ast.Ident); isID {
			if p, found := fc.importPath(id); found {
				if _, hit := fc.r.w.Type(p, x.Sel.Name); hit {
					return p, x.Sel.Name, "name", false, true
				}
			}
		}
	case *ast.Ident:
		for _, p := range fc.dots {
			if _, hit := fc.r.w.Type(p, x.Name); hit {
				return p, x.Name, "name", false, true
			}
		}
	case *ast.MapType:
		if k, isID := x.Key.(*ast.Ident); isID && k.Name == "string" {
			return "", "map", "name", true, true
		}
	}
	return
}

// storedIn is the variable or field a value is stored in, from the node around it.
func (fc *fileCtx) storedIn(stack []ast.Node) *string {
	s, _ := fc.storedInIdent(stack)
	return s
}

// storedInIdent is storedIn plus the identifier the value is assigned to, when it is a plain variable.
func (fc *fileCtx) storedInIdent(stack []ast.Node) (*string, *ast.Ident) {
	child := stack[len(stack)-1]
	for i := len(stack) - 2; i >= 0; i-- {
		switch p := stack[i].(type) {
		case *ast.ParenExpr:
			child = p
			continue
		case *ast.UnaryExpr:
			if p.Op == token.AND {
				child = p
				continue
			}
		case *ast.AssignStmt:
			if len(p.Lhs) == len(p.Rhs) {
				for j, r := range p.Rhs {
					if r == child {
						if isBlank(p.Lhs[j]) {
							return nil, nil
						}
						s := fc.text(p.Lhs[j])
						id, _ := unparen(p.Lhs[j]).(*ast.Ident)
						return &s, id
					}
				}
			}
		case *ast.ValueSpec:
			if len(p.Names) == len(p.Values) {
				for j, v := range p.Values {
					if v == child {
						s := p.Names[j].Name
						return &s, p.Names[j]
					}
				}
			}
		case *ast.KeyValueExpr:
			if p.Value == child {
				if id, ok := p.Key.(*ast.Ident); ok {
					s := id.Name
					return &s, nil
				}
			}
		}
		return nil, nil
	}
	return nil, nil
}

// composite emits a composite literal of a watched type, or a map literal with credential-like keys.
func (fc *fileCtx) composite(stack []ast.Node, cl *ast.CompositeLit) {
	pkg, tname, res, isMap, ok := fc.watchedType(cl)
	if !ok {
		return
	}
	fields := map[string]facts.Value{}
	var st *types.Struct
	if t := fc.typeOf(cl); t != nil {
		st, _ = types.Unalias(t).Underlying().(*types.Struct)
		if p, isPtr := types.Unalias(t).Underlying().(*types.Pointer); isPtr && st == nil {
			st, _ = types.Unalias(p.Elem()).Underlying().(*types.Struct)
		}
	}
	secretKey := false
	for i, el := range cl.Elts {
		kv, isKV := el.(*ast.KeyValueExpr)
		switch {
		case isMap && isKV:
			if k, isStr, found := fc.r.lit(fc.info, kv.Key, 0); found && isStr {
				fields[k] = fc.value(kv.Value)
				secretKey = secretKey || fc.isSecret(k)
			}
		case isMap:
		case isKV:
			if id, isID := kv.Key.(*ast.Ident); isID {
				fields[id.Name] = fc.value(kv.Value)
			}
		case st != nil && i < st.NumFields():
			fields[st.Field(i).Name()] = fc.value(el)
		}
	}
	if isMap && !secretKey {
		return
	}
	varName, varID := fc.storedInIdent(stack)
	f := facts.Composite{TypeName: tname, Origin: "literal", Var: varName, Fields: fields, Resolution: res,
		File: fc.rel, Line: fc.line(cl.Pos())}
	if varID != nil && !isMap {
		o := fc.info.Defs[varID]
		if o == nil {
			o = fc.info.Uses[varID]
		}
		if o != nil {
			fc.litVars[o] = litInfo{pkg, tname, res}
		}
	}
	if pkg != "" {
		f.Pkg = &pkg
	}
	f.Function, f.ClosureLine = fc.where(stack)
	fc.r.comps = append(fc.r.comps, f)
}

// assignStmt handles `x.F = v` (a setting made after construction) and a constant string stored under a
// credential-like name.
func (fc *fileCtx) assignStmt(stack []ast.Node, as *ast.AssignStmt) {
	if len(as.Lhs) != len(as.Rhs) || (as.Tok != token.ASSIGN && as.Tok != token.DEFINE) {
		return
	}
	for i, l := range as.Lhs {
		if sel, ok := l.(*ast.SelectorExpr); ok && as.Tok == token.ASSIGN {
			fc.fieldAssign(stack, sel, as.Rhs[i])
		}
		var target, scope string
		switch x := unparen(l).(type) {
		case *ast.Ident:
			target = x.Name
			scope = "local"
			o := fc.info.Defs[x]
			if o == nil {
				o = fc.info.Uses[x]
			}
			if v, isVar := o.(*types.Var); isVar && v.Pkg() != nil && v.Parent() == v.Pkg().Scope() {
				scope = "package"
			}
		case *ast.SelectorExpr:
			target, scope = x.Sel.Name, "field"
			if id, isID := x.X.(*ast.Ident); isID {
				if _, isPkg := fc.info.Uses[id].(*types.PkgName); isPkg {
					scope = "package"
				}
			}
		default:
			continue
		}
		fc.assign(stack, target, scope, as.Rhs[i])
	}
}

// typeNameOf is the name of the (pointer to) named type of an expression, "" if it has none.
func typeNameOf(fc *fileCtx, e ast.Expr) string {
	if n := namedOf(fc.typeOf(e)); n != nil {
		return n.Obj().Name()
	}
	return ""
}

// fieldAssign emits `x.F = v` for a variable of a watched type: by its resolved type, or, when the type did
// not resolve, by the watched literal the variable was initialised with (resolution as the literal's).
func (fc *fileCtx) fieldAssign(stack []ast.Node, sel *ast.SelectorExpr, rhs ast.Expr) {
	var pkg, tname, res string
	if n := namedOf(fc.typeOf(sel.X)); n != nil && n.Obj().Pkg() != nil {
		if s, ok := fc.info.Selections[sel]; !ok || s.Kind() != types.FieldVal {
			return
		}
		pkg, tname, res = n.Obj().Pkg().Path(), n.Obj().Name(), "type"
		if _, hit := fc.r.w.Type(pkg, tname); !hit {
			return
		}
	} else {
		id, ok := unparen(sel.X).(*ast.Ident)
		if !ok {
			return
		}
		o := fc.info.Uses[id]
		if o == nil {
			return
		}
		li, found := fc.litVars[o]
		if !found {
			return
		}
		pkg, tname, res = li.pkg, li.name, li.res
	}
	v := fc.text(sel.X)
	f := facts.Composite{TypeName: tname, Origin: "assign", Var: &v,
		Fields: map[string]facts.Value{sel.Sel.Name: fc.value(rhs)}, Resolution: res, File: fc.rel, Line: fc.line(sel.Pos())}
	if pkg != "" {
		f.Pkg = &pkg
	}
	f.Function, f.ClosureLine = fc.where(stack)
	fc.r.comps = append(fc.r.comps, f)
}

// valueSpec handles var and const declarations.
func (fc *fileCtx) valueSpec(stack []ast.Node, vs *ast.ValueSpec) {
	top := false
	if len(stack) >= 3 {
		_, top = stack[len(stack)-3].(*ast.File)
	}
	scope := "local"
	if top {
		scope = "package"
	}
	for i, n := range vs.Names {
		if n.Name == "_" || !fc.isSecret(n.Name) {
			continue
		}
		if len(vs.Values) == len(vs.Names) {
			fc.assign(stack, n.Name, scope, vs.Values[i])
		} else if c, ok := fc.info.Defs[n].(*types.Const); ok && len(vs.Values) == 0 {
			// an implicit repetition in a const block: the checker has the value
			fc.assignConst(stack, n, scope, c.Val())
		}
	}
}

// fieldInit handles `Field: "literal"` in a struct literal of any type.
func (fc *fileCtx) fieldInit(stack []ast.Node, kv *ast.KeyValueExpr) {
	id, ok := kv.Key.(*ast.Ident)
	if !ok || len(stack) < 2 || !fc.isSecret(id.Name) {
		return
	}
	cl, ok := stack[len(stack)-2].(*ast.CompositeLit)
	if !ok {
		return
	}
	if t := fc.typeOf(cl); t != nil {
		if _, isStruct := types.Unalias(t).Underlying().(*types.Struct); !isStruct {
			if p, isPtr := types.Unalias(t).Underlying().(*types.Pointer); !isPtr {
				return
			} else if _, isStruct := types.Unalias(p.Elem()).Underlying().(*types.Struct); !isStruct {
				return
			}
		}
	} else if _, isMap := cl.Type.(*ast.MapType); isMap {
		return
	}
	fc.assign(stack, id.Name, "field", kv.Value)
}

// assign emits an assign fact when the target is credential-like and the value is a non-empty string
// constant.
func (fc *fileCtx) assign(stack []ast.Node, target, scope string, value ast.Expr) {
	if !fc.isSecret(target) {
		return
	}
	s, isStr, ok := fc.r.lit(fc.info, value, 0)
	if !ok || !isStr || s == "" {
		return
	}
	res := "name"
	if fc.typeOf(value) != nil {
		res = "type"
	}
	a := facts.Assign{Target: target, Scope: scope, Value: fc.value(value), Resolution: res, File: fc.rel, Line: fc.line(value.Pos())}
	a.Function, a.ClosureLine = fc.where(stack)
	fc.r.asg = append(fc.r.asg, a)
}

// assignConst emits an assign fact for an implicitly repeated const in a const block: the checker has its value.
func (fc *fileCtx) assignConst(stack []ast.Node, name *ast.Ident, scope string, val constant.Value) {
	if val == nil || val.Kind() != constant.String || constant.StringVal(val) == "" {
		return
	}
	v := facts.Value{Kind: "const", Text: name.Name, Const: constant.StringVal(val), Names: []string{name.Name}}
	if t := fc.info.Defs[name].Type(); t != nil {
		ts := types.TypeString(t, qualifier)
		v.Type = &ts
	}
	a := facts.Assign{Target: name.Name, Scope: scope, Value: v, Resolution: "type", File: fc.rel, Line: fc.line(name.Pos())}
	a.Function, a.ClosureLine = fc.where(stack)
	fc.r.asg = append(fc.r.asg, a)
}

// compare emits an == or != with a credential-like name on one side.
func (fc *fileCtx) compare(stack []ast.Node, b *ast.BinaryExpr) {
	if b.Op != token.EQL && b.Op != token.NEQ {
		return
	}
	if !fc.anySecret(fc.names(b.X)) && !fc.anySecret(fc.names(b.Y)) {
		return
	}
	l, r := fc.value(b.X), fc.value(b.Y)
	res := "name"
	if fc.typeOf(b.X) != nil && fc.typeOf(b.Y) != nil {
		res = "type"
	}
	f := facts.Compare{Op: b.Op.String(), Left: l, Right: r, Resolution: res, File: fc.rel, Line: fc.line(b.Pos())}
	f.Function, f.ClosureLine = fc.where(stack)
	fc.r.cmps = append(fc.r.cmps, f)
}
