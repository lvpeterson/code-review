package routes

import (
	"go/ast"
	"go/token"
	"go/types"
	"sort"

	"github.com/appsec-review/go-ir/internal/tables"
)

// varKey identifies a variable: by object when the package type-checked, by
// name within the owning function (declaration or literal) otherwise.
type varKey struct {
	obj   types.Object
	name  string
	owner ast.Node
}

const (
	vParam = iota
	vAssign
	vDeclType
	vOpaque
)

// vdef is one definition of a variable: a parameter, an assignment, a typed
// declaration without value, or something that is not tracked.
type vdef struct {
	kind  int
	owner ast.Node
	idx   int
	ident *ast.Ident
	typ   ast.Expr
	rhs   ast.Expr
	tuple int
}

func (s *scan) buildVars(fn *funcInfo) {
	if fn.built {
		return
	}
	fn.built = true
	fn.vars = map[varKey][]vdef{}
	info := fn.pkg.info
	add := func(id *ast.Ident, d vdef) {
		if id == nil || id.Name == "_" {
			return
		}
		obj := info.Defs[id]
		if obj == nil {
			obj = info.Uses[id]
		}
		d.ident = id
		var k varKey
		if obj != nil {
			k = varKey{obj: obj}
		} else {
			k = varKey{name: id.Name, owner: d.owner}
		}
		fn.vars[k] = append(fn.vars[k], d)
	}
	params := func(owner ast.Node, ft *ast.FuncType) {
		idx := 0
		if ft.Params == nil {
			return
		}
		for _, f := range ft.Params.List {
			if len(f.Names) == 0 {
				idx++
				continue
			}
			for _, nm := range f.Names {
				add(nm, vdef{kind: vParam, owner: owner, idx: idx, typ: f.Type})
				idx++
			}
		}
	}
	if fn.decl.Type.Results != nil {
		for _, f := range fn.decl.Type.Results.List {
			for _, nm := range f.Names {
				add(nm, vdef{kind: vOpaque, owner: fn.decl, typ: f.Type})
			}
		}
	}
	params(fn.decl, fn.decl.Type)
	var stack []ast.Node
	owner := func() ast.Node {
		for i := len(stack) - 1; i >= 0; i-- {
			if l, ok := stack[i].(*ast.FuncLit); ok {
				return l
			}
		}
		return fn.decl
	}
	ast.Inspect(fn.decl.Body, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		stack = append(stack, n)
		switch x := n.(type) {
		case *ast.FuncLit:
			fn.lits = append(fn.lits, x)
			s.fnOfLit[x] = fn
			params(x, x.Type)
		case *ast.AssignStmt:
			if x.Tok != token.DEFINE && x.Tok != token.ASSIGN {
				break
			}
			for i, l := range x.Lhs {
				id, ok := l.(*ast.Ident)
				if !ok {
					continue
				}
				if len(x.Lhs) == len(x.Rhs) {
					add(id, vdef{kind: vAssign, owner: owner(), rhs: x.Rhs[i], tuple: -1})
				} else if len(x.Rhs) == 1 {
					add(id, vdef{kind: vAssign, owner: owner(), rhs: x.Rhs[0], tuple: i})
				} else {
					add(id, vdef{kind: vOpaque, owner: owner()})
				}
			}
		case *ast.ValueSpec:
			for i, id := range x.Names {
				switch {
				case len(x.Values) == len(x.Names):
					add(id, vdef{kind: vAssign, owner: owner(), rhs: x.Values[i], tuple: -1, typ: x.Type})
				case len(x.Values) == 1:
					add(id, vdef{kind: vAssign, owner: owner(), rhs: x.Values[0], tuple: i, typ: x.Type})
				default:
					add(id, vdef{kind: vDeclType, owner: owner(), typ: x.Type})
				}
			}
		case *ast.RangeStmt:
			for _, e := range []ast.Expr{x.Key, x.Value} {
				if id, ok := e.(*ast.Ident); ok {
					add(id, vdef{kind: vOpaque, owner: owner()})
				}
			}
		}
		return true
	})
}

// lookupVar finds the definitions of the variable id names inside c.fn.
func (s *scan) lookupVar(id *ast.Ident, obj types.Object, c *fnCtx) (varKey, []vdef) {
	if c == nil || c.fn == nil {
		return varKey{}, nil
	}
	s.buildVars(c.fn)
	if obj != nil {
		k := varKey{obj: obj}
		if d := c.fn.vars[k]; d != nil {
			return k, d
		}
		return k, nil
	}
	owners := []ast.Node{c.fn.decl}
	for _, l := range c.fn.lits {
		if l.Pos() <= id.Pos() && id.Pos() < l.End() {
			owners = append(owners, l)
		}
	}
	sort.SliceStable(owners, func(i, j int) bool { return owners[i].Pos() > owners[j].Pos() })
	for _, o := range owners {
		k := varKey{name: id.Name, owner: o}
		if d := c.fn.vars[k]; d != nil {
			return k, d
		}
	}
	return varKey{name: id.Name, owner: c.fn.decl}, nil
}

// ---------------------------------------------------------------------------
// router values

func (s *scan) routerOf(e ast.Expr, c *fnCtx) *router {
	if e == nil || c == nil {
		return nil
	}
	switch x := e.(type) {
	case *ast.ParenExpr:
		return s.routerOf(x.X, c)
	case *ast.UnaryExpr:
		if x.Op == token.AND {
			return s.routerOf(x.X, c)
		}
	case *ast.StarExpr:
		return s.routerOf(x.X, c)
	case *ast.CallExpr:
		return s.callRouterN(x, c, 0)
	case *ast.Ident:
		return s.identRouter(x, c)
	case *ast.SelectorExpr:
		return s.selRouter(x, c)
	}
	return nil
}

func (s *scan) identRouter(id *ast.Ident, c *fnCtx) *router {
	if id.Name == "_" || id.Name == "nil" {
		return nil
	}
	info := c.pkg.info
	obj := info.Defs[id]
	if obj == nil {
		obj = info.Uses[id]
	}
	switch obj.(type) {
	case *types.PkgName, *types.Func, *types.TypeName, *types.Const, *types.Nil, *types.Builtin:
		return nil
	}
	if obj == nil {
		if _, isImport := c.file.imports[id.Name]; isImport {
			return nil
		}
	}
	key, defs := s.lookupVar(id, obj, c)
	if defs == nil {
		if v, ok := obj.(*types.Var); ok {
			return s.writtenRouter(v, id, c)
		}
		return nil
	}
	if r, ok := s.identMemo[key]; ok {
		return r
	}
	if s.identBusy[key] {
		return nil
	}
	s.identBusy[key] = true
	defer delete(s.identBusy, key)
	var found []*router
	unknown := false
	for _, d := range defs {
		var r *router
		switch d.kind {
		case vParam:
			r = s.paramRouter(d, c)
		case vAssign:
			if isNilIdent(d.rhs) {
				continue
			}
			if d.tuple >= 0 {
				if call, ok := unparen(d.rhs).(*ast.CallExpr); ok {
					r = s.callRouterN(call, c, d.tuple)
				}
			} else {
				r = s.routerOf(d.rhs, c)
			}
		case vDeclType:
			continue
		}
		if r == nil {
			unknown = true
			continue
		}
		dup := false
		for _, f := range found {
			dup = dup || f == r
		}
		if !dup {
			found = append(found, r)
		}
	}
	var out *router
	switch {
	case len(found) == 1 && !unknown:
		out = found[0]
	default:
		if fw, kind, res, ok := originOf(s.t, id, info, s.pkgFiles(c.pkg), c.file.f); ok {
			var scope *funcInfo
			if c.fn != nil {
				scope = c.fn
			}
			out = s.newRouter(fw, kind, id.Pos(), false, res, scope)
		}
	}
	s.identMemo[key] = out
	return out
}

func isNilIdent(e ast.Expr) bool {
	id, ok := unparen(e).(*ast.Ident)
	return ok && id.Name == "nil"
}

func (s *scan) pkgFiles(p *pkgInfo) []*ast.File {
	out := make([]*ast.File, 0, len(p.files))
	for _, f := range p.files {
		out = append(out, f.f)
	}
	return out
}

// paramRouter is the router a function parameter stands for: the router a
// literal is bound to (chi Route), else one router per parameter, linked to
// its call sites later.
func (s *scan) paramRouter(d vdef, c *fnCtx) *router {
	key := paramKey{d.owner, d.idx}
	if r := s.paramRouters[key]; r != nil {
		return r
	}
	if s.paramNil[key] {
		return nil
	}
	lit, isLit := d.owner.(*ast.FuncLit)
	if isLit && d.idx == 0 {
		if r := s.litRouter(lit); r != nil {
			s.paramRouters[key] = r
			return r
		}
	}
	info := c.pkg.info
	var fw, kind, res string
	ok := false
	if obj := info.Defs[d.ident]; obj != nil && validType(obj.Type()) {
		fw, kind, ok = typeOrigin(s.t, obj.Type())
		res = "type"
	}
	if !ok {
		n := nameOrigin{t: s.t, imports: c.file.imports, files: s.pkgFiles(c.pkg)}
		fw, kind, ok = n.typeExpr(d.typ)
		res = "name"
	}
	if !ok {
		s.paramNil[key] = true
		return nil
	}
	var scope *funcInfo
	r := s.newRouter(fw, kind, d.ident.Pos(), false, res, nil)
	if fd, ok := d.owner.(*ast.FuncDecl); ok {
		scope = s.fnByDecl[fd]
		r.paramOf, r.paramIdx, r.pending = scope, d.idx, true
	} else if isLit {
		scope = s.fnOfLit[lit]
	}
	r.scope = scope
	s.paramRouters[key] = r
	return r
}

// litRouter is the sub-router a function literal passed to a chi/fiber
// Route or Group call receives as its parameter.
func (s *scan) litRouter(lit *ast.FuncLit) *router {
	ls := s.litParent[lit]
	if ls == nil {
		return nil
	}
	sel, ok := unparen(ls.call.Fun).(*ast.SelectorExpr)
	if !ok {
		return nil
	}
	base := s.routerOf(sel.X, ls.c)
	if base == nil {
		return nil
	}
	g, ok := s.t.Frameworks[base.fw].GroupMethods[sel.Sel.Name]
	if !ok || (g.Kind != "inline_group" && g.Kind != "subrouter_fn") {
		return nil
	}
	for _, a := range ls.call.Args {
		if l, ok := a.(*ast.FuncLit); ok {
			if l != lit {
				return nil
			}
			break
		}
	}
	return s.callRouterN(ls.call, ls.c, 0)
}

func (s *scan) inlineLit(lit *ast.FuncLit) bool {
	return s.litRouter(lit) != nil
}

// writtenRouter resolves a struct field or package variable through every
// write to it.
func (s *scan) writtenRouter(v types.Object, id ast.Node, c *fnCtx) *router {
	if r, ok := s.fieldMemo[v]; ok {
		return r
	}
	if s.fieldBusy[v] {
		return nil
	}
	s.fieldBusy[v] = true
	defer delete(s.fieldBusy, v)
	var found []*router
	unknown := false
	for _, w := range s.writes[v] {
		if isNilIdent(w.rhs) {
			continue
		}
		r := s.routerOf(w.rhs, w.c)
		if r == nil {
			unknown = true
			continue
		}
		dup := false
		for _, f := range found {
			dup = dup || f == r
		}
		if !dup {
			found = append(found, r)
		}
	}
	var out *router
	if len(found) == 1 && !unknown {
		out = found[0]
	} else if fw, kind, ok := typeOrigin(s.t, v.Type()); ok {
		out = s.newRouter(fw, kind, v.Pos(), false, "type", nil)
	} else if fd, ok := s.fieldDecls[v.Pos()]; ok {
		// the field's type did not resolve: go by the declared type expression
		n := nameOrigin{t: s.t, imports: fd.file.imports, files: s.pkgFiles(fd.file.pkg)}
		if fw, kind, ok := n.typeExpr(fd.typ); ok {
			out = s.newRouter(fw, kind, v.Pos(), false, "name", nil)
		}
	}
	s.fieldMemo[v] = out
	return out
}

func (s *scan) selRouter(sel *ast.SelectorExpr, c *fnCtx) *router {
	info := c.pkg.info
	if path := s.pkgPathOf(sel.X, c); path != "" {
		if frameworkFor(s.t, path) == "net_http" && sel.Sel.Name == "DefaultServeMux" {
			if s.defaultMux == nil {
				s.defaultMux = s.newRouter("net_http", "mux", sel.Pos(), true, s.resolutionOf(sel, c), nil)
			}
			return s.defaultMux
		}
		if v, ok := info.Uses[sel.Sel].(*types.Var); ok {
			return s.writtenRouter(v, sel, c)
		}
		return nil
	}
	if sx := info.Selections[sel]; sx != nil {
		if v, ok := sx.Obj().(*types.Var); ok && sx.Kind() == types.FieldVal {
			return s.writtenRouter(v, sel, c)
		}
		return nil
	}
	return nil
}

// callRouterN is the router the idx-th result of a call is.
func (s *scan) callRouterN(call *ast.CallExpr, c *fnCtx, idx int) *router {
	if idx == 0 {
		if r := s.callMemo[call]; r != nil {
			return r
		}
	}
	var r *router
	if s.isConversion(call, c) {
		if len(call.Args) == 1 && idx == 0 {
			return s.routerOf(call.Args[0], c)
		}
		return nil
	}
	if idx == 0 {
		if sel, ok := unparen(call.Fun).(*ast.SelectorExpr); ok {
			if path := s.pkgPathOf(sel.X, c); path != "" {
				fw := frameworkFor(s.t, path)
				if supported[fw] {
					if kind, ok := s.t.Frameworks[fw].Constructors[sel.Sel.Name]; ok {
						r = s.newRouter(fw, kind, call.Pos(), true, s.resolutionOf(call, c), c.fn)
						r.ctor = true
						if c.fn == nil {
							r.initPkg = c.pkg
						}
						if fw == "grpc" {
							s.grpcOptions(call, r, c)
						}
					}
				}
			} else if sel.Sel.Name == "Subrouter" {
				r = s.gorillaSubrouter(call, c)
			} else if base := s.routerOf(sel.X, c); base != nil {
				spec := s.t.Frameworks[base.fw]
				if g, ok := spec.GroupMethods[sel.Sel.Name]; ok && groupKinds[g.Kind] {
					r = s.derived(call, base, g, c)
				} else if base.fw == "gin" || base.fw == "fiber" {
					// Use and the verbs return the router they were called on.
					if containsStr(spec.UseMethods, sel.Sel.Name) {
						r = base
					} else if v, ok := spec.Verbs[sel.Sel.Name]; ok && v.PathArg != nil {
						r = base
					}
				}
			}
		}
	}
	if r == nil {
		r = s.ctorRouter(call, c, idx)
	}
	if r != nil && idx == 0 {
		s.callMemo[call] = r
	}
	return r
}

func containsStr(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// ctorRouter resolves a call of a function declared to return a router.
func (s *scan) ctorRouter(call *ast.CallExpr, c *fnCtx, idx int) *router {
	callee := s.calleeOf(call, c)
	if callee == nil || callee.decl.Body == nil {
		return nil
	}
	fw, kind, res, ok := s.resultOrigin(callee, idx)
	if !ok {
		return nil
	}
	key := ctorKey{callee, idx}
	if s.ctorBusy[key] {
		return nil
	}
	s.ctorBusy[key] = true
	defer delete(s.ctorBusy, key)
	cc := s.ctxOf(callee)
	var found []*router
	unknown := false
	nres := s.resultCount(callee)
	ast.Inspect(callee.decl.Body, func(n ast.Node) bool {
		if _, isLit := n.(*ast.FuncLit); isLit {
			return false
		}
		ret, ok := n.(*ast.ReturnStmt)
		if !ok {
			return true
		}
		var r *router
		switch {
		case len(ret.Results) == nres && idx < len(ret.Results):
			if isNilIdent(ret.Results[idx]) {
				return true
			}
			r = s.routerOf(ret.Results[idx], cc)
		case len(ret.Results) == 1 && nres > 1:
			if inner, ok := unparen(ret.Results[0]).(*ast.CallExpr); ok {
				r = s.callRouterN(inner, cc, idx)
			}
		}
		if r == nil {
			unknown = true
			return true
		}
		for _, f := range found {
			if f == r {
				return true
			}
		}
		found = append(found, r)
		return true
	})
	if len(found) == 1 && !unknown {
		r := found[0]
		if r.paramOf == callee {
			// the function hands back the router it was given
			if r.paramIdx < len(call.Args) {
				return s.routerOf(call.Args[r.paramIdx], c)
			}
			return nil
		}
		return r
	}
	// Several or unknown results: one incomplete router per call site.
	return s.newRouter(fw, kind, call.Pos(), false, res, c.fn)
}

func (s *scan) resultCount(fn *funcInfo) int {
	n := 0
	if fn.decl.Type.Results == nil {
		return 0
	}
	for _, f := range fn.decl.Type.Results.List {
		if len(f.Names) == 0 {
			n++
		} else {
			n += len(f.Names)
		}
	}
	return n
}

// resultOrigin is the router origin of the idx-th result of fn.
func (s *scan) resultOrigin(fn *funcInfo, idx int) (fw, kind, res string, ok bool) {
	if fn.obj != nil {
		if sig, isSig := fn.obj.Type().(*types.Signature); isSig && idx < sig.Results().Len() {
			if validType(sig.Results().At(idx).Type()) {
				if fw, kind, ok = typeOrigin(s.t, sig.Results().At(idx).Type()); ok {
					return fw, kind, "type", true
				}
			}
		}
	}
	if fn.decl.Type.Results == nil {
		return "", "", "", false
	}
	i := 0
	n := nameOrigin{t: s.t, imports: fn.file.imports, files: s.pkgFiles(fn.pkg)}
	for _, f := range fn.decl.Type.Results.List {
		cnt := len(f.Names)
		if cnt == 0 {
			cnt = 1
		}
		if idx < i+cnt {
			if fw, kind, ok = n.typeExpr(f.Type); ok {
				return fw, kind, "name", true
			}
			return "", "", "", false
		}
		i += cnt
	}
	return "", "", "", false
}

// ---------------------------------------------------------------------------
// derived routers: Group, With, Route, gorilla Subrouter, mounts

func (s *scan) derived(call *ast.CallExpr, base *router, g tables.ScopedMethod, c *fnCtx) *router {
	args := call.Args
	kind := g.Kind
	if kind == "inline_group" || kind == "subrouter_fn" {
		hasLit := false
		for _, a := range args {
			if _, ok := a.(*ast.FuncLit); ok {
				hasLit = true
				break
			}
		}
		if !hasLit {
			start := 0
			if g.PrefixArg != nil {
				start = *g.PrefixArg + 1
			}
			if start >= len(args) {
				return nil
			}
			a := args[start]
			switch unparen(a).(type) {
			case *ast.Ident, *ast.SelectorExpr:
			default:
				return nil
			}
			if s.funcOfExpr(a, c) == nil {
				file, line := s.loc(call.Pos())
				s.note("sub-router function %s not followed at %s:%d", s.bare(a), file, line)
				return nil
			}
		}
	}
	var prefix string
	known := false
	if g.PrefixArg != nil && len(args) > *g.PrefixArg {
		prefix, known = s.constString(args[*g.PrefixArg], c)
	}
	if kind == "inline_group" {
		prefix, known = "", true
	}
	var refs = s.mwRefs(call, g.MiddlewareFrom, c, base.resolution, base.fw)
	inherited := base.withMW
	if kind == "with" {
		r := s.newRouter(base.fw, "group", call.Pos(), true, base.resolution, base.scope)
		r.parent = base
		r.mw = append([]mwRef{}, inherited...)
		r.withMW = append(append([]mwRef{}, inherited...), refs...)
		return r
	}
	rk := "group"
	if kind == "subrouter_fn" {
		rk = "subrouter"
	}
	r := s.newRouter(base.fw, rk, call.Pos(), known, base.resolution, base.scope)
	r.parent, r.prefix = base, prefix
	r.mw = append(append([]mwRef{}, inherited...), refs...)
	return r
}

// mwRefs builds references for call.Args[from:] (nothing when from is nil).
func (s *scan) mwRefs(call *ast.CallExpr, from *int, c *fnCtx, res, fw string) []mwRef {
	if from == nil || len(call.Args) <= *from {
		return nil
	}
	var out []mwRef
	for _, a := range call.Args[*from:] {
		out = append(out, s.mwRef(a, c, res, fw))
	}
	return out
}

// gorillaChain splits `root.A(..).B(..)` where A and B are matcher or terminal
// methods of a gorilla route: the root and the chain calls, innermost first.
func (s *scan) gorillaChain(node *ast.CallExpr) (ast.Expr, []*ast.CallExpr) {
	names := s.t.Frameworks["gorilla_mux"].RouteChainMethods
	var chain []*ast.CallExpr
	var cur ast.Expr = node
	for {
		call, ok := unparen(cur).(*ast.CallExpr)
		if !ok {
			break
		}
		sel, ok := unparen(call.Fun).(*ast.SelectorExpr)
		if !ok || !containsStr(names, sel.Sel.Name) {
			break
		}
		chain = append(chain, call)
		cur = sel.X
	}
	for i, j := 0, len(chain)-1; i < j; i, j = i+1, j-1 {
		chain[i], chain[j] = chain[j], chain[i]
	}
	return cur, chain
}

func chainName(call *ast.CallExpr) string {
	return unparen(call.Fun).(*ast.SelectorExpr).Sel.Name
}

func (s *scan) gorillaSubrouter(node *ast.CallExpr, c *fnCtx) *router {
	root, chain := s.gorillaChain(node)
	if len(chain) == 0 || chain[len(chain)-1] != node {
		return nil
	}
	base := s.routerOf(root, c)
	if base == nil || base.fw != "gorilla_mux" {
		return nil
	}
	var prefixes []string
	known := true
	for _, ch := range chain[:len(chain)-1] {
		switch chainName(ch) {
		case "PathPrefix":
			if len(ch.Args) > 0 {
				if v, ok := s.constString(ch.Args[0], c); ok {
					prefixes = append(prefixes, v)
					continue
				}
			}
			known = false
		case "Path":
			known = false
		}
	}
	r := s.newRouter("gorilla_mux", "subrouter", node.Pos(), known && len(prefixes) <= 1, base.resolution, base.scope)
	r.parent = base
	if len(prefixes) > 0 {
		r.prefix = prefixes[0]
	}
	r.mw = append([]mwRef{}, base.withMW...)
	return r
}
