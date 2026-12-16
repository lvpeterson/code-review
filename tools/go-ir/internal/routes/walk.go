package routes

import (
	"go/ast"
	"go/token"
	"go/types"
	"regexp"
	"strconv"
	"strings"

	"github.com/appsec-review/go-ir/internal/facts"
	"github.com/appsec-review/go-ir/internal/tables"
)

type mwRef = facts.MiddlewareRef

func strconvUnquote(s string) (string, error) { return strconv.Unquote(s) }

// wstate is what the walk knows about where it is: inside a branch, a loop, a
// goroutine, a deferred call or a function literal.
type wstate struct {
	cond, loop, gor, lit, dfr bool
}

func (w wstate) nullSeq() bool { return w.loop || w.gor || w.lit || w.dfr }

// walk visits every call expression under root in evaluation order (the
// callee expression and arguments before the call), tracking wstate. Function
// literals that are inline sub-router bodies (chi Route) do not change it.
func (s *scan) walk(root ast.Node, st wstate, visit func(*ast.CallExpr, wstate)) {
	var rec func(n ast.Node, st wstate)
	stmts := func(list []ast.Stmt, st wstate) {
		for _, stmt := range list {
			rec(stmt, st)
			if exitsEarly(stmt) {
				st.cond = true // what follows runs only when the branch did not leave
			}
		}
	}
	children := func(n ast.Node, st wstate) {
		ast.Inspect(n, func(c ast.Node) bool {
			if c == nil || c == n {
				return true
			}
			rec(c, st)
			return false
		})
	}
	rec = func(n ast.Node, st wstate) {
		if n == nil {
			return
		}
		if s.nodeVisit != nil {
			s.nodeVisit(n, st)
		}
		switch x := n.(type) {
		case *ast.BlockStmt:
			stmts(x.List, st)
			return
		case *ast.CaseClause:
			for _, e := range x.List {
				rec(e, st)
			}
			stmts(x.Body, st)
			return
		case *ast.CommClause:
			if x.Comm != nil {
				rec(x.Comm, st)
			}
			stmts(x.Body, st)
			return
		case *ast.IfStmt, *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.SelectStmt:
			st.cond = true
		case *ast.ForStmt, *ast.RangeStmt:
			st.cond, st.loop = true, true
		case *ast.GoStmt:
			st.cond, st.gor = true, true
		case *ast.DeferStmt:
			st.cond, st.dfr = true, true
		case *ast.FuncLit:
			if !s.inlineLit(x) {
				st.cond, st.lit = true, true
			}
		case *ast.CallExpr:
			children(n, st)
			visit(x, st)
			return
		}
		children(n, st)
	}
	if root != nil {
		rec(root, st)
	}
}

// exitsEarly reports whether a branching statement, labelled statement or bare
// block can leave the enclosing block (return, goto, break, continue; panics and
// exits do not count).
func exitsEarly(stmt ast.Stmt) bool {
	labels := declaredLabels(stmt)
	for {
		l, ok := stmt.(*ast.LabeledStmt)
		if !ok {
			break
		}
		stmt = l.Stmt
	}
	switch stmt.(type) {
	case *ast.IfStmt, *ast.BlockStmt:
		return leaves(stmt, false, false, labels)
	case *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.SelectStmt:
		return leaves(stmt, false, true, labels)
	case *ast.ForStmt, *ast.RangeStmt:
		return leaves(stmt, true, true, labels)
	}
	return false
}

// declaredLabels is the set of labels declared at or below n, function literals
// excluded. A break or continue to one of them cannot leave n.
func declaredLabels(n ast.Node) map[string]bool {
	var out map[string]bool
	ast.Inspect(n, func(c ast.Node) bool {
		switch x := c.(type) {
		case *ast.FuncLit:
			return false
		case *ast.LabeledStmt:
			if out == nil {
				out = map[string]bool{}
			}
			out[x.Label.Name] = true
		}
		return true
	})
	return out
}

// leaves reports whether n contains a way out of the block around it. A
// return or goto always counts, and so does a break or continue to a label not
// in own (the labels declared inside the statement being looked at). An
// unlabelled break only leaves its own loop, switch or select and a continue its
// own loop, so those count only when no such construct (inBrk, inLoop) encloses
// them below the statement being looked at.
func leaves(n ast.Node, inLoop, inBrk bool, own map[string]bool) bool {
	found := false
	ast.Inspect(n, func(c ast.Node) bool {
		if found {
			return false
		}
		if c == n {
			return true
		}
		switch x := c.(type) {
		case *ast.FuncLit:
			return false
		case *ast.ReturnStmt:
			found = true
		case *ast.BranchStmt:
			switch {
			case x.Tok == token.GOTO:
				found = true
			case x.Label != nil:
				found = !own[x.Label.Name]
			case x.Tok == token.BREAK && !inBrk:
				found = true
			case x.Tok == token.CONTINUE && !inLoop:
				found = true
			}
		case *ast.ForStmt, *ast.RangeStmt:
			found = leaves(c, true, true, own)
			return false
		case *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.SelectStmt:
			found = leaves(c, inLoop, true, own)
			return false
		}
		return !found
	})
	return found
}

// stateOfNode is the walk state at a node inside fn.
func (s *scan) stateOfNode(fn *funcInfo, target ast.Node) wstate {
	var out wstate
	if fn == nil {
		return out
	}
	s.nodeVisit = func(n ast.Node, st wstate) {
		if n == target {
			out = st
		}
	}
	s.walk(fn.decl.Body, wstate{}, func(*ast.CallExpr, wstate) {})
	s.nodeVisit = nil
	return out
}

func (s *scan) walkAll() {
	for _, fn := range s.funcs {
		fn := fn
		func() {
			defer func() {
				if r := recover(); r != nil {
					s.note("%s:%d: analysis error in %s (%T)", fn.file.rel, s.line(fn.decl.Pos()), fn.id, r)
				}
			}()
			c := s.ctxOf(fn)
			s.walk(fn.decl.Body, wstate{}, func(call *ast.CallExpr, st wstate) { s.onCall(call, c, st) })
		}()
	}
}

// ---------------------------------------------------------------------------
// prelude: call sites, function references, writes, chains

type fnRef struct {
	fn   *funcInfo
	call *ast.CallExpr
	c    *fnCtx
}

func (s *scan) prelude() {
	var refs []fnRef
	chainNames := s.t.Frameworks["gorilla_mux"].RouteChainMethods
	for _, pi := range s.pkgs {
		for _, fi := range pi.files {
			for _, d := range fi.f.Decls {
				gd, ok := d.(*ast.GenDecl)
				if !ok {
					continue
				}
				c := &fnCtx{pkg: pi, file: fi}
				for _, sp := range gd.Specs {
					switch x := sp.(type) {
					case *ast.ValueSpec:
						for i, nm := range x.Names {
							if len(x.Values) == len(x.Names) {
								if pi.pvars == nil {
									pi.pvars = map[string]ast.Expr{}
								}
								pi.pvars[nm.Name] = x.Values[i]
								if fi.generated {
									continue
								}
								if obj := pi.info.Defs[nm]; obj != nil {
									s.writes[obj] = append(s.writes[obj], write{x.Values[i], c})
								}
							}
						}
						if fi.generated {
							continue
						}
						for _, v := range x.Values {
							s.scanWrites(v, c)
							s.escapePkgLevel(v, c)
						}
					case *ast.TypeSpec:
						if st, ok := x.Type.(*ast.StructType); ok {
							for _, f := range st.Fields.List {
								for _, nm := range f.Names {
									s.fieldDecls[nm.Pos()] = fieldDecl{f.Type, fi}
								}
							}
						}
					}
				}
			}
		}
	}
	for _, fn := range s.funcs {
		s.buildVars(fn)
		c := s.ctxOf(fn)
		info := fn.pkg.info
		calleeSet := map[ast.Node]bool{}
		argOf := map[ast.Node]*ast.CallExpr{}
		s.scanWrites(fn.decl.Body, c)
		ast.Inspect(fn.decl.Body, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CallExpr:
				f := unparen(x.Fun)
				calleeSet[f] = true
				if sel, ok := f.(*ast.SelectorExpr); ok {
					calleeSet[sel.Sel] = true
					if containsStr(chainNames, sel.Sel.Name) && !s.chainInner[x] {
						root, chain := s.gorillaChain(x)
						if len(chain) > 0 && chain[len(chain)-1] == x {
							for _, in := range chain[:len(chain)-1] {
								s.chainInner[in] = true
							}
							if rc, ok := root.(*ast.CallExpr); ok {
								s.chainRootOf[rc] = x
							}
						}
					}
				}
				if callee := s.calleeOf(x, c); callee != nil {
					args := x.Args
					if sel, ok := f.(*ast.SelectorExpr); ok {
						if sx := info.Selections[sel]; sx != nil && sx.Kind() == types.MethodExpr && len(args) > 0 {
							args = args[1:] // T.M(recv, r): the receiver comes first
						}
					}
					s.callSites[callee] = append(s.callSites[callee], &site{call: x, c: c, args: args})
					s.callees[fn] = append(s.callees[fn], callee)
				}
				for _, a := range x.Args {
					switch y := unparen(a).(type) {
					case *ast.FuncLit:
						s.litParent[y] = &litSite{x, c}
					case *ast.Ident, *ast.SelectorExpr:
						argOf[y] = x
					}
				}
			case *ast.Ident:
				if calleeSet[x] {
					break
				}
				if f, ok := info.Uses[x].(*types.Func); ok {
					if fi := s.fnByObj[f.Origin()]; fi != nil {
						refs = append(refs, fnRef{fi, argOf[x], c})
					}
				} else if info.Uses[x] == nil && info.Defs[x] == nil {
					if fi := fn.pkg.byName[x.Name]; fi != nil {
						refs = append(refs, fnRef{fi, argOf[x], c})
					}
				}
			case *ast.SelectorExpr:
				if sx := info.Selections[x]; sx != nil && sx.Kind() == types.MethodVal && types.IsInterface(sx.Recv()) {
					s.ifaceUsed[x.Sel.Name] = true
				}
				if calleeSet[x] {
					break
				}
				calleeSet[x.Sel] = true
				if fi := s.funcOfExpr(x, c); fi != nil {
					refs = append(refs, fnRef{fi, argOf[x], c})
				}
			}
			return true
		})
	}
	s.fnRefs = refs
}

type fieldDecl struct {
	typ  ast.Expr
	file *fileInfo
}

// scanWrites records assignments to struct fields and package variables and
// struct literals with keyed or positional fields.
func (s *scan) scanWrites(root ast.Node, c *fnCtx) {
	info := c.pkg.info
	ast.Inspect(root, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			if len(x.Lhs) != len(x.Rhs) || (x.Tok != token.ASSIGN && x.Tok != token.DEFINE) {
				break
			}
			for i, l := range x.Lhs {
				switch lh := l.(type) {
				case *ast.SelectorExpr:
					if sx := info.Selections[lh]; sx != nil && sx.Kind() == types.FieldVal {
						s.writes[sx.Obj()] = append(s.writes[sx.Obj()], write{x.Rhs[i], c})
					} else if v, ok := info.Uses[lh.Sel].(*types.Var); ok && isPkgLevel(v) {
						s.writes[v] = append(s.writes[v], write{x.Rhs[i], c})
					}
				case *ast.Ident:
					if v, ok := info.Uses[lh].(*types.Var); ok && isPkgLevel(v) {
						s.writes[v] = append(s.writes[v], write{x.Rhs[i], c})
					}
				}
			}
		case *ast.CompositeLit:
			typ := info.TypeOf(x)
			if typ == nil {
				break
			}
			st, ok := types.Unalias(typ).Underlying().(*types.Struct)
			if !ok {
				break
			}
			for i, el := range x.Elts {
				if kv, ok := el.(*ast.KeyValueExpr); ok {
					if key, ok := kv.Key.(*ast.Ident); ok {
						if f, ok := info.Uses[key].(*types.Var); ok {
							s.writes[f] = append(s.writes[f], write{kv.Value, c})
						}
					}
				} else if i < st.NumFields() {
					f := st.Field(i)
					s.writes[f] = append(s.writes[f], write{el, c})
				}
			}
		}
		return true
	})
}

// escapePkgLevel marks every function referenced from a package-level
// initialiser as having call sites the walk cannot see.
func (s *scan) escapePkgLevel(root ast.Node, c *fnCtx) {
	ast.Inspect(root, func(n ast.Node) bool {
		if e, ok := n.(ast.Expr); ok {
			switch e.(type) {
			case *ast.Ident, *ast.SelectorExpr:
				if fi := s.funcOfExpr(e, c); fi != nil {
					s.escaped[fi] = true
				}
			}
		}
		return true
	})
}

func isPkgLevel(v *types.Var) bool {
	return v.Pkg() != nil && !v.IsField() && v.Parent() == v.Pkg().Scope()
}

// ---------------------------------------------------------------------------
// call dispatch

func (s *scan) onCall(call *ast.CallExpr, c *fnCtx, st wstate) {
	if s.chainInner[call] {
		return
	}
	sel, ok := unparen(call.Fun).(*ast.SelectorExpr)
	if !ok {
		return
	}
	if outer, ok := s.chainRootOf[call]; ok {
		if s.gorillaChainCall(outer, c, st) {
			s.chainDone[outer] = true
			return
		}
	}
	if s.chainDone[call] {
		return
	}
	op, name := sel.X, sel.Sel.Name
	args := call.Args
	if path := s.pkgPathOf(op, c); path != "" {
		if frameworkFor(s.t, path) == "net_http" {
			spec := s.t.Frameworks["net_http"]
			if containsStr(spec.ServeFunctions, name) {
				idx := 1
				if name == "ListenAndServeTLS" {
					idx = 3
				}
				if len(args) > idx {
					s.onServe(call, args[idx], c, st)
				}
			} else if verb, ok := spec.Verbs[name]; ok && verb.PathArg != nil {
				s.register(call, args, s.defaultMuxRouter(call, c), verb, c, st, nil)
			}
			return
		}
		s.onPackageCall(call, op, path, name, args, c, st)
		return
	}
	if containsStr(s.t.Frameworks["gorilla_mux"].RouteChainMethods, name) && s.gorillaChainCall(call, c, st) {
		return
	}
	if containsStr(s.t.Frameworks["net_http"].ServeFunctions, name) && s.isHTTPServer(op, c) {
		hs, known := s.serverHandlers(op, c)
		if !known {
			file, line := s.loc(call.Pos())
			s.note("server handler not followed at %s:%d", file, line)
			return
		}
		for _, h := range hs {
			st2 := st
			st2.cond = st2.cond || h.cond || len(hs) > 1
			s.onServe(call, h.expr, c, st2)
		}
		return
	}
	ro := s.routerOf(op, c)
	if ro == nil {
		s.maybeRouteNote(call, name, args, op, c)
		return
	}
	spec := s.t.Frameworks[ro.fw]
	verb, hasVerb := spec.Verbs[name]
	group, hasGroup := spec.GroupMethods[name]
	mount, hasMount := spec.MountMethods[name]
	switch {
	case hasVerb && verb.PathArg != nil:
		s.register(call, args, ro, verb, c, st, nil)
	case containsStr(spec.UseMethods, name):
		s.registerUses(call, name, args, ro, c, st)
	case hasGroup && (group.Kind == "inline_group" || group.Kind == "subrouter_fn"):
		s.callRouterN(call, c, 0)
	case hasMount && mount.Kind == "static":
		file, line := s.loc(call.Pos())
		p := "<dynamic>"
		if mount.PrefixArg != nil && len(args) > *mount.PrefixArg {
			if v, ok := s.constString(args[*mount.PrefixArg], c); ok {
				p = v
			}
		}
		s.note("static route %s at %s:%d", p, file, line)
	case hasMount && mount.Kind == "mount":
		s.mount(call, args, ro, mount, c)
	case hasMount && mount.Kind == "register":
		s.registerService(call, args, ro, c, st)
	}
}

// maybeRouteNote: a catalog verb call on an unresolved receiver is never silent.
func (s *scan) maybeRouteNote(call *ast.CallExpr, name string, args []ast.Expr, op ast.Expr, c *fnCtx) {
	if s.pkgPathOf(op, c) != "" {
		return
	}
	for fw := range supported {
		verb, ok := s.t.Frameworks[fw].Verbs[name]
		if !ok || verb.PathArg == nil || len(args) <= *verb.PathArg+1 {
			continue
		}
		lit, ok := s.constString(args[*verb.PathArg], c)
		if !ok {
			continue
		}
		if fw != "net_http" && fw != "gin" && !strings.HasPrefix(lit, "/") {
			continue
		}
		switch unparen(args[*verb.PathArg+1]).(type) {
		case *ast.Ident, *ast.SelectorExpr, *ast.FuncLit, *ast.CallExpr:
			file, line := s.loc(call.Pos())
			s.note("possible route on unresolved router at %s:%d", file, line)
			return
		}
	}
}

// ---------------------------------------------------------------------------
// middleware references and unwrapping

func (s *scan) mwRef(node ast.Expr, c *fnCtx, res, fw string) mwRef {
	node = unparen(node)
	if call, ok := node.(*ast.CallExpr); ok && len(call.Args) == 1 {
		conv := s.isConversion(call, c)
		if sel, isSel := unparen(call.Fun).(*ast.SelectorExpr); isSel && sel.Sel.Name == "MiddlewareFunc" {
			conv = true
		}
		if conv {
			switch unparen(call.Args[0]).(type) {
			case *ast.Ident, *ast.SelectorExpr, *ast.FuncLit:
				node = unparen(call.Args[0])
			}
		}
	}
	var target ast.Expr = node
	if call, ok := node.(*ast.CallExpr); ok {
		target = call.Fun
	}
	file, line := s.loc(node.Pos())
	ref := mwRef{Resolution: "name", File: file, Line: line}
	_, isLit := node.(*ast.FuncLit)
	if isLit {
		ref.Name = "<inline middleware>"
		if res == "type" {
			ref.Resolution = "type"
		}
		s.classifyRef(&ref, node.(*ast.FuncLit).Body, nil, c.pkg, fw)
		return ref
	}
	ref.Name = s.bare(target)
	typed := false
	if sel, ok := unparen(target).(*ast.SelectorExpr); ok {
		if path := s.pkgPathOf(sel.X, c); path != "" {
			sym := sel.Sel.Name
			ref.ImportPath, ref.Symbol = &path, &sym
			typed = c.pkg.info.Uses[sel.Sel] != nil
		}
	}
	if fi := s.funcOfExpr(target, c); fi != nil {
		id := fi.id
		ref.Function = &id
		typed = true
	}
	if typed && res == "type" {
		ref.Resolution = "type"
	}
	if fi := s.funcOfExpr(target, c); fi != nil {
		s.classifyRef(&ref, fi.decl.Body, fi.obj, fi.pkg, fw)
	}
	return ref
}

const nonLiteral = "\x00nonliteral"

// unwrap sees through wrapping calls: the terminal expression, the wrapper
// calls (outermost first) and a StripPrefix literal (nonLiteral when it is
// not a literal). Conversions such as http.HandlerFunc(f) are not wrappers.
func (s *scan) unwrap(node ast.Expr, c *fnCtx) (ast.Expr, []*ast.CallExpr, string, bool) {
	var wrappers []*ast.CallExpr
	strip, hasStrip := "", false
	node = unparen(node)
	for {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			break
		}
		name := s.bare(call.Fun)
		isHTTP := false
		if sel, ok := unparen(call.Fun).(*ast.SelectorExpr); ok {
			isHTTP = frameworkFor(s.t, s.pkgPathOf(sel.X, c)) == "net_http"
		}
		if s.isConversion(call, c) && len(call.Args) > 0 {
			arg := unparen(call.Args[len(call.Args)-1])
			switch arg.(type) {
			case *ast.Ident, *ast.SelectorExpr, *ast.CallExpr, *ast.FuncLit:
				node = arg
				continue
			}
			// A conversion of a literal (http.Dir("docs")) is not a handler
			// expression: the conversion call itself is the terminal.
			break
		}
		if len(call.Args) == 0 {
			break
		}
		pick := call.Args[len(call.Args)-1]
		picked := false
		if isHTTP {
			if ms, ok := s.t.Frameworks["net_http"].MountMethods[name]; ok && ms.Kind == "wrapper" {
				pick = call.Args[0]
				picked = true
			}
		}
		if !picked {
			n := 0
			for _, a := range call.Args {
				if s.handlerLike(a, c) {
					n++
				}
			}
			if n > 1 {
				s.ambig[call] = true // unknown which argument is the wrapped handler
			}
		}
		pick = unparen(pick)
		switch pick.(type) {
		case *ast.Ident, *ast.SelectorExpr, *ast.CallExpr, *ast.FuncLit:
		default:
			return node, wrappers, strip, hasStrip
		}
		if strings.HasPrefix(name, "New") {
			if _, isCall := pick.(*ast.CallExpr); !isCall && s.funcOfExpr(pick, c) == nil {
				break
			}
		}
		if isHTTP && name == "StripPrefix" {
			if v, ok := s.constString(call.Args[0], c); ok {
				strip = v
			} else {
				strip = nonLiteral
			}
			hasStrip = true
		}
		wrappers = append(wrappers, call)
		node = pick
	}
	return node, wrappers, strip, hasStrip
}

// unwrapRouter unwraps node and, when its terminal is a local variable bound
// once to a wrapped router (`h := authMW(mux)`), follows that binding.
func (s *scan) unwrapRouter(node ast.Expr, c *fnCtx, depth int) (ast.Expr, []*ast.CallExpr, string, *router) {
	terminal, wrappers, strip, _ := s.unwrap(node, c)
	if depth < 4 {
		if r := s.terminalRouter(terminal, c); r != nil {
			return terminal, wrappers, strip, r
		}
		if id, ok := terminal.(*ast.Ident); ok {
			if rhs := s.singleAssign(id, c); rhs != nil {
				t2, w2, s2, r2 := s.unwrapRouter(rhs, c, depth+1)
				if r2 != nil {
					if strip == "" {
						strip = s2
					}
					return t2, append(wrappers, w2...), strip, r2
				}
			}
		}
	}
	return terminal, wrappers, strip, s.terminalRouter(terminal, c)
}

func (s *scan) terminalRouter(terminal ast.Expr, c *fnCtx) *router {
	switch terminal.(type) {
	case *ast.Ident, *ast.SelectorExpr, *ast.CallExpr, *ast.ParenExpr:
		return s.routerOf(terminal, c)
	}
	return nil
}

// singleAssign is the value a local variable is assigned exactly once.
func (s *scan) singleAssign(id *ast.Ident, c *fnCtx) ast.Expr {
	obj := c.pkg.info.Defs[id]
	if obj == nil {
		obj = c.pkg.info.Uses[id]
	}
	_, defs := s.lookupVar(id, obj, c)
	if len(defs) != 1 || defs[0].kind != vAssign || defs[0].tuple >= 0 {
		return nil
	}
	return defs[0].rhs
}

func (s *scan) wrapperRefs(wrappers []*ast.CallExpr, c *fnCtx, res, fw string) []mwRef {
	var refs []mwRef
	for _, w := range wrappers {
		if s.bare(w.Fun) == "StripPrefix" {
			continue
		}
		ref := s.mwRef(w, c, res, fw)
		if s.ambig[w] {
			unknown, reason := "unknown", "ambiguous wrapper: more than one handler argument"
			ref.Behaviour, ref.Reason = &unknown, &reason
			s.note("ambiguous wrapper %s at %s:%d", ref.Name, ref.File, ref.Line)
		}
		refs = append(refs, ref)
	}
	return refs
}

// ---------------------------------------------------------------------------
// registrations

var patternRE = regexp.MustCompile(`^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|CONNECT|TRACE)\s+(\S.*)$`)

var httpMethods = map[string]bool{"GET": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true,
	"HEAD": true, "OPTIONS": true, "CONNECT": true, "TRACE": true}

func (s *scan) methodName(e ast.Expr, c *fnCtx) (string, bool) {
	if v, ok := s.constString(e, c); ok && v != "" {
		return strings.ToUpper(v), true
	}
	if sel, ok := unparen(e).(*ast.SelectorExpr); ok && strings.HasPrefix(sel.Sel.Name, "Method") && len(sel.Sel.Name) > 6 {
		return strings.ToUpper(sel.Sel.Name[6:]), true
	}
	return "", false
}

func (s *scan) handlerInfo(terminal ast.Expr, c *fnCtx) (*funcInfo, string, ast.Node) {
	switch x := terminal.(type) {
	case *ast.FuncLit:
		return nil, "<inline handler>", x
	case *ast.CallExpr:
		return nil, s.bare(x.Fun), nil
	}
	fi := s.funcOfExpr(terminal, c)
	if fi != nil {
		return fi, s.bare(terminal), fi.decl
	}
	if ix, ok := unparen(terminal).(*ast.IndexExpr); ok {
		// An unresolved index expression (handlers["x"]) keeps its full text;
		// only a generic instantiation f[T] is named by its function.
		generic := false
		if t := c.pkg.info.TypeOf(ix.X); t != nil {
			_, generic = t.Underlying().(*types.Signature)
		}
		if !generic {
			return nil, types.ExprString(ix), nil
		}
	}
	return nil, s.bare(terminal), nil
}

func (s *scan) newEvent(ro *router, c *fnCtx, st wstate) *event {
	return &event{ro: ro, fn: c.fn, local: st.cond, nullSeq: st.nullSeq()}
}

func (s *scan) addEvent(call *ast.CallExpr, e *event) {
	s.events[call] = append(s.events[call], e)
}

func (s *scan) register(n *ast.CallExpr, args []ast.Expr, ro *router, verb tables.Verb, c *fnCtx, st wstate, pathOverride *string) *routeRec {
	spec := s.t.Frameworks[ro.fw]
	if verb.PathArg == nil || len(args) <= *verb.PathArg {
		return nil
	}
	pathNode := args[*verb.PathArg]
	var path string
	literal := false
	if pathOverride != nil {
		path, literal = *pathOverride, true
	} else if v, ok := s.constString(pathNode, c); ok {
		path, literal = v, true
	} else {
		path = types.ExprString(pathNode)
		file, line := s.loc(n.Pos())
		s.note("%s:%d: route path is not a string literal", file, line)
	}
	var methods []string
	if verb.Methods != nil {
		methods = append([]string{}, verb.Methods...)
	}
	if verb.MethodArg != nil && len(args) > *verb.MethodArg {
		if m, ok := s.methodName(args[*verb.MethodArg], c); ok {
			methods = []string{m}
		} else {
			methods = nil
		}
	}
	hargs := args[*verb.PathArg+1:]
	if ro.fw == "net_http" && len(hargs) > 1 {
		hargs = hargs[:1]
	}
	if len(hargs) == 0 {
		return nil
	}
	var handlerArg ast.Expr
	var extra []ast.Expr
	if spec.HandlerPosition == "first" {
		handlerArg, extra = hargs[0], hargs[1:]
	} else {
		handlerArg, extra = hargs[len(hargs)-1], hargs[:len(hargs)-1]
	}
	terminal, wrappers, strip, child := s.unwrapRouter(handlerArg, c, 0)
	if child != nil && child != ro {
		// A sub-router mounted through Handle: no route of its own.
		s.attach(child, ro, strip, !(strip == nonLiteral || !literal), s.wrapperRefs(wrappers, c, ro.resolution, ro.fw))
		return nil
	}
	if ro.fw == "net_http" && spec.PatternEmbedsMethod {
		if pm := patternRE.FindStringSubmatch(path); pm != nil {
			methods, path = []string{pm[1]}, pm[2]
		}
	}
	h, hname, hnode := s.handlerInfo(terminal, c)
	if methods == nil && ro.fw == "net_http" && hnode != nil {
		if found := s.sniffMethods(hnode, c, h); len(found) > 0 {
			methods = found
		}
	}
	var mws []mwRef
	for _, a := range extra {
		mws = append(mws, s.mwRef(a, c, ro.resolution, ro.fw))
	}
	mws = append(mws, s.wrapperRefs(wrappers, c, ro.resolution, ro.fw)...)
	return s.emit(n, ro, methods, path, h, hname, mws, hnode, c, st)
}

// refKey identifies a middleware reference by where it was written.
type refKey struct {
	name, file string
	line       int
}

// attach makes child a sub-router of parent (a Handle/Mount of a router).
func (s *scan) attach(child, parent *router, prefix string, literal bool, wrap []mwRef) {
	if prefix == nonLiteral {
		prefix = ""
	}
	if child.parent != nil && child.parent != parent {
		child.own = false
	}
	if child.parent == nil {
		child.parent, child.prefix = parent, prefix
	} else if child.parent == parent && child.prefix != prefix {
		child.own = false
	}
	if !literal {
		child.own = false
	}
	var merged []mwRef
	seen := map[refKey]bool{}
	for _, list := range [][]mwRef{wrap, parent.withMW, child.mw} {
		for _, m := range list {
			k := refKey{m.Name, m.File, m.Line}
			if !seen[k] {
				seen[k] = true
				merged = append(merged, m)
			}
		}
	}
	child.mw = merged
}

// unknownPrefix: with no type information, a variable or field (not a
// function, not a package-qualified name, not a call or literal) given to Use
// first is taken as a prefix rather than middleware.
func (s *scan) unknownPrefix(e ast.Expr, c *fnCtx) bool {
	switch x := unparen(e).(type) {
	case *ast.Ident:
		return s.funcOfExpr(x, c) == nil && c.pkg.info.Uses[x] != nil
	case *ast.SelectorExpr:
		return s.pkgPathOf(x.X, c) == "" && s.funcOfExpr(x, c) == nil
	}
	return false
}

// stringish: a string or a slice of strings.
func stringish(t types.Type) bool {
	t = types.Unalias(t).Underlying()
	if sl, ok := t.(*types.Slice); ok {
		t = types.Unalias(sl.Elem()).Underlying()
	}
	b, ok := t.(*types.Basic)
	return ok && b.Info()&types.IsString != 0
}

// handlerLike: an argument that can be an http.Handler (has ServeHTTP) or a
// handler function (writer, request); unresolved types count as handlers.
func (s *scan) handlerLike(e ast.Expr, c *fnCtx) bool {
	t := c.pkg.info.TypeOf(e)
	if !validType(t) {
		switch unparen(e).(type) {
		case *ast.Ident, *ast.SelectorExpr, *ast.CallExpr, *ast.FuncLit:
			return true
		}
		return false
	}
	if sig, ok := types.Unalias(t).Underlying().(*types.Signature); ok {
		return sig.Params().Len() >= 2
	}
	ms := types.NewMethodSet(t)
	if _, isPtr := t.(*types.Pointer); !isPtr && !types.IsInterface(t) {
		ms = types.NewMethodSet(types.NewPointer(t))
	}
	for i := 0; i < ms.Len(); i++ {
		if ms.At(i).Obj().Name() == "ServeHTTP" {
			return true
		}
	}
	return false
}

func (s *scan) emit(n *ast.CallExpr, ro *router, methods []string, path string, h *funcInfo, hname string,
	mws []mwRef, hnode ast.Node, c *fnCtx, st wstate) *routeRec {
	file, line := s.loc(n.Pos())
	f := facts.Route{
		Framework: ro.fw, Methods: methods, Path: path, HandlerName: hname, Middleware: mws,
		File: file, Line: line, Resolution: ro.resolution, Snippet: s.snippet(n),
		HandlerAuth: "unknown", ExtraParams: []string{},
	}
	if h != nil {
		id := h.id
		f.Handler = &id
	}
	if hnode != nil {
		s.classifyHandler(&f, hnode, c, ro.fw)
	}
	rec := &routeRec{f: f, ro: ro, ord: len(s.routes)}
	s.routes = append(s.routes, rec)
	ev := s.newEvent(ro, c, st)
	ev.route = rec
	s.addEvent(n, ev)
	return rec
}

// sniffMethods finds the methods a net/http handler checks (r.Method == "GET").
func (s *scan) sniffMethods(node ast.Node, c *fnCtx, h *funcInfo) []string {
	hc := c
	if h != nil {
		hc = s.ctxOf(h)
	}
	found := map[string]bool{}
	hasMethod := false
	add := func(e ast.Expr) {
		if m, ok := s.methodName(e, hc); ok && httpMethods[m] {
			found[m] = true
		}
	}
	isMethodSel := func(e ast.Expr) bool {
		sel, ok := unparen(e).(*ast.SelectorExpr)
		return ok && sel.Sel.Name == "Method"
	}
	ast.Inspect(node, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.SelectorExpr:
			if x.Sel.Name == "Method" {
				hasMethod = true
			}
		case *ast.BinaryExpr:
			if x.Op == token.EQL {
				if isMethodSel(x.X) {
					add(x.Y)
				} else if isMethodSel(x.Y) {
					add(x.X)
				}
			}
		}
		return true
	})
	if hasMethod {
		ast.Inspect(node, func(n ast.Node) bool {
			if cc, ok := n.(*ast.CaseClause); ok {
				for _, e := range cc.List {
					add(e)
				}
			}
			return true
		})
	}
	var out []string
	for m := range found {
		out = append(out, m)
	}
	sortStrings(out)
	return out
}

func (s *scan) registerUses(n *ast.CallExpr, name string, args []ast.Expr, ro *router, c *fnCtx, st wstate) {
	prefix := ""
	cond := false
	if len(args) > 0 {
		if v, ok := s.constString(args[0], c); ok {
			prefix, args = v, args[1:]
		} else if ro.fw == "fiber" {
			t := c.pkg.info.TypeOf(args[0])
			_, lit := unparen(args[0]).(*ast.CompositeLit)
			known := validType(t)
			switch {
			case len(args) == 1:
				// A lone argument: a []string literal or a resolved string-typed
				// value is a prefix-only Use (no middleware); anything else,
				// including an unresolved value, is middleware.
				if lit || (known && stringish(t)) {
					args = nil
				}
			case lit:
				args, cond = args[1:], true // Use([]string{...}, mw): several prefixes
			case known && stringish(t):
				args, cond = args[1:], true // a prefix known only at run time
			case !known && s.unknownPrefix(args[0], c):
				args, cond = args[1:], true // unresolved type: not a function, so a prefix
			}
		}
	}
	for i, a := range args {
		ref := s.mwRef(a, c, ro.resolution, ro.fw)
		variadic := n.Ellipsis.IsValid() && i == len(args)-1
		if variadic {
			ref.Name += "..." // a spread slice, named as the front end names it
		}
		file, line := s.loc(a.Pos())
		kind := "use"
		if name == "Pre" {
			kind = "pre"
		}
		rec := &useRec{f: facts.MiddlewareUse{Kind: kind, Prefix: prefix, Middleware: ref, File: file, Line: line},
			ro: ro, ord: len(s.uses)}
		s.uses = append(s.uses, rec)
		ev := s.newEvent(ro, c, st)
		ev.use = rec
		ev.local = ev.local || cond || variadic
		s.addEvent(n, ev)
	}
}

// mount handles chi/fiber Mount: the second argument is a router (maybe
// wrapped) served under the prefix.
func (s *scan) mount(n *ast.CallExpr, args []ast.Expr, ro *router, mspec tables.ScopedMethod, c *fnCtx) {
	if mspec.PrefixArg == nil || len(args) <= *mspec.PrefixArg+1 {
		return
	}
	pa := *mspec.PrefixArg
	prefix, literal := s.constString(args[pa], c)
	_, wrappers, _, child := s.unwrapRouter(args[pa+1], c, 0)
	if child == nil || child == ro {
		file, line := s.loc(n.Pos())
		p := prefix
		if !literal {
			p = "<dynamic>"
		}
		s.note("%s:%d: mounted handler at %s is not a known router", file, line, p)
		return
	}
	s.attach(child, ro, prefix, literal, s.wrapperRefs(wrappers, c, ro.resolution, ro.fw))
}

// ---------------------------------------------------------------------------
// gorilla route chains

func (s *scan) literalMethods(args []ast.Expr, c *fnCtx) []string {
	var out []string
	for _, a := range args {
		m, ok := s.methodName(a, c)
		if !ok {
			return nil
		}
		out = append(out, m)
	}
	return out
}

// gorillaChainCall handles the outermost call of a gorilla matcher/terminal
// chain. It reports whether the chain was recognised.
func (s *scan) gorillaChainCall(n *ast.CallExpr, c *fnCtx, st wstate) bool {
	root, chain := s.gorillaChain(n)
	if len(chain) == 0 || chain[len(chain)-1] != n {
		return false
	}
	spec := s.t.Frameworks["gorilla_mux"]
	if rc, ok := root.(*ast.CallExpr); ok {
		rf, ok := unparen(rc.Fun).(*ast.SelectorExpr)
		if !ok {
			return false
		}
		verb, ok := spec.Verbs[rf.Sel.Name]
		if !ok || verb.PathArg == nil {
			return false
		}
		ro := s.routerOf(rf.X, c)
		if ro == nil || ro.fw != "gorilla_mux" {
			return false
		}
		route := s.register(rc, rc.Args, ro, verb, c, st, nil)
		for _, ch := range chain {
			if chainName(ch) == "Methods" && route != nil {
				route.f.Methods = s.literalMethods(ch.Args, c)
			}
		}
		return true
	}
	ro := s.routerOf(root, c)
	if ro == nil || ro.fw != "gorilla_mux" {
		return false
	}
	for _, ch := range chain {
		if chainName(ch) == "Subrouter" {
			s.callRouterN(n, c, 0)
			return true
		}
	}
	var pathNode, prefixNode, handler ast.Expr
	var methods []string
	for _, ch := range chain {
		a := ch.Args
		switch chainName(ch) {
		case "Path":
			if len(a) > 0 {
				pathNode = a[0]
			}
		case "PathPrefix":
			if len(a) > 0 {
				prefixNode = a[0]
			}
		case "Methods":
			methods = s.literalMethods(a, c)
		case "Handler", "HandlerFunc":
			if len(a) > 0 {
				handler = a[0]
			}
		}
	}
	if handler == nil {
		return true
	}
	var lp, lpp string
	var okp, okpp bool
	if pathNode != nil {
		lp, okp = s.constString(pathNode, c)
	}
	if prefixNode != nil {
		lpp, okpp = s.constString(prefixNode, c)
	}
	var override *string
	anchor := pathNode
	if pathNode != nil && prefixNode != nil && okp && okpp {
		v := lpp + lp
		override = &v
	} else if anchor == nil {
		anchor = prefixNode
	}
	if anchor == nil {
		file, line := s.loc(n.Pos())
		s.note("%s:%d: gorilla route without a path matcher", file, line)
		return true
	}
	v := tables.Verb{Methods: methods, PathArg: intPtr(0)}
	s.register(n, []ast.Expr{anchor, handler}, ro, v, c, st, override)
	return true
}

func intPtr(i int) *int { return &i }
