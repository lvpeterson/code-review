package mw

import (
	"go/ast"
	"go/token"
	"go/types"
	"strings"
)

// The proof of GO-ERR-004 in a gin middleware: an error branch without a return is a definite fail-open only when
// nothing in it may stop the chain (or end the request with a panic or exit). These functions look for a call that
// may; they never change the behaviour, only the proof.

// stopped marks the paths of an error branch that run n when n may stop the chain. A path that reached next already
// keeps its proof.
func (a *analyzer) stopped(states []state, nodes ...ast.Node) []state {
	if a.minKind != 2 {
		return states
	}
	in := false
	for _, q := range states {
		in = in || (q.eb && !q.n && !q.ms)
	}
	if !in {
		return states
	}
	for _, n := range nodes {
		// a nil ast.Expr or ast.Stmt arrives here as a nil interface
		if n == nil || !a.mayStop(n) {
			continue
		}
		return mapStates(states, func(q state) state {
			if q.eb && !q.n {
				q.ms, q.row, q.wrow = true, false, false
			}
			return q
		})
	}
	return states
}

// noCase is the path past a switch that takes no case. With a default clause (or in a select) there is none, so it
// must not keep the proof of a response that every case follows with a stop.
func noCase(states []state, exhaustive bool) []state {
	if !exhaustive {
		return states
	}
	return mapStates(states, func(q state) state {
		if q.eb {
			q.wrow = false
		}
		q.ei, q.lo = "", "" // a clause always runs
		return q
	})
}

func hasDefault(b *ast.BlockStmt) bool {
	for _, c := range b.List {
		if cc, ok := c.(*ast.CaseClause); ok && cc.List == nil {
			return true
		}
	}
	return false
}

// mayStop: n hands the context on, aborts in a closure, panics or exits (handsCtx), calls a function value whose body
// is not known, passes on a function that may do one of these, or calls something through a value that was made from
// the context.
func (a *analyzer) mayStop(n ast.Node) bool {
	a.proofOnly = true
	defer func() { a.proofOnly = false }()
	return a.handsCtx(n) || a.callsValue(a.u, n, maxDenyDepth, map[ast.Node]bool{}) || a.callsHolder(n)
}

// callsValue: a call under n, or in a project function it reaches, runs a function value (a field, a map element, a
// package variable, a parameter). A local variable that only ever holds literals is read through.
func (a *analyzer) callsValue(u *unit, n ast.Node, depth int, seen map[ast.Node]bool) bool {
	info, found := u.info(), false
	ast.Inspect(n, func(x ast.Node) bool {
		call, ok := x.(*ast.CallExpr)
		if !ok || found {
			return !found
		}
		if info != nil && info.Types[call.Fun].IsType() {
			return true
		}
		switch f := unparenExpr(call.Fun).(type) {
		case *ast.Ident:
			if _, ok := usedObj(info, f).(*types.Var); ok {
				found = a.unknownValue(u, f.Name, depth, seen)
			}
		case *ast.SelectorExpr:
			_, found = usedObj(info, f.Sel).(*types.Var)
		case *ast.IndexExpr: // a generic call f[T]() names a function, m["k"]() does not
			found = !namesFunc(info, f.X)
		case *ast.IndexListExpr, *ast.FuncLit:
		case *ast.CallExpr, *ast.TypeAssertExpr, *ast.StarExpr:
			found = true
		}
		if t := a.targetFrom(u, call); !found && t != nil && t.body != nil && t != a.u && depth > 0 && !seen[t.node] {
			seen[t.node] = true
			found = a.callsValue(t, t.body, depth-1, seen)
		}
		for _, arg := range call.Args {
			found = found || a.stopValue(u, arg, depth, seen)
		}
		return !found
	})
	return found
}

// stopValue: the argument e is a function that may stop the chain when the callee runs it (once.Do(d.fail),
// lib.Run(die)). A literal in place is read by callsValue and handsCtx.
func (a *analyzer) stopValue(u *unit, e ast.Expr, depth int, seen map[ast.Node]bool) bool {
	e = unparenExpr(e)
	info := u.info()
	t := info.TypeOf(e)
	if t == nil {
		return false
	}
	if _, ok := t.Underlying().(*types.Signature); !ok {
		return false
	}
	var obj types.Object
	switch f := e.(type) {
	case *ast.Ident:
		if obj = usedObj(info, f); obj != nil {
			if _, ok := obj.(*types.Var); ok {
				return a.unknownValue(u, f.Name, depth, seen)
			}
		}
	case *ast.SelectorExpr:
		if obj = usedObj(info, f.Sel); obj != nil {
			if _, ok := obj.(*types.Var); ok {
				return true
			}
		}
	}
	fn, ok := obj.(*types.Func)
	if !ok {
		return false
	}
	if quitRE.MatchString(fn.Name()) {
		return true
	}
	b := a.idx.byObj[fn.Origin()]
	return b != nil && b.body != nil && b != a.u && depth > 0 &&
		(a.abortsBelow(b, b.body, depth, map[*unit]bool{}) || a.callsValue(b, b.body, depth-1, seen))
}

func usedObj(info *types.Info, id *ast.Ident) types.Object {
	if info == nil {
		return nil
	}
	return info.Uses[id]
}

func namesFunc(info *types.Info, e ast.Expr) bool {
	switch f := unparenExpr(e).(type) {
	case *ast.Ident:
		_, ok := usedObj(info, f).(*types.Func)
		return ok
	case *ast.SelectorExpr:
		_, ok := usedObj(info, f.Sel).(*types.Func)
		return ok
	}
	return false
}

// unknownValue: the function variable name of u may hold something other than a literal that calls no value itself.
func (a *analyzer) unknownValue(u *unit, name string, depth int, seen map[ast.Node]bool) bool {
	vals, unknown := 0, false
	eachAssign(u.node, func(names []string, right []ast.Expr, _ token.Pos) {
		for i, nm := range names {
			if nm != name || unknown {
				continue
			}
			vals++
			if i >= len(right) {
				unknown = true
				continue
			}
			lit, ok := unparenExpr(right[i]).(*ast.FuncLit)
			if ok && seen[lit] {
				continue // read already, or being read (a closure that calls itself)
			}
			if ok {
				seen[lit] = true
			}
			unknown = !ok || depth == 0 || a.callsValue(u, lit.Body, depth-1, seen)
		}
	})
	return unknown || vals == 0
}

// heldNames lists the variables that were made from the gin context (g := lib.Wrap(c), g := resp.Gin{C: c}).
func (a *analyzer) heldNames() map[string]bool {
	if a.holders != nil {
		return a.holders
	}
	holders, ctx := map[string]bool{}, ginCtxParams(a.u)
	eachAssign(a.u.node, func(names []string, right []ast.Expr, _ token.Pos) {
		for i, nm := range names {
			r := i
			if len(right) == 1 {
				r = 0
			}
			if r < len(right) && a.holdsCtx(right[r], ctx) {
				holders[strings.SplitN(nm, ".", 2)[0]] = true
			}
		}
	})
	delete(holders, "_")
	for nm := range ctx {
		delete(holders, nm) // the context itself: handsCtx and hasAbort read it
	}
	a.holders = holders
	return holders
}

// callsHolder: a call under n has a receiver or an argument that was made from the gin context: it may abort the
// chain through it. The standard library cannot. The same holds for the context in brackets or behind & or *.
func (a *analyzer) callsHolder(n ast.Node) bool {
	holders := a.heldNames()
	is := func(e ast.Expr) bool {
		if un, ok := unparenExpr(e).(*ast.UnaryExpr); ok && un.Op == token.AND {
			e = un.X
		}
		id, ok := unparenExpr(e).(*ast.Ident)
		return ok && holders[id.Name] && !a.plainValue(id)
	}
	found := false
	ast.Inspect(n, func(x ast.Node) bool {
		call, ok := x.(*ast.CallExpr)
		if !ok || found {
			return !found
		}
		if a.stdCall(a.u, call) {
			return true
		}
		if sel, ok := unparenExpr(call.Fun).(*ast.SelectorExpr); ok {
			found = is(rootOf(sel.X))
		}
		for _, arg := range call.Args {
			found = found || is(arg) || (a.wrapsCtx(arg) && a.targetFrom(a.u, call) == nil)
		}
		return !found
	})
	return found
}

// wrapsCtx: e is (c), &c or *c for a gin context c; the plain c is read by handsCtx.
func (a *analyzer) wrapsCtx(e ast.Expr) bool {
	if _, plain := e.(*ast.Ident); plain {
		return false
	}
	for {
		switch x := e.(type) {
		case *ast.ParenExpr:
			e = x.X
		case *ast.StarExpr:
			e = x.X
		case *ast.UnaryExpr:
			if x.Op != token.AND {
				return false
			}
			e = x.X
		case *ast.Ident:
			return a.ctxNames[x.Name]
		default:
			return false
		}
	}
}

// plainValue: the variable has a basic type or is an error: it cannot hold the context.
func (a *analyzer) plainValue(id *ast.Ident) bool {
	if a.info == nil {
		return false
	}
	t := a.info.TypeOf(id)
	if t == nil {
		return false
	}
	if b, ok := t.Underlying().(*types.Basic); ok {
		return b.Kind() != types.Invalid
	}
	return types.Identical(t, types.Universe.Lookup("error").Type())
}

// stdRoots are the GOROOT package directories. The lack of a dot proves nothing: a private module path such as
// corp/kit has none.
var stdRoots = map[string]bool{}

func init() {
	for _, r := range strings.Fields(`archive bufio bytes cmp compress container context crypto database debug embed
		encoding errors expvar flag fmt go hash html image index io iter log maps math mime net os path plugin reflect
		regexp runtime slices sort strconv strings structs sync syscall testing text time unicode unique unsafe weak`) {
		stdRoots[r] = true
	}
}

// stdCall: the call in u names a function of an imported standard library package.
func (a *analyzer) stdCall(u *unit, call *ast.CallExpr) bool {
	sel, ok := unparenExpr(call.Fun).(*ast.SelectorExpr)
	if !ok {
		return false
	}
	id, ok := unparenExpr(sel.X).(*ast.Ident)
	if !ok || u.file == nil {
		return false
	}
	if obj := usedObj(u.info(), id); obj != nil {
		if _, pkg := obj.(*types.PkgName); !pkg {
			return false // a local variable with the name of an import
		}
	}
	path, imp := u.file.imports[id.Name]
	return imp && stdRoots[strings.SplitN(path, "/", 2)[0]]
}

// rootOf is the variable a selector, index or call chain starts from.
func rootOf(e ast.Expr) ast.Expr {
	for {
		switch x := unparenExpr(e).(type) {
		case *ast.SelectorExpr:
			e = x.X
		case *ast.IndexExpr:
			e = x.X
		case *ast.StarExpr:
			e = x.X
		case *ast.CallExpr:
			e = x.Fun
		default:
			return x
		}
	}
}

// holdsCtx: the value of e may keep the gin context: it is the context, a literal that stores it, or the result of a
// function that gets it and whose body is not in the program or stores it or hands it on.
func (a *analyzer) holdsCtx(e ast.Expr, ctx map[string]bool) bool {
	if id, ok := unparenExpr(e).(*ast.Ident); ok {
		return ctx[id.Name]
	}
	return a.keepsCtx(a.u, e, ctx, maxDenyDepth, map[*unit]bool{})
}

func (a *analyzer) keepsCtx(u *unit, n ast.Node, ctx map[string]bool, depth int, seen map[*unit]bool) bool {
	found := false
	ast.Inspect(n, func(x ast.Node) bool {
		if found || storesCtx(x, ctx) {
			found = true
			return false
		}
		call, ok := x.(*ast.CallExpr)
		if !ok {
			return true
		}
		for _, arg := range call.Args {
			id, ok := unparenExpr(arg).(*ast.Ident)
			if !ok || !ctx[id.Name] {
				continue
			}
			t := a.targetFrom(u, call)
			if t == nil || t.body == nil {
				found = true
			} else if depth > 0 && !seen[t] {
				seen[t] = true
				found = found || a.keepsCtx(t, t.body, ginCtxParams(t), depth-1, seen)
			}
		}
		return !found
	})
	return found
}
