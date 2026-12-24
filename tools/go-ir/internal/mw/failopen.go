package mw

import (
	"go/ast"
	"go/token"
	"go/types"
	"sort"
)

// isLookupCall reports whether call resolves, by type, to a token parse or session lookup (a row of the identity
// table with verified_by, or of auth_lookups). A call the types do not resolve is not one: the proof needs them.
func (a *analyzer) isLookupCall(call *ast.CallExpr) bool {
	fn := a.calledFunc(call)
	if fn == nil {
		return false
	}
	recv := ""
	if sig, ok := fn.Type().(*types.Signature); ok && sig.Recv() != nil {
		rt := sig.Recv().Type()
		if p, ok := rt.(*types.Pointer); ok {
			rt = p.Elem()
		}
		n, ok := rt.(*types.Named)
		if !ok {
			return false
		}
		recv = n.Obj().Name()
	}
	return a.t.IsAuthLookup(fn.Pkg().Path(), recv, fn.Name())
}

// trackLookupErrs fills rowErr: an error variable counts only when every assignment to its name in the function
// is the last result of one lookup call, so a shadowing or reused name never borrows the proof.
func (a *analyzer) trackLookupErrs(work ast.Node) {
	a.rowErr = map[string]bool{}
	a.rowAt = map[string][]token.Pos{}
	a.ctlAt = nil
	eachAssign(work, func(names []string, right []ast.Expr, end token.Pos) {
		if len(right) == 0 || len(names) == 0 {
			return
		}
		for _, nm := range names {
			a.rowAt[nm] = append(a.rowAt[nm], end)
		}
		call, single := right[0].(*ast.CallExpr)
		isRow := single && len(right) == 1 && a.isLookupCall(call)
		for i, nm := range names {
			row := isRow && i == len(names)-1
			if prev, seen := a.rowErr[nm]; seen {
				a.rowErr[nm] = prev && row
			} else {
				a.rowErr[nm] = row
			}
		}
	})
	for _, l := range a.rowAt {
		sort.Slice(l, func(i, j int) bool { return l[i] < l[j] })
	}
	ast.Inspect(work, func(x ast.Node) bool {
		switch y := x.(type) {
		case *ast.IfStmt:
			a.ctlAt = append(a.ctlAt, y.Cond.Pos())
		case *ast.SwitchStmt:
			a.ctlAt = append(a.ctlAt, y.Body.Pos())
		case *ast.TypeSwitchStmt, *ast.SelectStmt, *ast.ForStmt, *ast.RangeStmt:
			a.ctlAt = append(a.ctlAt, x.Pos())
		case *ast.UnaryExpr:
			// a taken address lets another function write the error: the name no longer proves a lookup
			if id, ok := unparenExpr(y.X).(*ast.Ident); ok && y.Op == token.AND {
				a.rowErr[id.Name] = false
			}
		}
		return true
	})
}

// rowHolds reports whether no if, switch, select or loop starts between the latest assignment to name and the
// if that tests it: the lookup error must be tested before anything else can decide the request.
func (a *analyzer) rowHolds(name string, test *ast.IfStmt) bool {
	var asg token.Pos
	found := false
	for _, e := range a.rowAt[name] {
		if e > test.Cond.Pos() {
			break
		}
		asg, found = e, true
	}
	if !found {
		return true
	}
	for _, p := range a.ctlAt {
		if p >= asg && p < test.Pos() {
			return false
		}
	}
	return true
}

func (a *analyzer) lookupPkg(call *ast.CallExpr) string {
	if fn := a.calledFunc(call); fn != nil {
		return fn.Pkg().Path()
	}
	return ""
}

// calledFunc is the declared function a call names, nil when it does not resolve.
func (a *analyzer) calledFunc(call *ast.CallExpr) *types.Func {
	if a.info == nil {
		return nil
	}
	var fn *types.Func
	switch f := unparenExpr(call.Fun).(type) {
	case *ast.SelectorExpr:
		if sel := a.info.Selections[f]; sel != nil {
			fn, _ = sel.Obj().(*types.Func)
		} else {
			fn, _ = a.info.Uses[f.Sel].(*types.Func)
		}
	case *ast.Ident:
		fn, _ = a.info.Uses[f].(*types.Func)
	}
	if fn == nil || fn.Pkg() == nil {
		return nil
	}
	return fn.Origin()
}
