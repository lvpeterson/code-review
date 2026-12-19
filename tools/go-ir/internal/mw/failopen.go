package mw

import (
	"go/ast"
	"go/token"
	"go/types"
)

// isLookupCall reports whether call resolves, by type, to a token parse or session lookup (a row of the identity
// table with verified_by, or of auth_lookups). A call the types do not resolve is not one: the proof needs them.
func (a *analyzer) isLookupCall(call *ast.CallExpr) bool {
	if a.info == nil {
		return false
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
		return false
	}
	fn = fn.Origin()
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
	eachAssign(work, func(names []string, right []ast.Expr, _ token.Pos) {
		if len(right) == 0 || len(names) == 0 {
			return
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
}
