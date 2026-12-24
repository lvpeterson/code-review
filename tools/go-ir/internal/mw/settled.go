package mw

import (
	"go/ast"
	"go/token"
)

// errors.Is and errors.As on a credential error. The branch where such a test is true is an error branch, unless a later
// test decides about the error (settled). See err_is, settled and left_branch of the front end.

type errIsTest struct {
	name string
	neg  bool
}

// errIs lists each errors.Is(err, X) and errors.As(err, &x) a condition is made of: such a test is true only on an
// error, so without a negation there is one where the condition holds.
func (a *analyzer) errIs(e ast.Expr) []errIsTest {
	flipped := func(in []errIsTest, flip bool) []errIsTest {
		for i := range in {
			in[i].neg = in[i].neg != flip
		}
		return in
	}
	switch x := unparenExpr(e).(type) {
	case *ast.UnaryExpr:
		if x.Op == token.NOT {
			return flipped(a.errIs(x.X), true)
		}
	case *ast.BinaryExpr:
		switch x.Op {
		case token.LAND, token.LOR:
			return append(a.errIs(x.X), a.errIs(x.Y)...)
		case token.EQL, token.NEQ:
			for _, p := range [][2]ast.Expr{{x.X, x.Y}, {x.Y, x.X}} {
				if lit := a.fd.text(unparenExpr(p[1])); lit == "true" || lit == "false" {
					return flipped(a.errIs(p[0]), (x.Op == token.EQL) != (lit == "true"))
				}
			}
		}
	case *ast.CallExpr:
		sel, ok := x.Fun.(*ast.SelectorExpr)
		if !ok || len(x.Args) != 2 || (sel.Sel.Name != "Is" && sel.Sel.Name != "As") {
			return nil
		}
		id, ok := sel.X.(*ast.Ident)
		if !ok {
			return nil
		}
		if n := defaultName(a.imports[id.Name]); n != "errors" && n != "xerrors" {
			return nil
		}
		if v, ok := unparenExpr(x.Args[0]).(*ast.Ident); ok {
			return []errIsTest{{v.Name, a.fd.text(x.Args[1]) == "nil"}} // Is(err, nil) is err == nil
		}
	}
	return nil
}

// assigned gives the names and the right side of an assignment.
func assigned(n ast.Node) (names []string, rhs []ast.Expr) {
	switch x := n.(type) {
	case *ast.AssignStmt:
		for _, l := range x.Lhs {
			if id, ok := l.(*ast.Ident); ok {
				names = append(names, id.Name)
			}
		}
		return names, x.Rhs
	case *ast.ValueSpec:
		for _, id := range x.Names {
			names = append(names, id.Name)
		}
		return names, x.Values
	}
	return nil, nil
}

func usesAny(names map[string]bool, es ...ast.Expr) bool {
	found := false
	for _, e := range es {
		if e == nil || len(names) == 0 {
			continue
		}
		ast.Inspect(e, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && names[id.Name] {
				found = true
			}
			return !found
		})
	}
	return found
}

// comparesNil: name is compared with nil somewhere in e.
func (a *analyzer) comparesNil(name string, e ast.Expr) bool {
	found := false
	if e == nil {
		return false
	}
	ast.Inspect(e, func(n ast.Node) bool {
		if b, ok := n.(*ast.BinaryExpr); ok && (b.Op == token.EQL || b.Op == token.NEQ) {
			l, r := a.fd.text(unparenExpr(b.X)), a.fd.text(unparenExpr(b.Y))
			found = found || (l == name && r == "nil") || (l == "nil" && r == name)
		}
		return !found
	})
	return found
}

// decides: s is an if or a switch that compares the error with nil or tests one of names.
func (a *analyzer) decides(s ast.Node, name string, names map[string]bool) bool {
	clauses := func(b *ast.BlockStmt) bool {
		for _, c := range b.List {
			if cc, ok := c.(*ast.CaseClause); ok {
				for _, e := range cc.List {
					if usesAny(names, e) || a.comparesNil(name, e) {
						return true
					}
				}
			}
		}
		return false
	}
	switch x := s.(type) {
	case *ast.IfStmt:
		if usesAny(names, x.Cond) || a.comparesNil(name, x.Cond) {
			return true
		}
		alt, ok := x.Else.(*ast.IfStmt)
		return ok && a.decides(alt, name, names)
	case *ast.SwitchStmt:
		return usesAny(names, x.Tag) || (x.Tag != nil && a.fd.text(unparenExpr(x.Tag)) == name) || clauses(x.Body)
	case *ast.TypeSwitchStmt:
		e := typeSwitchOperand(x)
		return e != nil && (usesAny(names, e) || a.fd.text(unparenExpr(e)) == name)
	}
	return false
}

// settled: what a branch of errors.Is(name, X) leaves open is decided by a later test: after the branch (its statements
// are body) the error is compared with nil, or a value the branch put in place is tested. s is the if or switch. An
// error that is set to nil in the branch, or replaced before the test, is not decided.
func (a *analyzer) settled(name string, s ast.Stmt, body []ast.Stmt) bool {
	names := map[string]bool{}
	add := func(list []string) {
		for _, n := range list {
			if n != "_" {
				names[n] = true
			}
		}
	}
	done, res := false, false
	for _, st := range body {
		ast.Inspect(st, func(n ast.Node) bool {
			if done {
				return false
			}
			if _, lit := n.(*ast.FuncLit); lit {
				return false
			}
			lhs, rhs := assigned(n)
			if len(rhs) > 0 {
				for _, l := range lhs {
					if l == name && len(rhs) == 1 && a.fd.text(rhs[0]) == "nil" {
						done = true
						return false
					}
				}
				if madeOfSomething(rhs) {
					add(lhs)
				}
			}
			if len(names) > 0 && n != nil && a.decides(n, name, names) {
				done, res = true, true
			}
			return !done
		})
		if done {
			return res
		}
	}
	for _, list := range a.laterStmts(s) {
		for _, st := range list {
			var inits []ast.Node
			switch x := st.(type) {
			case *ast.IfStmt:
				inits = append(inits, x.Init)
			case *ast.SwitchStmt:
				inits = append(inits, x.Init)
			case *ast.TypeSwitchStmt:
				inits = append(inits, x.Init)
			case *ast.DeclStmt:
				if d, ok := x.Decl.(*ast.GenDecl); ok {
					for _, sp := range d.Specs {
						inits = append(inits, sp)
					}
				}
			default:
				inits = append(inits, st)
			}
			for _, n := range inits {
				lhs, rhs := assigned(n)
				if usesAny(names, rhs...) {
					add(lhs)
					continue
				}
				for _, l := range lhs {
					if l == name && !names[name] {
						return false
					}
				}
			}
			if a.decides(st, name, names) {
				return true
			}
			if _, ok := st.(*ast.ReturnStmt); ok {
				return false
			}
		}
	}
	return false
}

func (a *analyzer) allSettled(names map[string]bool, s ast.Stmt, body []ast.Stmt) bool {
	for n := range names {
		if !a.settled(n, s, body) {
			return false
		}
	}
	return true
}

// madeOfSomething: not only literals, true, false and nil.
func madeOfSomething(rhs []ast.Expr) bool {
	found := false
	for _, e := range rhs {
		ast.Inspect(e, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CallExpr:
				found = true
			case *ast.Ident:
				found = found || (x.Name != "true" && x.Name != "false" && x.Name != "nil")
			}
			return !found
		})
	}
	return found
}

// laterStmts gives, innermost first, the statements that follow s and each statement that holds it.
func (a *analyzer) laterStmts(s ast.Stmt) [][]ast.Stmt {
	var stack, path []ast.Node
	ast.Inspect(a.work, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		if path != nil {
			return false
		}
		stack = append(stack, n)
		if n == ast.Node(s) {
			path = append([]ast.Node(nil), stack...)
		}
		return true
	})
	var out [][]ast.Stmt
	for i := len(path) - 1; i > 0; i-- {
		var list []ast.Stmt
		switch p := path[i-1].(type) {
		case *ast.BlockStmt:
			list = p.List
		case *ast.CaseClause:
			list = p.Body
		case *ast.CommClause:
			list = p.Body
		}
		for j, st := range list {
			if ast.Node(st) == path[i] {
				if _, clause := st.(*ast.CaseClause); !clause {
					out = append(out, list[j+1:])
				}
			}
		}
	}
	return out
}

// leftBranch is state q at the end of a branch that was entered in state st: the mark of a settled errors.Is branch
// ends there, unless next ran in it.
func leftBranch(q, st state) state {
	q.e = q.e || (q.ei && !st.ei && q.n && !st.n)
	q.ei = st.ei
	return q
}
