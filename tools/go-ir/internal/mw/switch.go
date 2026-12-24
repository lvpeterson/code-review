package mw

import (
	"go/ast"
	"go/token"
	"strings"
)

// Errors tested in a switch. A clause that is entered on a credential error, and what runs when an earlier clause
// matched only the nil error, is an error branch (state.e) as the branches of an if are. It never gives the proof of
// a definite finding (state.row).

// errSides: what a clause says about the error. in: its body runs with an error; after: when it does not match there
// is one; clear: it matches only when there is none. pe is after for any error, not only a credential one.
type errSides struct{ in, after, clear, pe bool }

// cases runs the clauses of an expression or type switch. tag is the switched value (nil without one).
func (a *analyzer) cases(states []state, body *ast.BlockStmt, tag ast.Expr, poison bool, fails func(*ast.CaseClause) bool) []state {
	type clause struct {
		cc      *ast.CaseClause
		body    []ast.Stmt
		err, pe bool // an error is certain here
		clear   bool
	}
	var list []clause
	var left errSides // what is known when no clause so far matched
	deflt := -1
	for i, c := range body.List {
		cc, ok := c.(*ast.CaseClause)
		if !ok {
			continue
		}
		cl := clause{cc: cc, body: clauseBody(body.List, i)}
		if cc.List == nil {
			deflt = len(list)
		} else {
			s := a.clauseErr(tag, cc, body.Lbrace)
			cl.err, cl.pe, cl.clear = s.in || left.after, left.pe, s.clear
			left.after, left.pe = left.after || s.after, left.pe || s.pe
		}
		list = append(list, cl)
	}
	none := a.branchesX(states, poison)
	if deflt >= 0 { // runs when no clause matches, wherever it is written
		list[deflt].err, list[deflt].pe = left.after, left.pe
	} else if left.after {
		none = mapStates(none, func(q state) state { q.e = true; return q })
	}
	out := noCase(none, deflt >= 0)
	for _, cl := range list {
		failed := fails(cl.cc) || cl.pe
		for _, st := range states {
			in := st
			in.pe = st.pe || (failed && !cl.clear)
			in.e = st.e || (cl.err && !cl.clear)
			for _, q := range a.caseStates([]state{in}, poison, cl.body) {
				q.pe = st.pe
				out = addState(out, q)
			}
		}
	}
	return out
}

// clauseBody is the body of clause i, followed by the next one when it ends in fallthrough.
func clauseBody(list []ast.Stmt, i int) []ast.Stmt {
	var out []ast.Stmt
	for ; i < len(list); i++ {
		cc, ok := list[i].(*ast.CaseClause)
		if !ok {
			break
		}
		n := len(cc.Body)
		if n > 0 {
			if b, ok := cc.Body[n-1].(*ast.BranchStmt); ok && b.Tok == token.FALLTHROUGH {
				out = append(out, cc.Body[:n-1]...)
				continue
			}
		}
		return append(out, cc.Body...)
	}
	return out
}

// clauseErr: at is where the switch begins. The error is the one of that place, whatever a clause before cc assigns.
func (a *analyzer) clauseErr(tag ast.Expr, cc *ast.CaseClause, at token.Pos) (s errSides) {
	if tag != nil && a.fd.text(unparenExpr(tag)) != "true" { // switch err { case nil: ... }, switch err.(type) { ... }
		cred, named := a.errOperand(tag)
		nils := 0
		for _, e := range cc.List {
			if a.fd.text(e) == "nil" {
				nils++
			}
		}
		return errSides{in: cred && nils < len(cc.List), after: cred && nils > 0,
			clear: (cred || named) && nils == len(cc.List), pe: named && nils > 0}
	}
	for _, e := range cc.List {
		text := a.fd.text(e)
		reads := a.readsRequest([]ast.Expr{e})
		ne, eq := false, false
		ms := nilCmpRE.FindAllStringSubmatch(text, -1)
		for _, m := range ms {
			s.pe = s.pe || (m[2] == "==" && errName(m[1]))
			if errName(m[1]) && a.isErrVar(m[1], at, reads) {
				ne, eq = ne || m[2] == "!=", eq || m[2] == "=="
			}
		}
		is, isNot := false, false
		for _, x := range a.errIs(text) {
			if a.isErrVar(x.name, at, reads) {
				is, isNot = is || !x.neg, isNot || x.neg
			}
		}
		or := strings.Contains(text, "||") || len(cc.List) > 1
		s.in = s.in || ne || is || (eq && or)
		s.after = s.after || eq || isNot || (ne && strings.Contains(text, "&&"))
		s.clear = eq && !ne && !is && !isNot && !or && len(ms) == 1
	}
	return s
}

type errIsTest struct {
	name string
	neg  bool
}

// errIs lists each errors.Is(err, X) and errors.As(err, &x) in the text of a test: true only on an error.
func (a *analyzer) errIs(text string) []errIsTest {
	var out []errIsTest
	for _, m := range errIsRE.FindAllStringSubmatch(text, -1) {
		if defaultName(a.imports[m[2]]) == "errors" {
			out = append(out, errIsTest{m[3], m[1] != ""})
		}
	}
	return out
}

// errName: a switch is often on the credential or on what was looked up with it (switch scheme { ... },
// case user == nil), so what it tests is an error only when it is called one.
func errName(name string) bool {
	if name == "e" {
		return true
	}
	for _, w := range words(name) {
		if w == "errs" || w == "errors" || strings.HasSuffix(w, "err") || strings.HasSuffix(w, "error") {
			return true // parseErr, perr, JWTErr, err2, but not userRole or headerRaw
		}
	}
	return false
}

// words splits a name at capitals, digits and underscores, in lower case (_NAME_TOKEN_RE of the front end).
func words(name string) []string {
	var out []string
	kind := func(c byte) int {
		switch {
		case c >= 'A' && c <= 'Z':
			return 1
		case c >= 'a' && c <= 'z':
			return 2
		case c >= '0' && c <= '9':
			return 3
		}
		return 0
	}
	start := 0
	for i := 1; i <= len(name); i++ {
		if i < len(name) {
			was, is := kind(name[i-1]), kind(name[i])
			acronymEnd := was == 1 && is == 1 && i+1 < len(name) && kind(name[i+1]) == 2
			if (was == is || (was == 1 && is == 2)) && !acronymEnd {
				continue
			}
		}
		if kind(name[start]) != 0 {
			out = append(out, strings.ToLower(name[start:i]))
		}
		start = i
	}
	return out
}

// errOperand: the switched value is an error variable, or errors.Unwrap (or the like) of one. cred: the error comes
// from a credential call; named: it is called an error.
func (a *analyzer) errOperand(e ast.Expr) (cred, named bool) {
	e = unparenExpr(e)
	if call, ok := e.(*ast.CallExpr); ok && len(call.Args) == 1 {
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
			if id, ok := sel.X.(*ast.Ident); ok && defaultName(a.imports[id.Name]) == "errors" {
				e = unparenExpr(call.Args[0])
			}
		}
	}
	id, ok := e.(*ast.Ident)
	if !ok {
		return false, false
	}
	named = errName(id.Name)
	return named && a.isErrVar(id.Name, id.Pos(), a.readsRequest([]ast.Expr{id})), named
}

// typeSwitchOperand is x of switch y := x.(type).
func typeSwitchOperand(s *ast.TypeSwitchStmt) ast.Expr {
	var e ast.Expr
	switch x := s.Assign.(type) {
	case *ast.ExprStmt:
		e = x.X
	case *ast.AssignStmt:
		if len(x.Rhs) == 1 {
			e = x.Rhs[0]
		}
	}
	if t, ok := unparenExpr(e).(*ast.TypeAssertExpr); ok {
		return t.X
	}
	return nil
}

// givenCopy: the call gets a copy of the gin context (and not the context itself too).
func (a *analyzer) givenCopy(call *ast.CallExpr) bool {
	if a.minKind != 2 {
		return false
	}
	copied := false
	for _, x := range call.Args {
		if copiedCtx(x, a.fd, call.Pos()) {
			copied = true
		} else if id, ok := unparenExpr(x).(*ast.Ident); ok && a.ctxNames[id.Name] {
			return false
		}
	}
	return copied
}

// copiedCtx: e is x.Copy(), or a variable whose latest assignment before pos, in a block that holds pos, is x.Copy()
// or such a variable.
// gin: aborting a copy of the context does not stop the chain of the request.
func copiedCtx(e ast.Expr, fd *fileData, pos token.Pos) bool {
	if e == nil {
		return false
	}
	e = unparenExpr(e)
	if isCopyCall(e) {
		return true
	}
	id, ok := e.(*ast.Ident)
	if !ok || fd == nil || fd.file == nil {
		return false
	}
	var last ast.Expr // what the latest assignment gives it
	ast.Inspect(fd.file, func(n ast.Node) bool {
		if n == nil || n.Pos() > pos || pos >= n.End() {
			return false
		}
		var stmts []ast.Stmt
		switch b := n.(type) {
		case *ast.FuncDecl, *ast.FuncLit: // a parameter hides what an outer block assigned
			if declares(n, id.Name) {
				last = nil
			}
		case *ast.BlockStmt:
			stmts = b.List
		case *ast.IfStmt:
			stmts = []ast.Stmt{b.Init}
		case *ast.SwitchStmt:
			stmts = []ast.Stmt{b.Init}
		case *ast.TypeSwitchStmt:
			stmts = []ast.Stmt{b.Init}
		case *ast.CaseClause:
			stmts = b.Body
		case *ast.CommClause:
			stmts = b.Body
		}
		for _, s := range stmts {
			if s == nil || s.End() > pos {
				continue
			}
			switch s.(type) {
			case *ast.AssignStmt, *ast.DeclStmt:
			default:
				continue
			}
			eachAssign(s, func(names []string, right []ast.Expr, _ token.Pos) {
				for i, nm := range names {
					if nm == id.Name {
						last = nil
						if i < len(right) {
							last = right[i]
						}
					}
				}
			})
		}
		return true
	})
	return last != nil && copiedCtx(last, fd, last.Pos())
}

func isCopyCall(e ast.Expr) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok || len(call.Args) > 0 {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "Copy"
}

func declares(fn ast.Node, name string) bool {
	var ft *ast.FuncType
	switch f := fn.(type) {
	case *ast.FuncDecl:
		ft = f.Type
	case *ast.FuncLit:
		ft = f.Type
	}
	if ft == nil || ft.Params == nil {
		return false
	}
	for _, p := range ft.Params.List {
		for _, id := range p.Names {
			if id.Name == name {
				return true
			}
		}
	}
	return false
}
