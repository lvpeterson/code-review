package mw

import (
	"go/ast"
	"go/token"
	"regexp"
	"sort"
	"strings"
)

// errors.Is(err, X), errors.As and err == ErrX that do not hold say only that err is not X: every other error is still
// there. The path keeps a mark (state.lo) in the table of the errors.Is marks: the name is "=" + variable, with the
// values that came with the error, the call, and whether it is a token parse. The mark goes where the path shows that
// err is nil, or that such a value is good. When the error is replaced, the name becomes "#" + variable, which no test
// of the new one matches. A path that reaches next with a mark lets every other error through (state.ln).

// oneErrorReason is the reason of that verdict. languages/go/facts.py has the same text.
const oneErrorReason = "only one kind of error is denied"

var onlyNamedErrRE = regexp.MustCompile(`(?:^|\.)(?:[Ee]rr[A-Z]\w*|EOF|Nil)$`) // sql.ErrNoRows, io.EOF, ErrExpired, redis.Nil

// latch: q reaches next or leaves a block early, so with a mark in lo every other error goes this way too.
func latch(q state) state {
	q.ln = q.ln || (q.lo != "" && !q.vl)
	return q
}

// assignment is one assignment that lose saw.
type assignment struct {
	name    string
	never   bool // in a function literal, or an address
	at, end token.Pos
	names   []string
	rhs     []ast.Expr
}

// replaced is the lo mark m after the assignments sets: without the values set again, and unclearable by name when the
// error is one of them, unless its new value is non-nil or comes from another check of the credential.
func (a *analyzer) replaced(m errMark, sets []assignment) errMark {
	name := m.name[1:]
	with := map[string]bool{}
	for n := range m.with {
		with[n] = true
	}
	for _, x := range sets {
		if x.name != name && !with[x.name] {
			continue
		}
		if !x.never {
			again := false
			for _, n := range x.names {
				again = again || n == name
			}
			// a value of the error is set again with it: a retry. Set alone, it says nothing about that error
			if again && (a.stillError(x.rhs) || (oneCall(x.rhs) && a.readsCred(x.rhs) &&
				(a.verifies(name, x.end) || a.calleeOf(name, x.end) == m.callee))) {
				continue
			}
		}
		if x.name == name {
			m.name = "#" + name
		} else {
			delete(with, x.name)
		}
	}
	m.with = with
	return m
}

// notX is a leaf for shows: the part having this value shows that name is not one specific error. cookie: only
// http.ErrNoCookie counts, the one error r.Cookie returns, so that not being it means there is no error.
func (a *analyzer) notX(name string, cookie bool) func(ast.Expr, bool) bool {
	var leaf func(ast.Expr, bool) bool
	leaf = func(e ast.Expr, truth bool) bool {
		switch x := e.(type) {
		case *ast.BinaryExpr:
			if x.Op != token.EQL && x.Op != token.NEQ {
				return false
			}
			for _, p := range [][2]ast.Expr{{x.X, x.Y}, {x.Y, x.X}} {
				l, r := unparenExpr(p[0]), unparenExpr(p[1])
				text := a.fd.text(r)
				if text == "true" || text == "false" {
					return a.shows(l, truth == ((x.Op == token.EQL) == (text == "true")), leaf, nil)
				}
				if a.fd.text(l) == name && a.namedErr(r) {
					return (x.Op == token.NEQ) == truth && (!cookie || strings.HasSuffix(text, "ErrNoCookie"))
				}
			}
		case *ast.CallExpr:
			sel, ok := x.Fun.(*ast.SelectorExpr)
			if truth || !ok || len(x.Args) != 2 || (sel.Sel.Name != "Is" && sel.Sel.Name != "As") {
				return false // a test in the arguments of another call is not one
			}
			for _, t := range a.errIs(x) {
				if t.name == name && !t.neg {
					return !cookie || strings.HasSuffix(a.fd.text(x.Args[1]), "ErrNoCookie")
				}
			}
		}
		return false
	}
	return leaf
}

func (a *analyzer) namedErr(e ast.Expr) bool {
	switch unparenExpr(e).(type) {
	case *ast.Ident, *ast.SelectorExpr:
		text := a.fd.text(unparenExpr(e))
		_, local := a.cassign[text]
		return !local && onlyNamedErrRE.MatchString(text)
	}
	return false
}

// credErrors are the names under exprs that hold a credential error at pos.
func (a *analyzer) credErrors(exprs []ast.Expr, pos token.Pos, reads bool) []string {
	names := map[string]bool{}
	for _, e := range exprs {
		ast.Inspect(e, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok {
				names[id.Name] = true
			}
			return true
		})
	}
	var out []string
	for n := range names {
		if a.isErrVar(n, pos, reads) {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// oneMark is the number of the lo mark of the credential error name at pos.
func (a *analyzer) oneMark(name string, pos token.Pos) int {
	m := errMark{name: "=" + name, with: a.cameWith(name, pos), callee: a.calleeOf(name, pos)}
	if strings.HasPrefix(m.callee, "Parse") {
		// a token parse returns the token with its error: a nil test of it says nothing
		v, _ := a.lastSet(name, pos)
		call := v.rhs[0].(*ast.CallExpr)
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
			if id, isID := sel.X.(*ast.Ident); isID && a.imports[id.Name] != "" {
				m.token = a.isLookupCall(call)
			} else {
				m.token = m.callee == "Parse" || m.callee == "ParseWithClaims" || m.callee == "ParseSigned"
			}
		}
	}
	return a.addErrMark(m)
}

// loClears: does the lo mark m go where cond has the value truth: err is nil, or a value that came with it is good?
func (a *analyzer) loClears(m errMark, cond ast.Expr, truth bool) bool {
	valid := func(e ast.Expr, value bool) bool {
		sel, ok := e.(*ast.SelectorExpr)
		return ok && value && sel.Sel.Name == "Valid" && m.with[a.fd.text(sel.X)]
	}
	if a.shows(cond, truth, valid, nil) || (m.name[0] == '=' && a.shows(cond, truth, a.nilLeaf(m.name[1:]), nil)) {
		return true
	}
	if m.token {
		return false
	}
	rooted := func(e ast.Expr) bool {
		for {
			sel, ok := e.(*ast.SelectorExpr)
			if !ok {
				break
			}
			e = sel.X
		}
		id, ok := e.(*ast.Ident)
		return ok && m.with[id.Name]
	}
	var good func(ast.Expr, bool) bool
	good = func(e ast.Expr, value bool) bool { // user != nil, ok, user.ID != ""
		switch x := e.(type) {
		case *ast.Ident, *ast.SelectorExpr:
			return value && rooted(e) && !badTestRE.MatchString(a.fd.text(e))
		case *ast.BinaryExpr:
			for _, p := range [][2]ast.Expr{{x.X, x.Y}, {x.Y, x.X}} {
				l, r := unparenExpr(p[0]), a.fd.text(unparenExpr(p[1]))
				length := false
				if call, ok := l.(*ast.CallExpr); ok && a.fd.text(call.Fun) == "len" {
					for _, arg := range call.Args {
						length = length || rooted(arg)
					}
				}
				cmp := x.Op == token.EQL || x.Op == token.NEQ
				if cmp && (r == "true" || r == "false") {
					return a.shows(l, value == ((x.Op == token.EQL) == (r == "true")), good, nil)
				}
				if cmp && (r == "nil" || r == `""` || r == "``" || r == "0") && (rooted(l) || length) {
					return value == (x.Op == token.NEQ)
				}
				if x.Op == token.GTR && p[0] == x.X && length && r == "0" {
					return value
				}
			}
		}
		return false
	}
	return a.shows(cond, truth, good, nil)
}
