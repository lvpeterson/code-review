package mw

import (
	"go/ast"
	"go/token"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// errors.Is and errors.As on a credential error. The branch where such a test holds is an error branch, but a later test
// of the error may still deny. The path keeps a mark (state.ei) from there on, with the variable, the if or switch, and
// the values that came with the error and are replaced in the branch. The mark goes where the path shows that the error is
// nil. A path that reaches next with a mark is an error path, and so is one on which the error is set to something else.
// See marks, lose and nil_when of the front end.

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
		case token.EQL, token.NEQ: // a test in another operand is taken as written, below
			for _, p := range [][2]ast.Expr{{x.X, x.Y}, {x.Y, x.X}} {
				if lit := a.fd.text(unparenExpr(p[1])); lit == "true" || lit == "false" {
					return flipped(a.errIs(p[0]), (x.Op == token.EQL) != (lit == "true"))
				}
			}
		}
	case *ast.CallExpr:
		sel, ok := x.Fun.(*ast.SelectorExpr)
		if !ok || len(x.Args) != 2 || (sel.Sel.Name != "Is" && sel.Sel.Name != "As") {
			break
		}
		id, ok := sel.X.(*ast.Ident)
		if !ok {
			break
		}
		if n := defaultName(a.imports[id.Name]); n != "errors" && n != "xerrors" {
			break
		}
		if v, ok := unparenExpr(x.Args[0]).(*ast.Ident); ok {
			return []errIsTest{{v.Name, a.fd.text(x.Args[1]) == "nil"}} // Is(err, nil) is err == nil
		}
		return nil
	}
	var out []errIsTest // in the arguments of another call, or in a function literal: taken as written
	top := unparenExpr(e)
	ast.Inspect(top, func(n ast.Node) bool {
		if x, ok := n.(ast.Expr); ok && n != ast.Node(top) {
			out = append(out, a.errIs(x)...)
			return false
		}
		return true
	})
	return out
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

type errMark struct {
	name  string
	s     ast.Stmt // the if or switch, nil once the path has left it
	body  token.Pos
	with  map[string]bool // values that came with the error
	fresh map[string]bool // those of them that are replaced in the branch
	// of a lo mark (only.go)
	callee string
	token  bool
}

type withNames struct {
	pos   token.Pos
	names []string
}

// cameWith gives the names that the last assignment to name before pos sets with it.
func (a *analyzer) cameWith(name string, pos token.Pos) map[string]bool {
	out := map[string]bool{}
	var last []string
	for _, w := range a.beside[name] {
		if w.pos > pos {
			break
		}
		last = w.names
	}
	for _, n := range last {
		if n != name && n != "_" {
			out[n] = true
		}
	}
	return out
}

func oneCall(rhs []ast.Expr) bool {
	if len(rhs) != 1 {
		return false
	}
	_, ok := rhs[0].(*ast.CallExpr)
	return ok
}

func mentions(names map[string]bool, es ...ast.Expr) bool {
	found := false
	for _, e := range es {
		ast.Inspect(e, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && names[id.Name] {
				found = true
			}
			return !found
		})
	}
	return found
}

// mark adds to ei the marks of a branch (statements body) of s, where errors.Is of names holds.
func (a *analyzer) mark(ei string, names map[string]bool, s ast.Stmt, body []ast.Stmt) string {
	repairs := false // the branch sets something: a failed validity test there may be made good
	for _, st := range body {
		ast.Inspect(st, func(n ast.Node) bool {
			if as, ok := n.(*ast.AssignStmt); ok && as.Tok != token.DEFINE {
				repairs = true
			}
			_, lit := n.(*ast.FuncLit)
			return !lit
		})
	}
	for name := range names {
		if name[0] == '!' && repairs {
			continue
		}
		m := errMark{name: name, s: s, with: a.cameWith(name, s.Pos()), fresh: map[string]bool{}}
		if len(body) > 0 {
			m.body = body[0].Pos()
		}
		for _, st := range body {
			as, ok := st.(*ast.AssignStmt)
			if !ok || as.Tok != token.ASSIGN {
				continue
			}
			lhs, rhs := assigned(as)
			if len(lhs) != len(as.Lhs) || !(oneCall(rhs) || (len(lhs) == 1 && a.readsRequest(rhs))) ||
				mentions(map[string]bool{name: true}, rhs...) {
				continue
			}
			dropped := false
			for _, l := range lhs {
				dropped = dropped || l == "_"
			}
			for _, l := range lhs {
				if m.with[l] && !dropped {
					m.fresh[l] = true
				}
			}
		}
		ei = addMark(ei, a.addErrMark(m))
	}
	return ei
}

func sameNames(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for n := range a {
		if !b[n] {
			return false
		}
	}
	return true
}

// left gives the states after the if or switch s (nil: a loop). Where s set a mark only matters inside, so equal ones become one; when
// there are still very many, a marked path counts as an error path, which bounds the work.
func (a *analyzer) left(states []state, s ast.Stmt) []state {
	out := mapStates(states, func(q state) state {
		ei := ""
		for _, m := range a.marksOf(q.ei) {
			if m.s == nil || (s != nil && m.s.Pos() >= s.Pos()) { // else it was set by an if around s
				m.s, m.body = nil, token.NoPos
			}
			ei = addMark(ei, a.addErrMark(m))
		}
		q.ei = ei
		return q
	})
	if len(out) <= 64 {
		return out
	}
	return mapStates(out, func(q state) state {
		q.e, q.ei = q.e || q.ei != "", ""
		q = latch(q)
		q.lo = ""
		return q
	})
}

func loopEnd(states []state) []state {
	return mapStates(states, func(q state) state { q.ct = false; return q })
}

func (a *analyzer) addErrMark(m errMark) int {
	for i, x := range a.marks {
		if x.name == m.name && x.s == m.s && x.body == m.body && sameNames(x.with, m.with) && sameNames(x.fresh, m.fresh) &&
			x.callee == m.callee && x.token == m.token {
			return i
		}
	}
	a.marks = append(a.marks, m)
	return len(a.marks) - 1
}

// addMark keeps the numbers in order, so that two states with the same marks are equal.
func addMark(ei string, n int) string {
	out, done := "", false
	for _, f := range strings.Fields(ei) {
		x, _ := strconv.Atoi(f)
		if !done && n <= x {
			out, done = out+strconv.Itoa(n)+" ", true
		}
		if x != n {
			out += f + " "
		}
	}
	if !done {
		out += strconv.Itoa(n) + " "
	}
	return out
}

func (a *analyzer) marksOf(ei string) []errMark {
	var out []errMark
	for _, f := range strings.Fields(ei) {
		x, _ := strconv.Atoi(f)
		out = append(out, a.marks[x])
	}
	return out
}

// unmark is ei without the marks that gone accepts.
func (a *analyzer) unmark(ei string, gone func(errMark) bool) string {
	out := ""
	for _, f := range strings.Fields(ei) {
		x, _ := strconv.Atoi(f)
		if !gone(a.marks[x]) {
			out += f + " "
		}
	}
	return out
}

var (
	newErrRE   = regexp.MustCompile(`^(?:errors\.New|fmt\.Errorf)\s*\(`)
	namedErrRE = regexp.MustCompile(`(?:^|\.)[Ee]rr[A-Z]\w*$`)
)

// stillError: an error made on the spot (errors.New, fmt.Errorf) or a named one (ErrExpired), so not nil.
func (a *analyzer) stillError(rhs []ast.Expr) bool {
	if len(rhs) != 1 {
		return false
	}
	text := a.fd.text(rhs[0])
	switch rhs[0].(type) {
	case *ast.CallExpr:
		return newErrRE.MatchString(text)
	case *ast.Ident, *ast.SelectorExpr:
		_, local := a.cassign[text]
		return !local && namedErrRE.MatchString(text)
	}
	return false
}

// lose gives the states after nodes ran: a marked error that is replaced (or whose address is taken) is lost for good,
// unless the branch itself puts the result of one more call with the credential there.
func (a *analyzer) lose(states []state, nodes ...ast.Node) []state {
	marked := false
	for _, q := range states {
		marked = marked || q.ei != "" || q.lo != ""
	}
	if !marked {
		return states
	}
	var sets []assignment
	var walk func(n ast.Node, inner bool)
	walk = func(root ast.Node, inner bool) {
		ast.Inspect(root, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.FuncLit:
				if !inner {
					walk(x.Body, true)
					return false
				}
			case *ast.AssignStmt, *ast.ValueSpec:
				lhs, rhs := assigned(x)             // var err error hides the marked one
				at, end := token.NoPos, token.NoPos // a range may have no variables, and then Pos would panic
				if len(rhs) > 0 {
					at, end = x.Pos(), x.End()
				}
				for _, l := range lhs {
					sets = append(sets, assignment{l, inner, at, end, lhs, rhs})
				}
			case *ast.UnaryExpr:
				if id, ok := unparenExpr(x.X).(*ast.Ident); ok && x.Op == token.AND {
					sets = append(sets, assignment{name: id.Name, never: true})
				}
			}
			return true
		})
	}
	for _, n := range nodes {
		if !isNilNode(n) {
			walk(n, false)
		}
	}
	return mapStates(states, func(q state) state {
		for _, m := range a.marksOf(q.ei) {
			for _, x := range sets {
				if x.name != m.name {
					continue
				}
				again := false
				if !x.never && m.s != nil && m.s.Pos() <= x.at && x.at < m.s.End() {
					again = a.stillError(x.rhs)
					if oneCall(x.rhs) && !again {
						again = a.readsCred(x.rhs)
						for _, l := range x.names {
							again = again || m.with[l]
						}
					}
				}
				q.e = q.e || !again
			}
		}
		lo := ""
		for _, m := range a.marksOf(q.lo) {
			lo = addMark(lo, a.addErrMark(a.replaced(m, sets)))
		}
		q.lo = lo
		return q
	})
}

func isNilNode(n ast.Node) bool {
	switch x := n.(type) {
	case nil:
		return true
	case ast.Expr:
		return x == nil
	case ast.Stmt:
		return x == nil
	}
	return false
}

// follow is what is known of the variables already followed by shows; empty: tested for "" or nil, not for true.
type follow map[followKey]bool
type followKey struct {
	name  string
	empty bool
}

// shows: does e being truth show what leaf(part, truth of that part) accepts? stored nil: do not follow variables (see
// given).
func (a *analyzer) shows(e ast.Expr, truth bool, leaf func(ast.Expr, bool) bool, stored follow) bool {
	e = unparenExpr(e)
	if e == nil {
		return false
	}
	bin, _ := e.(*ast.BinaryExpr)
	if x, ok := e.(*ast.UnaryExpr); ok && x.Op == token.NOT {
		return a.shows(x.X, !truth, leaf, stored)
	}
	if bin != nil && (bin.Op == token.LAND || bin.Op == token.LOR) {
		l, r := a.shows(bin.X, truth, leaf, stored), a.shows(bin.Y, truth, leaf, stored)
		if (bin.Op == token.LAND) == truth {
			return l || r
		}
		return l && r
	}
	if leaf(e, truth) {
		return true
	}
	if stored == nil {
		return false
	}
	if id, ok := e.(*ast.Ident); ok {
		return truth && a.given(id.Name, false, leaf, stored)
	}
	if bin != nil && ((bin.Op == token.NEQ && truth) || (bin.Op == token.EQL && !truth)) { // role != ""
		for _, p := range [][2]ast.Expr{{bin.X, bin.Y}, {bin.Y, bin.X}} {
			id, ok := unparenExpr(p[0]).(*ast.Ident)
			if t := a.fd.text(unparenExpr(p[1])); ok && id.Name != "nil" && (t == "nil" || t == `""`) {
				return a.given(id.Name, true, leaf, stored)
			}
		}
	}
	return false
}

// given: does the variable name being true (empty: being neither nil nor "") show what leaf accepts? Every assignment
// of such a value shows it, or stands where it is shown.
func (a *analyzer) given(name string, empty bool, leaf func(ast.Expr, bool) bool, stored follow) bool {
	key := followKey{name, empty}
	if v, ok := stored[key]; ok {
		return v
	}
	stored[key] = false // while it is being followed
	all, some := !a.addrTaken[name], false
	for _, v := range a.setAt[name] {
		single := v.n == 1 && len(v.rhs) == 1
		if single {
			t := a.fd.text(v.rhs[0])
			if (empty && (t == "nil" || t == `""`)) || (!empty && t == "false") {
				continue
			}
		}
		some = true
		all = all && ((single && !empty && a.shows(v.rhs[0], true, leaf, stored)) || a.placed(v.rhs[0], leaf, stored))
	}
	stored[key] = all && some
	return stored[key]
}

// placed: does n stand where leaf is shown: in a branch of an if or a case, or after an if that leaves otherwise?
func (a *analyzer) placed(n ast.Node, leaf func(ast.Expr, bool) bool, stored follow) bool {
	for n != a.work {
		if _, lit := n.(*ast.FuncLit); lit {
			return false
		}
		up := a.parents[n]
		var list []ast.Stmt
		switch x := up.(type) {
		case nil:
			return false
		case *ast.IfStmt:
			if (n == ast.Node(x.Body) && a.shows(x.Cond, true, leaf, stored)) ||
				(x.Else != nil && n == ast.Node(x.Else) && a.shows(x.Cond, false, leaf, stored)) {
				return true
			}
		case *ast.CaseClause:
			list = x.Body
			body, _ := a.parents[up].(*ast.BlockStmt)
			sw, _ := a.parents[body].(*ast.SwitchStmt)
			if sw != nil && sw.Tag == nil && len(x.List) > 0 && n.Pos() > x.Colon {
				all := true
				for _, e := range x.List {
					all = all && a.shows(e, true, leaf, stored)
				}
				if all {
					return true
				}
			}
		case *ast.CommClause:
			list = x.Body
		case *ast.BlockStmt:
			list = x.List
		}
		for _, prev := range list {
			if ast.Node(prev) == n {
				break
			}
			if s, ok := prev.(*ast.IfStmt); ok && s.Else == nil && len(s.Body.List) > 0 {
				leaves := false
				switch last := s.Body.List[len(s.Body.List)-1].(type) {
				case *ast.ReturnStmt:
					leaves = true
				case *ast.BranchStmt:
					leaves = last.Tok == token.CONTINUE || last.Tok == token.BREAK
				}
				if leaves && a.shows(s.Cond, false, leaf, stored) {
					return true
				}
			}
		}
		n = up
	}
	return false
}

// setVal is one assignment to a name: the i-th of n names on the left of rhs.
type setVal struct {
	end  token.Pos
	i, n int
	rhs  []ast.Expr
}

func (a *analyzer) addSet(name string, v setVal) {
	l := append(a.setAt[name], v)
	sort.SliceStable(l, func(i, j int) bool { return l[i].end < l[j].end })
	a.setAt[name] = l
}

func (a *analyzer) lastSet(name string, pos token.Pos) (v setVal, ok bool) {
	for _, x := range a.setAt[name] {
		if x.end > pos {
			break
		}
		v, ok = x, true
	}
	return
}

var (
	// a test with such a name looks at the form of a value, or at something other than the login
	weakRE = regexp.MustCompile(`(?i)format|syntax|length|prefix|scheme|bearer|email|origin|csrf|limit|visit|seen|split|strip|trim|^cut|extract`)
	// a call that only reads the credential from the request: its error says that there is none, nil says nothing
	readRE = regexp.MustCompile(`(?i)(?:cookie|header|bearer|bearertoken|rawtoken|tokenstring|token_?from\w+)$|^extract|^(?:get|read)\w*(?:token|key|credentials?)$`)
	// finds the account a name belongs to, which does not check the password or token
	accountRE = regexp.MustCompile(`(?i)^(?:find|get|load|lookup|fetch|query|select|read)\w*(?:user|account|member|client|customer|principal|byname|byusername|byemail|bylogin|byid)s?$`)
	// a test of such a name is about what the user may do or what a value looks like, not about the credential
	roleRE = regexp.MustCompile(`(?i)role|permission|scope`)
	softRE = regexp.MustCompile(`(?i)role|permission|scope|allowed|authoriz|\.\w*verified$`)
	// a call of such a name may check the login
	loginRE         = regexp.MustCompile(`(?i)session|token|user|account|member|principal|identity|login|auth|apikey|whoami`)
	authorizationRE = regexp.MustCompile(`(?i)authorization`)
	// reads one value straight from the request
	requestReadRE = regexp.MustCompile(`(?:Header|Query\(\)|Form)\.(?:Get|Values)$|\.(?:GetHeader|Query|DefaultQuery|FormValue|PostForm|DefaultPostForm|PostFormValue|Cookie|Param)$`)
	// a call of which no error says that the credential is good, and names that say otherwise
	verifyRE     = regexp.MustCompile(`(?i)verif|valid|authentic|log_?in|sign_?in|session|introspect|compare|(?:parse|check|decrypt|open)\w*(?:token|jwt|claims|password|passwd|credentials?|signature)`)
	unverifiedRE = regexp.MustCompile(`(?i)unverified|format|rate|limit|csrf|email|origin|syntax`)
	typeWord     = regexp.MustCompile(`^(?:typ|type|kind|use|alg|scheme|kid)$`)
	manyRE       = regexp.MustCompile(`\b(?:len|Count|Index)\(`)
	// the last word of the name of a value that only the owner of the credential knows
	secretWord = regexp.MustCompile(`^(?:secrets?|keys?|tokens?|tok|password|passwd|pass|pwd|psk|apikey|hash|digest|sig|signature|mac|hmac|credentials?)$`)
	checkRE    = regexp.MustCompile(`(?i)valid|verif|check|claims|session|user|authentic|authoriz`)
)

// calleeOf is the name of the call whose result name is at pos.
func (a *analyzer) calleeOf(name string, pos token.Pos) string {
	v, ok := a.lastSet(name, pos)
	if !ok || !oneCall(v.rhs) {
		return ""
	}
	return lastName(v.rhs[0].(*ast.CallExpr).Fun)
}

// onlyRead: name, at pos, is the error of a call that only reads the credential (r.Cookie, extractToken).
func (a *analyzer) onlyRead(name string, pos token.Pos) bool {
	callee := a.calleeOf(name, pos)
	return readRE.MatchString(callee) && !checkRE.MatchString(callee)
}

func (a *analyzer) fromCred(x ast.Expr) bool {
	l := []ast.Expr{x}
	return a.readsRequest(l) && a.readsCred(l)
}

// verifies: name, at pos, is the error of a call that checks the credential: a row of auth_lookups, or one named so.
func (a *analyzer) verifies(name string, pos token.Pos) bool {
	callee := a.calleeOf(name, pos)
	if callee == "" || unverifiedRE.MatchString(callee) || accountRE.MatchString(callee) || a.onlyRead(name, pos) {
		return false
	}
	v, _ := a.lastSet(name, pos)
	call := v.rhs[0].(*ast.CallExpr)
	if a.isLookupCall(call) || verifyRE.MatchString(callee) {
		return true
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || (callee != "Parse" && callee != "ParseWithClaims" && callee != "ParseSigned") {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return !ok || a.imports[id.Name] == ""
}

// held: does the test e, having this value, show that the credential is good? A validity test, the credential compared
// with a secret, or no error of a call that checks it (not one that only reads it or finds the account).
func (a *analyzer) held(e ast.Expr, value bool) bool {
	if _, good, ok := a.validLeaf(e); ok {
		if call, isCall := e.(*ast.CallExpr); isCall {
			fn := a.fd.text(call.Fun)
			return good == value && !weakRE.MatchString(fn) && !roleRE.MatchString(fn)
		}
		return good == value
	}
	x, ok := e.(*ast.BinaryExpr)
	if !ok {
		return false
	}
	text := a.fd.text(e)
	for _, m := range nilCmps(text) {
		if a.nilLeaf(m.name)(e, value) {
			return a.isErrVar(m.name, e.Pos(), a.readsRequest([]ast.Expr{e})) && a.verifies(m.name, e.Pos())
		}
	}
	if (x.Op != token.EQL && x.Op != token.NEQ) || (x.Op == token.EQL) != value || manyRE.MatchString(text) {
		return false
	}
	for _, p := range [][2]ast.Expr{{x.X, x.Y}, {x.Y, x.X}} {
		l, r := unparenExpr(p[0]), unparenExpr(p[1])
		base := l
		switch b := l.(type) {
		case *ast.IndexExpr:
			base = b.X
			if lit, ok := b.Index.(*ast.BasicLit); ok && lit.Kind == token.STRING {
				continue // claims["typ"]
			}
		case *ast.SliceExpr:
			base = b.X
		}
		switch base.(type) {
		case *ast.Ident, *ast.CallExpr:
		default:
			continue
		}
		if w := words(a.fd.text(l)); len(w) > 0 && typeWord.MatchString(w[len(w)-1]) {
			continue
		}
		if !a.fromCred(l) || mentions(a.tainted, r) || mentions(a.ctxNames, r) || mentions(a.addrTaken, r) {
			continue
		}
		secret := false
		ast.Inspect(r, func(n ast.Node) bool {
			id, ok := n.(*ast.Ident)
			if ok {
				if w := words(id.Name); len(w) > 0 && secretWord.MatchString(w[len(w)-1]) {
					sel, isSel := a.parents[n].(*ast.SelectorExpr)
					secret = secret || !isSel || (sel.Sel == id && ast.Expr(sel) == r) || (sel.Sel == id && !inSelector(a.parents[sel]))
				}
			}
			return true
		})
		if secret {
			return true
		}
	}
	return false
}

func inSelector(n ast.Node) bool {
	_, ok := n.(*ast.SelectorExpr)
	return ok
}

// reqValue: is e a value read straight from the request, also through a plain re-assignment, a slice, a conversion
// or strings.*? user: it is the user name of BasicAuth.
func (a *analyzer) reqValue(e ast.Expr) (straight, user bool) {
	switch x := unparenExpr(e).(type) {
	case *ast.SliceExpr:
		return a.reqValue(x.X)
	case *ast.IndexExpr:
		return a.reqValue(x.X)
	case *ast.SelectorExpr:
		return a.reqValue(x.X)
	case *ast.CallExpr:
		if fn := a.fd.text(x.Fun); strings.HasPrefix(fn, "strings.") || fn == "string" || fn == "[]byte" {
			for _, arg := range x.Args {
				if s, u := a.reqValue(arg); s {
					return s, u
				}
			}
			return false, false
		}
		return requestReadRE.MatchString(a.fd.text(x.Fun)), false
	case *ast.Ident:
		if got, ok := a.reqMemo[x.Pos()]; ok {
			return got[0], got[1]
		}
		if v, ok := a.lastSet(x.Name, x.Pos()); ok {
			if len(v.rhs) == v.n {
				straight, user = a.reqValue(v.rhs[v.i])
			} else if call, isCall := v.rhs[0].(*ast.CallExpr); isCall && lastName(call.Fun) == "BasicAuth" {
				straight, user = v.i < 2, v.i == 0
			} else if isCall && strings.HasPrefix(a.fd.text(call.Fun), "strings.") {
				s, _ := a.reqValue(call)
				straight = s && v.i < v.n-1
			} else if isCall {
				straight = v.i == 0 && requestReadRE.MatchString(a.fd.text(call.Fun))
			}
		}
		if a.reqMemo == nil {
			a.reqMemo = map[token.Pos][2]bool{}
		}
		a.reqMemo[x.Pos()] = [2]bool{straight, user}
	}
	return
}

// onlyUserName: of the arguments that hold a credential, each is the user name of BasicAuth.
func (a *analyzer) onlyUserName(args []ast.Expr) bool {
	some := false
	for _, arg := range args {
		if a.fromCred(arg) {
			if _, user := a.reqValue(arg); !user {
				return false
			}
			some = true
		}
	}
	return some
}

// decodes: name, at pos, is the error of a call that only decodes a value, checks its form or counts requests.
func (a *analyzer) decodes(name string, pos token.Pos) bool {
	v, ok := a.lastSet(name, pos)
	if !ok || !oneCall(v.rhs) {
		return false
	}
	fun := v.rhs[0].(*ast.CallExpr).Fun
	w := words(lastName(fun))
	if sel, ok := fun.(*ast.SelectorExpr); ok {
		if id, ok := sel.X.(*ast.Ident); ok && a.imports[id.Name] != "" {
			w = append(words(id.Name), w...)
		}
	}
	decode, token := false, false
	for i, x := range w {
		next := ""
		if i+1 < len(w) {
			next = w[i+1]
		}
		switch x {
		case "hex", "unhex", "uuid", "atoi", "format", "syntax", "rate", "limit", "limiter", "ratelimit", "throttle":
			return true
		case "base":
			if next == "64" {
				return true
			}
		case "parse":
			if next == "int" || next == "uint" {
				return true
			}
		case "token", "jwt", "claims":
			token = true
		}
		decode = decode || strings.HasPrefix(x, "decode")
	}
	return decode && !token
}

// settles: does the test e, having this value, settle the one-error marks? held, the second result of a lookup as in
// found, or no error of a call that is known to check the login. An unknown name does not.
func (a *analyzer) settles(e ast.Expr, value bool) bool {
	if a.held(e, value) {
		return true
	}
	if _, ok := e.(*ast.Ident); ok {
		return value && a.foundAnother(e, value)
	}
	if _, bin := e.(*ast.BinaryExpr); bin {
		for _, m := range nilCmps(a.fd.text(e)) {
			if !a.nilLeaf(m.name)(e, value) || !a.isErrVar(m.name, e.Pos(), a.readsRequest([]ast.Expr{e})) {
				continue
			}
			callee := authorizationRE.ReplaceAllString(a.calleeOf(m.name, e.Pos()), "")
			if v, ok := a.lastSet(m.name, e.Pos()); ok && oneCall(v.rhs) && a.onlyUserName(v.rhs[0].(*ast.CallExpr).Args) {
				continue
			}
			if a.verifies(m.name, e.Pos()) || accountRE.MatchString(callee) ||
				(loginRE.MatchString(callee) && !readRE.MatchString(callee) && !a.onlyRead(m.name, e.Pos()) && !a.decodes(m.name, e.Pos())) {
				return true
			}
		}
	}
	return false
}

// found: held, no error of any call with the credential but a read or a decoding, or the second result of a lookup
// with it.
func (a *analyzer) found(e ast.Expr, value bool) bool { return a.foundBy(e, value, true) }

// foundAnother: found, but looking up the user name of BasicAuth is no second way to log in.
func (a *analyzer) foundAnother(e ast.Expr, value bool) bool { return a.foundBy(e, value, false) }

func (a *analyzer) foundBy(e ast.Expr, value, byName bool) bool {
	x, ok := e.(*ast.Ident)
	if !ok || !value {
		if a.held(e, value) {
			return true
		}
		if _, bin := e.(*ast.BinaryExpr); bin {
			for _, m := range nilCmps(a.fd.text(e)) {
				if a.nilLeaf(m.name)(e, value) && a.isErrVar(m.name, e.Pos(), a.readsRequest([]ast.Expr{e})) &&
					!a.onlyRead(m.name, e.Pos()) && !a.decodes(m.name, e.Pos()) {
					if v, ok := a.lastSet(m.name, e.Pos()); !byName && ok && oneCall(v.rhs) &&
						a.onlyUserName(v.rhs[0].(*ast.CallExpr).Args) {
						continue
					}
					return true
				}
			}
		}
		return false
	}
	v, ok := a.lastSet(x.Name, x.Pos())
	if !ok || v.n < 2 || v.i != v.n-1 || len(v.rhs) != 1 || a.addrTaken[x.Name] {
		return false
	}
	for _, o := range a.setAt[x.Name] {
		if o.n == 1 && len(o.rhs) == 1 && a.fd.text(o.rhs[0]) == "true" {
			return false
		}
	}
	switch r := v.rhs[0].(type) {
	case *ast.IndexExpr:
		return a.fromCred(r.Index) && !weakRE.MatchString(a.fd.text(r.X)) &&
			(byName || !a.onlyUserName([]ast.Expr{r.Index}))
	case *ast.CallExpr:
		fn := a.fd.text(r.Fun)
		if weakRE.MatchString(fn) || strings.HasPrefix(fn, "strings.") || strings.HasPrefix(fn, "bytes.") ||
			readRE.MatchString(lastName(r.Fun)) {
			return false
		}
		if !byName && a.onlyUserName(r.Args) {
			return false
		}
		for _, arg := range r.Args {
			if id, ok := arg.(*ast.Ident); ok && !a.ctxNames[id.Name] && a.fromCred(id) {
				return true
			}
		}
	}
	return false
}

func (a *analyzer) checks(cond ast.Expr, truth bool, leaf func(ast.Expr, bool) bool) bool {
	return a.shows(cond, truth, leaf, follow{})
}

func (a *analyzer) checked1(cond ast.Expr, truth bool) bool { return a.checks(cond, truth, a.held) }
func (a *analyzer) found1(cond ast.Expr, truth bool) bool   { return a.checks(cond, truth, a.found) }
func (a *analyzer) settled1(cond ast.Expr, truth bool) bool { return a.checks(cond, truth, a.settles) }

// soft: a failed validity test about a role or the form of a value (validEmail(raw)).
func (a *analyzer) soft(name string) bool {
	callee, _, call := strings.Cut(name, "(")
	// allowed, authoriz and verified say nothing of the kind when the call is handed a value of the request
	return call && (weakRE.MatchString(callee) || roleRE.MatchString(callee) ||
		(softRE.MatchString(callee) && !a.hard[name[1:]]))
}

type clearKey struct {
	leaf  int // 0: held, 1: found, 2: foundAnother
	cond  ast.Expr
	truth bool
}

// pathMarks adds the marks a path sets: no failed validity test past a check, no other error past a denied one.
func (a *analyzer) pathMarks(q state, names map[string]bool, s ast.Stmt, body []ast.Stmt) string {
	some := map[string]bool{}
	for n := range names {
		if (n[0] == '!' && !q.vv && !(q.vs && a.soft(n))) || (n[0] != '!' && !q.vf) {
			some[n] = true
		}
	}
	return a.mark(q.ei, some, s, body)
}

// nilLeaf: e being truth shows that name is nil.
func (a *analyzer) nilLeaf(name string) func(ast.Expr, bool) bool {
	return func(e ast.Expr, truth bool) bool {
		switch x := e.(type) {
		case *ast.BinaryExpr:
			l, r := a.fd.text(unparenExpr(x.X)), a.fd.text(unparenExpr(x.Y))
			return (x.Op == token.EQL || x.Op == token.NEQ) && (x.Op == token.EQL) == truth &&
				((l == name && r == "nil") || (l == "nil" && r == name))
		case *ast.CallExpr: // errors.Is(err, nil)
			for _, t := range a.errIs(x) {
				if truth && t.neg && t.name == name {
					return true
				}
			}
		}
		return false
	}
}

type nilCmp struct {
	name, op string
	at       int // where the name starts; -1 for nil != err, which never gives a proof
}

var (
	cmpNilRE = regexp.MustCompile(`(?:^|[^\w.])nil\s*(!=|==)\s*([A-Za-z_]\w*)`)
	afterRE  = regexp.MustCompile(`^\s*[.(\[]`)
	validRE  = regexp.MustCompile(`(?i)valid|verif|authentic|authoriz|allowed|^hmac\.Equal$`)
)

// nilCmps lists each comparison with nil in the text of a condition.
func nilCmps(text string) []nilCmp {
	var out []nilCmp
	for _, m := range nilCmpRE.FindAllStringSubmatchIndex(text, -1) {
		out = append(out, nilCmp{text[m[2]:m[3]], text[m[4]:m[5]], m[2]})
	}
	for _, m := range cmpNilRE.FindAllStringSubmatchIndex(text, -1) {
		if !afterRE.MatchString(text[m[5]:]) {
			out = append(out, nilCmp{text[m[4]:m[5]], text[m[2]:m[3]], -1})
		}
	}
	return out
}

// validLeaf gives the text of a test of whether the credential is valid, and the value it has for a good one: tok.Valid,
// validToken(raw), hmac.Equal(..), subtle.ConstantTimeCompare(..) == 1.
func (a *analyzer) validLeaf(e ast.Expr) (text string, good, ok bool) {
	switch x := unparenExpr(e).(type) {
	case *ast.BinaryExpr:
		if x.Op != token.EQL && x.Op != token.NEQ {
			return
		}
		for _, p := range [][2]ast.Expr{{x.X, x.Y}, {x.Y, x.X}} {
			l, r := unparenExpr(p[0]), a.fd.text(unparenExpr(p[1]))
			if r == "true" || r == "false" {
				text, good, ok = a.validLeaf(l)
				return text, good == ((x.Op == token.EQL) == (r == "true")), ok
			}
			call, isCall := l.(*ast.CallExpr)
			if isCall && (r == "0" || r == "1") && lastName(call.Fun) == "ConstantTimeCompare" && a.readsCred([]ast.Expr{l}) {
				return a.fd.text(l), (x.Op == token.EQL) == (r == "1"), true
			}
		}
	case *ast.SelectorExpr:
		if _, plain := x.X.(*ast.Ident); plain && x.Sel.Name == "Valid" && a.readsCred([]ast.Expr{x}) {
			return a.fd.text(x), true, true
		}
	case *ast.CallExpr:
		fn := a.fd.text(x.Fun)
		if validRE.MatchString(fn) && !badTestRE.MatchString(fn) && a.readsCred([]ast.Expr{x}) {
			text = a.fd.text(x)
			for _, arg := range x.Args {
				if straight, _ := a.reqValue(arg); straight {
					if a.hard == nil {
						a.hard = map[string]bool{}
					}
					a.hard[text] = true
				}
			}
			return text, true, true
		}
	}
	return
}

func lastName(e ast.Expr) string {
	switch x := unparenExpr(e).(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		return x.Sel.Name
	}
	return ""
}

type validTest struct {
	name string // of the mark
	bad  bool   // it is a failed test where the condition holds
}

func (a *analyzer) validTests(e ast.Expr) []validTest {
	switch x := unparenExpr(e).(type) {
	case nil:
		return nil
	case *ast.UnaryExpr:
		if x.Op == token.NOT {
			in := a.validTests(x.X)
			for i := range in {
				in[i].bad = !in[i].bad
			}
			return in
		}
	case *ast.BinaryExpr:
		if x.Op == token.LAND || x.Op == token.LOR {
			return append(a.validTests(x.X), a.validTests(x.Y)...)
		}
	}
	if text, good, ok := a.validLeaf(e); ok {
		return []validTest{{"!" + text, !good}}
	}
	return nil
}

// clears: does the mark m go where cond has the value truth? denied: the other side always denied.
func (a *analyzer) clears(m errMark, cond ast.Expr, truth, denied bool) bool {
	kind := m.name[0]
	if kind == '=' || kind == '#' {
		return a.loClears(m, cond, truth)
	}
	if kind != '!' && kind != '?' && kind != '~' {
		valid := func(e ast.Expr, value bool) bool { // tok.Valid is true only when the error that came with tok is nil
			sel, ok := e.(*ast.SelectorExpr)
			return ok && value && sel.Sel.Name == "Valid" && m.with[a.fd.text(sel.X)]
		}
		return a.shows(cond, truth, valid, nil) || a.shows(cond, truth, a.nilLeaf(m.name), nil) || (denied && !truth && a.emptyTest(cond, m.fresh))
	}
	if kind == '!' {
		// still in the if that set it, a lookup is another way to log in
		leaf := 0
		if m.s != nil {
			leaf = 2
		} else if a.soft(m.name) {
			leaf = 1
		}
		key := clearKey{leaf, cond, truth}
		if _, ok := a.clearMemo[key]; !ok {
			a.clearMemo[key] = a.checks(cond, truth, []func(ast.Expr, bool) bool{a.held, a.found, a.foundAnother}[leaf])
		}
		return a.clearMemo[key]
	}
	if a.shows(cond, truth, func(e ast.Expr, value bool) bool { // another credential test that holds
		if text, _, ok := a.validLeaf(e); ok {
			return a.held(e, value) && (kind != '?' || text == m.name[1:] || mentions(m.fresh, e))
		}
		for _, x := range nilCmps(a.fd.text(e)) {
			cred := a.rowErr[x.name]
			if kind != '?' {
				cred = a.isErrVar(x.name, cond.Pos(), a.readsRequest([]ast.Expr{e})) && !a.onlyRead(x.name, cond.Pos())
			}
			if cred && a.nilLeaf(x.name)(e, value) {
				return true
			}
		}
		return false
	}, follow{}) {
		return true
	}
	if kind != '~' || !mentions(m.fresh, cond) {
		return false
	}
	// a test of what the lookup returned; where it is empty nothing is known
	if b, ok := unparenExpr(cond).(*ast.BinaryExpr); ok && (b.Op == token.EQL || b.Op == token.NEQ) {
		for _, x := range []ast.Expr{b.X, b.Y} {
			if t := a.fd.text(unparenExpr(x)); t == "nil" || t == `""` {
				return (b.Op == token.EQL) != truth
			}
		}
	}
	return true
}

type setOf struct {
	names []string
	rhs   []ast.Expr
}

// ignored gives the states after s, when it throws away the error of a token parse or session lookup
// (tok, _ := jwt.Parse(raw, kf)): a mark that goes where the result is found to be good. golang-jwt returns the token
// with the error, so there only tok.Valid tells; a nil test or the type of the claims does not.
func (a *analyzer) ignored(states []state, s ast.Stmt) []state {
	if s == nil {
		return states
	}
	ast.Inspect(s, func(n ast.Node) bool {
		if _, lit := n.(*ast.FuncLit); lit {
			return false
		}
		lhs, rhs := assigned(n)
		if len(lhs) < 2 || lhs[len(lhs)-1] != "_" || !oneCall(rhs) || !a.isLookupCall(rhs[0].(*ast.CallExpr)) {
			return true
		}
		names := map[string]bool{}
		for _, l := range lhs {
			if l != "_" {
				names[l] = true
			}
		}
		if len(names) == 0 {
			states = mapStates(states, func(q state) state { q.e = q.e || !q.vf; return q })
			return true
		}
		m := errMark{name: "~", s: s, fresh: names}
		if p := a.lookupPkg(rhs[0].(*ast.CallExpr)); strings.Contains(p, "golang-jwt/jwt") || strings.Contains(p, "dgrijalva/jwt-go") {
			m.name = "?" + lhs[0] + ".Valid"
		} else {
			for more := true; more; { // what is made from the result
				more = false
				for _, x := range a.allSet {
					for _, l := range x.names {
						if l != "_" && !names[l] && mentions(names, x.rhs...) {
							names[l], more = true, true
						}
					}
				}
			}
		}
		at := a.addErrMark(m)
		states = mapStates(states, func(q state) state {
			if !q.vf {
				q.ei = addMark(q.ei, at)
			}
			return q
		})
		return true
	})
	return states
}

// checked: a call that is handed the context and the result of a lookup may check it.
func (a *analyzer) checked(states []state, s ast.Stmt) []state {
	ast.Inspect(s, func(n ast.Node) bool {
		if _, lit := n.(*ast.FuncLit); lit {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		ctx := false
		args := map[string]bool{}
		for _, e := range call.Args {
			if id, ok := e.(*ast.Ident); ok {
				args[id.Name] = true
				ctx = ctx || a.ctxNames[id.Name]
			}
		}
		if ctx {
			states = mapStates(states, func(q state) state {
				q.ei = a.unmark(q.ei, func(m errMark) bool {
					for x := range args {
						if m.name == "~" && m.fresh[x] {
							return true
						}
					}
					return false
				})
				return q
			})
		}
		return true
	})
	return states
}

// emptyTest: e, or a part of e joined with ||, tests that one of names is empty, or a negation about it.
func (a *analyzer) emptyTest(e ast.Expr, names map[string]bool) bool {
	if len(names) == 0 {
		return false
	}
	switch x := unparenExpr(e).(type) {
	case *ast.UnaryExpr:
		_, cmp := unparenExpr(x.X).(*ast.BinaryExpr)
		return x.Op == token.NOT && !cmp && mentions(names, x.X)
	case *ast.BinaryExpr:
		if x.Op == token.LOR {
			return a.emptyTest(x.X, names) || a.emptyTest(x.Y, names)
		}
		for _, p := range [][2]ast.Expr{{x.X, x.Y}, {x.Y, x.X}} {
			l, r := a.fd.text(unparenExpr(p[0])), a.fd.text(unparenExpr(p[1]))
			if x.Op != token.EQL {
				break
			}
			if names[l] && (r == `""` || r == "``" || r == "nil") {
				return true
			}
			if r == "0" && strings.HasPrefix(l, "len(") && names[strings.TrimSuffix(l[4:], ")")] {
				return true
			}
		}
	}
	return false
}

// jump gives the states of a break, continue or goto with a marked error: the rest of the block does not run, so a test
// there decides nothing.
func jump(b *ast.BranchStmt, states []state) []state {
	return mapStates(states, func(q state) state {
		if q.ei != "" || q.lo != "" {
			if b.Tok == token.GOTO || b.Label != nil {
				q.e = q.e || q.ei != ""
				q = latch(q)
			}
			q.ct = b.Tok == token.CONTINUE && b.Label == nil
		}
		return q
	})
}
