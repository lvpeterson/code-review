// Package mw classifies middleware, gRPC interceptors and route handlers: does
// the body pass control on, can it deny, and is a denial tied to credential
// data. It is the typed twin of the front end's name-resolved classifier
// (languages/go/frontend_classify.py) and follows the same algorithm so the
// two agree on the same code; type information only widens what can be
// resolved (helpers in other packages, constant status codes and keys).
package mw

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"regexp"
	"sort"
	"strings"

	"golang.org/x/tools/go/packages"

	"github.com/appsec-review/go-ir/internal/load"
	"github.com/appsec-review/go-ir/internal/tables"
)

// Result is the verdict for one middleware body. Behaviour is "" when the body
// was not analysed (not in the program): the fact then carries null and the
// Python side consults its catalog.
type Result struct {
	Behaviour        string // denies | never_denies | fail_open | unknown | ""
	ReadsCredentials bool
	Reason           string
}

var (
	reqRE        = regexp.MustCompile(`Header|Cookie|Query|FormValue|PostForm|Authorization|BasicAuth|[Bb]earer|[Tt]oken|[Ss]ession|[Jj][Ww][Tt]|[Aa]pi[_-]?[Kk]ey`)
	credRE       = regexp.MustCompile(`Authorization|\.Cookies?\(|BasicAuth\(`)
	nilCmpRE     = regexp.MustCompile(`\b([A-Za-z_]\w*)\s*(!=|==)\s*nil`)
	credFixedRE  = regexp.MustCompile(`Authorization|\.Cookies?\(|BasicAuth\(|[Bb]earer`)
	credAccessRE = regexp.MustCompile(`(?:Header\.(?:Get|Values)|GetHeader|Query\(\)\.Get|Query|Form\.Get|FormValue|PostForm|Cookie|Param|` +
		`\b(?:md|meta|metadata)\.(?:Get|Values))\(\s*"([^"]*)"`)
	authCalleeRE = regexp.MustCompile(`(?i)auth|token|session|jwt|permission|acl|login|credential`)
)

// Classify classifies a middleware body. Library or otherwise absent bodies
// (nil, or not part of the program) give the zero Result. A factory returning a
// handler literal is classified on that literal.
func Classify(body *ast.BlockStmt, fn *types.Func, pkg *packages.Package, prog *load.Program,
	t *tables.Tables, framework string) Result {
	a := newAnalyzer(body, fn, pkg, prog, t, framework)
	if a == nil {
		return Result{}
	}
	an := a.analyze(true)
	switch {
	case an.denyData:
		if an.failOpen {
			return Result{"fail_open", an.readsCreds, ""}
		}
		return Result{"denies", an.readsCreds, ""}
	case an.denyGeneral:
		return Result{"unknown", an.readsCreds, "deny not tied to credentials"}
	case an.denyOther:
		return Result{"unknown", an.readsCreds, "deny exit not conditioned on request data"}
	case an.early != "":
		return Result{"unknown", an.readsCreds, an.early}
	case an.nextFound || framework == "gin":
		return Result{"never_denies", an.readsCreds, ""}
	}
	return Result{"unknown", an.readsCreds, "no next call found"}
}

// ClassifyHandler gives a route handler's own auth: "denies", "none" or
// "unknown" (also for a body that is not in the program).
func ClassifyHandler(body *ast.BlockStmt, fn *types.Func, pkg *packages.Package, prog *load.Program,
	t *tables.Tables, framework string) string {
	a := newAnalyzer(body, fn, pkg, prog, t, framework)
	if a == nil {
		return "unknown"
	}
	an := a.analyze(false)
	switch {
	case an.denyData:
		return "denies"
	case an.denyGeneral || an.denyOther || an.authCalls:
		return "unknown"
	}
	return "none"
}

type analysis struct {
	denyData, denyGeneral, denyOther bool
	early                            string
	nextFound, failOpen              bool
	readsCreds, authCalls            bool
}

type param struct{ name, typ string }

type nextForm struct{ pname, form, mname string }

type posVal struct {
	pos token.Pos
	v   bool
}

type state struct{ n, d, g, c, e bool }

type analyzer struct {
	idx     *progIndex
	t       *tables.Tables
	fw      string
	spec    tables.Framework
	u       *unit
	fd      *fileData
	info    *types.Info
	imports map[string]string

	forms    []nextForm
	ctxNames map[string]bool
	tainted  map[string]bool
	cassign  map[string][]posVal
	eassign  map[string][]posVal
	denyMemo map[*unit]bool
	exits    []state
}

func newAnalyzer(body *ast.BlockStmt, fn *types.Func, pkg *packages.Package, prog *load.Program,
	t *tables.Tables, framework string) *analyzer {
	if prog == nil || t == nil {
		return nil
	}
	spec, ok := t.Frameworks[framework]
	if !ok {
		return nil
	}
	idx := indexOf(prog)
	var u *unit
	if body != nil {
		u = idx.byBody[body]
	}
	if u == nil && fn != nil {
		u = idx.byObj[fn.Origin()]
	}
	if u == nil || u.body == nil {
		return nil
	}
	return &analyzer{idx: idx, t: t, fw: framework, spec: spec, u: u, fd: u.file, info: u.info(),
		imports: u.file.imports, denyMemo: map[*unit]bool{}}
}

// params lists every named parameter, receiver and result in the function and
// in the literals and function types nested inside it.
func (u *unit) params() []param {
	var out []param
	add := func(l *ast.FieldList) {
		if l == nil {
			return
		}
		for _, f := range l.List {
			if _, dots := f.Type.(*ast.Ellipsis); dots {
				continue
			}
			ty := types.ExprString(f.Type)
			for _, nm := range f.Names {
				out = append(out, param{nm.Name, ty})
			}
		}
	}
	ast.Inspect(u.node, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncDecl:
			add(x.Recv)
		case *ast.FuncType:
			add(x.Params)
			add(x.Results)
		}
		return true
	})
	return out
}

func (a *analyzer) nextForms(params []param) []nextForm {
	var forms []nextForm
	for _, p := range params {
		alias, tname, _ := strings.Cut(strings.TrimLeft(p.typ, "*"), ".")
		for _, nc := range a.spec.NextCalls {
			pk, ty, _ := strings.Cut(nc.ParamType, ".")
			path, ok := a.imports[alias]
			if tname == ty && ok && defaultName(path) == pk {
				mname := ""
				if nc.Name != nil {
					mname = *nc.Name
				}
				forms = append(forms, nextForm{p.name, nc.Form, mname})
			}
		}
	}
	return forms
}

func (a *analyzer) isNext(call *ast.CallExpr) bool {
	for _, f := range a.forms {
		switch f.form {
		case "call":
			if id, ok := call.Fun.(*ast.Ident); ok && id.Name == f.pname {
				return true
			}
		case "method":
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == f.mname {
				opx := a.fd.text(sel.X)
				if opx == f.pname || strings.HasSuffix(opx, "."+f.pname) {
					return true
				}
			}
		}
	}
	return false
}

// hasOwnNext: n calls the next function itself, not only inside a literal
// nested in it.
func hasOwnNext(a *analyzer, n ast.Node) bool {
	found := false
	ast.Inspect(n, func(x ast.Node) bool {
		if _, lit := x.(*ast.FuncLit); lit && x != n {
			return false
		}
		if c, ok := x.(*ast.CallExpr); ok && a.isNext(c) {
			found = true
		}
		return !found
	})
	return found
}

func hasNext(a *analyzer, n ast.Node) bool {
	found := false
	ast.Inspect(n, func(x ast.Node) bool {
		if c, ok := x.(*ast.CallExpr); ok && a.isNext(c) {
			found = true
		}
		return !found
	})
	return found
}

// walkExprs visits n in source order but not the field name of a selector
// (which is not a variable), mirroring identifier nodes of the syntax tree.
func walkExprs(n ast.Node, f func(ast.Node) bool) {
	ast.Inspect(n, func(x ast.Node) bool {
		if x == nil || !f(x) {
			return false
		}
		if sel, ok := x.(*ast.SelectorExpr); ok {
			walkExprs(sel.X, f)
			return false
		}
		return true
	})
}

func latest(tbl map[string][]posVal, name string, pos token.Pos) (val, ok bool) {
	for _, e := range tbl[name] {
		if e.pos > pos {
			break
		}
		val, ok = e.v, true
	}
	return
}

func record(tbl map[string][]posVal, name string, pos token.Pos, v bool) {
	l := append(tbl[name], posVal{pos, v})
	sort.SliceStable(l, func(i, j int) bool { return l[i].pos < l[j].pos })
	tbl[name] = l
}

func (a *analyzer) listText(exprs []ast.Expr) string {
	if len(exprs) == 0 {
		return ""
	}
	return a.fd.rangeText(exprs[0], exprs[len(exprs)-1])
}

func (a *analyzer) readsRequest(exprs []ast.Expr) bool {
	if reqRE.MatchString(a.listText(exprs)) {
		return true
	}
	found := false
	for _, e := range exprs {
		walkExprs(e, func(x ast.Node) bool {
			switch y := x.(type) {
			case *ast.Ident:
				if a.tainted[y.Name] {
					found = true
				}
			case *ast.CallExpr:
				for _, arg := range y.Args {
					if id, ok := arg.(*ast.Ident); ok && a.ctxNames[id.Name] {
						found = true
					}
				}
			}
			return !found
		})
		if found {
			return true
		}
	}
	return false
}

func credText(text string) bool {
	if credFixedRE.MatchString(text) {
		return true
	}
	for _, m := range credAccessRE.FindAllStringSubmatch(text, -1) {
		if nameIsCred(m[1]) {
			return true
		}
	}
	return false
}

func (a *analyzer) readsCred(exprs []ast.Expr) bool {
	if len(exprs) == 0 {
		return false
	}
	if credText(a.listText(exprs)) {
		return true
	}
	pos := exprs[0].Pos()
	found := false
	for _, e := range exprs {
		walkExprs(e, func(x ast.Node) bool {
			switch y := x.(type) {
			case *ast.Ident:
				if v, ok := latest(a.cassign, y.Name, pos); ok && v {
					found = true
				}
			case *ast.CallExpr:
				if a.callReadsCred(y) {
					found = true
				}
			}
			return !found
		})
		if found {
			return true
		}
	}
	return false
}

func (a *analyzer) bareName(fun ast.Expr) string {
	if sel, ok := fun.(*ast.SelectorExpr); ok {
		return sel.Sel.Name
	}
	return a.fd.text(fun)
}

func (a *analyzer) callReadsCred(call *ast.CallExpr) bool {
	name := a.bareName(call.Fun)
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
		if id, ok := sel.X.(*ast.Ident); ok {
			if path, imp := a.imports[id.Name]; imp {
				if hasCatalogEntry(a.t, path, name) || looksLikeAuth(a.t, id.Name) {
					return true
				}
			}
		}
	}
	if looksLikeAuth(a.t, name) {
		return true
	}
	if authCalleeRE.MatchString(name) {
		for _, arg := range call.Args {
			if id, ok := arg.(*ast.Ident); ok && a.ctxNames[id.Name] {
				return true
			}
		}
	}
	return false
}

func (a *analyzer) isAuthStatus(fd *fileData, info *types.Info, e ast.Expr) bool {
	text := fd.text(e)
	if text == "401" || text == "403" {
		return true
	}
	for _, suf := range []string{"StatusUnauthorized", "StatusForbidden", "codes.Unauthenticated", "codes.PermissionDenied"} {
		if strings.HasSuffix(text, suf) {
			return true
		}
	}
	if tv, ok := info.Types[e]; ok && tv.Value != nil && tv.Value.Kind() == constant.Int {
		if v, exact := constant.Int64Val(tv.Value); exact && (v == 401 || v == 403) {
			return true
		}
	}
	return false
}

func (a *analyzer) isDenyCall(call *ast.CallExpr, fd *fileData, info *types.Info) bool {
	var op ast.Expr
	var name string
	switch f := call.Fun.(type) {
	case *ast.SelectorExpr:
		op, name = f.X, f.Sel.Name
	case *ast.Ident:
		name = f.Name
	default:
		return false
	}
	isPkg, pkgName := false, ""
	if id, ok := op.(*ast.Ident); ok {
		if path, imp := fd.imports[id.Name]; imp {
			isPkg, pkgName = true, defaultName(path)
		}
	}
	for _, d := range a.spec.DenyCalls {
		if d.Name != name {
			continue
		}
		var ok bool
		switch d.ReceiverKind {
		case "package":
			ok = isPkg && pkgName == d.Receiver
		case "type":
			ok = op != nil && !isPkg
		default:
			ok = op == nil
		}
		if !ok {
			continue
		}
		if d.Kind == "redirect" {
			return true
		}
		if d.StatusArg != nil {
			return *d.StatusArg < len(call.Args) && a.isAuthStatus(fd, info, call.Args[*d.StatusArg])
		}
		if d.Status != nil {
			return *d.Status == 401 || *d.Status == 403
		}
		return true
	}
	return false
}

func (a *analyzer) denyValue(sel *ast.SelectorExpr) bool {
	id, ok := sel.X.(*ast.Ident)
	if !ok {
		return false
	}
	path, imp := a.imports[id.Name]
	if !imp {
		return false
	}
	for _, d := range a.spec.DenyValues {
		if d.Name == sel.Sel.Name && d.Receiver == defaultName(path) {
			return true
		}
	}
	return false
}

// calleeTarget resolves the declaration a call reaches: through the types when
// they resolve (any package of the program), else by name in the same package.
func (a *analyzer) calleeTarget(call *ast.CallExpr) *unit {
	pkgPath := ""
	if a.u.pkg != nil {
		pkgPath = a.u.pkg.PkgPath
	}
	byName := func(name string) *unit { return a.idx.byName[pkgPath][name] }
	switch f := call.Fun.(type) {
	case *ast.Ident:
		if obj := a.info.Uses[f]; obj != nil {
			if fn, ok := obj.(*types.Func); ok {
				return a.idx.byObj[fn.Origin()]
			}
			return nil
		}
		return byName(f.Name)
	case *ast.SelectorExpr:
		if sel := a.info.Selections[f]; sel != nil {
			if fn, ok := sel.Obj().(*types.Func); ok {
				return a.idx.byObj[fn.Origin()]
			}
			return nil
		}
		if obj := a.info.Uses[f.Sel]; obj != nil {
			if fn, ok := obj.(*types.Func); ok {
				return a.idx.byObj[fn.Origin()]
			}
			return nil
		}
		if id, ok := f.X.(*ast.Ident); ok {
			if _, imp := a.imports[id.Name]; imp {
				return nil
			}
		}
		return byName(f.Sel.Name)
	}
	return nil
}

func (a *analyzer) calleeDenies(call *ast.CallExpr) bool {
	target := a.calleeTarget(call)
	if target == nil || target.decl == nil || target == a.u {
		return false
	}
	if v, ok := a.denyMemo[target]; ok {
		return v
	}
	info := target.info()
	deny := false
	ast.Inspect(target.decl, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok && a.isDenyCall(c, target.file, info) {
			deny = true
		}
		return !deny
	})
	a.denyMemo[target] = deny
	return deny
}

func (a *analyzer) effects(s ast.Node) (nx, dn bool) {
	ast.Inspect(s, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.CallExpr:
			nx = nx || a.isNext(x)
			dn = dn || a.isDenyCall(x, a.fd, a.info) || a.calleeDenies(x)
		case *ast.SelectorExpr:
			dn = dn || a.denyValue(x)
		}
		return true
	})
	return
}

func addState(list []state, s state) []state {
	for _, x := range list {
		if x == s {
			return list
		}
	}
	return append(list, s)
}

func union(a, b []state) []state {
	out := append([]state{}, a...)
	for _, s := range b {
		out = addState(out, s)
	}
	return out
}

func mapStates(in []state, f func(state) state) []state {
	var out []state
	for _, s := range in {
		out = addState(out, f(s))
	}
	return out
}

func (a *analyzer) block(stmts []ast.Stmt, states []state) []state {
	for _, s := range stmts {
		if len(states) == 0 {
			break
		}
		states = a.stmt(s, states)
	}
	return states
}

func (a *analyzer) branches(states []state, bodies ...[]ast.Stmt) []state {
	out := append([]state{}, states...)
	for _, b := range bodies {
		out = union(out, a.block(b, append([]state{}, states...)))
	}
	return out
}

func (a *analyzer) stmt(s ast.Stmt, states []state) []state {
	switch x := s.(type) {
	case *ast.IfStmt:
		return a.ifStmt(x, states)
	case *ast.BlockStmt:
		return a.block(x.List, states)
	case *ast.ForStmt:
		return a.branches(states, x.Body.List)
	case *ast.RangeStmt:
		return a.branches(states, x.Body.List)
	case *ast.SwitchStmt:
		return a.branches(states, caseBodies(x.Body)...)
	case *ast.TypeSwitchStmt:
		return a.branches(states, caseBodies(x.Body)...)
	case *ast.SelectStmt:
		return a.branches(states, caseBodies(x.Body)...)
	case *ast.ReturnStmt:
		nx, dn := a.effects(s)
		for _, q := range states {
			a.exits = append(a.exits, state{q.n || nx, q.d || dn, q.g, q.c, q.e})
		}
		return nil
	}
	nx, dn := a.effects(s)
	if es, ok := s.(*ast.ExprStmt); ok && strings.HasPrefix(a.fd.text(es), "panic(") {
		return nil
	}
	return mapStates(states, func(q state) state { q.n, q.d = q.n || nx, q.d || dn; return q })
}

func caseBodies(b *ast.BlockStmt) [][]ast.Stmt {
	var out [][]ast.Stmt
	if b == nil {
		return out
	}
	for _, c := range b.List {
		switch cc := c.(type) {
		case *ast.CaseClause:
			out = append(out, cc.Body)
		case *ast.CommClause:
			out = append(out, cc.Body)
		}
	}
	return out
}

func (a *analyzer) ifStmt(s *ast.IfStmt, states []state) []state {
	if s.Init != nil {
		states = a.stmt(s.Init, states)
	}
	cond := []ast.Expr{s.Cond}
	ctext := a.fd.text(s.Cond)
	reads := a.readsRequest(cond)
	creds := a.readsCred(cond)
	hasNe, hasEq := false, false
	for _, m := range nilCmpRE.FindAllStringSubmatch(ctext, -1) {
		vname, op := m[1], m[2]
		isErr := false
		if tracked, ok := latest(a.eassign, vname, s.Cond.Pos()); ok {
			isErr = tracked
		} else if _, seen := a.eassign[vname]; !seen {
			isErr = reads && strings.Contains(strings.ToLower(vname), "err")
		}
		if isErr {
			hasNe, hasEq = hasNe || op == "!=", hasEq || op == "=="
		}
	}
	mixed := (hasNe && strings.Contains(ctext, "&&")) || (hasEq && strings.Contains(ctext, "||"))
	errCons := hasNe || (hasEq && mixed)
	errOther := hasEq || (hasNe && mixed)
	ins := mapStates(states, func(q state) state { q.g, q.c = q.g || reads, q.c || creds; return q })
	cons := a.block(s.Body.List, mapStates(ins, func(q state) state { q.e = q.e || errCons; return q }))
	insO := mapStates(ins, func(q state) state { q.e = q.e || errOther; return q })
	var other []state
	switch alt := s.Else.(type) {
	case nil:
		other = mapStates(states, func(q state) state { q.e = q.e || errOther; return q })
	case *ast.IfStmt:
		other = a.ifStmt(alt, insO)
	case *ast.BlockStmt:
		other = a.block(alt.List, insO)
	}
	return union(cons, other)
}

func (a *analyzer) analyze(middleware bool) analysis {
	var an analysis
	params := a.u.params()
	a.forms = a.nextForms(params)
	a.ctxNames = map[string]bool{}
	for _, p := range params {
		if strings.Contains(p.typ, "Request") || strings.Contains(p.typ, "Context") {
			a.ctxNames[p.name] = true
		}
	}
	var work ast.Node = a.u.node
	body := a.u.body
	if middleware {
		var found *ast.FuncLit
		ast.Inspect(a.u.node, func(n ast.Node) bool {
			if found != nil {
				return false
			}
			if lit, ok := n.(*ast.FuncLit); ok && n != a.u.node && hasOwnNext(a, lit) {
				found = lit
				return false
			}
			return true
		})
		if found != nil {
			work, body = found, found.Body
		}
	}
	an.nextFound = hasNext(a, work)
	implicitNext := (a.fw == "gin" || a.fw == "fiber") && middleware

	// request-data taint through locals
	a.tainted = map[string]bool{}
	for i := 0; i < 5; i++ {
		before := len(a.tainted)
		eachAssign(work, func(names []string, right []ast.Expr, _ token.Pos) {
			if a.readsRequest(right) {
				for _, nm := range names {
					a.tainted[nm] = true
				}
			}
		})
		if len(a.tainted) == before {
			break
		}
	}

	// credential tracking: the latest assignment before a use wins
	a.cassign, a.eassign = map[string][]posVal{}, map[string][]posVal{}
	eachAssign(work, func(names []string, right []ast.Expr, end token.Pos) {
		if len(right) == 0 || len(names) == 0 {
			return
		}
		cred := a.readsCred(right)
		_, single := right[0].(*ast.CallExpr)
		single = single && len(right) == 1
		for i, nm := range names {
			record(a.cassign, nm, end, cred)
			record(a.eassign, nm, end, cred && single && i == len(names)-1)
		}
	})

	a.exits = nil
	ends := a.block(body.List, []state{{}})
	for _, st := range ends {
		a.exits = append(a.exits, state{st.n || implicitNext, st.d, st.g, st.c, st.e})
		if middleware && !(st.n || implicitNext) && !st.d {
			an.early = "falls off the end without calling next"
		}
	}
	for _, st := range a.exits {
		switch {
		case !st.n && st.d && st.c:
			an.denyData = true
		case !st.n && st.d && st.g:
			an.denyGeneral = true
		case !st.n && st.d:
			an.denyOther = true
		case !st.n && !st.d && an.early == "":
			an.early = "early return without calling next"
		}
	}
	if an.denyData {
		for _, st := range a.exits {
			if st.n && !st.d && st.e {
				an.failOpen = true
			}
		}
	}

	an.readsCreds = credRE.MatchString(a.fd.text(a.u.node))
	ast.Inspect(a.u.node, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
			if id, ok := sel.X.(*ast.Ident); ok {
				if path, imp := a.imports[id.Name]; imp {
					if hasCatalogEntry(a.t, path, sel.Sel.Name) {
						an.readsCreds = true
					}
					if looksLikeAuth(a.t, id.Name) {
						an.authCalls = true
					}
				}
			}
		}
		if looksLikeAuth(a.t, a.bareName(call.Fun)) {
			an.authCalls = true
		}
		return true
	})
	return an
}

// eachAssign calls f for every assignment, short declaration and var
// declaration with a value under n, in source order.
func eachAssign(n ast.Node, f func(names []string, right []ast.Expr, end token.Pos)) {
	ast.Inspect(n, func(x ast.Node) bool {
		switch y := x.(type) {
		case *ast.AssignStmt:
			var names []string
			for _, l := range y.Lhs {
				names = append(names, exprKey(l))
			}
			f(names, y.Rhs, y.End())
		case *ast.GenDecl:
			if y.Tok != token.VAR {
				return true
			}
			for _, spec := range y.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok || len(vs.Values) == 0 {
					continue
				}
				var names []string
				for _, id := range vs.Names {
					names = append(names, id.Name)
				}
				f(names, vs.Values, vs.End())
			}
		}
		return true
	})
}

// exprKey names an assignment target: the identifier, or the expression text
// for a field or index target (never matched by a variable name).
func exprKey(e ast.Expr) string {
	if id, ok := e.(*ast.Ident); ok {
		return id.Name
	}
	return types.ExprString(e)
}
