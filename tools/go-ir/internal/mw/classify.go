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
	"strconv"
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
	// FailOpen: true when a fail_open verdict is proven (the error that decides the passing branch comes from a
	// token parse or session lookup row, resolved by type), false for denies and never_denies, nil otherwise.
	FailOpen *bool
}

const scopedReason = "deny condition is conjunctive, path-scoped or inverted"

var (
	reqRE        = regexp.MustCompile(`Header|Cookie|Query|FormValue|PostForm|Authorization|BasicAuth|[Bb]earer|[Tt]oken|[Ss]ession|[Jj][Ww][Tt]|[Aa]pi[_-]?[Kk]ey`)
	credRE       = regexp.MustCompile(`Authorization|\.Cookies?\(|BasicAuth\(`)
	nilCmpRE     = regexp.MustCompile(`\b([A-Za-z_]\w*)\s*(!=|==)\s*nil`)
	credFixedRE  = regexp.MustCompile(`Authorization|\.Cookies?\(|BasicAuth\(|[Bb]earer`)
	credAccessRE = regexp.MustCompile(`(?:Header\.(?:Get|Values)|GetHeader|Query\(\)\.Get|Query|Form\.Get|FormValue|PostForm|Cookie|Param|` +
		`\b(?:md|meta|metadata)\.(?:Get|Values))\(\s*"([^"]*)"`)
	quitRE       = regexp.MustCompile(`^(?:panic|Panic(?:f|ln)?|Fatal(?:f|ln)?|Exit|Goexit)$`)
	badTestRE    = regexp.MustCompile(`(?i)expired|revoked|invalid|blocked|banned|disabled|denied|blacklist|denylist`)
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
	mk := func(behaviour, reason string) Result {
		r := Result{Behaviour: behaviour, ReadsCredentials: an.readsCreds, Reason: reason}
		switch behaviour {
		case "denies", "never_denies":
			f := false
			r.FailOpen = &f
		case "fail_open":
			if an.failOpenRow && reason != oneErrorReason {
				f := true
				r.FailOpen = &f
			}
		}
		return r
	}
	switch {
	case an.unmodelled != "":
		return mk("unknown", an.unmodelled)
	case an.factory:
		return mk("unknown", "factory has multiple return paths")
	case an.fallOpen:
		return mk("fail_open", "")
	case an.fallThrough:
		return mk("unknown", "deny falls through to next")
	case an.writerThrough:
		return mk("unknown", "gin response without Abort continues the chain")
	case an.uncertain, an.handed && !an.failOpen: // another path that is proven open is still reported
		return mk("unknown", "helper denies on some paths only")
	case an.denyData:
		if an.failOpen {
			return mk("fail_open", "")
		}
		if an.bypass != "" {
			return mk("unknown", an.bypass)
		}
		if an.failReturn {
			return mk("fail_open", "")
		}
		if an.oneError {
			return mk("fail_open", oneErrorReason)
		}
		return mk("denies", "")
	case an.denyScoped:
		if an.failOpen {
			return mk("fail_open", "")
		}
		return mk("unknown", scopedReason)
	case an.denyGeneral:
		return mk("unknown", "deny not tied to credentials")
	case an.denyOther:
		return mk("unknown", "deny exit not conditioned on request data")
	case an.early != "":
		return mk("unknown", an.early)
	// Only gin: an abort further down stops the chain. Elsewhere a middleware that always calls next never denies.
	case framework == "gin" && a.deniesBelow(a.u, a.u.body, maxDenyDepth, map[*unit]int{}):
		return mk("unknown", "a helper further down may deny")
	case framework == "gin" && a.unreadDeny():
		return mk("unknown", "an abort in a closure, a stored value or behind a goto is not modelled")
	case an.nextFound || framework == "gin":
		return mk("never_denies", "")
	}
	return mk("unknown", "no next call found")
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
	case an.unmodelled != "" || an.uncertain:
		return "unknown"
	case an.denyData:
		return "denies"
	case an.denyScoped || an.denyGeneral || an.denyOther || an.authCalls:
		return "unknown"
	}
	return "none"
}

type analysis struct {
	denyData, denyGeneral, denyOther bool
	denyScoped                       bool // a credential deny whose condition is conjunctive, path-scoped or inverted
	early                            string
	bypass                           string // requests can pass before the credential check (reason text)
	nextFound, failOpen              bool
	failOpenRow                      bool // a fail_open verdict whose deciding error comes from a token parse or session lookup row
	failReturn                       bool // gin: a return without Abort on a failed credential check or an error branch
	readsCreds, authCalls            bool
	factory                          bool   // more than one way a factory can return its handler
	fallOpen, fallThrough            bool   // a deny call without return reaches next
	writerThrough                    bool   // gin: a response without Abort
	uncertain                        bool   // a deny helper that only denies on some paths
	handed                           bool   // gin: a return after the context went to a callee that may have aborted
	oneError                         bool   // one specific credential error is denied, any other reaches next
	unmodelled                       string // a construct the walk does not model
}

type param struct{ name, typ string }

type nextForm struct{ pname, form, mname string }

type posVal struct {
	pos token.Pos
	v   bool
}

// state is one path through the body: next reached, deny done, a condition read
// request data, a condition read credentials, passed an err-non-nil branch; db
// is a deny before next with dc/de the credential/err context of that deny; u an
// uncertain deny (a helper that denies only on some of its paths); w a gin
// response written without Abort (wc/we its context). ic: the innermost branch
// condition is a credential absence/invalid test; x: an enclosing branch
// condition is not wholly credential-derived; k: the first deny was
// credential-tied (ic and not x at that point).
// row, drow and wrow follow e, dc/de and wc/we: the error behind the last err-branch is a token parse or session
// lookup row (see isLookupCall), at the point of the branch, of the first deny and of the first gin response.
//
// gin: a return does not stop the chain. h marks a path that handed the context to a callee that does not
// resolve (the call may have aborted), hr a path that returned that way; ab marks a path known to be aborted, ca
// one that called a local closure or stored method value that aborts. pe: the innermost branch tests an error (any
// error, not only a credential one). eb: inside the branch of a lookup error (or past an if whose other side left);
// ms: a call in such a branch may have stopped the chain, so nothing further on this path is proven (see stop.go).
// ei: the errors.Is branches the path went through whose error may still be there (see errMark).
// ct: a continue was run with a mark, the rest of the loop body is skipped.
// vv: past a check of the credential that held; a failed validity test is no error after it.
// vs: past a lookup with the credential that found something; the same, for a test of a role or form.
// vf: past an "if err != nil" on a credential error that always denied.
// vl: past a test that settles the lo marks (see settles); it has no say over anything else.
// br: a break was run, the rest of the body of this switch, select or loop is skipped.
// lo: marks of a credential error known not to be one specific error, maybe not nil (only.go); ln: next was reached
// with such a mark, or the path left it where the rest may be skipped.
type state struct {
	n, d, g, c, e, db, dc, de, u, w, wc, we, ic, x, k, row, drow, wrow, h, hr, ab, ca, pe, eb, ms, br, ct, vv, vs, vf, vl, ln bool
	ei, lo                                                                                                                    string
}

func (q state) apply(nx, dn, un, wr bool) state {
	if wr && !q.w {
		q.w, q.wc, q.we, q.wrow = true, q.c, q.e || q.ei != "", q.row
	}
	if dn && !q.n {
		if !q.db {
			q.dc, q.de, q.drow = q.c, q.e || q.ei != "", q.row
		}
		q.db = true
	}
	if un && !q.d && !dn {
		q.u = true
	}
	if dn && !q.d {
		q.k = q.ic && !q.x
	}
	q.e = q.e || (nx && q.ei != "")
	if nx {
		q = latch(q)
	}
	q.n, q.d = q.n || nx, q.d || dn
	return q
}

type analyzer struct {
	idx     *progIndex
	t       *tables.Tables
	fw      string
	spec    tables.Framework
	u       *unit
	fd      *fileData
	info    *types.Info
	imports map[string]string
	// work is the function whose body is walked: the middleware, or the literal a factory returns.
	work ast.Node

	proofOnly bool            // set by mayStop: the standard library, which cannot abort gin, may get the context
	holders   map[string]bool // variables made from the gin context, read once (see heldNames)

	forms      []nextForm
	ctxNames   map[string]bool
	tainted    map[string]bool
	hard       map[string]bool       // validity tests that are handed a value of the request (see soft)
	reqMemo    map[token.Pos][2]bool // see reqValue
	cassign    map[string][]posVal
	eassign    map[string][]posVal
	beside     map[string][]withNames // the names each assignment to a name sets with it
	clearMemo  map[clearKey]bool
	addrTaken  map[string]bool       // names of which the address is taken
	parents    map[ast.Node]ast.Node // of each node of the analysed function
	setAt      map[string][]setVal   // each assignment to a name, in source order
	allSet     []setOf               // every assignment
	marks      []errMark             // see state.ei
	denyMemo   map[*unit]int
	exits      []state
	exitAt     []token.Pos // source position of each exit (the return, or the end of the body)
	prog       *load.Program
	unmodelled string
	minKind    int  // 2 in a gin middleware (aborts only), else 1
	ginBody    bool // the analysed body takes the gin context itself (not a factory that returns a handler)
	failReturn bool // a return without Abort on a failed credential check or an error branch
	byp        struct{ open, openRow, through, writer bool }
	rowAt      map[string][]token.Pos // name -> end of each assignment to it (source order)
	ctlAt      []token.Pos            // start of every if, switch, select and loop in the analysed function
	rowErr     map[string]bool        // err variable name -> every assignment to it is a single token parse or session lookup call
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
		imports: u.file.imports, denyMemo: map[*unit]int{}, prog: prog}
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

// levels lists the function bodies a factory runs through before target: the
// unit itself and each literal enclosing target (target excluded).
func (a *analyzer) levels(target ast.Node) []ast.Node {
	var stack, found []ast.Node
	ast.Inspect(a.u.node, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		if found != nil {
			return false
		}
		if n == target {
			found = append([]ast.Node{}, stack...)
			return false
		}
		stack = append(stack, n)
		return true
	})
	out := []ast.Node{a.u.node}
	for _, n := range found {
		if _, lit := n.(*ast.FuncLit); lit && n != a.u.node {
			out = append(out, n)
		}
	}
	return out
}

// returnPaths counts the returns of one level, not looking into nested
// literals; a return of the wrapped handler itself counts as a second path.
func (a *analyzer) returnPaths(lvl ast.Node) int {
	n := 0
	ast.Inspect(lvl, func(x ast.Node) bool {
		if _, lit := x.(*ast.FuncLit); lit && x != lvl {
			return false
		}
		if r, ok := x.(*ast.ReturnStmt); ok {
			n++
			for _, res := range r.Results {
				if id, ok := res.(*ast.Ident); ok {
					for _, f := range a.forms {
						if f.pname == id.Name {
							n++
						}
					}
				}
			}
		}
		return true
	})
	return n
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

// denyKind: 0 not a deny, 1 a deny that only writes a response, 2 a deny that
// also stops the chain (gin Abort family, from the "aborts" table flag).
func (a *analyzer) denyKind(call *ast.CallExpr, fd *fileData, info *types.Info) int {
	return a.denyKindOf(call, fd, info, false)
}

// abortsAny: a gin Abort family call, whatever its status (a 429 abort is no auth deny but still stops the chain).
func (a *analyzer) abortsAny(call *ast.CallExpr, fd *fileData, info *types.Info) bool {
	return a.denyKindOf(call, fd, info, true) == 2
}

func (a *analyzer) denyKindOf(call *ast.CallExpr, fd *fileData, info *types.Info, anyStatus bool) int {
	var op ast.Expr
	var name string
	switch f := call.Fun.(type) {
	case *ast.SelectorExpr:
		op, name = f.X, f.Sel.Name
	case *ast.Ident:
		name = f.Name
	default:
		return 0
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
		hit := true
		switch {
		case anyStatus:
		case d.Kind == "redirect":
		case d.StatusArg != nil:
			hit = *d.StatusArg < len(call.Args) && a.isAuthStatus(fd, info, call.Args[*d.StatusArg])
		case d.Status != nil:
			hit = *d.Status == 401 || *d.Status == 403
		}
		switch {
		case !hit:
			return 0
		case d.Aborts && copiedCtx(op, fd, call.Pos()):
			return 1 // an abort of c.Copy() stops nothing: it is no more than a response
		case d.Aborts:
			return 2
		}
		return 1
	}
	return 0
}

// isDenyCall: a deny that counts in this analysis. In a gin middleware only the
// Abort family denies; a plain writer does not stop the chain.
func (a *analyzer) isDenyCall(call *ast.CallExpr, fd *fileData, info *types.Info) bool {
	return a.denyKind(call, fd, info) >= a.minKind
}

// fakeAbort: in a gin middleware, a deny on a copy of the context.
func (a *analyzer) fakeAbort(call *ast.CallExpr, fd *fileData, info *types.Info) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	return ok && a.minKind == 2 && copiedCtx(sel.X, fd, call.Pos()) && a.denyKind(call, fd, info) == 1
}

// isWriter: a gin middleware writing a response without aborting.
func (a *analyzer) isWriter(call *ast.CallExpr) bool {
	return a.minKind == 2 && a.denyKind(call, a.fd, a.info) == 1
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
func (a *analyzer) calleeTarget(call *ast.CallExpr) *unit { return a.targetFrom(a.u, call) }

// targetFrom is calleeTarget for a call written in from.
func (a *analyzer) targetFrom(from *unit, call *ast.CallExpr) *unit {
	pkgPath, info := "", from.info()
	if from.pkg != nil {
		pkgPath = from.pkg.PkgPath
	}
	byName := func(name string) *unit { return a.idx.byName[pkgPath][name] }
	switch f := call.Fun.(type) {
	case *ast.Ident:
		if obj := info.Uses[f]; obj != nil {
			if fn, ok := obj.(*types.Func); ok {
				return a.idx.byObj[fn.Origin()]
			}
			return nil
		}
		return byName(f.Name)
	case *ast.SelectorExpr:
		if sel := info.Selections[f]; sel != nil {
			if fn, ok := sel.Obj().(*types.Func); ok {
				return a.idx.byObj[fn.Origin()]
			}
			return nil
		}
		if obj := info.Uses[f.Sel]; obj != nil {
			if fn, ok := obj.(*types.Func); ok {
				return a.idx.byObj[fn.Origin()]
			}
			return nil
		}
		if id, ok := f.X.(*ast.Ident); ok {
			if _, imp := from.file.imports[id.Name]; imp {
				return nil
			}
		}
		return byName(f.Sel.Name)
	}
	return nil
}

// maxDenyDepth is how many calls below a middleware a deny is looked for.
const maxDenyDepth = 4

// deniesBelow: some function reached from n by at most depth calls holds a deny call (those of the middleware
// itself are modelled). It proves nothing about when the deny happens; it only says that "never denies" is not
// proven. seen holds the calls left when a function was last looked at.
func (a *analyzer) deniesBelow(u *unit, n ast.Node, depth int, seen map[*unit]int) bool {
	found := false
	ast.Inspect(n, func(x ast.Node) bool {
		call, ok := x.(*ast.CallExpr)
		if !ok || found {
			return !found
		}
		if u != a.u && a.isDenyCall(call, u.file, u.info()) {
			found = true
			return false
		}
		if t := a.targetFrom(u, call); t != nil && t.body != nil && t != a.u && depth > seen[t] {
			seen[t] = depth
			found = a.deniesBelow(t, t.body, depth-1, seen)
		}
		return !found
	})
	return found
}

// calleeDenies: 0 the callee does not deny, 1 every path of the callee denies,
// 2 it denies only on some paths (the calling branch is then uncertain), 3 it
// only aborts a copy of the gin context, which stops nothing.
func (a *analyzer) calleeDenies(call *ast.CallExpr) int {
	target := a.calleeTarget(call)
	if target == nil || target.decl == nil || target == a.u {
		return 0
	}
	if v, ok := a.denyMemo[target]; ok {
		return v
	}
	info := target.info()
	anyDeny, fake := false, false
	ast.Inspect(target.decl, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok {
			anyDeny = anyDeny || a.isDenyCall(c, target.file, info)
			fake = fake || a.fakeAbort(c, target.file, info)
		}
		return !anyDeny
	})
	v := 0
	if fake {
		v = 3
	}
	if anyDeny {
		v = 2
		def, esc := a.pathBlock(target.decl.Body.List, target.file, info)
		if def && !esc {
			v = 1
		}
	}
	a.denyMemo[target] = v
	return v
}

func (a *analyzer) hasDeny(n ast.Node, fd *fileData, info *types.Info) bool {
	found := false
	ast.Inspect(n, func(x ast.Node) bool {
		switch y := x.(type) {
		case *ast.FuncLit:
			return false
		case *ast.GoStmt:
			return a.minKind != 2 // the chain does not wait for a new goroutine
		case *ast.CallExpr:
			if a.isDenyCall(y, fd, info) {
				found = true
			}
		}
		return !found
	})
	return found
}

// pathBlock: does every path through stmts deny before it leaves (def), and
// can some path leave (return) without having denied (esc).
func (a *analyzer) pathBlock(stmts []ast.Stmt, fd *fileData, info *types.Info) (def, esc bool) {
	for _, s := range stmts {
		d, e := a.pathStmt(s, fd, info)
		esc = esc || e
		if d {
			return true, esc
		}
	}
	return false, esc
}

func (a *analyzer) pathStmt(s ast.Stmt, fd *fileData, info *types.Info) (def, esc bool) {
	switch x := s.(type) {
	case *ast.IfStmt:
		if x.Init != nil && a.hasDeny(x.Init, fd, info) {
			return true, false
		}
		cd, ce := a.pathBlock(x.Body.List, fd, info)
		var ad, ae bool
		switch alt := x.Else.(type) {
		case *ast.IfStmt:
			ad, ae = a.pathStmt(alt, fd, info)
		case *ast.BlockStmt:
			ad, ae = a.pathBlock(alt.List, fd, info)
		}
		return cd && ad, ce || ae
	case *ast.BlockStmt:
		return a.pathBlock(x.List, fd, info)
	case *ast.LabeledStmt:
		return a.pathStmt(x.Stmt, fd, info)
	case *ast.ReturnStmt:
		if a.hasDeny(x, fd, info) {
			return true, false
		}
		return false, true
	case *ast.ForStmt:
		_, e := a.pathBlock(x.Body.List, fd, info)
		return false, e
	case *ast.RangeStmt:
		_, e := a.pathBlock(x.Body.List, fd, info)
		return false, e
	case *ast.SwitchStmt:
		return false, a.pathCases(x.Body, fd, info)
	case *ast.TypeSwitchStmt:
		return false, a.pathCases(x.Body, fd, info)
	case *ast.SelectStmt:
		return false, a.pathCases(x.Body, fd, info)
	}
	return a.hasDeny(s, fd, info), false
}

func (a *analyzer) pathCases(b *ast.BlockStmt, fd *fileData, info *types.Info) bool {
	esc := false
	for _, body := range caseBodies(b) {
		if _, e := a.pathBlock(body, fd, info); e {
			esc = true
		}
	}
	return esc
}

func (a *analyzer) effects(s ast.Node) (nx, dn, un, wr bool) {
	async := map[*ast.CallExpr]bool{}
	ast.Inspect(s, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.GoStmt:
			async[x.Call] = a.minKind == 2
		case *ast.CallExpr:
			nx = nx || a.isNext(x)
			if async[x] { // the chain does not wait for a new goroutine: its abort is no more than a response
				wr = wr || a.isDenyCall(x, a.fd, a.info) || a.fakeAbort(x, a.fd, a.info) || a.calleeDenies(x) != 0
				return true
			}
			dn = dn || a.isDenyCall(x, a.fd, a.info)
			wr = wr || a.isWriter(x)
			switch a.calleeDenies(x) {
			case 1:
				if a.givenCopy(x) {
					wr = true
				} else {
					dn = true
				}
			case 3:
				wr = true
			case 2:
				un = true
			}
		case *ast.SelectorExpr:
			dn = dn || a.denyValue(x)
		}
		return true
	})
	return
}

// header notes a call with an effect (next, deny) in the header of a loop or
// switch: the walk does not model it, so the verdict is unknown.
func (a *analyzer) header(nodes ...ast.Node) {
	for _, n := range nodes {
		if n == nil {
			continue
		}
		if nx, dn, un, wr := a.effects(n); nx || dn || un || wr {
			a.unmodelled = "call in a loop or switch header is not modelled"
		}
	}
}

// bypassReason: the earliest exit that reaches next (or, in gin, leaves the chain
// running) without a deny, when a deny exit lies after it in source order. Requests
// on that path skip every later credential check. A pass inside a branch whose own
// condition is a credential test leaves the later deny non-credential-tied already,
// so no exception is needed here. Err-branch passes are the fail_open case and are
// left to it.
func (a *analyzer) bypassReason(implicitNext bool) string {
	var first token.Pos
	for i, st := range a.exits {
		if st.d || st.e || st.ln || (st.ab && !st.n) || !(st.n || implicitNext) {
			continue
		}
		pos := a.exitAt[i]
		for j, dn := range a.exits {
			if !dn.n && dn.d && a.exitAt[j] > pos && (first == 0 || pos < first) {
				first = pos
			}
		}
	}
	if first == 0 {
		return ""
	}
	if a.fd == nil || a.fd.tf == nil { // no file to name: stay conservative
		return "requests can pass before the credential check"
	}
	return "requests can pass before the credential check at " + a.prog.Rel(a.fd.tf.Name()) + ":" +
		strconv.Itoa(a.fd.tf.Line(first))
}

func (a *analyzer) noteExit(st state) {
	if st.w && !st.d { // gin: a response without Abort leaves the chain running
		if st.wc || st.we {
			a.byp.open = true
			a.byp.openRow = a.byp.openRow || (st.we && st.wrow)
		} else {
			a.byp.writer = true
		}
	}
	if st.n && st.db {
		if st.dc || st.de {
			a.byp.open = true
			a.byp.openRow = a.byp.openRow || (st.de && st.drow)
		} else {
			a.byp.through = true
		}
	}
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
	var done []state
	for _, s := range stmts {
		var run []state
		for _, q := range states {
			if q.br || q.ct {
				done = addState(done, q)
			} else {
				run = append(run, q)
			}
		}
		states = nil
		if len(run) == 0 {
			break
		}
		states = a.stmt(s, run)
	}
	return union(states, done)
}

func (a *analyzer) branches(states []state, bodies ...[]ast.Stmt) []state {
	return a.branchesX(states, false, bodies...)
}

// branchesX is branches for case bodies: poison marks the bodies as enclosed by a
// condition that is not credential-derived (the mark is dropped after a body).
func (a *analyzer) branchesX(states []state, poison bool, bodies ...[]ast.Stmt) []state {
	out := mapStates(states, func(q state) state { q.row = false; return q })
	return union(out, a.caseStates(states, poison, bodies...))
}

// caseStates is branchesX without the path that takes none of the bodies.
func (a *analyzer) caseStates(states []state, poison bool, bodies ...[]ast.Stmt) []state {
	var out []state
	for _, b := range bodies {
		for _, st := range states {
			run := st
			run.row, run.x = false, st.x || poison
			for _, q := range a.block(b, []state{run}) {
				q.x, q.eb, q.br = st.x, st.eb, false
				out = addState(out, q)
			}
		}
	}
	return out
}

// switchClean: the switch tag (or, tagless, every case expression) is credential-derived.
func (a *analyzer) switchClean(x *ast.SwitchStmt) bool {
	if x.Tag != nil {
		return a.readsCred([]ast.Expr{x.Tag})
	}
	n := 0
	for _, c := range x.Body.List {
		cc, ok := c.(*ast.CaseClause)
		if !ok || len(cc.List) == 0 {
			continue
		}
		n++
		if !a.readsCred(cc.List) {
			return false
		}
	}
	return n > 0
}

func unparenExpr(e ast.Expr) ast.Expr {
	for {
		p, ok := e.(*ast.ParenExpr)
		if !ok {
			return e
		}
		e = p.X
	}
}

func isLenCall(e ast.Expr) bool {
	c, ok := unparenExpr(e).(*ast.CallExpr)
	if !ok {
		return false
	}
	id, ok := c.Fun.(*ast.Ident)
	return ok && id.Name == "len"
}

func (a *analyzer) isErrVar(name string, pos token.Pos, reads bool) bool {
	if tracked, ok := latest(a.eassign, name, pos); ok {
		return tracked
	}
	_, seen := a.eassign[name]
	return !seen && reads && strings.Contains(strings.ToLower(name), "err")
}

// leafPolarity: "abs" when the leaf is true on an absent or invalid credential,
// "pres" when it is true on a present or valid one, "" when not known.
func (a *analyzer) leafPolarity(e ast.Expr, reads bool) string {
	if call, ok := e.(*ast.CallExpr); ok {
		for _, x := range a.errIs(call) {
			if a.isErrVar(x.name, call.Pos(), reads) {
				return "abs"
			}
		}
	}
	b, ok := e.(*ast.BinaryExpr)
	if !ok {
		return "pres" // a bare boolean (ok, valid, validate(tok)) is true when valid
	}
	left, right := unparenExpr(b.X), unparenExpr(b.Y)
	switch b.Op {
	case token.EQL, token.NEQ:
		eq := b.Op == token.EQL
		for _, pair := range [][2]ast.Expr{{left, right}, {right, left}} {
			val, lit := pair[0], pair[1]
			lt := a.fd.text(lit)
			if lt == `""` || lt == "``" || lt == "nil" {
				if id, isID := val.(*ast.Ident); isID && lt == "nil" && a.isErrVar(id.Name, b.Pos(), reads) {
					if eq {
						return "pres"
					}
					return "abs"
				}
				if eq {
					return "abs"
				}
				return "pres"
			}
		}
		if (isLenCall(left) && a.fd.text(right) == "0") || (isLenCall(right) && a.fd.text(left) == "0") {
			if eq {
				return "abs"
			}
			return "pres"
		}
		if eq {
			return "pres"
		}
		return "abs"
	case token.GTR, token.GEQ, token.LSS, token.LEQ:
		if lit, isLit := right.(*ast.BasicLit); isLit && lit.Kind == token.INT && isLenCall(left) {
			if b.Op == token.GTR || b.Op == token.GEQ {
				return "pres"
			}
			return "abs"
		}
	}
	return ""
}

// condInfo: every term credential-derived, the true branch means a credential is
// absent or invalid, the false branch means the same.
func (a *analyzer) condInfo(e ast.Expr, reads bool) (all, absTrue, absFalse bool) {
	e = unparenExpr(e)
	switch x := e.(type) {
	case *ast.UnaryExpr:
		if x.Op == token.NOT {
			c, t, f := a.condInfo(x.X, reads)
			return c, f, t
		}
	case *ast.BinaryExpr:
		if x.Op == token.LAND || x.Op == token.LOR {
			lc, lt, lf := a.condInfo(x.X, reads)
			rc, rt, rf := a.condInfo(x.Y, reads)
			return lc && rc, lt && rt, lf && rf
		}
	}
	pol := a.leafPolarity(e, reads)
	return a.readsCred([]ast.Expr{e}), pol == "abs", pol == "pres"
}

func (a *analyzer) stmt(s ast.Stmt, states []state) []state {
	switch x := s.(type) {
	case *ast.IfStmt:
		return a.ifStmt(x, states)
	case *ast.BlockStmt:
		return a.block(x.List, states)
	case *ast.ForStmt:
		a.header(x.Init, x.Cond, x.Post)
		states = a.lose(states, x.Init, x.Cond, x.Post)
		states = a.stopped(a.handed(states, x.Init, x.Cond), x.Body)
		return a.left(loopEnd(a.branches(states, x.Body.List)), nil)
	case *ast.RangeStmt:
		a.header(x.X)
		states = a.lose(states, x.X, &ast.AssignStmt{Lhs: rangeVars(x), TokPos: x.Pos(), Tok: x.Tok})
		states = a.stopped(a.handed(states, x.X), x.Body)
		return a.left(loopEnd(a.branches(states, x.Body.List)), nil)
	case *ast.SwitchStmt:
		a.header(x.Init, x.Tag)
		heads := []ast.Node{x.Init, x.Tag}
		for _, c := range x.Body.List {
			if cc, ok := c.(*ast.CaseClause); ok {
				for _, e := range cc.List {
					heads = append(heads, e)
				}
			}
		}
		states = a.handed(a.ignored(a.lose(states, heads...), x.Init), heads...)
		return a.cases(x, states, x.Body, x.Tag, !a.switchClean(x), func(cc *ast.CaseClause) bool { return a.caseFails(x, cc) })
	case *ast.TypeSwitchStmt:
		a.header(x.Init, x.Assign)
		states = a.handed(a.ignored(a.lose(states, x.Init, x.Assign), x.Init), x.Init, x.Assign)
		return a.cases(x, states, x.Body, typeSwitchOperand(x), true, func(*ast.CaseClause) bool { return false })
	case *ast.SelectStmt:
		for _, c := range x.Body.List {
			if cc, ok := c.(*ast.CommClause); ok && cc.Comm != nil {
				states = a.handed(a.lose(states, cc.Comm), cc.Comm)
			}
		}
		return a.left(union(noCase(a.branchesX(states, true), true), a.caseStates(states, true, caseBodies(x.Body)...)), nil)
	case *ast.LabeledStmt:
		switch x.Stmt.(type) {
		case *ast.ForStmt, *ast.RangeStmt, *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.SelectStmt,
			*ast.BlockStmt, *ast.IfStmt:
			a.unmodelled = "labelled control flow is not modelled"
			return states
		}
		return a.stmt(x.Stmt, states)
	case *ast.ReturnStmt:
		nx, dn, un, wr := a.effects(s)
		for _, q := range states {
			q = q.apply(nx, dn, un, wr)
			if a.ginBody && !q.n && !q.d && !q.ab {
				// gin: the return leaves the chain running unless the path aborted
				if q.h || a.handsCtx(s) {
					q.hr = true // a callee that does not resolve may have aborted
				} else {
					q = latch(q)
					q.n = true
					a.failReturn = a.failReturn || q.ic || q.pe
				}
			}
			a.noteExit(q)
			q.e = q.e || q.ei != ""
			a.exits = append(a.exits, q)
			a.exitAt = append(a.exitAt, x.Pos())
		}
		return nil
	}
	nx, dn, un, wr := a.effects(s)
	b, isJump := s.(*ast.BranchStmt)
	if isJump || (a.minKind == 2 && (dn || un)) {
		states = mapStates(states, func(q state) state { q.row = false; return q })
	}
	if isJump {
		states = jump(b, states)
	}
	states = a.checked(a.ignored(a.lose(states, s), s), s)
	if isJump && b.Tok == token.BREAK && b.Label == nil {
		return mapStates(states, func(q state) state { q.br = true; return q })
	}
	if es, ok := s.(*ast.ExprStmt); ok && strings.HasPrefix(a.fd.text(es), "panic(") {
		return nil
	}
	hd := a.minKind == 2 && a.handsCtx(s)
	ab := a.minKind == 2 && a.hasAbort(s)
	ca := a.minKind == 2 && a.callsAbort(s)
	states = a.stopped(states, s)
	return mapStates(states, func(q state) state {
		q = q.apply(nx, dn, un, wr)
		q.h = q.h || hd
		q.ab = q.ab || ab
		q.ca = q.ca || ca
		return q
	})
}

// handed marks the paths that gave the gin context to a call in a condition or header.
func (a *analyzer) handed(states []state, nodes ...ast.Node) []state {
	if a.minKind != 2 {
		return states
	}
	states = a.stopped(states, nodes...)
	for _, n := range nodes {
		// a nil ast.Expr or ast.Stmt arrives here as a nil interface
		if n != nil && a.handsCtx(n) {
			return mapStates(states, func(q state) state { q.h = true; return q })
		}
	}
	return states
}

// abortedCond: the true (false) branch of e is on a path that is known to be aborted.
func (a *analyzer) abortedCond(e ast.Expr) (onTrue, onFalse bool) {
	switch x := unparenExpr(e).(type) {
	case *ast.CallExpr:
		sel, ok := x.Fun.(*ast.SelectorExpr)
		return ok && sel.Sel.Name == "IsAborted" && a.onCtx(sel), false
	case *ast.UnaryExpr:
		if x.Op == token.NOT {
			t, f := a.abortedCond(x.X)
			return f, t
		}
	case *ast.BinaryExpr:
		lt, lf := a.abortedCond(x.X)
		rt, rf := a.abortedCond(x.Y)
		switch x.Op {
		case token.LAND:
			return lt || rt, lf && rf
		case token.LOR:
			return lt && rt, lf || rf
		}
	}
	return false, false
}

// ginCtxParams: the names of u's parameters of a pointer type X.Context (context.Context is an interface).
func ginCtxParams(u *unit) map[string]bool {
	out := map[string]bool{}
	for _, p := range u.params() {
		if strings.HasPrefix(p.typ, "*") && strings.HasSuffix(p.typ, ".Context") {
			out[p.name] = true
		}
	}
	return out
}

// onCtx: sel is a selector on a gin context parameter itself (c.Abort, not job.Abort or c.Copy().Abort).
func (a *analyzer) onCtx(sel *ast.SelectorExpr) bool {
	id, ok := unparenExpr(sel.X).(*ast.Ident)
	return ok && ginCtxParams(a.u)[id.Name]
}

// storesCtx: the context itself is put in a struct or variable (resp.Gin{C: c}, g.C = c), returned or sent: a
// method of that value may abort.
func storesCtx(n ast.Node, names map[string]bool) bool {
	bare := func(e ast.Expr) bool {
		if kv, ok := e.(*ast.KeyValueExpr); ok {
			e = kv.Value
		}
		id, ok := unparenExpr(e).(*ast.Ident)
		return ok && names[id.Name]
	}
	var list []ast.Expr
	switch x := n.(type) {
	case *ast.CompositeLit:
		list = x.Elts
	case *ast.AssignStmt:
		list = x.Rhs
	case *ast.ValueSpec:
		list = x.Values
	case *ast.ReturnStmt:
		list = x.Results
	case *ast.SendStmt:
		list = []ast.Expr{x.Value}
	}
	for _, e := range list {
		if bare(e) {
			return true
		}
	}
	return false
}

// caseFails: the case is entered on an error or a failed credential test.
func (a *analyzer) caseFails(s *ast.SwitchStmt, cc *ast.CaseClause) bool {
	if s.Tag != nil { // switch err { case errExpired: ... }
		if len(cc.List) == 0 || !strings.Contains(strings.ToLower(a.fd.text(s.Tag)), "err") {
			return false
		}
		for _, e := range cc.List {
			if a.fd.text(e) == "nil" {
				return false
			}
		}
		return true
	}
	for _, e := range cc.List {
		for _, m := range nilCmps(a.fd.text(e)) {
			if m.op == "!=" && strings.Contains(strings.ToLower(m.name), "err") {
				return true
			}
		}
		for _, x := range a.errIs(e) {
			if !x.neg && strings.Contains(strings.ToLower(x.name), "err") {
				return true
			}
		}
		if all, abs, _ := a.condInfo(e, a.readsRequest([]ast.Expr{e})); all && (abs || a.badTest(e)) {
			return true
		}
	}
	return false
}

// badTest: expired(tok), claims.Revoked: true on a bad credential.
func (a *analyzer) badTest(e ast.Expr) bool {
	t := a.fd.text(e)
	return !strings.Contains(t, "!") && badTestRE.MatchString(t)
}

// closureAborts: the call runs, or is given, a function literal (written in place, or held in a local variable)
// that aborts or hands the context on, or an abort method value (c.Abort, deny := c.AbortWithStatusJSON). When it
// does so is not modelled.
func (a *analyzer) closureAborts(call *ast.CallExpr) bool {
	aborts := func(e ast.Expr) bool {
		switch f := unparenExpr(e).(type) {
		case *ast.FuncLit:
			return a.abortsBelow(a.u, f.Body, maxDenyDepth, map[*unit]bool{})
		case *ast.SelectorExpr:
			id, ok := unparenExpr(f.X).(*ast.Ident)
			return ok && a.ctxNames[id.Name] && strings.HasPrefix(f.Sel.Name, "Abort")
		}
		return false
	}
	exprs := append([]ast.Expr{}, call.Args...)
	if _, direct := unparenExpr(call.Fun).(*ast.SelectorExpr); !direct { // c.Abort() itself is an abort, see hasAbort
		exprs = append(exprs, call.Fun)
	}
	found := false
	for _, e := range exprs {
		id, ok := unparenExpr(e).(*ast.Ident)
		if !ok {
			found = found || aborts(e)
			continue
		}
		eachAssign(a.u.node, func(names []string, right []ast.Expr, _ token.Pos) {
			for i, nm := range names {
				if nm == id.Name && i < len(right) {
					found = found || aborts(right[i])
				}
			}
		})
	}
	return found
}

// abortValues lists the Abort method values under n (c.Abort that is stored, passed or returned, not called there)
// of the contexts named in ctx. What happens to the value afterwards is not modelled.
func abortValues(n ast.Node, ctx map[string]bool) bool {
	called, found := map[ast.Expr]bool{}, false
	ast.Inspect(n, func(x ast.Node) bool {
		switch y := x.(type) {
		case *ast.CallExpr:
			called[y.Fun] = true
		case *ast.SelectorExpr:
			id, ok := unparenExpr(y.X).(*ast.Ident)
			found = found || (ok && ctx[id.Name] && !called[y] && strings.HasPrefix(y.Sel.Name, "Abort"))
		}
		return !found
	})
	return found
}

// callsAbort: s calls a local variable whose only value is an abort: c.Abort, or a literal that aborts before it
// can leave.
func (a *analyzer) callsAbort(s ast.Stmt) bool {
	es, ok := s.(*ast.ExprStmt)
	if !ok {
		return false
	}
	call, ok := es.X.(*ast.CallExpr)
	if !ok {
		return false
	}
	id, ok := call.Fun.(*ast.Ident)
	if !ok {
		return false
	}
	var vals []ast.Expr
	eachAssign(a.u.node, func(names []string, right []ast.Expr, _ token.Pos) {
		for i, nm := range names {
			if nm == id.Name {
				if i < len(right) {
					vals = append(vals, right[i])
				} else {
					vals = append(vals, nil)
				}
			}
		}
	})
	if len(vals) != 1 || vals[0] == nil {
		return false
	}
	switch v := unparenExpr(vals[0]).(type) {
	case *ast.SelectorExpr:
		return a.onCtx(v) && strings.HasPrefix(v.Sel.Name, "Abort")
	case *ast.FuncLit:
		for _, st := range v.Body.List {
			if es, ok := st.(*ast.ExprStmt); ok && a.hasAbort(es) {
				return true
			}
			leaves := false
			ast.Inspect(st, func(n ast.Node) bool {
				switch n.(type) {
				case *ast.ReturnStmt, *ast.BranchStmt:
					leaves = true
				}
				return !leaves
			})
			if leaves {
				return false
			}
		}
	}
	return false
}

// unreadDeny: the body holds a deny that the walk does not see: an Abort method value, a deny in a nested literal
// that is not deferred, or any deny when a goto can jump to it. "Never denies" is then not proven.
func (a *analyzer) unreadDeny() bool {
	if abortValues(a.u.node, ginCtxParams(a.u)) {
		return true
	}
	jump, deny, inLit := false, false, false
	var walk func(n ast.Node, lit bool)
	walk = func(n ast.Node, lit bool) {
		ast.Inspect(n, func(x ast.Node) bool {
			switch y := x.(type) {
			case *ast.DeferStmt:
				return false
			case *ast.BranchStmt:
				jump = jump || y.Tok == token.GOTO
			case *ast.FuncLit:
				if y.Body != n {
					walk(y.Body, lit || !hasOwnNext(a, y))
					return false
				}
			case *ast.CallExpr:
				if a.denyKind(y, a.fd, a.info) == 2 {
					deny, inLit = true, inLit || lit
				}
			}
			return true
		})
	}
	walk(a.u.body, false)
	return inLit || (jump && deny)
}

// hasAbort: a call under s on the gin context aborts the chain whatever its status (a deferred one included, one in
// a new goroutine not).
func (a *analyzer) hasAbort(s ast.Node) bool {
	found := false
	ast.Inspect(s, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncLit, *ast.GoStmt:
			return false
		case *ast.CallExpr:
			sel, ok := x.Fun.(*ast.SelectorExpr)
			found = found || (ok && a.onCtx(sel) && a.abortsAny(x, a.fd, a.info))
		}
		return !found
	})
	return found
}

// abortsBelow: a function reached from u by at most depth calls holds an Abort call of any status, or hands the
// gin context to a function whose body is not in the program, or holds an Abort method value, or can panic.
func (a *analyzer) abortsBelow(u *unit, n ast.Node, depth int, seen map[*unit]bool) bool {
	ctx := ginCtxParams(u)
	found := abortValues(n, ctx)
	ast.Inspect(n, func(x ast.Node) bool {
		if !found && storesCtx(x, ctx) {
			found = true
		}
		call, ok := x.(*ast.CallExpr)
		if !ok || found {
			return !found
		}
		if a.abortsAny(call, u.file, u.info()) || quitRE.MatchString(a.bareName(call.Fun)) {
			found = true
			return false
		}
		t := a.targetFrom(u, call)
		if t != nil && t.body != nil && t != a.u && depth > 0 && !seen[t] {
			seen[t] = true
			found = a.abortsBelow(t, t.body, depth-1, seen)
		}
		if t == nil && !(a.proofOnly && a.stdCall(u, call)) {
			for _, arg := range call.Args {
				if id, ok := arg.(*ast.Ident); ok && ctx[id.Name] {
					found = true
				}
			}
		}
		return !found
	})
	return found
}

// handsCtx: s hands a gin context to a function whose body is not in the program, or makes an Abort method value or
// a literal that aborts (wherever it is kept), or may end in a panic or exit. The chain may be stopped, so a later
// return is not proven to leave it running.
func (a *analyzer) handsCtx(s ast.Node) bool {
	ctx := ginCtxParams(a.u)
	found := abortValues(s, ctx)
	ast.Inspect(s, func(n ast.Node) bool {
		if !found && storesCtx(n, ctx) {
			found = true
		}
		switch x := n.(type) {
		case *ast.FuncLit:
			found = found || a.abortsBelow(a.u, x.Body, maxDenyDepth, map[*unit]bool{})
			return false
		case *ast.CallExpr:
			if a.closureAborts(x) || quitRE.MatchString(a.bareName(x.Fun)) {
				found = true
				return false
			}
			if a.isNext(x) || a.denyKind(x, a.fd, a.info) > 0 {
				return true
			}
			if t := a.calleeTarget(x); t != nil {
				// a resolved callee that aborts in some form (not an auth deny) may stop the chain
				if t.body != nil && t != a.u && a.abortsBelow(t, t.body, maxDenyDepth, map[*unit]bool{}) {
					found = true
				}
				return !found
			}
			if a.proofOnly && a.stdCall(a.u, x) {
				return true
			}
			for _, arg := range x.Args {
				if id, ok := arg.(*ast.Ident); ok && a.ctxNames[id.Name] {
					found = true
				}
			}
		}
		return !found
	})
	return found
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
	states = a.handed(states, s.Cond)
	cond := []ast.Expr{s.Cond}
	ctext := a.fd.text(s.Cond)
	reads := a.readsRequest(cond)
	creds := a.readsCred(cond)
	hasNe, hasEq, hasCheck := false, false, false
	peNe, peEq := false, false
	neRow, eqRow := true, true // every err variable compared that way is a token parse or session lookup error
	for _, m := range nilCmps(ctext) {
		vname, op := m.name, m.op
		// a field (st.err) is not the lookup variable of that name; a control statement or an
		// address-of between the lookup and this test also ends the proof
		proof := m.at >= 0 && (m.at == 0 || ctext[m.at-1] != '.') && a.rowHolds(vname, s)
		if strings.Contains(strings.ToLower(vname), "err") {
			peNe, peEq = peNe || op == "!=", peEq || op == "=="
		}
		isErr := false
		if tracked, ok := latest(a.eassign, vname, s.Cond.Pos()); ok {
			isErr = tracked
		} else if _, seen := a.eassign[vname]; !seen {
			isErr = reads && strings.Contains(strings.ToLower(vname), "err")
		}
		if isErr {
			hasNe, hasEq = hasNe || op == "!=", hasEq || op == "=="
			hasCheck = hasCheck || (op == "!=" && !a.onlyRead(vname, s.Cond.Pos()))
			if op == "!=" {
				neRow = neRow && proof && a.rowErr[vname]
			} else {
				eqRow = eqRow && proof && a.rowErr[vname]
			}
		}
	}
	mixed := (hasNe && strings.Contains(ctext, "&&")) || (hasEq && strings.Contains(ctext, "||"))
	if strings.Contains(ctext, "!(") {
		neRow, eqRow = false, false
	}
	if a.minKind == 2 && (hasNe || hasEq) && a.mayStop(s.Cond) {
		neRow, eqRow = false, false // the test itself may stop the chain
	}
	errCons := hasNe || (hasEq && mixed)
	errOther := hasEq || (hasNe && mixed)
	isCons, isOther := false, false // an error only an errors.Is speaks of: never a proof
	on := map[string]bool{}
	for _, x := range a.errIs(s.Cond) {
		if strings.Contains(strings.ToLower(x.name), "err") {
			peNe, peEq = peNe || !x.neg, peEq || x.neg
		}
		if a.isErrVar(x.name, s.Cond.Pos(), reads) {
			isCons, isOther = isCons || !x.neg, isOther || x.neg
			on[x.name] = true
		}
	}
	for _, x := range a.validTests(s.Cond) {
		isCons, isOther = isCons || x.bad, isOther || !x.bad
		on[x.name] = true
	}
	isCons, isOther = isCons && !errCons, isOther && !errOther
	var altStmts []ast.Stmt
	if b, ok := s.Else.(*ast.BlockStmt); ok {
		altStmts = b.List
	} else if s.Else != nil {
		altStmts = []ast.Stmt{s.Else}
	}
	states = a.lose(states, s.Cond)
	var loSides [2][]int // the lo marks of the side where the condition holds, and of the other
	for _, name := range a.credErrors([]ast.Expr{s.Cond}, s.Cond.Pos(), reads) {
		for i, truth := range []bool{true, false} {
			if a.shows(s.Cond, truth, a.notX(name, false), nil) && !a.shows(s.Cond, truth, a.notX(name, true), nil) {
				loSides[i] = append(loSides[i], a.oneMark(name, s.Cond.Pos()))
			}
		}
	}
	rowCons := hasNe && neRow && !(hasEq && mixed)
	rowOther := hasEq && eqRow && !(hasNe && mixed)
	allCred, absCons, absElse := a.condInfo(s.Cond, reads)
	peNe = peNe || (allCred && a.badTest(s.Cond))
	abCons, abOther := false, false
	if a.minKind == 2 { // gin: the branch of a c.IsAborted() test that holds is on an aborted path
		abCons, abOther = a.abortedCond(s.Cond)
	}
	ckCons, ckOther := a.checks(s.Cond, true, a.held), a.checks(s.Cond, false, a.held)
	fdCons, fdOther := a.checks(s.Cond, true, a.found), a.checks(s.Cond, false, a.found)
	lkCons, lkOther := a.checks(s.Cond, true, a.settles), a.checks(s.Cond, false, a.settles)
	var out []state
	for _, st := range states {
		base := st
		base.g, base.c, base.x = st.g || reads, st.c || creds, st.x || !allCred
		loSide := func(i int, truth bool) string {
			lo := st.lo
			if !st.vl {
				for _, n := range loSides[i] {
					lo = addMark(lo, n)
				}
			}
			return a.unmark(lo, func(m errMark) bool { return a.clears(m, s.Cond, truth, false) })
		}
		ci := base
		ci.lo = loSide(0, true)
		ci.e, ci.ic = st.e || errCons, allCred && absCons
		ci.ei = a.unmark(st.ei, func(m errMark) bool { return a.clears(m, s.Cond, true, false) })
		ci.vv, ci.vs, ci.vl = st.vv || ckCons, st.vs || fdCons, st.vl || lkCons
		if isCons {
			ci.ei = a.pathMarks(ci, on, s, s.Body.List)
		}
		ci.row = rowCons && !st.x && !st.ms // the proof lives in, or directly after, the if that tests the error
		ci.eb = st.eb || ci.row
		io := base
		ci.ab, io.ab = st.ab || abCons, st.ab || abOther
		ci.pe, io.pe = peNe, peEq
		exits := len(a.exits)
		cons := a.block(s.Body.List, []state{ci})
		denied := len(cons) == 0 && len(a.exits) > exits
		for _, q := range a.exits[exits:] {
			denied = denied && q.d && !q.n
		}
		// the other side of a plain err != nil that always denied: the credential was checked
		io.vf, io.vv = st.vf || (hasCheck && !mixed && denied), st.vv || ckOther
		io.vs, io.vl = st.vs || fdOther, st.vl || lkOther
		io.e, io.ic = st.e || errOther, allCred && absElse
		io.lo = loSide(1, false)
		io.ei = a.unmark(st.ei, func(m errMark) bool {
			return a.clears(m, s.Cond, false, denied)
		})
		if isOther {
			m := io
			m.vf = st.vf
			io.ei = a.pathMarks(m, on, s, altStmts)
		}
		io.row = rowOther && !st.x && !st.ms
		io.eb = st.eb || io.row
		var other []state
		switch alt := s.Else.(type) {
		case nil:
			o := st
			o.e, o.ei, o.lo, o.vf, o.vv, o.vs, o.vl = io.e, io.ei, io.lo, io.vf, io.vv, io.vs, io.vl
			o.ab = st.ab || abOther
			o.row, o.eb = io.row, io.eb
			other = []state{o}
		case *ast.IfStmt:
			other = a.ifStmt(alt, []state{io})
		case *ast.BlockStmt:
			other = a.block(alt.List, []state{io})
		}
		// when one side never leaves the if, the rest of the block belongs to the other side
		for _, side := range []struct{ in, alt []state }{{cons, other}, {other, cons}} {
			for _, q := range side.in {
				q.ic, q.x, q.pe = st.ic, st.x, st.pe
				q.eb = st.eb || (q.eb && len(side.alt) == 0)
				out = addState(out, q)
			}
		}
	}
	return a.left(out, s)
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
		var lits []*ast.FuncLit
		ast.Inspect(a.u.node, func(n ast.Node) bool {
			if lit, ok := n.(*ast.FuncLit); ok && n != a.u.node && hasOwnNext(a, lit) {
				lits = append(lits, lit)
			}
			return true
		})
		if len(lits) > 0 {
			chosen := lits[0]
			work, body = chosen, chosen.Body
			// a factory is analysed on the literal it returns only when that is
			// its single way out: no second literal, no returning the wrapped
			// handler, no early returns around the literal
			if len(lits) > 1 || hasOwnNext(a, a.u.node) {
				an.factory = true
			}
			for _, lvl := range a.levels(chosen) {
				if a.returnPaths(lvl) != 1 {
					an.factory = true
				}
			}
		}
	}
	a.work = work
	an.nextFound = hasNext(a, work)
	implicitNext := a.fw == "gin" && middleware // fiber stops without c.Next()
	a.minKind = 1
	if implicitNext {
		a.minKind = 2
	}
	// a factory body that only returns a handler is not itself on the chain
	a.ginBody, a.failReturn = implicitNext && takesGinCtx(work), false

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
	a.beside, a.marks, a.allSet = map[string][]withNames{}, nil, nil
	a.setAt, a.clearMemo, a.addrTaken, a.parents = map[string][]setVal{}, map[clearKey]bool{}, map[string]bool{}, map[ast.Node]ast.Node{}
	var up []ast.Node
	ast.Inspect(work, func(n ast.Node) bool {
		if n == nil {
			up = up[:len(up)-1]
			return true
		}
		if len(up) > 0 {
			a.parents[n] = up[len(up)-1]
		}
		if x, ok := n.(*ast.UnaryExpr); ok && x.Op == token.AND {
			a.addrTaken[a.fd.text(unparenExpr(x.X))] = true
		}
		up = append(up, n)
		return true
	})
	eachAssign(work, func(names []string, right []ast.Expr, end token.Pos) {
		if len(right) == 0 || len(names) == 0 {
			return
		}
		a.allSet = append(a.allSet, setOf{names, right})
		cred := a.readsCred(right)
		_, single := right[0].(*ast.CallExpr)
		single = single && len(right) == 1
		for i, nm := range names {
			record(a.cassign, nm, end, cred)
			a.addSet(nm, setVal{end, i, len(names), right})
			a.beside[nm] = append(a.beside[nm], withNames{end, names})
			record(a.eassign, nm, end, cred && single && i == len(names)-1)
		}
	})

	a.trackLookupErrs(work)
	a.exits, a.exitAt = nil, nil
	a.byp.open, a.byp.openRow, a.byp.through, a.byp.writer = false, false, false, false
	a.unmodelled = ""
	ends := a.block(body.List, []state{{}})
	for _, st := range ends {
		a.noteExit(st) // explicit next only: an implicit next follows an abort
		q := st
		if implicitNext && !st.n && !st.d && !st.ab && !st.ca {
			q = latch(q)
		}
		q.e = st.e || st.ei != ""
		q.n = st.n || (implicitNext && !st.d && !st.ab && !st.ca)
		q.hr = st.hr || (st.ca && !st.n && !st.d && !st.ab)
		a.exits = append(a.exits, q)
		a.exitAt = append(a.exitAt, body.Rbrace)
		if middleware && !(st.n || implicitNext) && !st.d {
			an.early = "falls off the end without calling next"
			if a.fw == "fiber" {
				an.early = "fiber middleware ends without Next"
			}
		}
	}
	for _, st := range a.exits {
		switch {
		case !st.n && st.d && st.k:
			an.denyData = true
		case !st.n && st.d && st.c:
			an.denyScoped = true
		case !st.n && st.d && st.g:
			an.denyGeneral = true
		case !st.n && st.d:
			an.denyOther = true
		case !st.n && !st.d && an.early == "":
			an.early = "early return without calling next"
			if a.fw == "fiber" {
				an.early = "fiber middleware ends without Next"
			}
		}
	}
	for _, st := range a.exits {
		an.uncertain = an.uncertain || st.u
		an.handed = an.handed || st.hr
	}
	if middleware {
		an.bypass = a.bypassReason(implicitNext)
	}
	an.fallOpen, an.fallThrough, an.writerThrough = a.byp.open, a.byp.through, a.byp.writer
	an.unmodelled = a.unmodelled
	an.failOpenRow = a.byp.openRow
	an.failReturn = a.failReturn
	if an.denyData || an.denyScoped {
		for _, st := range a.exits {
			if st.n && !st.d && st.e {
				an.failOpen = true
				an.failOpenRow = an.failOpenRow || st.row
			}
		}
	}

	for _, st := range a.exits {
		an.oneError = an.oneError || (st.n && !st.d && st.ln)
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

// takesGinCtx: the function's own parameter list has a *X.Context.
func takesGinCtx(n ast.Node) bool {
	var ft *ast.FuncType
	switch f := n.(type) {
	case *ast.FuncDecl:
		ft = f.Type
	case *ast.FuncLit:
		ft = f.Type
	}
	if ft == nil || ft.Params == nil {
		return false
	}
	for _, p := range ft.Params.List {
		if ty := types.ExprString(p.Type); strings.HasPrefix(ty, "*") && strings.HasSuffix(ty, ".Context") {
			return true
		}
	}
	return false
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

func rangeVars(x *ast.RangeStmt) []ast.Expr {
	var out []ast.Expr
	for _, e := range []ast.Expr{x.Key, x.Value} {
		if e != nil {
			out = append(out, e)
		}
	}
	return out
}
