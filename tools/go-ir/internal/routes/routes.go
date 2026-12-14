// Package routes extracts routers, routes, middleware uses and root wrappers
// from the loaded Go packages. It follows router values without SSA: locals,
// struct fields, package variables, function parameters (through every call
// site) and returned routers. Type information is used wherever it exists and
// the file's import aliases and declarations stand in where it does not
// (unresolved modules), in which case facts carry resolution "name".
package routes

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/tools/go/packages"

	"github.com/appsec-review/go-ir/internal/facts"
	"github.com/appsec-review/go-ir/internal/load"
	"github.com/appsec-review/go-ir/internal/mw"
	"github.com/appsec-review/go-ir/internal/tables"
)

// Result is everything Extract finds.
type Result struct {
	Routers  []facts.Router
	Routes   []facts.Route
	Uses     []facts.MiddlewareUse
	Wrappers []facts.RootWrapper
	Notes    []string
}

type pkgInfo struct {
	path    string
	info    *types.Info
	files   []*fileInfo
	byName  map[string]*funcInfo
	methods map[string][]*funcInfo // method name -> declarations in the package
	typ     *types.Package
	pp      *packages.Package
	pvars   map[string]ast.Expr // package-level variables with a value
}

type fileInfo struct {
	f         *ast.File
	name      string // absolute path
	rel       string
	pkg       *pkgInfo
	imports   map[string]string
	generated bool
	src       []byte
	srcRead   bool
}

type funcInfo struct {
	id    string
	name  string
	recv  string // receiver type name or ""
	decl  *ast.FuncDecl
	obj   *types.Func
	file  *fileInfo
	pkg   *pkgInfo
	vars  map[varKey][]vdef
	lits  []*ast.FuncLit
	built bool
}

// fnCtx locates an expression: the declaration it sits in (nil at package
// level), its package and its file.
type fnCtx struct {
	fn   *funcInfo
	pkg  *pkgInfo
	file *fileInfo
}

type router struct {
	fw, kind   string
	parent     *router
	prefix     string
	mw         []facts.MiddlewareRef
	own        bool // completeness of this router alone
	resolution string
	file       string
	line       int
	pos        token.Pos
	scope      *funcInfo
	withMW     []facts.MiddlewareRef
	paramOf    *funcInfo
	paramIdx   int
	pending    bool     // parameter router whose call sites are not linked yet
	initPkg    *pkgInfo // package whose variable initialiser created the router
	id         string
	complete   bool
	root       *router
	order      int
	seq        *int // creation position on the root's order counter, nil when not orderable
	ctor       bool // built by a framework constructor call
	cVisits    int
	cNull      bool
	cSeq       int
}

type scan struct {
	prog *load.Program
	t    *tables.Tables
	fset *token.FileSet

	pkgs      []*pkgInfo
	pkgByPath map[string]*pkgInfo
	fileByTok map[string]*fileInfo
	funcs     []*funcInfo
	fnByObj   map[*types.Func]*funcInfo
	fnByDecl  map[*ast.FuncDecl]*funcInfo
	fnOfLit   map[*ast.FuncLit]*funcInfo

	notes map[string]bool
	mwMemo map[mwKey]mw.Result

	routers      []*router
	callMemo     map[*ast.CallExpr]*router
	identMemo    map[varKey]*router
	identBusy    map[varKey]bool
	paramRouters map[paramKey]*router
	paramNil     map[paramKey]bool
	fieldMemo    map[types.Object]*router
	fieldBusy    map[types.Object]bool
	nodeVisit    func(ast.Node, wstate)
	ambig        map[*ast.CallExpr]bool
	ifaceUsed    map[string]bool
	lossy        bool
	ctorBusy     map[ctorKey]bool
	writes       map[types.Object][]write
	litParent    map[*ast.FuncLit]*litSite
	chainInner   map[*ast.CallExpr]bool
	defaultMux   *router

	chainRootOf map[*ast.CallExpr]*ast.CallExpr
	chainDone   map[*ast.CallExpr]bool
	fnRefs      []fnRef
	fnArgCalls  map[*ast.CallExpr][]*funcInfo
	fieldDecls  map[token.Pos]fieldDecl

	callSites map[*funcInfo][]*site
	escaped   map[*funcInfo]bool
	callees   map[*funcInfo][]*funcInfo

	routes   []*routeRec
	uses     []*useRec
	wrappers []*wrapRec
	events   map[*ast.CallExpr][]*event
	cover    map[*router]*grpcCover
	rpcKinds []rpcKind
	seqSteps int
}

type paramKey struct {
	owner ast.Node
	idx   int
}

type ctorKey struct {
	fn  *funcInfo
	idx int
}

type write struct {
	rhs ast.Expr
	c   *fnCtx
}

type litSite struct {
	call *ast.CallExpr
	c    *fnCtx
}

// site is a call (or a function passed where a call is made) of a function.
type site struct {
	call   *ast.CallExpr
	c      *fnCtx
	router *router // set for a function value handed to Route/Group
	args   []ast.Expr
}

// Extract returns the routers, routes, uses and wrappers of the program.
func Extract(p *load.Program, t *tables.Tables) (res Result) {
	s := &scan{
		prog: p, t: t, fset: p.Fset,
		pkgByPath: map[string]*pkgInfo{}, fileByTok: map[string]*fileInfo{},
		fnByObj: map[*types.Func]*funcInfo{}, fnByDecl: map[*ast.FuncDecl]*funcInfo{},
		fnOfLit: map[*ast.FuncLit]*funcInfo{}, notes: map[string]bool{},
		callMemo: map[*ast.CallExpr]*router{}, identMemo: map[varKey]*router{}, identBusy: map[varKey]bool{},
		paramRouters: map[paramKey]*router{}, paramNil: map[paramKey]bool{},
		fieldMemo: map[types.Object]*router{}, fieldBusy: map[types.Object]bool{},
		ambig: map[*ast.CallExpr]bool{}, ifaceUsed: map[string]bool{}, ctorBusy: map[ctorKey]bool{},
		writes: map[types.Object][]write{}, litParent: map[*ast.FuncLit]*litSite{},
		chainInner: map[*ast.CallExpr]bool{}, chainRootOf: map[*ast.CallExpr]*ast.CallExpr{},
		chainDone: map[*ast.CallExpr]bool{}, fnArgCalls: map[*ast.CallExpr][]*funcInfo{}, fieldDecls: map[token.Pos]fieldDecl{},
		callSites: map[*funcInfo][]*site{}, escaped: map[*funcInfo]bool{}, callees: map[*funcInfo][]*funcInfo{},
		events: map[*ast.CallExpr][]*event{},
		cover:  map[*router]*grpcCover{},
	}
	defer func() {
		if r := recover(); r != nil {
			s.note("route extraction stopped early (%v)", r)
			res = s.result()
		}
	}()
	s.index()
	s.noteLoss()
	s.prelude()
	s.walkAll()
	s.link()
	s.completeness()
	s.finishGrpc()
	s.assignSeq()
	return s.result()
}

func (s *scan) note(format string, args ...any) {
	s.notes[fmt.Sprintf(format, args...)] = true
}

// ---------------------------------------------------------------------------
// indexing

func (s *scan) index() {
	for _, p := range s.prog.Variants() {
		if _, dup := s.pkgByPath[p.PkgPath]; dup {
			continue
		}
		pi := &pkgInfo{path: p.PkgPath, info: p.TypesInfo, byName: map[string]*funcInfo{},
			methods: map[string][]*funcInfo{}, typ: p.Types, pp: p}
		if pi.info == nil {
			pi.info = &types.Info{}
		}
		for _, f := range p.Syntax {
			tf := s.fset.File(f.Pos())
			if tf == nil || s.prog.TestFiles[tf.Name()] {
				continue
			}
			fi := &fileInfo{f: f, name: tf.Name(), rel: s.prog.Rel(tf.Name()), pkg: pi,
				imports: fileImports(f, pi.info), generated: ast.IsGenerated(f)}
			pi.files = append(pi.files, fi)
			s.fileByTok[tf.Name()] = fi
		}
		if len(pi.files) == 0 {
			continue
		}
		s.pkgs = append(s.pkgs, pi)
		s.pkgByPath[pi.path] = pi
	}
	for _, pi := range s.pkgs {
		for _, fi := range pi.files {
			if fi.generated {
				continue
			}
			for _, d := range fi.f.Decls {
				fd, ok := d.(*ast.FuncDecl)
				if !ok || fd.Body == nil {
					continue
				}
				fn := &funcInfo{name: fd.Name.Name, decl: fd, file: fi, pkg: pi}
				fn.id = pi.path + "." + fd.Name.Name
				if fd.Recv != nil && len(fd.Recv.List) > 0 {
					if name := recvTypeName(fd.Recv.List[0].Type); name != "" {
						fn.recv = name
						fn.id = "(" + pi.path + "." + name + ")." + fd.Name.Name
					}
				}
				if obj, ok := pi.info.Defs[fd.Name].(*types.Func); ok {
					fn.obj = obj
					s.fnByObj[obj] = fn
				}
				s.fnByDecl[fd] = fn
				s.funcs = append(s.funcs, fn)
				if fn.recv == "" {
					if _, dup := pi.byName[fn.name]; !dup {
						pi.byName[fn.name] = fn
					}
				} else {
					pi.methods[fn.name] = append(pi.methods[fn.name], fn)
				}
			}
		}
	}
	sort.SliceStable(s.funcs, func(i, j int) bool {
		a, b := s.funcs[i], s.funcs[j]
		if a.file.rel != b.file.rel {
			return a.file.rel < b.file.rel
		}
		return a.decl.Pos() < b.decl.Pos()
	})
}

func recvTypeName(expr ast.Expr) string {
	for {
		switch t := expr.(type) {
		case *ast.StarExpr:
			expr = t.X
		case *ast.ParenExpr:
			expr = t.X
		case *ast.IndexExpr:
			expr = t.X
		case *ast.IndexListExpr:
			expr = t.X
		case *ast.Ident:
			return t.Name
		default:
			return ""
		}
	}
}

// noteLoss: when a module package failed to list or parse, callers may be
// missing, so no parameter router can be called complete.
func (s *scan) noteLoss() {
	for _, n := range s.prog.Notes {
		if strings.HasPrefix(n, "load-failed ") {
			s.lossy = true
		}
	}
	for _, p := range s.prog.Packages {
		if !s.inModule(p) {
			continue
		}
		for _, e := range p.Errors {
			if e.Kind == packages.ParseError || e.Kind == packages.ListError {
				s.lossy = true
			}
		}
	}
}

// inModule: the package belongs to an analysed module. Membership comes from
// the package directory (Dir, else any file or error position), under the
// scan root and outside vendor; with no directory at all (a failed listing)
// from the import path or ID against the analysed module paths.
func (s *scan) inModule(p *packages.Package) bool {
	if dir := pkgDir(p); dir != "" {
		root := s.prog.Root
		if abs, err := filepath.Abs(root); err == nil {
			root = abs
		}
		if abs, err := filepath.Abs(dir); err == nil {
			dir = abs
		}
		rel, err := filepath.Rel(root, dir)
		if err != nil {
			return false
		}
		rel = filepath.ToSlash(rel)
		if rel == ".." || strings.HasPrefix(rel, "../") {
			return false
		}
		for _, seg := range strings.Split(rel, "/") {
			if seg == "vendor" {
				return false
			}
		}
		return true
	}
	path := p.PkgPath
	if path == "" {
		path = p.ID
	}
	if i := strings.Index(path, " ["); i >= 0 {
		path = path[:i]
	}
	path = strings.TrimSuffix(path, ".test")
	path = strings.TrimSuffix(path, "_test")
	for _, m := range s.prog.Modules {
		if m.Path != "" && (path == m.Path || strings.HasPrefix(path, m.Path+"/")) {
			return true
		}
	}
	return false
}

func pkgDir(p *packages.Package) string {
	if p.Dir != "" {
		return p.Dir
	}
	for _, list := range [][]string{p.GoFiles, p.CompiledGoFiles, p.OtherFiles, p.IgnoredFiles} {
		if len(list) > 0 {
			return filepath.Dir(list[0])
		}
	}
	for _, e := range p.Errors {
		pos := e.Pos
		for k := 0; k < 2; k++ { // strip :line and :column
			i := strings.LastIndex(pos, ":")
			if i <= 0 || strings.Trim(pos[i+1:], "0123456789") != "" {
				break
			}
			pos = pos[:i]
		}
		if filepath.IsAbs(pos) {
			return filepath.Dir(pos)
		}
	}
	return ""
}

func (s *scan) ctxOf(fn *funcInfo) *fnCtx {
	return &fnCtx{fn: fn, pkg: fn.pkg, file: fn.file}
}

// ---------------------------------------------------------------------------
// positions and text

func (s *scan) fileOfPos(pos token.Pos) *fileInfo {
	if tf := s.fset.File(pos); tf != nil {
		return s.fileByTok[tf.Name()]
	}
	return nil
}

func (s *scan) line(pos token.Pos) int {
	return s.fset.PositionFor(pos, false).Line
}

func (s *scan) loc(pos token.Pos) (string, int) {
	if fi := s.fileOfPos(pos); fi != nil {
		return fi.rel, s.line(pos)
	}
	p := s.fset.PositionFor(pos, false)
	return s.prog.Rel(p.Filename), p.Line
}

// text is the source text of a node.
func (s *scan) text(n ast.Node) string {
	fi := s.fileOfPos(n.Pos())
	if fi == nil {
		return ""
	}
	if !fi.srcRead {
		fi.srcRead = true
		fi.src, _ = os.ReadFile(fi.name)
	}
	tf := s.fset.File(n.Pos())
	so, eo := tf.Offset(n.Pos()), tf.Offset(n.End())
	if so < 0 || eo > len(fi.src) || so > eo {
		return ""
	}
	return string(fi.src[so:eo])
}

func (s *scan) snippet(n ast.Node) string {
	r := []rune(strings.Join(strings.Fields(s.text(n)), " "))
	if len(r) > 120 {
		r = r[:120]
	}
	return string(r)
}

func unparen(e ast.Expr) ast.Expr {
	for {
		p, ok := e.(*ast.ParenExpr)
		if !ok {
			return e
		}
		e = p.X
	}
}

// bare is the display name of a callee or argument expression: the selector's
// field for a qualified name, else the expression text.
func (s *scan) bare(e ast.Expr) string {
	switch x := unparen(e).(type) {
	case *ast.SelectorExpr:
		return x.Sel.Name
	case *ast.Ident:
		return x.Name
	case *ast.IndexExpr:
		return s.bare(x.X)
	case *ast.IndexListExpr:
		return s.bare(x.X)
	}
	return types.ExprString(e)
}

// constString evaluates a string constant (literal, named constant or
// concatenation).
func (s *scan) constString(e ast.Expr, c *fnCtx) (string, bool) {
	if c != nil && c.pkg != nil {
		if tv, ok := c.pkg.info.Types[e]; ok && tv.Value != nil && tv.Value.Kind() == constant.String {
			return constant.StringVal(tv.Value), true
		}
	}
	if lit, ok := unparen(e).(*ast.BasicLit); ok && lit.Kind == token.STRING {
		if v, err := unquote(lit.Value); err == nil {
			return v, true
		}
	}
	return "", false
}

func unquote(lit string) (string, error) {
	if len(lit) >= 2 && lit[0] == '`' {
		return strings.ReplaceAll(lit[1:len(lit)-1], "\r", ""), nil
	}
	return strconvUnquote(lit)
}

// ---------------------------------------------------------------------------
// packages, functions

// pkgPathOf is the import path when e is an identifier naming an imported
// package, else "".
func (s *scan) pkgPathOf(e ast.Expr, c *fnCtx) string {
	id, ok := unparen(e).(*ast.Ident)
	if !ok || c == nil {
		return ""
	}
	if obj := c.pkg.info.Uses[id]; obj != nil {
		if pn, ok := obj.(*types.PkgName); ok {
			return pn.Imported().Path()
		}
		return ""
	}
	if c.pkg.info.Defs[id] != nil {
		return ""
	}
	return c.file.imports[id.Name]
}

func (s *scan) calleeOf(call *ast.CallExpr, c *fnCtx) *funcInfo {
	return s.funcOfExpr(call.Fun, c)
}

// funcOfExpr resolves a function or method reference to a declaration in the
// analysed packages.
func (s *scan) funcOfExpr(e ast.Expr, c *fnCtx) *funcInfo {
	if c == nil {
		return nil
	}
	e = unparen(e)
	switch x := e.(type) {
	case *ast.IndexExpr:
		return s.funcOfExpr(x.X, c)
	case *ast.IndexListExpr:
		return s.funcOfExpr(x.X, c)
	case *ast.Ident:
		if f, ok := c.pkg.info.Uses[x].(*types.Func); ok {
			return s.fnByObj[f.Origin()]
		}
		if c.pkg.info.Uses[x] == nil && c.pkg.info.Defs[x] == nil {
			return c.pkg.byName[x.Name]
		}
	case *ast.SelectorExpr:
		if sel := c.pkg.info.Selections[x]; sel != nil {
			if f, ok := sel.Obj().(*types.Func); ok {
				return s.fnByObj[f.Origin()]
			}
			return nil
		}
		if f, ok := c.pkg.info.Uses[x.Sel].(*types.Func); ok {
			return s.fnByObj[f.Origin()]
		}
		if path := s.pkgPathOf(x.X, c); path != "" {
			if pi := s.pkgByPath[path]; pi != nil {
				return pi.byName[x.Sel.Name]
			}
			return nil
		}
		if c.pkg.info.Uses[x.Sel] == nil {
			if cands := c.pkg.methods[x.Sel.Name]; len(cands) == 1 {
				return cands[0]
			}
		}
	}
	return nil
}

func (s *scan) isConversion(call *ast.CallExpr, c *fnCtx) bool {
	if tv, ok := c.pkg.info.Types[call.Fun]; ok && tv.IsType() {
		return true
	}
	// Without types: net/http HandlerFunc is the one conversion that matters.
	if sel, ok := unparen(call.Fun).(*ast.SelectorExpr); ok && sel.Sel.Name == "HandlerFunc" {
		if frameworkFor(s.t, s.pkgPathOf(sel.X, c)) == "net_http" {
			return true
		}
	}
	return false
}

func (s *scan) resolutionOf(e ast.Expr, c *fnCtx) string {
	if validType(c.pkg.info.TypeOf(e)) {
		return "type"
	}
	return "name"
}

// ---------------------------------------------------------------------------
// router table

func (s *scan) newRouter(fw, kind string, pos token.Pos, own bool, resolution string, scope *funcInfo) *router {
	file, line := s.loc(pos)
	r := &router{fw: fw, kind: kind, own: own, resolution: resolution, file: file, line: line,
		pos: pos, scope: scope, order: len(s.routers)}
	s.routers = append(s.routers, r)
	return r
}

func (s *scan) defaultMuxRouter(call *ast.CallExpr, c *fnCtx) *router {
	if s.defaultMux == nil {
		res := "name"
		if sel, ok := unparen(call.Fun).(*ast.SelectorExpr); ok {
			res = s.resolutionOf(sel, c)
		}
		s.defaultMux = s.newRouter("net_http", "mux", call.Pos(), true, res, nil)
	}
	return s.defaultMux
}

// ---------------------------------------------------------------------------
// result

func (s *scan) result() Result {
	rs := append([]*router{}, s.routers...)
	sort.SliceStable(rs, func(i, j int) bool {
		a, b := rs[i], rs[j]
		if a.file != b.file {
			return a.file < b.file
		}
		if a.line != b.line {
			return a.line < b.line
		}
		if a.pos != b.pos {
			return a.pos < b.pos
		}
		return a.order < b.order
	})
	for i, r := range rs {
		r.id = fmt.Sprintf("r%d", i+1)
	}
	res := Result{
		Routers: []facts.Router{}, Routes: []facts.Route{}, Uses: []facts.MiddlewareUse{},
		Wrappers: []facts.RootWrapper{}, Notes: []string{},
	}
	for _, r := range rs {
		var parent *string
		if r.parent != nil {
			id := r.parent.id
			parent = &id
		}
		res.Routers = append(res.Routers, facts.Router{
			ID: r.id, Framework: r.fw, Kind: r.kind, Parent: parent, Prefix: r.prefix,
			Middleware: nonNilRefs(r.mw), Complete: r.complete, Seq: r.seq, File: r.file, Line: r.line,
			Resolution: r.resolution,
		})
	}
	sort.SliceStable(s.routes, func(i, j int) bool {
		return lessPos(s.routes[i].f.File, s.routes[i].f.Line, s.routes[i].ord, s.routes[j].f.File, s.routes[j].f.Line, s.routes[j].ord)
	})
	for _, r := range s.routes {
		f := r.f
		if r.ro != nil {
			id := r.ro.id
			f.Router = &id
		}
		if r.ro != nil {
			f.Middleware = append(append([]facts.MiddlewareRef{}, r.ro.withMW...), f.Middleware...)
		}
		f.Middleware = nonNilRefs(f.Middleware)
		f.Seq = r.seq
		res.Routes = append(res.Routes, f)
	}
	sort.SliceStable(s.uses, func(i, j int) bool {
		return lessPos(s.uses[i].f.File, s.uses[i].f.Line, s.uses[i].ord, s.uses[j].f.File, s.uses[j].f.Line, s.uses[j].ord)
	})
	for _, u := range s.uses {
		f := u.f
		f.Router = u.ro.id
		f.Seq = u.seq
		f.Conditional = u.cond
		res.Uses = append(res.Uses, f)
	}
	sort.SliceStable(s.wrappers, func(i, j int) bool {
		return lessPos(s.wrappers[i].f.File, s.wrappers[i].f.Line, s.wrappers[i].ord, s.wrappers[j].f.File, s.wrappers[j].f.Line, s.wrappers[j].ord)
	})
	for _, w := range s.wrappers {
		f := w.f
		f.Router = w.ro.id
		f.Conditional = w.cond
		res.Wrappers = append(res.Wrappers, f)
	}
	for n := range s.notes {
		res.Notes = append(res.Notes, n)
	}
	sort.Strings(res.Notes)
	return res
}

func lessPos(fa string, la, oa int, fb string, lb, ob int) bool {
	if fa != fb {
		return fa < fb
	}
	if la != lb {
		return la < lb
	}
	return oa < ob
}

func nonNilRefs(r []facts.MiddlewareRef) []facts.MiddlewareRef {
	if r == nil {
		return []facts.MiddlewareRef{}
	}
	return r
}

// completeness computes the final complete flag: a router is complete when it
// and every ancestor is, and the chain has no cycle.
func (s *scan) completeness() {
	for _, r := range s.routers {
		seen := map[*router]bool{}
		ok := true
		root := r
		for cur := r; cur != nil; cur = cur.parent {
			if seen[cur] {
				ok = false
				break
			}
			seen[cur] = true
			ok = ok && cur.own
			root = cur
		}
		r.complete = ok
		r.root = root
	}
}
