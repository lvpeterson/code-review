package ssair

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"reflect"
	"runtime"
	"sort"
	"strings"

	"golang.org/x/tools/go/packages"

	"github.com/appsec-review/go-ir/internal/load"
	"github.com/appsec-review/go-ir/internal/stubs"
)

// maxPruneRounds bounds the type-check / prune loop of one package.
const maxPruneRounds = 6

// unit is what the SSA builder takes for one plain module package: the
// original loaded data when the package was well typed, otherwise the result
// of the type check again (with stubs) on a pruned copy of the syntax.
type unit struct {
	pkg   *packages.Package
	types *types.Package
	files []*ast.File
	info  *types.Info

	// rechecked is true when the package was type-checked again here.
	rechecked bool
	// fault is the text of a panic that stopped the re-check of this package:
	// the package is unbuildable and its functions are limited as analysis
	// failed.
	fault string
	// unbuildable means no usable types: every function is limited.
	unbuildable bool
	why         string
	// pruned holds the declaration ids whose body (or whole declaration) was
	// removed from the copy; nprune counts what else was cut.
	pruned   map[string]bool
	initCut  int
	fieldCut int
}

func (u *unit) limitedPkg() bool {
	return u.unbuildable || len(u.pruned) > 0 || u.initCut > 0 || u.fieldCut > 0
}

type stubKey struct {
	uni  *load.Universe
	path string
}

type stubEntry struct {
	pkg *types.Package // nil: unusable
}

// rechecker holds the per-run state of the type check again. It is a local
// value of one Build; nothing here is package-level.
type rechecker struct {
	p       *load.Program
	units   map[*packages.Package]*unit
	order   []*unit // same order as p.Plain
	stubs   map[stubKey]*stubEntry
	empties map[stubKey]*types.Package
	stubbed map[*types.Package]bool
	notes   []string
	// stubFaults holds the panic text of a stub that failed to build.
	stubFaults map[stubKey]string
	h          hooks
}

// fail marks u as stopped by a panic. Only this package is affected.
func (r *rechecker) fail(u *unit, msg string) {
	u.rechecked = true
	u.fault, u.unbuildable, u.why = msg, true, ""
	u.types, u.info, u.files = nil, nil, nil
	u.pruned = map[string]bool{}
	u.initCut, u.fieldCut = 0, 0
}

// recheck type-checks again every ill-typed plain module package, and every
// module package that imports one, in dependency order. The importer of a
// check uses, in order: a re-checked module package; a loaded package that
// has source (its own types, error-free or not: a real package always
// wins); a bundled stub; an empty package.
func recheck(p *load.Program) *rechecker { return recheckWith(p, hooks{}) }

func recheckWith(p *load.Program, h hooks) *rechecker {
	r := &rechecker{
		p:          p,
		units:      map[*packages.Package]*unit{},
		stubs:      map[stubKey]*stubEntry{},
		empties:    map[stubKey]*types.Package{},
		stubbed:    map[*types.Package]bool{},
		stubFaults: map[stubKey]string{},
		h:          h,
	}
	for _, pkg := range p.Plain {
		u := &unit{pkg: pkg, types: pkg.Types, files: pkg.Syntax, info: pkg.TypesInfo, pruned: map[string]bool{}}
		r.units[pkg] = u
		r.order = append(r.order, u)
	}
	need := map[*packages.Package]bool{}
	needDone := false
	// A panic that belongs to no one package limits every package of the
	// re-checked set (all of them while that set is not known yet).
	if msg, bad := try(func() { r.recheckAll(need, &needDone) }); bad {
		for _, pkg := range p.Plain {
			if !needDone || need[pkg] {
				r.fail(r.units[pkg], msg)
			}
		}
	}
	sort.Strings(r.notes)
	return r
}

func (r *rechecker) recheckAll(need map[*packages.Package]bool, needDone *bool) {
	p := r.p
	visiting := map[*packages.Package]bool{}
	var mark func(pkg *packages.Package) bool
	mark = func(pkg *packages.Package) bool {
		if v, done := need[pkg]; done || visiting[pkg] {
			return v
		}
		visiting[pkg] = true
		n := pkg.IllTyped || pkg.Types == nil || len(pkg.Errors) > 0
		for _, imp := range pkg.Imports {
			if _, mine := r.units[imp]; mine && mark(imp) {
				n = true
			}
		}
		need[pkg] = n
		return n
	}
	for _, pkg := range p.Plain {
		mark(pkg)
	}
	*needDone = true
	if r.h.recheckAll != nil {
		r.h.recheckAll()
	}
	// Dependency order: a package is checked after the module packages it
	// imports.
	done := map[*packages.Package]bool{}
	var visit func(pkg *packages.Package)
	visit = func(pkg *packages.Package) {
		if done[pkg] {
			return
		}
		done[pkg] = true
		keys := make([]string, 0, len(pkg.Imports))
		for k := range pkg.Imports {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if _, mine := r.units[pkg.Imports[k]]; mine {
				visit(pkg.Imports[k])
			}
		}
		if need[pkg] {
			u := r.units[pkg]
			if msg, bad := try(func() { r.recheckUnit(u) }); bad {
				r.fail(u, msg)
			}
		}
	}
	for _, pkg := range p.Plain {
		visit(pkg)
	}
}

func (r *rechecker) recheckUnit(u *unit) {
	u.rechecked = true
	if r.h.recheckUnit != nil {
		r.h.recheckUnit(u.pkg.PkgPath)
	}
	pkg := u.pkg
	u.types, u.info = nil, nil
	for _, e := range pkg.Errors {
		if e.Kind == packages.ParseError {
			u.unbuildable, u.why = true, "syntax errors"
			return
		}
	}
	if len(pkg.Syntax) == 0 {
		u.unbuildable, u.why = true, "no syntax"
		return
	}
	files := pkg.Syntax
	for round := 0; ; round++ {
		tpkg, info, errs := r.check(u, files)
		if u.fault != "" { // a bundled stub this package needs failed
			r.fail(u, u.fault)
			return
		}
		if len(errs) == 0 {
			u.types, u.info, u.files = tpkg, info, files
			return
		}
		pl := r.makePlan(u, files, info, tpkg, errs)
		if pl.empty() || round == maxPruneRounds-1 {
			u.unbuildable, u.why = true, errs[0].Error()
			u.pruned = map[string]bool{}
			return
		}
		files = r.apply(u, files, pl)
	}
}

// check type-checks files as package u.pkg and returns the errors that matter.
func (r *rechecker) check(u *unit, files []*ast.File) (*types.Package, *types.Info, []types.Error) {
	pkg := u.pkg
	name := pkg.Name
	if name == "" && len(files) > 0 {
		name = files[0].Name.Name
	}
	tpkg := types.NewPackage(pkg.PkgPath, name)
	info := &types.Info{
		Types:        map[ast.Expr]types.TypeAndValue{},
		Defs:         map[*ast.Ident]types.Object{},
		Uses:         map[*ast.Ident]types.Object{},
		Implicits:    map[ast.Node]types.Object{},
		Instances:    map[*ast.Ident]types.Instance{},
		Scopes:       map[ast.Node]*types.Scope{},
		Selections:   map[*ast.SelectorExpr]*types.Selection{},
		FileVersions: map[*ast.File]string{},
	}
	var errs []types.Error
	conf := &types.Config{
		Importer:    &moduleImporter{r: r, u: u},
		Sizes:       types.SizesFor("gc", runtime.GOARCH),
		FakeImportC: true,
		Error: func(err error) {
			te, ok := err.(types.Error)
			if !ok {
				te = types.Error{Msg: err.Error()}
			}
			if isUnusedImport(te) {
				return // an import only a pruned function used
			}
			errs = append(errs, te)
		},
	}
	if pkg.Module != nil && pkg.Module.GoVersion != "" {
		conf.GoVersion = "go" + pkg.Module.GoVersion
	}
	func() {
		defer func() {
			if rec := recover(); rec != nil {
				errs = append(errs, types.Error{Msg: fmt.Sprintf("type checker panic: %v", rec)})
			}
		}()
		_ = types.NewChecker(conf, r.p.Fset, tpkg, info).Files(files)
	}()
	return tpkg, info, errs
}

func isUnusedImport(e types.Error) bool {
	return strings.Contains(e.Msg, "imported") && strings.HasSuffix(e.Msg, "not used")
}

// ---- importers ----

type moduleImporter struct {
	r *rechecker
	u *unit
}

func (m *moduleImporter) Import(path string) (*types.Package, error) {
	pkg := m.u.pkg
	if path == "unsafe" {
		return types.Unsafe, nil
	}
	uni := m.r.p.UniverseOf(pkg)
	if d := pkg.Imports[path]; d != nil {
		if du, mine := m.r.units[d]; mine {
			if !du.rechecked {
				return d.Types, nil
			}
			if !du.unbuildable && du.types != nil {
				return du.types, nil
			}
			return m.r.empty(uni, path), nil
		}
		if hasSource(d) && d.Types != nil {
			return d.Types, nil
		}
	} else if d := uni.Package(path); d != nil && hasSource(d) && d.Types != nil {
		return d.Types, nil
	}
	sp := m.r.stub(uni, path)
	if msg := m.r.stubFaults[stubKey{uni, path}]; msg != "" {
		m.u.fault = fmt.Sprintf("bundled stub %s failed: %s", path, msg)
	}
	if sp != nil {
		m.r.stubbed[sp] = true
		return sp, nil
	}
	return m.r.empty(uni, path), nil
}

// hasSource reports whether a loaded package was found on disk.
// A package go list could not find has no name; go/packages may still attach the file named in its error (a file
// of the importer) to it, so a package without a name has no source.
func hasSource(p *packages.Package) bool {
	return p.Name != "" && len(p.GoFiles)+len(p.CompiledGoFiles)+len(p.Syntax) > 0
}

// empty returns a complete package with no members, one per path and load.
func (r *rechecker) empty(uni *load.Universe, path string) *types.Package {
	k := stubKey{uni, path}
	if p, ok := r.empties[k]; ok {
		return p
	}
	p := types.NewPackage(path, guessName(path))
	p.MarkComplete()
	r.empties[k] = p
	return p
}

func guessName(path string) string {
	parts := strings.Split(path, "/")
	n := parts[len(parts)-1]
	if len(parts) > 1 && len(n) > 1 && n[0] == 'v' && strings.Trim(n[1:], "0123456789") == "" {
		n = parts[len(parts)-2]
	}
	if i := strings.Index(n, ".v"); i > 0 {
		n = n[:i]
	}
	n = strings.TrimPrefix(n, "go-")
	n = strings.ReplaceAll(strings.ReplaceAll(n, "-", "_"), ".", "_")
	return n
}

// stub returns the type-checked bundled stub for path, or nil. The stub is
// checked against the standard packages of the same load, so a standard type
// has one identity.
func (r *rechecker) stub(uni *load.Universe, path string) *types.Package {
	k := stubKey{uni, path}
	if e, ok := r.stubs[k]; ok {
		return e.pkg
	}
	e := &stubEntry{}
	r.stubs[k] = e // also stops a stub import cycle
	var res *types.Package
	if msg, bad := try(func() { res = r.stubInner(uni, path, e) }); bad {
		e.pkg = nil
		r.stubFaults[k] = msg
		r.notes = append(r.notes, fmt.Sprintf("ssa: stub %s failed: %s", path, msg))
		return nil
	}
	return res
}

func (r *rechecker) stubInner(uni *load.Universe, path string, e *stubEntry) *types.Package {
	files, ok := stubs.Lookup(path)
	if !ok {
		return nil
	}
	if r.h.stub != nil {
		r.h.stub(path)
	}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	var syntax []*ast.File
	for _, n := range names {
		f, err := parser.ParseFile(r.p.Fset, "stub:"+path+"/"+n, files[n], parser.SkipObjectResolution)
		if err != nil {
			r.notes = append(r.notes, fmt.Sprintf("ssa: stub %s unusable: %v", path, err))
			return nil
		}
		syntax = append(syntax, f)
	}
	tpkg := types.NewPackage(path, syntax[0].Name.Name)
	var first error
	conf := &types.Config{
		Importer: stubImporter{r: r, uni: uni},
		Sizes:    types.SizesFor("gc", runtime.GOARCH),
		Error: func(err error) {
			if first == nil {
				first = err
			}
		},
	}
	_ = types.NewChecker(conf, r.p.Fset, tpkg, &types.Info{}).Files(syntax)
	if first != nil {
		r.notes = append(r.notes, fmt.Sprintf("ssa: stub %s unusable: %v", path, first))
		return nil
	}
	tpkg.MarkComplete()
	e.pkg = tpkg
	return tpkg
}

type stubImporter struct {
	r   *rechecker
	uni *load.Universe
}

func (s stubImporter) Import(path string) (*types.Package, error) {
	if path == "unsafe" {
		return types.Unsafe, nil
	}
	if d := s.uni.Package(path); d != nil && hasSource(d) && d.Types != nil {
		return d.Types, nil
	}
	sp := s.r.stub(s.uni, path)
	if msg := s.r.stubFaults[stubKey{s.uni, path}]; msg != "" {
		panic(fmt.Sprintf("stub import %s failed: %s", path, msg)) // caught by the stub that needs it
	}
	if sp != nil {
		s.r.stubbed[sp] = true
		return sp, nil
	}
	return nil, fmt.Errorf("stub import %q is neither loaded nor bundled", path)
}

// ---- pruning ----

type plan struct {
	dropDecl     map[*ast.FuncDecl]bool
	dropBody     map[*ast.FuncDecl]bool
	dropSpec     map[ast.Spec]bool
	clearVals    map[*ast.ValueSpec]bool
	fieldToEmpty map[*ast.Field]bool
	dropIface    map[*ast.Field]bool
	typeToEmpty  map[*ast.TypeSpec]bool
}

func (pl *plan) empty() bool {
	return len(pl.dropDecl)+len(pl.dropBody)+len(pl.dropSpec)+len(pl.clearVals)+
		len(pl.fieldToEmpty)+len(pl.dropIface)+len(pl.typeToEmpty) == 0
}

type typeScan struct {
	bad  map[*types.TypeName]bool
	memo map[types.Type]bool
	seen map[types.Type]bool
}

// mentions reports whether t contains an invalid type or a named type in bad.
// It does not look into the underlying type of a named type: that is what
// bad records.
func (s *typeScan) mentions(t types.Type) bool {
	if t == nil {
		return false
	}
	if v, ok := s.memo[t]; ok {
		return v
	}
	if s.seen[t] {
		return false
	}
	s.seen[t] = true
	res := s.mentions1(t)
	delete(s.seen, t)
	s.memo[t] = res
	return res
}

func (s *typeScan) mentions1(t types.Type) bool {
	switch t := t.(type) {
	case *types.Basic:
		return t.Kind() == types.Invalid
	case *types.Alias:
		return s.mentions(types.Unalias(t))
	case *types.Named:
		if s.bad[t.Obj()] {
			return true
		}
		if ta := t.TypeArgs(); ta != nil {
			for i := 0; i < ta.Len(); i++ {
				if s.mentions(ta.At(i)) {
					return true
				}
			}
		}
		return false
	case *types.Pointer:
		return s.mentions(t.Elem())
	case *types.Slice:
		return s.mentions(t.Elem())
	case *types.Array:
		return s.mentions(t.Elem())
	case *types.Chan:
		return s.mentions(t.Elem())
	case *types.Map:
		return s.mentions(t.Key()) || s.mentions(t.Elem())
	case *types.Tuple:
		for i := 0; i < t.Len(); i++ {
			if s.mentions(t.At(i).Type()) {
				return true
			}
		}
		return false
	case *types.Signature:
		return s.mentions(t.Params()) || s.mentions(t.Results())
	case *types.Struct:
		for i := 0; i < t.NumFields(); i++ {
			if s.mentions(t.Field(i).Type()) {
				return true
			}
		}
		return false
	case *types.Interface:
		for i := 0; i < t.NumExplicitMethods(); i++ {
			if s.mentions(t.ExplicitMethod(i).Type()) {
				return true
			}
		}
		for i := 0; i < t.NumEmbeddeds(); i++ {
			if s.mentions(t.EmbeddedType(i)) {
				return true
			}
		}
		return false
	case *types.Union:
		for i := 0; i < t.Len(); i++ {
			if s.mentions(t.Term(i).Type()) {
				return true
			}
		}
		return false
	}
	return false
}

func (r *rechecker) makePlan(u *unit, files []*ast.File, info *types.Info, tpkg *types.Package, errs []types.Error) *plan {
	if r.h.makePlan != nil {
		r.h.makePlan(u.pkg.PkgPath)
	}
	pl := &plan{
		dropDecl: map[*ast.FuncDecl]bool{}, dropBody: map[*ast.FuncDecl]bool{},
		dropSpec: map[ast.Spec]bool{}, clearVals: map[*ast.ValueSpec]bool{},
		fieldToEmpty: map[*ast.Field]bool{}, dropIface: map[*ast.Field]bool{},
		typeToEmpty: map[*ast.TypeSpec]bool{},
	}
	var pos []token.Pos
	for _, e := range errs {
		if e.Pos.IsValid() {
			pos = append(pos, e.Pos)
		}
	}
	sort.Slice(pos, func(i, j int) bool { return pos[i] < pos[j] })
	hasErr := func(from, to token.Pos) bool {
		i := sort.Search(len(pos), func(i int) bool { return pos[i] >= from })
		return i < len(pos) && pos[i] <= to
	}
	sc := &typeScan{bad: map[*types.TypeName]bool{}, memo: map[types.Type]bool{}, seen: map[types.Type]bool{}}
	// Package-level named types whose structure mentions an invalid type or
	// another bad type, to a fixed point.
	for changed := true; changed; {
		changed = false
		for _, n := range tpkg.Scope().Names() {
			tn, ok := tpkg.Scope().Lookup(n).(*types.TypeName)
			if !ok || sc.bad[tn] {
				continue
			}
			if nt, ok := tn.Type().(*types.Named); ok && sc.mentions(nt.Underlying()) {
				sc.bad[tn] = true
				sc.memo = map[types.Type]bool{}
				changed = true
			}
		}
	}
	nodeBad := func(n ast.Node) bool {
		found := false
		ast.Inspect(n, func(x ast.Node) bool {
			if found || x == nil {
				return false
			}
			switch x := x.(type) {
			case *ast.Ident:
				// a package name has no type of its own: an unresolved import is judged by what the
				// code does with it (a selector on it has an invalid type), not by the mention
				if _, isPkg := info.Uses[x].(*types.PkgName); isPkg {
					return true
				}
				// a builtin (make, append, len ...) has an invalid type of its own as well; what it is
				// applied to is judged by the types of the arguments and of the call
				if _, isBuiltin := info.Uses[x].(*types.Builtin); isBuiltin {
					return true
				}
				if o := info.Uses[x]; o != nil && sc.mentions(o.Type()) {
					found = true
				} else if o := info.Defs[x]; o != nil && sc.mentions(o.Type()) {
					found = true
				}
			case ast.Expr:
				if tv, ok := info.Types[x]; ok && sc.mentions(tv.Type) {
					found = true
				}
			}
			return !found
		})
		return found
	}
	for _, f := range files {
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				sigEnd := d.End()
				if d.Body != nil {
					sigEnd = d.Body.Lbrace
				}
				sigBad := hasErr(d.Pos(), sigEnd) || (d.Recv != nil && nodeBad(d.Recv)) || nodeBad(d.Type)
				switch {
				case sigBad:
					pl.dropDecl[d] = true
				case d.Body != nil && (hasErr(d.Body.Lbrace, d.End()) || nodeBad(d.Body)):
					pl.dropBody[d] = true
				}
			case *ast.GenDecl:
				r.planGen(pl, d, info, sc, hasErr, nodeBad)
			}
		}
	}
	return pl
}

func (r *rechecker) planGen(pl *plan, d *ast.GenDecl, info *types.Info, sc *typeScan,
	hasErr func(a, b token.Pos) bool, nodeBad func(ast.Node) bool) {
	switch d.Tok {
	case token.CONST:
		// Dropping one spec would move iota and the implicit repetition of the
		// ones after it, so a bad constant takes its whole group.
		for _, s := range d.Specs {
			if vs := s.(*ast.ValueSpec); hasErr(vs.Pos(), vs.End()) || nodeBad(vs) {
				for _, s2 := range d.Specs {
					pl.dropSpec[s2] = true
				}
				return
			}
		}
	case token.VAR:
		for _, s := range d.Specs {
			vs := s.(*ast.ValueSpec)
			if !hasErr(vs.Pos(), vs.End()) && !nodeBad(vs) {
				continue
			}
			typeBad := vs.Type != nil && (hasErr(vs.Type.Pos(), vs.Type.End()) || nodeBad(vs.Type))
			if vs.Type != nil && !typeBad && len(vs.Values) > 0 {
				pl.clearVals[vs] = true
			} else {
				pl.dropSpec[vs] = true
			}
		}
	case token.TYPE:
		for _, s := range d.Specs {
			ts := s.(*ast.TypeSpec)
			obj, _ := info.Defs[ts.Name].(*types.TypeName)
			if !hasErr(ts.Pos(), ts.End()) && !(obj != nil && sc.bad[obj]) && !nodeBad(ts.Type) {
				continue
			}
			marked := false
			switch t := ts.Type.(type) {
			case *ast.StructType:
				for _, f := range t.Fields.List {
					if hasErr(f.Pos(), f.End()) || nodeBad(f.Type) {
						pl.fieldToEmpty[f] = true
						marked = true
					}
				}
			case *ast.InterfaceType:
				for _, f := range t.Methods.List {
					if hasErr(f.Pos(), f.End()) || nodeBad(f) {
						pl.dropIface[f] = true
						marked = true
					}
				}
			}
			if !marked {
				pl.typeToEmpty[ts] = true
			}
		}
	}
}

// apply returns a copy of files with the plan's cuts made. The input is not
// touched. Cut functions are recorded in u.pruned.
func (r *rechecker) apply(u *unit, files []*ast.File, pl *plan) []*ast.File {
	if r.h.apply != nil {
		r.h.apply(u.pkg.PkgPath)
	}
	for fd := range pl.dropDecl {
		u.pruned[r.p.DeclID(u.pkg.PkgPath, fd)] = true
	}
	for fd := range pl.dropBody {
		u.pruned[r.p.DeclID(u.pkg.PkgPath, fd)] = true
	}
	u.initCut += len(pl.dropSpec) + len(pl.clearVals)
	u.fieldCut += len(pl.fieldToEmpty) + len(pl.dropIface) + len(pl.typeToEmpty)

	emptyStruct := func() ast.Expr { return &ast.StructType{Fields: &ast.FieldList{}} }
	c := newCloner(func(orig, cp reflect.Value) {
		switch o := orig.Interface().(type) {
		case *ast.File:
			cf := cp.Interface().(*ast.File)
			var keep []ast.Decl
			for i, d := range o.Decls {
				if fd, ok := d.(*ast.FuncDecl); ok && pl.dropDecl[fd] {
					continue
				}
				keep = append(keep, cf.Decls[i])
			}
			cf.Decls = keep
		case *ast.FuncDecl:
			if pl.dropBody[o] {
				cp.Interface().(*ast.FuncDecl).Body = nil
			}
		case *ast.GenDecl:
			cg := cp.Interface().(*ast.GenDecl)
			var keep []ast.Spec
			for i, s := range o.Specs {
				if !pl.dropSpec[s] {
					keep = append(keep, cg.Specs[i])
				}
			}
			cg.Specs = keep
		case *ast.ValueSpec:
			if pl.clearVals[o] {
				cp.Interface().(*ast.ValueSpec).Values = nil
			}
		case *ast.TypeSpec:
			if pl.typeToEmpty[o] {
				cp.Interface().(*ast.TypeSpec).Type = emptyStruct()
			}
		case *ast.Field:
			if pl.fieldToEmpty[o] {
				cp.Interface().(*ast.Field).Type = emptyStruct()
			}
		case *ast.InterfaceType:
			ci := cp.Interface().(*ast.InterfaceType)
			var keep []*ast.Field
			for i, f := range o.Methods.List {
				if !pl.dropIface[f] {
					keep = append(keep, ci.Methods.List[i])
				}
			}
			ci.Methods.List = keep
		}
	})
	return c.files(files)
}
