// Package ssair builds SSA form for the module packages of a loaded program.
//
// Only the plain (non-test) variant of every module package is built: that
// is the variant the importing packages were type-checked against, so a call
// from one package into another lands in a function that has a body even
// when the callee's package has _test.go files. Dependencies are created from
// type information only and have no bodies.
//
// A function that cannot be built is never dropped: it is listed in
// Result.Limited with the reason, and Result.Notes names the package.
package ssair

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"sort"
	"strings"

	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"

	"github.com/appsec-review/go-ir/internal/facts"
	"github.com/appsec-review/go-ir/internal/load"
)

// Reasons used in Result.Limited (the schema's limited_functions reasons).
const (
	reasonTypes  = "types unresolved"
	reasonFailed = "analysis failed"
)

const yieldSynthetic = "range-over-func yield"

// Result is the SSA program of one load.Program. It is derived data: keep it
// in load.Program.Aux, never in package-level state.
type Result struct {
	// Prog is the SSA program. Dependencies have no bodies.
	Prog *ssa.Program
	// Packages holds the SSA package of every module package that was built.
	Packages []*ssa.Package
	// Funcs lists every built function with a body that has source in a
	// module package: declared functions and methods, anonymous functions,
	// generic instances, range-over-func bodies and package initializers.
	// Sorted by position, then name.
	Funcs []*ssa.Function
	// Limited lists every declared function that has no built body, with
	// the reason. A declaration is either in Funcs or here.
	Limited []facts.LimitedFunction
	// Notes names the packages that were limited, for the facts notes.
	Notes []string
	// Stubbed holds the bundled stub packages some module package was
	// type-checked against. A flow that depends on one is by name only.
	Stubbed map[*types.Package]bool

	src *load.Program
	// cutNames holds every identifier of the source that was not built (see NamedInCutCode).
	cutNames map[string]bool
}

// NamedInCutCode reports whether source that has no built body names name: a limited function, or a
// package-level value of a package that lost some. Such code calls nothing in the program, so the callers of a
// function it names are not fully known.
func (r *Result) NamedInCutCode(name string) bool { return r.cutNames[name] }

// indexCutCode fills cutNames. all holds the packages of which nothing was built.
func (r *Result) indexCutCode(rc *rechecker, all map[*packages.Package]bool) {
	r.cutNames = map[string]bool{}
	limited := map[string]bool{}
	for _, l := range r.Limited {
		limited[l.Function] = true
	}
	add := func(n ast.Node) {
		ast.Inspect(n, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok {
				r.cutNames[id.Name] = true
			}
			return true
		})
	}
	for _, u := range rc.order {
		for _, f := range u.pkg.Syntax {
			if tf := r.src.Fset.File(f.Pos()); tf == nil || r.src.TestFiles[tf.Name()] {
				continue
			}
			for _, d := range f.Decls {
				switch d := d.(type) {
				case *ast.FuncDecl:
					if d.Body != nil && (all[u.pkg] || limited[r.src.DeclID(u.pkg.PkgPath, d)]) {
						add(d.Body)
					}
				case *ast.GenDecl:
					if d.Tok == token.VAR && (all[u.pkg] || u.initCut > 0) {
						for _, sp := range d.Specs {
							for _, v := range sp.(*ast.ValueSpec).Values {
								add(v)
							}
						}
					}
				}
			}
		}
	}
}

// hooks lets tests inject faults; the zero value is the production build.
// It is a per-run value, never package state.
type hooks struct {
	// buildPackage builds one SSA package; nil means pkg.Build().
	buildPackage func(*ssa.Package)
	// createPackage runs before the SSA package of a module package is
	// created, collectPackage before its functions are collected, and
	// declID before the declaration of a function is looked up.
	createPackage  func(path string)
	collectPackage func(*ssa.Package)
	declID         func(*ssa.Function)
	// recheckUnit, makePlan and apply run at the start of that step of the
	// type check again of one package; stub runs before a bundled stub is
	// type-checked; recheckAll runs once outside any package.
	recheckUnit func(path string)
	makePlan    func(path string)
	apply       func(path string)
	stub        func(path string)
	recheckAll  func()
}

// Build builds SSA for every module package of p, type-checking the packages
// whose imports do not resolve again against bundled stubs (see recheck).
func Build(p *load.Program) *Result { return build(p, hooks{}) }

type attempt struct {
	prog   *ssa.Program
	sps    []*ssa.Package // aligned with rechecker.order; nil: not created
	funcs  []*ssa.Function
	ids    map[*ssa.Function]string
	faults map[int]string // package index -> panic text
	global string         // a panic that names no package
}

func build(p *load.Program, h hooks) *Result {
	rc := recheckWith(p, h)
	r := &Result{src: p, Stubbed: rc.stubbed}
	failed := map[int]string{}
	var at *attempt
	// Each pass creates the whole program again with the failed packages'
	// bodies removed, so a panic never leaves a half-built program behind.
	// Every pass adds at least one failed package; the loop is also bounded
	// to one pass per package + 1, after which every package not yet failed
	// is limited as analysis failed.
	for pass := 0; ; pass++ {
		at = r.attempt(p, h, rc, failed)
		if len(at.faults) == 0 && at.global == "" {
			break
		}
		if at.global != "" {
			// A panic outside any one package: nothing can be trusted.
			for i := range rc.order {
				if failed[i] == "" {
					failed[i] = at.global
				}
			}
		} else {
			for i, msg := range at.faults {
				failed[i] = msg
			}
		}
		if pass >= len(rc.order) {
			for i := range rc.order {
				if failed[i] == "" {
					failed[i] = "repeated faults, build stopped"
				}
			}
			at = &attempt{prog: ssa.NewProgram(p.Fset, ssa.InstantiateGenerics),
				sps: make([]*ssa.Package, len(rc.order)), ids: map[*ssa.Function]string{}}
			break
		}
	}
	r.Prog = at.prog

	fileReason := map[string]string{}
	prunedIDs := map[string]bool{}
	unbuilt := map[*packages.Package]bool{}
	var limitedPkgs []string
	var limitedPkgObjs []*packages.Package
	for i, u := range rc.order {
		pkg := u.pkg
		sp := at.sps[i]
		limited := false
		switch {
		case u.fault != "":
			r.Notes = append(r.Notes, fmt.Sprintf("ssa: %s: %s: type check again failed: %s", pkg.PkgPath, reasonFailed, u.fault))
			markFiles(p, fileReason, pkg, reasonFailed)
			limited = true
		case failed[i] != "":
			r.Notes = append(r.Notes, fmt.Sprintf("ssa: %s: %s: %s", pkg.PkgPath, reasonFailed, failed[i]))
			markFiles(p, fileReason, pkg, reasonFailed)
			limited = true
		case u.unbuildable || sp == nil:
			note := fmt.Sprintf("ssa: %s: %s", pkg.PkgPath, reasonTypes)
			if u.why != "" {
				note += ": " + u.why
			}
			r.Notes = append(r.Notes, note)
			markFiles(p, fileReason, pkg, reasonTypes)
			limited = true
		default:
			r.Packages = append(r.Packages, sp)
			for id := range u.pruned {
				prunedIDs[id] = true
			}
			if u.limitedPkg() {
				r.Notes = append(r.Notes, fmt.Sprintf("ssa: %s: %d declarations without a body, %d package-level initialisers and %d type members cut after type errors",
					pkg.PkgPath, len(u.pruned), u.initCut, u.fieldCut))
				limited = true
			}
		}
		if limited {
			unbuilt[pkg] = u.fault != "" || failed[i] != "" || u.unbuildable || sp == nil
			limitedPkgs = append(limitedPkgs, pkg.PkgPath)
			limitedPkgObjs = append(limitedPkgObjs, pkg)
		}
	}
	if len(limitedPkgs) > 0 {
		sort.Strings(limitedPkgs)
		r.Notes = append(r.Notes, "taint limited to single functions in: "+strings.Join(limitedPkgs, ", "))
	}
	var stubPaths []string
	for sp := range rc.stubbed {
		stubPaths = append(stubPaths, sp.Path())
	}
	if len(stubPaths) > 0 {
		sort.Strings(stubPaths)
		r.Notes = append(r.Notes, "ssa: bundled stubs used for unresolved imports: "+strings.Join(stubPaths, ", "))
	}
	r.Notes = append(r.Notes, rc.notes...)
	r.Funcs = at.funcs
	r.sortFuncs()

	// Every declaration of Program.Functions() is built or limited.
	covered := map[string]bool{}
	for _, fn := range r.Funcs {
		if id := at.ids[fn]; id != "" {
			covered[id] = true
		}
	}
	for _, f := range p.Functions() {
		if covered[f.ID] {
			continue
		}
		reason := fileReason[f.File]
		if reason == "" && prunedIDs[f.ID] {
			reason = reasonTypes
		}
		if reason == "" {
			// Built package, no body: an uninstantiated generic function or
			// a package without a plain variant. Listed, not dropped.
			reason = reasonFailed
		}
		r.Limited = append(r.Limited, facts.LimitedFunction{
			Function: f.ID, File: f.File, StartLine: f.StartLine, EndLine: f.EndLine, Reason: reason,
		})
	}
	r.indexCutCode(rc, unbuilt)
	// package-level initialisers of a limited package are not analysed either: list them per file
	var inits []facts.Function
	if len(limitedPkgObjs) > 0 { // PackageInitDecls() without packages means all of them
		inits = p.PackageInitDecls(limitedPkgObjs...)
	}
	for _, f := range inits {
		reason := fileReason[f.File]
		if reason == "" {
			reason = reasonTypes
		}
		r.Limited = append(r.Limited, facts.LimitedFunction{
			Function: f.ID, File: f.File, StartLine: f.StartLine, EndLine: f.EndLine, Reason: reason,
		})
	}
	sort.SliceStable(r.Limited, func(i, j int) bool {
		a, b := r.Limited[i], r.Limited[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.StartLine != b.StartLine {
			return a.StartLine < b.StartLine
		}
		return a.Function < b.Function
	})
	sort.Strings(r.Notes)
	dropDependencySyntax(p)
	return r
}

func firstLine(rec any) string { return strings.SplitN(fmt.Sprint(rec), "\n", 2)[0] }

// try runs f and reports a panic as text.
func try(f func()) (msg string, panicked bool) {
	defer func() {
		if rec := recover(); rec != nil {
			panicked, msg = true, firstLine(rec)
		}
	}()
	f()
	return "", false
}

// attempt creates, builds and collects the SSA program once. Every step that
// can panic runs under try; the package at fault is named in faults.
func (r *Result) attempt(p *load.Program, h hooks, rc *rechecker, failed map[int]string) (at *attempt) {
	at = &attempt{faults: map[int]string{}, ids: map[*ssa.Function]string{}}
	if msg, bad := try(func() { r.attemptInner(p, h, rc, failed, at) }); bad {
		if len(at.faults) == 0 {
			at.global = msg
		}
	}
	return at
}

func (r *Result) attemptInner(p *load.Program, h hooks, rc *rechecker, failed map[int]string, at *attempt) {
	prog := ssa.NewProgram(p.Fset, ssa.InstantiateGenerics)
	at.prog = prog
	r.Prog = prog
	at.sps = make([]*ssa.Package, len(rc.order))
	mod := map[*types.Package]bool{}
	for _, u := range rc.order {
		if u.types != nil && !u.unbuildable {
			mod[u.types] = true
		}
	}
	// Dependencies from type information only; every import of a module
	// package is created, because the builder needs them all.
	created := map[*types.Package]bool{}
	var deps func(list []*types.Package)
	deps = func(list []*types.Package) {
		for _, q := range list {
			if created[q] || mod[q] {
				continue
			}
			created[q] = true
			prog.CreatePackage(q, nil, nil, true)
			deps(q.Imports())
		}
	}
	for _, u := range rc.order {
		if u.types != nil && !u.unbuildable {
			deps(u.types.Imports())
		}
	}
	for i, u := range rc.order {
		if u.types == nil || u.unbuildable {
			continue
		}
		path := u.pkg.PkgPath
		msg, bad := try(func() {
			if h.createPackage != nil && failed[i] == "" {
				h.createPackage(path)
			}
			if failed[i] != "" {
				at.sps[i] = prog.CreatePackage(u.types, nil, nil, true)
			} else {
				at.sps[i] = prog.CreatePackage(u.types, u.files, u.info, true)
			}
		})
		if bad {
			at.faults[i] = msg
			return
		}
	}
	for i, sp := range at.sps {
		if sp == nil || failed[i] != "" {
			continue
		}
		if msg, bad := safeBuild(h, sp); bad {
			at.faults[i] = msg
		}
	}
	if len(at.faults) > 0 {
		return
	}
	var built []*ssa.Package
	idx := map[*ssa.Package]int{}
	for i, sp := range at.sps {
		if sp != nil && failed[i] == "" {
			built = append(built, sp)
			idx[sp] = i
		}
	}
	var funcs []*ssa.Function
	if _, bad := try(func() { funcs = collect(h, prog, built) }); bad {
		// Find the package whose collection panics.
		for _, sp := range built {
			if msg, bad := try(func() { collect(h, prog, []*ssa.Package{sp}) }); bad {
				at.faults[idx[sp]] = msg
				return
			}
		}
		panic("collecting functions failed in no single package")
	}
	at.funcs = funcs
	for _, fn := range funcs {
		var id string
		if msg, bad := try(func() {
			if h.declID != nil {
				h.declID(fn)
			}
			id, _ = r.DeclID(fn)
		}); bad {
			root := fn
			for root.Parent() != nil {
				root = root.Parent()
			}
			if o := root.Origin(); o != nil {
				root = o
			}
			if i, ok := idx[root.Pkg]; ok {
				at.faults[i] = msg
				return
			}
			panic(msg)
		}
		at.ids[fn] = id
	}
}

func safeBuild(h hooks, sp *ssa.Package) (msg string, panicked bool) {
	return try(func() {
		if h.buildPackage != nil {
			h.buildPackage(sp)
		} else {
			sp.Build()
		}
	})
}

func markFiles(p *load.Program, into map[string]string, pkg *packages.Package, reason string) {
	for _, list := range [][]string{pkg.GoFiles, pkg.CompiledGoFiles} {
		for _, f := range list {
			into[p.Rel(f)] = reason
		}
	}
	for _, f := range pkg.Syntax {
		if tf := p.Fset.File(f.Pos()); tf != nil {
			into[p.Rel(tf.Name())] = reason
		}
	}
}

// collect returns every function with a body and source in the built
// packages: package members, declared methods (also of types nothing
// converts to an interface), and whatever those reference (anonymous
// functions, generic instances).
func collect(h hooks, prog *ssa.Program, pkgs []*ssa.Package) []*ssa.Function {
	mine := map[*ssa.Package]bool{}
	for _, sp := range pkgs {
		if h.collectPackage != nil {
			h.collectPackage(sp)
		}
		mine[sp] = true
	}
	seen := map[*ssa.Function]bool{}
	var out []*ssa.Function
	var visit func(fn *ssa.Function)
	visit = func(fn *ssa.Function) {
		if fn == nil || seen[fn] {
			return
		}
		seen[fn] = true
		if own(fn, mine) && len(fn.Blocks) > 0 {
			out = append(out, fn)
		}
		for _, a := range fn.AnonFuncs {
			visit(a)
		}
		var buf [10]*ssa.Value
		for _, b := range fn.Blocks {
			for _, in := range b.Instrs {
				for _, op := range in.Operands(buf[:0]) {
					if f, ok := (*op).(*ssa.Function); ok {
						visit(f)
					}
				}
			}
		}
	}
	for _, sp := range pkgs {
		for _, m := range sp.Members {
			switch m := m.(type) {
			case *ssa.Function:
				visit(m)
			case *ssa.Type:
				if named, ok := m.Type().(*types.Named); ok {
					for i := 0; i < named.NumMethods(); i++ {
						visit(prog.FuncValue(named.Method(i)))
					}
				}
			}
		}
	}
	return out
}

// own reports whether fn is source code of a built module package.
func own(fn *ssa.Function, mine map[*ssa.Package]bool) bool {
	if o := fn.Origin(); o != nil {
		fn = o
	}
	for fn.Parent() != nil {
		fn = fn.Parent()
		if o := fn.Origin(); o != nil {
			fn = o
		}
	}
	if fn.Pkg == nil || !mine[fn.Pkg] {
		return false
	}
	switch s := fn.Synthetic; {
	case s == "", s == "package initializer", s == yieldSynthetic, strings.HasPrefix(s, "instance of"):
		return true
	}
	return false
}

func (r *Result) sortFuncs() {
	type key struct {
		file string
		line int
		name string
	}
	keys := make(map[*ssa.Function]key, len(r.Funcs))
	for _, fn := range r.Funcs {
		k := key{name: fn.String()}
		if pos := fn.Pos(); pos.IsValid() {
			ps := r.Prog.Fset.PositionFor(pos, false)
			k.file, k.line = r.src.Rel(ps.Filename), ps.Line
		} else if fn.Pkg != nil {
			k.file = fn.Pkg.Pkg.Path() // package initializers have no position
		}
		keys[fn] = k
	}
	sort.SliceStable(r.Funcs, func(i, j int) bool {
		a, b := keys[r.Funcs[i]], keys[r.Funcs[j]]
		if a.file != b.file {
			return a.file < b.file
		}
		if a.line != b.line {
			return a.line < b.line
		}
		return a.name < b.name
	})
}

// DeclID returns the id of the declaration that encloses fn, equal to the
// Plan 1 function id in facts, and the start line of the innermost function
// literal fn sits in (0 when fn is not inside a literal). A generic instance
// maps to its generic declaration. Code at package level (a package
// initializer or a literal in a package-level variable) has no declaration:
// the id is empty.
func (r *Result) DeclID(fn *ssa.Function) (id string, closureLine int) {
	for fn != nil {
		if o := fn.Origin(); o != nil {
			fn = o
		}
		if fn.Parent() == nil {
			break
		}
		if closureLine == 0 && fn.Synthetic != yieldSynthetic {
			if pos := fn.Pos(); pos.IsValid() {
				closureLine = r.Prog.Fset.PositionFor(pos, false).Line
			}
		}
		fn = fn.Parent()
	}
	if fn == nil || fn.Pkg == nil {
		return "", closureLine
	}
	if fd, ok := fn.Syntax().(*ast.FuncDecl); ok {
		return r.src.DeclID(fn.Pkg.Pkg.Path(), fd), closureLine
	}
	return "", closureLine
}

// dropDependencySyntax releases the syntax and type info the loader kept for
// dependencies, so they do not stay alive through the program. Module
// packages keep theirs.
func dropDependencySyntax(p *load.Program) {
	module := map[*packages.Package]bool{}
	for _, list := range [][]*packages.Package{p.Plain, p.Packages} {
		for _, pkg := range list {
			module[pkg] = true
		}
	}
	roots := append(append([]*packages.Package{}, p.Plain...), p.Packages...)
	packages.Visit(roots, nil, func(pkg *packages.Package) {
		if !module[pkg] {
			pkg.Syntax, pkg.TypesInfo = nil, nil
		}
	})
}
