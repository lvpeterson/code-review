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
	"go/types"
	"sort"
	"strings"

	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"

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
	// Packages holds the SSA package of every well-typed plain module
	// package that was built.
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

	src *load.Program
}

// hooks lets tests inject faults; the zero value is the production build.
// It is a per-run value, never package state.
type hooks struct {
	// buildPackage builds one SSA package; nil means pkg.Build().
	buildPackage func(*ssa.Package)
}

// Build builds SSA for the plain variant of every module package of p.
func Build(p *load.Program) *Result { return build(p, hooks{}) }

func build(p *load.Program, h hooks) *Result {
	r := &Result{src: p}
	failed := map[*packages.Package]string{} // plain package -> panic text
	var prog *ssa.Program
	var ssapkgs []*ssa.Package
	// Each pass builds every package one at a time with panics recovered. A
	// panic leaves the program half built, so the whole program is created
	// again with the failed packages' bodies removed. Every pass adds at
	// least one failed package, so the loop ends.
	for {
		prog, ssapkgs = create(p.Plain, failed)
		added := false
		for i, sp := range ssapkgs {
			pkg := p.Plain[i]
			if sp == nil || failed[pkg] != "" {
				continue
			}
			if msg, panicked := safeBuild(h, sp); panicked {
				failed[pkg] = msg
				added = true
			}
		}
		if !added {
			break
		}
	}
	r.Prog = prog

	fileReason := map[string]string{}
	built := map[*ssa.Package]bool{}
	for i, pkg := range p.Plain {
		sp := ssapkgs[i]
		switch {
		case failed[pkg] != "":
			r.Notes = append(r.Notes, fmt.Sprintf("ssa: %s: %s: %s", pkg.PkgPath, reasonFailed, failed[pkg]))
			markFiles(p, fileReason, pkg, reasonFailed)
		case sp == nil:
			r.Notes = append(r.Notes, fmt.Sprintf("ssa: %s: %s", pkg.PkgPath, reasonTypes))
			markFiles(p, fileReason, pkg, reasonTypes)
		default:
			built[sp] = true
			r.Packages = append(r.Packages, sp)
		}
	}
	r.Funcs = collect(prog, r.Packages)
	r.sortFuncs()

	// Every declaration of Program.Functions() is built or limited.
	covered := map[string]bool{}
	for _, fn := range r.Funcs {
		if id, _ := r.DeclID(fn); id != "" {
			covered[id] = true
		}
	}
	for _, f := range p.Functions() {
		if covered[f.ID] {
			continue
		}
		reason := fileReason[f.File]
		if reason == "" {
			// Built package, no body: an uninstantiated generic function or
			// a package without a plain variant. Listed, not dropped.
			reason = reasonFailed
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

// create makes the SSA program for the plain packages with ssautil.Packages.
// The bodies of the failed packages are left out by hiding their syntax for
// the duration of the call.
func create(plain []*packages.Package, failed map[*packages.Package]string) (*ssa.Program, []*ssa.Package) {
	type saved struct {
		syntax []*ast.File
		info   *types.Info
	}
	hidden := map[*packages.Package]saved{}
	for _, pkg := range plain {
		if failed[pkg] != "" {
			hidden[pkg] = saved{pkg.Syntax, pkg.TypesInfo}
			pkg.Syntax, pkg.TypesInfo = nil, nil
		}
	}
	defer func() {
		for pkg, s := range hidden {
			pkg.Syntax, pkg.TypesInfo = s.syntax, s.info
		}
	}()
	return ssautil.Packages(plain, ssa.InstantiateGenerics)
}

func safeBuild(h hooks, sp *ssa.Package) (msg string, panicked bool) {
	defer func() {
		if rec := recover(); rec != nil {
			panicked = true
			msg = strings.SplitN(fmt.Sprint(rec), "\n", 2)[0]
		}
	}()
	if h.buildPackage != nil {
		h.buildPackage(sp)
	} else {
		sp.Build()
	}
	return "", false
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
func collect(prog *ssa.Program, pkgs []*ssa.Package) []*ssa.Function {
	mine := map[*ssa.Package]bool{}
	for _, sp := range pkgs {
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
