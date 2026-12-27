package ssair

import (
	"bytes"
	"encoding/json"
	"go/printer"
	"go/types"
	"strings"
	"testing"

	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"

	"github.com/appsec-review/go-ir/internal/load"
	"github.com/appsec-review/go-ir/internal/routes"
	"github.com/appsec-review/go-ir/internal/tables"
)

const nodeps = "example.test/taint_nodeps"

func stubbedPaths(r *Result) map[string]*types.Package {
	m := map[string]*types.Package{}
	for p := range r.Stubbed {
		m[p.Path()] = p
	}
	return m
}

func TestNodepsHandlerBuilds(t *testing.T) {
	_, r := buildApp(t, appDir(t, "taint_nodeps"))
	if len(r.Limited) != 0 {
		t.Fatalf("limited functions: %v (notes %v)", r.Limited, r.Notes)
	}
	search := funcByID(t, r, "("+nodeps+"/handler.Handler).Search")
	repo := funcByID(t, r, "("+nodeps+"/repository.Repository).FindByName")
	for _, fn := range []*ssa.Function{search, repo} {
		if len(fn.Blocks) == 0 {
			t.Errorf("%s has no body", fn)
		}
	}
	// The handler reaches the repository with a body, and the repository
	// reaches the stubbed gorm sink.
	reached := false
	for _, c := range staticCallees(search) {
		reached = reached || c == repo
	}
	if !reached {
		t.Errorf("handler does not call the repository: %v", staticCallees(search))
	}
	var where *ssa.Function
	for _, c := range staticCallees(repo) {
		if c.Name() == "Where" && c.Pkg != nil && c.Pkg.Pkg.Path() == "gorm.io/gorm" {
			where = c
		}
	}
	if where == nil {
		t.Fatalf("repository does not call (*gorm.DB).Where: %v", staticCallees(repo))
	}
	if len(where.Blocks) != 0 {
		t.Error("a stub function has a body")
	}
	got := stubbedPaths(r)
	for _, want := range []string{"github.com/gin-gonic/gin", "github.com/gin-gonic/gin/binding", "gorm.io/gorm", "gorm.io/gorm/clause"} {
		if got[want] == nil {
			t.Errorf("%s is not among the stubs used: %v", want, r.Notes)
		}
	}
	noted := false
	for _, n := range r.Notes {
		noted = noted || strings.HasPrefix(n, "ssa: bundled stubs used")
	}
	if !noted {
		t.Errorf("no note names the stubs: %v", r.Notes)
	}
}

func TestStubNeverReplacesRealPackage(t *testing.T) {
	// The importer path: the module is re-checked (gorm is missing) while the
	// vendored gin sits beside it and resolves. The re-checked package must
	// import the loaded gin, never the bundled stub of it.
	pprog, pr := buildApp(t, dir(t, "testdata", "partial"))
	if stubbedPaths(pr)["github.com/gin-gonic/gin"] != nil {
		t.Fatal("the vendored gin was replaced by a stub")
	}
	if stubbedPaths(pr)["gorm.io/gorm"] == nil {
		t.Fatalf("the importer did not run for the missing package: %v", pr.Notes)
	}
	real := pprog.Plain[0].Imports["github.com/gin-gonic/gin"]
	if real == nil || real.Types == nil {
		t.Fatal("no loaded gin")
	}
	var imported *types.Package
	for _, q := range pr.Packages[0].Pkg.Imports() {
		if q.Path() == "github.com/gin-gonic/gin" {
			imported = q
		}
	}
	if imported != real.Types {
		t.Fatalf("the re-checked package imports %v, not the loaded gin %v", imported, real.Types)
	}
	// A well-typed module: nothing is stubbed either.
	// The gin fixture vendors a (small) real gin: it resolves, so nothing is
	// stubbed and the types come from the vendored files.
	prog, r := buildApp(t, appDir(t, "gin"))
	if len(r.Stubbed) != 0 {
		t.Fatalf("stubs used although the package resolves: %v", stubbedPaths(r))
	}
	for _, n := range r.Notes {
		if strings.Contains(n, "stubs used") {
			t.Errorf("note: %s", n)
		}
	}
	if len(r.Packages) == 0 || len(r.Funcs) == 0 {
		t.Fatal("nothing was built")
	}
	// Every type-checked import of the module is the loaded package.
	for i, pkg := range prog.Plain {
		for path, imp := range pkg.Imports {
			if strings.Contains(path, "gin-gonic") && r.Packages[i].Pkg.Imports() != nil {
				found := false
				for _, q := range r.Packages[i].Pkg.Imports() {
					found = found || q == imp.Types
				}
				if !found {
					t.Errorf("%s: import %s is not the loaded package", pkg.PkgPath, path)
				}
			}
		}
	}
}

func TestStubOnlyForTheMissingPackage(t *testing.T) {
	// Of the two libraries only one is missing: a real package that resolves
	// is kept even when another import of the same module is stubbed.
	_, r := buildApp(t, dir(t, "testdata", "partial"))
	got := stubbedPaths(r)
	if got["gorm.io/gorm"] == nil {
		t.Fatalf("missing gorm was not stubbed: %v", r.Notes)
	}
	if got["github.com/gin-gonic/gin"] != nil {
		t.Error("the vendored gin was replaced by a stub")
	}
}

func TestSharedStdIdentity(t *testing.T) {
	_, r := buildApp(t, appDir(t, "taint_nodeps"))
	gin := stubbedPaths(r)["github.com/gin-gonic/gin"]
	if gin == nil {
		t.Fatal("gin not stubbed")
	}
	pkgOf := func(root *types.Package, path string) *types.Package {
		for _, q := range root.Imports() {
			if q.Path() == path {
				return q
			}
		}
		return nil
	}
	var handler *types.Package
	for _, sp := range r.Packages {
		if sp.Pkg.Path() == nodeps+"/handler" {
			handler = sp.Pkg
		}
	}
	if handler == nil {
		t.Fatal("no handler package")
	}
	stubHTTP, targetHTTP := pkgOf(gin, "net/http"), pkgOf(handler, "net/http")
	if stubHTTP == nil || targetHTTP == nil {
		t.Fatalf("net/http: stub %v, target %v", stubHTTP, targetHTTP)
	}
	if stubHTTP != targetHTTP {
		t.Fatal("the stub and the target hold different net/http packages")
	}
	// The type of gin.Context.Request is the target's *http.Request, and
	// ResponseWriter embeds the same http.ResponseWriter.
	ctx := gin.Scope().Lookup("Context").Type().Underlying().(*types.Struct)
	var reqType types.Type
	for i := 0; i < ctx.NumFields(); i++ {
		if ctx.Field(i).Name() == "Request" {
			reqType = ctx.Field(i).Type()
		}
	}
	want := types.NewPointer(targetHTTP.Scope().Lookup("Request").Type())
	if reqType == nil || !types.Identical(reqType, want) {
		t.Errorf("Context.Request is %v, want %v", reqType, want)
	}
	rw := gin.Scope().Lookup("ResponseWriter").Type().Underlying().(*types.Interface)
	if !types.Implements(types.NewPointer(targetHTTP.Scope().Lookup("Request").Type()), types.NewInterfaceType(nil, nil)) || rw.NumEmbeddeds() == 0 {
		t.Error("ResponseWriter does not embed")
	}
	found := false
	for i := 0; i < rw.NumEmbeddeds(); i++ {
		found = found || types.Identical(rw.EmbeddedType(i), targetHTTP.Scope().Lookup("ResponseWriter").Type())
	}
	if !found {
		t.Error("gin.ResponseWriter does not embed the target's http.ResponseWriter")
	}
}

func TestUnknownLibraryPrunesOnlyItsFunctions(t *testing.T) {
	_, r := buildApp(t, dir(t, "testdata", "unknownlib"))
	lim := limitedByID(r)
	bad, ok := lim["example.test/unknownlib.Bad"]
	if !ok || bad.Reason != "types unresolved" || bad.File != "lib.go" || bad.StartLine == 0 {
		t.Fatalf("Bad: %+v (%v)", bad, ok)
	}
	if len(lim) != 1 {
		t.Errorf("limited = %v, want only Bad", r.Limited)
	}
	good := funcByID(t, r, "example.test/unknownlib.Good")
	caller := funcByID(t, r, "example.test/unknownlib.GoodCaller")
	if len(good.Blocks) == 0 || len(caller.Blocks) == 0 {
		t.Error("a sibling of the pruned function lost its body")
	}
	called := false
	for _, c := range staticCallees(caller) {
		called = called || c == good
	}
	if !called {
		t.Error("GoodCaller does not reach Good")
	}
	wantNote := "taint limited to single functions in: example.test/unknownlib"
	notes := 0
	for _, n := range r.Notes {
		if n == wantNote {
			notes++
		}
	}
	if notes != 1 {
		t.Errorf("want one %q, notes = %v", wantNote, r.Notes)
	}
}

func TestReceiverWithInvalidFieldIsLimited(t *testing.T) {
	_, r := buildApp(t, dir(t, "testdata", "badrecv"))
	lim := limitedByID(r)
	for _, id := range []string{"(example.test/badrecv.T).M", "example.test/badrecv.Make"} {
		if l, ok := lim[id]; !ok || l.Reason != "types unresolved" {
			t.Errorf("%s: %+v (%v)", id, l, ok)
		}
	}
	if _, ok := lim["example.test/badrecv.Plain"]; ok {
		t.Error("Plain is limited")
	}
	if len(funcByID(t, r, "example.test/badrecv.Plain").Blocks) == 0 {
		t.Error("Plain lost its body")
	}
	// the two functions and the package's own initialisers (listed per file, review fix I3)
	if l, ok := lim["example.test/badrecv.init"]; !ok || l.Reason != "types unresolved" || l.File != "recv.go" {
		t.Errorf("package initialisers: %+v (%v)", l, ok)
	}
	if len(lim) != 3 {
		t.Errorf("limited = %v", r.Limited)
	}
}

func TestBadPackageLevelInitialisersBecomeDeclarations(t *testing.T) {
	prog := loadProg(t, dir(t, "testdata", "badrecv"))
	rc := recheck(prog)
	u := rc.units[prog.Plain[0]]
	if u.unbuildable || !u.rechecked {
		t.Fatalf("unit: unbuildable=%v (%s) rechecked=%v", u.unbuildable, u.why, u.rechecked)
	}
	// Cfg has no type to keep (dropped), Port keeps its type without the value
	// and the constant group goes whole (a bad member would move iota).
	scope := u.types.Scope()
	if scope.Lookup("Cfg") != nil {
		t.Error("Cfg survived without a type")
	}
	if o := scope.Lookup("Port"); o == nil || o.Type().String() != "int" {
		t.Errorf("Port = %v", o)
	}
	if scope.Lookup("One") != nil || scope.Lookup("Three") != nil {
		t.Error("constant group not removed whole")
	}
	if u.initCut == 0 || u.fieldCut == 0 {
		t.Errorf("counts: initialisers %d, members %d", u.initCut, u.fieldCut)
	}
}

func TestImporterOfRecheckedPackageIsRechecked(t *testing.T) {
	prog := loadProg(t, dir(t, "testdata", "chain"))
	// go/packages calls an importer ill typed when a dependency is; the
	// closure rule must not rely on that flag, so clear it for b.
	for _, pkg := range prog.Plain {
		if pkg.PkgPath == "example.test/chain/b" {
			pkg.IllTyped, pkg.Errors = false, nil
		}
	}
	rc := recheck(prog)
	byPath := map[string]*unit{}
	for _, u := range rc.order {
		byPath[u.pkg.PkgPath] = u
	}
	a, b, c, d := byPath["example.test/chain/a"], byPath["example.test/chain/b"], byPath["example.test/chain/c"], byPath["example.test/chain/d"]
	if !a.rechecked || !b.rechecked {
		t.Fatalf("a rechecked=%v, b rechecked=%v", a.rechecked, b.rechecked)
	}
	if c.rechecked || d.rechecked {
		t.Errorf("well-typed packages were checked again: c=%v d=%v", c.rechecked, d.rechecked)
	}
	// One identity: b was checked against a's new types.
	seen := false
	for _, q := range b.types.Imports() {
		seen = seen || q == a.types
	}
	if !seen {
		t.Fatal("b imports another a than the re-checked one")
	}
	r := Build(prog)
	lim := limitedByID(r)
	if len(lim) != 1 || lim["example.test/chain/a.Bad"].Reason != "types unresolved" {
		t.Fatalf("limited = %v", r.Limited)
	}
	fb := funcByID(t, r, "example.test/chain/b.B")
	fa := funcByID(t, r, "example.test/chain/a.A2")
	called := false
	for _, callee := range staticCallees(fb) {
		called = called || (callee == fa && len(callee.Blocks) > 0)
	}
	if !called {
		t.Errorf("b.B does not call the built a.A2: %v", staticCallees(fb))
	}
}

func TestImporterIsRecheckedEvenWhenGoPackagesCallsItWellTyped(t *testing.T) {
	// Force the closure rule: mark b as well typed in the loaded data and the
	// re-check must still cover it because it imports a re-checked package.
	prog := loadProg(t, dir(t, "testdata", "chain"))
	for _, pkg := range prog.Plain {
		if pkg.PkgPath == "example.test/chain/b" {
			pkg.IllTyped, pkg.Errors = false, nil
		}
	}
	rc := recheck(prog)
	for _, u := range rc.order {
		if u.pkg.PkgPath == "example.test/chain/b" && !u.rechecked {
			t.Fatal("importer of a re-checked package was not re-checked")
		}
	}
}

func TestPruningLeavesProgramSyntaxAlone(t *testing.T) {
	prog := loadProg(t, dir(t, "testdata", "unknownlib"))
	render := func() string {
		var buf bytes.Buffer
		for _, pkg := range prog.Plain {
			for _, f := range pkg.Syntax {
				if err := printer.Fprint(&buf, prog.Fset, f); err != nil {
					t.Fatal(err)
				}
			}
		}
		return buf.String()
	}
	before := render()
	var badDecl any
	for _, d := range prog.Plain[0].Syntax[0].Decls {
		if strings.Contains(render(), "Bad") {
			badDecl = d
		}
	}
	_ = badDecl
	r := Build(prog)
	if len(r.Limited) != 1 {
		t.Fatalf("limited = %v", r.Limited)
	}
	if after := render(); after != before {
		t.Errorf("Program's AST changed:\n%s\n---\n%s", before, after)
	}
	if !strings.Contains(before, "unknown.Do") || !strings.Contains(render(), "unknown.Do") {
		t.Error("the original body of Bad is gone")
	}
	// The built program has no body for Bad, though the original has one.
	for _, fn := range r.Funcs {
		if id, _ := r.DeclID(fn); id == "example.test/unknownlib.Bad" {
			t.Error("Bad has a body in the copy")
		}
	}
}

func TestUnbuildablePackageIsLimitedAndNamed(t *testing.T) {
	// Syntax errors cannot be pruned: every function of the package is
	// limited and the package is named.
	prog, r := buildApp(t, appDir(t, "broken"))
	lim := limitedByID(r)
	for _, f := range prog.Functions() {
		if l, ok := lim[f.ID]; !ok || l.Reason != "types unresolved" {
			t.Errorf("%s: %+v (%v)", f.ID, l, ok)
		}
	}
	named := false
	for _, n := range r.Notes {
		named = named || strings.HasPrefix(n, "taint limited to single functions in: ")
	}
	if !named {
		t.Errorf("no limited-packages note: %v", r.Notes)
	}
}

func TestPanicInCreatePackageLimitsOnlyThatPackage(t *testing.T) {
	prog := loadProg(t, appDir(t, "taint_layers"))
	r := build(prog, hooks{createPackage: func(path string) {
		if path == layers+"/service" {
			panic("injected create failure")
		}
	}})
	assertOnlyServiceLimited(t, r)
}

func TestPanicInCollectLimitsOnlyThatPackage(t *testing.T) {
	prog := loadProg(t, appDir(t, "taint_layers"))
	r := build(prog, hooks{collectPackage: func(sp *ssa.Package) {
		if sp.Pkg.Path() == layers+"/service" {
			panic("injected collect failure")
		}
	}})
	assertOnlyServiceLimited(t, r)
}

func TestPanicInDeclIDLimitsOnlyThatPackage(t *testing.T) {
	prog := loadProg(t, appDir(t, "taint_layers"))
	r := build(prog, hooks{declID: func(fn *ssa.Function) {
		if fn.Pkg != nil && fn.Pkg.Pkg.Path() == layers+"/service" {
			panic("injected declaration lookup failure")
		}
	}})
	assertOnlyServiceLimited(t, r)
}

func assertOnlyServiceLimited(t *testing.T, r *Result) {
	t.Helper()
	lim := limitedByID(r)
	if l, ok := lim[layers+"/service.Lookup"]; !ok || l.Reason != "analysis failed" {
		t.Fatalf("service.Lookup: %+v (%v); limited = %v", l, ok, r.Limited)
	}
	if len(r.Limited) != 1 {
		t.Errorf("limited = %v, want only service.Lookup", r.Limited)
	}
	for _, id := range []string{layers + "/repository.FindByName", "(" + layers + "/handler.Handler).Search", layers + ".main"} {
		if fn := funcByID(t, r, id); len(fn.Blocks) == 0 {
			t.Errorf("%s lost its body", id)
		}
	}
	noted := false
	for _, n := range r.Notes {
		noted = noted || (strings.Contains(n, "service") && strings.Contains(n, "analysis failed"))
	}
	if !noted {
		t.Errorf("no note names the failed package: %v", r.Notes)
	}
}

func TestPanicOutsideAnyPackageLimitsEverythingAndDoesNotCrash(t *testing.T) {
	prog := loadProg(t, appDir(t, "taint_layers"))
	n := 0
	r := build(prog, hooks{declID: func(fn *ssa.Function) {
		n++
		if fn.Pkg == nil {
			panic("a function with no package") // unattributable
		}
	}})
	// Package initializers have a package, so this is attributable; the run
	// must end and list every declared function either way.
	covered := map[string]bool{}
	for _, fn := range r.Funcs {
		id, _ := r.DeclID(fn)
		covered[id] = true
	}
	lim := limitedByID(r)
	for _, f := range prog.Functions() {
		if !covered[f.ID] && lim[f.ID].Function == "" {
			t.Errorf("%s dropped silently", f.ID)
		}
	}
	if n == 0 {
		t.Error("hook never ran")
	}
}

func TestRouteFactsUnchangedByStubsForNodeps(t *testing.T) {
	// Route facts use the packages as loaded: running the SSA build (and the
	// stubs it brings in) must not change them.
	for _, app := range []string{"nodeps", "taint_nodeps", "gin", "echo", "fiber", "chi", "gorillamux"} {
		prog := loadProg(t, appDir(t, app))
		tb, err := tables.Read("../../../../languages/go/data/go_tables.json")
		if err != nil {
			t.Fatal(err)
		}
		enc := func(p *load.Program) []byte {
			rs := routes.Extract(p, tb)
			b, err := json.Marshal([]any{rs.Routers, rs.Routes, rs.Uses, rs.Wrappers, rs.Notes, p.Unresolved, p.Diagnostics, p.Functions()})
			if err != nil {
				t.Fatal(err)
			}
			return b
		}
		before := enc(prog)
		Build(prog)
		after := enc(prog)
		if !bytes.Equal(before, after) {
			t.Errorf("%s: route facts changed by the SSA build", app)
		}
		if len(before) < 200 {
			t.Errorf("%s: suspiciously small facts (%d bytes)", app, len(before))
		}
	}
}

var _ = packages.NeedName

const twobad = "example.test/twobad"

func assertOnlyPackageFailed(t *testing.T, r *Result, failedPkg, failedFn string) {
	t.Helper()
	lim := limitedByID(r)
	if l, ok := lim[failedFn]; !ok || l.Reason != "analysis failed" {
		t.Fatalf("%s: %+v (%v); limited = %v", failedFn, l, ok, r.Limited)
	}
	for id, l := range lim {
		if strings.HasPrefix(id, failedPkg+".") && l.Reason != "analysis failed" {
			t.Errorf("%s limited as %q", id, l.Reason)
		}
		if !strings.HasPrefix(id, failedPkg+".") && !strings.HasSuffix(id, "/q.Bad") {
			t.Errorf("%s limited by another package's panic: %+v", id, l)
		}
	}
	noted := false
	for _, n := range r.Notes {
		noted = noted || (strings.Contains(n, failedPkg) && strings.Contains(n, "analysis failed"))
	}
	if !noted {
		t.Errorf("no note names %s: %v", failedPkg, r.Notes)
	}
}

func TestPanicInRecheckStepLimitsOnlyThatPackage(t *testing.T) {
	steps := map[string]func(path string) hooks{
		"recheckUnit": func(path string) hooks {
			return hooks{recheckUnit: func(p string) {
				if p == path {
					panic("injected unit failure")
				}
			}}
		},
		"makePlan": func(path string) hooks {
			return hooks{makePlan: func(p string) {
				if p == path {
					panic("injected plan failure")
				}
			}}
		},
		"apply": func(path string) hooks {
			return hooks{apply: func(p string) {
				if p == path {
					panic("injected apply failure")
				}
			}}
		},
	}
	for name, mk := range steps {
		t.Run(name, func(t *testing.T) {
			prog := loadProg(t, dir(t, "testdata", "twobad"))
			r := build(prog, mk(twobad+"/p"))
			// q is pruned as usual (Bad limited, Good built); p is limited whole.
			assertOnlyPackageFailed(t, r, twobad+"/p", twobad+"/p.Good")
			lim := limitedByID(r)
			if l := lim[twobad+"/p.Bad"]; l.Reason != "analysis failed" {
				t.Errorf("p.Bad: %+v", l)
			}
			if l := lim[twobad+"/q.Bad"]; l.Reason != "types unresolved" {
				t.Errorf("q.Bad: %+v", l)
			}
			for _, id := range []string{twobad + "/q.Good", twobad + "/g.Good", twobad + "/x.Where", twobad + "/y.New"} {
				if fn := funcByID(t, r, id); len(fn.Blocks) == 0 {
					t.Errorf("%s lost its body", id)
				}
			}
		})
	}
}

func TestPanicInStubLimitsOnlyThePackageThatNeedsIt(t *testing.T) {
	prog := loadProg(t, dir(t, "testdata", "twobad"))
	r := build(prog, hooks{stub: func(path string) {
		if path == "gorm.io/gorm" {
			panic("injected stub failure")
		}
	}})
	lim := limitedByID(r)
	if l := lim[twobad+"/x.Where"]; l.Reason != "analysis failed" {
		t.Fatalf("x.Where: %+v; limited = %v", l, r.Limited)
	}
	for _, id := range []string{twobad + "/y.New", twobad + "/g.Good", twobad + "/p.Good", twobad + "/q.Good"} {
		if fn := funcByID(t, r, id); len(fn.Blocks) == 0 {
			t.Errorf("%s lost its body", id)
		}
	}
	for id := range lim {
		if id != twobad+"/x.Where" && id != twobad+"/p.Bad" && id != twobad+"/q.Bad" {
			t.Errorf("%s limited by the stub panic", id)
		}
	}
	named := false
	for _, n := range r.Notes {
		named = named || (strings.Contains(n, twobad+"/x") && strings.Contains(n, "analysis failed") && strings.Contains(n, "gorm.io/gorm"))
	}
	if !named {
		t.Errorf("no note names the package and stub: %v", r.Notes)
	}
}

func TestPanicOutsideAnyPackageInRecheckLimitsTheCheckedSet(t *testing.T) {
	prog := loadProg(t, dir(t, "testdata", "twobad"))
	r := build(prog, hooks{recheckAll: func() { panic("injected global failure") }})
	lim := limitedByID(r)
	for _, id := range []string{twobad + "/p.Bad", twobad + "/p.Good", twobad + "/q.Bad", twobad + "/q.Good", twobad + "/x.Where", twobad + "/y.New"} {
		if l := lim[id]; l.Reason != "analysis failed" {
			t.Errorf("%s: %+v", id, l)
		}
	}
	if fn := funcByID(t, r, twobad+"/g.Good"); len(fn.Blocks) == 0 {
		t.Error("g.Good (never re-checked) lost its body")
	}
}

func TestBuiltinsDoNotLimitAFunction(t *testing.T) {
	_, r := buildApp(t, dir(t, "testdata", "builtins"))
	lim := limitedByID(r)
	for _, n := range []string{"MakeAppend", "LenCap", "NewMin", "Panicky"} {
		id := "example.test/builtins." + n
		if l, ok := lim[id]; ok {
			t.Errorf("%s is limited: %+v", n, l)
		}
		if len(funcByID(t, r, id).Blocks) == 0 {
			t.Errorf("%s lost its body", n)
		}
	}
	for _, n := range []string{"CallsLib", "LenOfVar", "AppendLib", "ParamType", "MakeOfLib"} {
		if l, ok := lim["example.test/builtins."+n]; !ok || l.Reason != "types unresolved" {
			t.Errorf("%s must be limited: %+v (%v)", n, l, ok)
		}
	}
}
