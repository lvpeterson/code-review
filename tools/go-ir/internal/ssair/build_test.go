package ssair

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/tools/go/ssa"

	"github.com/appsec-review/go-ir/internal/facts"
	"github.com/appsec-review/go-ir/internal/load"
)

func dir(t *testing.T, parts ...string) string {
	t.Helper()
	d, err := filepath.Abs(filepath.Join(parts...))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func appDir(t *testing.T, name string) string {
	return dir(t, "..", "..", "..", "..", "tests", "fixtures", "go", "apps", name)
}

func hermetic(t *testing.T) {
	t.Helper()
	t.Setenv("GOPROXY", "off")
	t.Setenv("GOTOOLCHAIN", "local")
	t.Setenv("GOFLAGS", "")
	t.Setenv("GOENV", "off")
	t.Setenv("GOMODCACHE", t.TempDir())
}

func loadProg(t *testing.T, root string) *load.Program {
	t.Helper()
	hermetic(t)
	prog, err := load.Load(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	return prog
}

func buildApp(t *testing.T, root string) (*load.Program, *Result) {
	t.Helper()
	prog := loadProg(t, root)
	return prog, Build(prog)
}

// funcByID finds the built function whose declaration id is id.
func funcByID(t *testing.T, r *Result, id string) *ssa.Function {
	t.Helper()
	for _, fn := range r.Funcs {
		if got, cl := r.DeclID(fn); got == id && cl == 0 {
			return fn
		}
	}
	t.Fatalf("no built function %q", id)
	return nil
}

func staticCallees(fn *ssa.Function) []*ssa.Function {
	var out []*ssa.Function
	for _, b := range fn.Blocks {
		for _, in := range b.Instrs {
			if c, ok := in.(ssa.CallInstruction); ok {
				if callee := c.Common().StaticCallee(); callee != nil {
					out = append(out, callee)
				}
			}
		}
	}
	return out
}

func lineOf(t *testing.T, file, marker string) int {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	for i, l := range strings.Split(string(b), "\n") {
		if strings.Contains(l, "// "+marker) {
			return i + 1
		}
	}
	t.Fatalf("marker %q not in %s", marker, file)
	return 0
}

func limitedByID(r *Result) map[string]facts.LimitedFunction {
	m := map[string]facts.LimitedFunction{}
	for _, l := range r.Limited {
		m[l.Function] = l
	}
	return m
}

const layers = "example.test/taint_layers"

func TestCrossPackageCalleeHasBodyWithTestFiles(t *testing.T) {
	prog, r := buildApp(t, appDir(t, "taint_layers"))
	// The repository package has an internal _test.go file, so Packages holds
	// its test variant; the handler was type-checked against the plain one.
	hasTests := false
	for f := range prog.TestFiles {
		if strings.HasSuffix(filepath.ToSlash(f), "/repository/repository_test.go") {
			hasTests = true
		}
	}
	if !hasTests {
		t.Fatal("fixture lost its repository test file")
	}
	search := funcByID(t, r, "("+layers+"/handler.Handler).Search")
	var repo, svc *ssa.Function
	for _, c := range staticCallees(search) {
		switch c.String() {
		case layers + "/repository.FindByName":
			repo = c
		case layers + "/service.Lookup":
			svc = c
		}
	}
	if repo == nil || svc == nil {
		t.Fatalf("handler callees: repository=%v service=%v", repo, svc)
	}
	for _, c := range []*ssa.Function{repo, svc} {
		if len(c.Blocks) == 0 {
			t.Errorf("%s has no body", c)
		}
	}
	// Through the service layer too.
	var viaService *ssa.Function
	for _, c := range staticCallees(svc) {
		if c.String() == layers+"/repository.FindByName" {
			viaService = c
		}
	}
	if viaService == nil || viaService != repo || len(viaService.Blocks) == 0 {
		t.Fatalf("service reaches %v, handler reaches %v", viaService, repo)
	}
	// The body is the one in Funcs, not a stray copy.
	found := false
	for _, fn := range r.Funcs {
		found = found || fn == repo
	}
	if !found {
		t.Error("callee not listed in Funcs")
	}
	// Test-only declarations are not analysed.
	for _, fn := range r.Funcs {
		if strings.Contains(fn.String(), "fixtureName") || strings.Contains(fn.String(), "TestFindByName") {
			t.Errorf("test function in Funcs: %s", fn)
		}
	}
	if len(r.Limited) != 0 {
		t.Errorf("unexpected limited functions: %v", r.Limited)
	}
}

func TestDependenciesHaveNoBodies(t *testing.T) {
	_, r := buildApp(t, appDir(t, "taint_layers"))
	repo := funcByID(t, r, layers+"/repository.FindByName")
	var query *ssa.Function
	for _, c := range staticCallees(repo) {
		if strings.Contains(c.String(), "database/sql") && c.Name() == "Query" {
			query = c
		}
	}
	if query == nil {
		t.Fatal("repository does not call (*sql.DB).Query statically")
	}
	if len(query.Blocks) != 0 {
		t.Fatalf("dependency function %s has %d blocks", query, len(query.Blocks))
	}
	for _, fn := range r.Funcs {
		if fn.Pkg != nil && !strings.HasPrefix(fn.Pkg.Pkg.Path(), layers) {
			t.Errorf("dependency function in Funcs: %s", fn)
		}
	}
}

func TestClosureMapsToDeclaration(t *testing.T) {
	root := dir(t, "testdata", "shapes")
	_, r := buildApp(t, root)
	file := filepath.Join(root, "main.go")
	outer, inner, pkgLevel := lineOf(t, file, "closure-outer"), lineOf(t, file, "closure-inner"), lineOf(t, file, "closure-package")
	want := map[int]string{
		outer:    "(example.test/shapes.Server).Handle",
		inner:    "(example.test/shapes.Server).Handle", // nested literal: innermost line, same declaration
		pkgLevel: "",                                    // package level: no enclosing declaration
	}
	seen := map[int]bool{}
	for _, fn := range r.Funcs {
		id, cl := r.DeclID(fn)
		if cl == 0 {
			continue
		}
		wantID, ok := want[cl]
		if !ok {
			continue
		}
		seen[cl] = true
		if id != wantID {
			t.Errorf("closure on line %d: DeclID = %q, want %q", cl, id, wantID)
		}
	}
	for l := range want {
		if !seen[l] {
			t.Errorf("no closure found for line %d", l)
		}
	}
	// A declared function has closure line 0, and a range-over-func body
	// belongs to its declaration without a closure line.
	each := funcByID(t, r, "example.test/shapes.Each")
	if _, cl := r.DeclID(each); cl != 0 {
		t.Errorf("declared function closure line = %d", cl)
	}
	yields := 0
	for _, fn := range r.Funcs {
		if fn.Synthetic == "range-over-func yield" {
			yields++
			if id, cl := r.DeclID(fn); id != "example.test/shapes.Each" || cl != 0 {
				t.Errorf("range-over-func body = (%q, %d)", id, cl)
			}
		}
	}
	if yields == 0 {
		t.Error("range-over-func body not in Funcs")
	}
}

func TestMethodAndInitIDsMatchFunctionsFacts(t *testing.T) {
	prog, r := buildApp(t, dir(t, "testdata", "shapes"))
	declared := map[string]bool{}
	for _, f := range prog.Functions() {
		declared[f.ID] = true
	}
	ids := map[string]bool{}
	for _, fn := range r.Funcs {
		id, _ := r.DeclID(fn)
		if id == "" {
			continue // package level
		}
		ids[id] = true
		if !declared[id] {
			t.Errorf("DeclID %q is not in Program.Functions()", id)
		}
	}
	for _, want := range []string{
		"(example.test/shapes.Server).Handle", // pointer receiver
		"(example.test/shapes.Server).Name",   // value receiver
		"(example.test/shapes.Pair).Value",    // method of a generic type
		"example.test/shapes.main",
	} {
		if !ids[want] {
			t.Errorf("missing %q among %v", want, ids)
		}
	}
	inits := 0
	for id := range ids {
		if strings.Contains(id, ".init#main.go:") || strings.Contains(id, ".init#") {
			inits++
		}
	}
	if inits != 2 {
		t.Errorf("init functions in Funcs = %d, want 2 (ids: %v)", inits, ids)
	}
}

func TestEveryDeclaredFunctionIsBuiltOrLimited(t *testing.T) {
	for _, app := range []string{"taint_layers", "nethttp", "nodeps"} {
		prog, r := buildApp(t, appDir(t, app))
		covered := map[string]bool{}
		for _, fn := range r.Funcs {
			if id, _ := r.DeclID(fn); id != "" {
				covered[id] = true
			}
		}
		lim := limitedByID(r)
		for _, f := range prog.Functions() {
			_, isLimited := lim[f.ID]
			if !covered[f.ID] && !isLimited {
				t.Errorf("%s: %s is neither built nor limited", app, f.ID)
			}
			if covered[f.ID] && isLimited {
				t.Errorf("%s: %s is both built and limited", app, f.ID)
			}
		}
	}
}

func TestIllTypedPackageIsLimited(t *testing.T) {
	// A package with syntax errors cannot be type-checked again or pruned:
	// every function is listed.
	prog, r := buildApp(t, appDir(t, "broken"))
	lim := limitedByID(r)
	for _, id := range []string{"example.test/broken.main", "example.test/broken.run"} {
		l, ok := lim[id]
		if !ok {
			t.Fatalf("%s not limited; limited = %v", id, r.Limited)
		}
		if l.Reason != "types unresolved" || l.StartLine == 0 || l.EndLine < l.StartLine {
			t.Errorf("%s: %+v", id, l)
		}
	}
	if len(r.Funcs) != 0 {
		t.Errorf("unbuildable package produced %d functions", len(r.Funcs))
	}
	if len(prog.Functions()) != len(r.Limited) {
		t.Errorf("limited %d of %d declared functions", len(r.Limited), len(prog.Functions()))
	}
}

func TestMissingLibraryIsStubbedNotLimited(t *testing.T) {
	// nodeps imports gin, which is not available: the bundled stub makes the
	// package well typed.
	_, r := buildApp(t, appDir(t, "nodeps"))
	if len(r.Limited) != 0 {
		t.Errorf("limited: %v", r.Limited)
	}
	if fn := funcByID(t, r, "example.test/nodeps.health"); len(fn.Blocks) == 0 {
		t.Error("health has no body")
	}
}

func TestIllTypedPackageDoesNotHideItsNeighbours(t *testing.T) {
	_, r := buildApp(t, dir(t, "testdata", "mixed"))
	lim := limitedByID(r)
	if l, ok := lim["example.test/mixed/bad.Run"]; !ok || l.Reason != "types unresolved" {
		t.Errorf("bad.Run: limited = %+v (%v)", l, ok)
	}
	if len(lim) != 1 {
		t.Errorf("limited = %v, want only bad.Run", r.Limited)
	}
	// The sibling of the bad function, and its importer, are built.
	for _, id := range []string{"example.test/mixed/bad.Helper", "example.test/mixed/usesbad.Call", "example.test/mixed/good.Add"} {
		if fn := funcByID(t, r, id); len(fn.Blocks) == 0 {
			t.Errorf("%s has no body", id)
		}
	}
}

func TestGenericInstanceIsBuilt(t *testing.T) {
	_, r := buildApp(t, dir(t, "testdata", "shapes"))
	var inst *ssa.Function
	for _, fn := range r.Funcs {
		if fn.Origin() != nil && fn.Origin().Name() == "Map" {
			inst = fn
		}
	}
	if inst == nil {
		t.Fatal("no instance of Map in Funcs")
	}
	if len(inst.Blocks) == 0 {
		t.Fatal("instance has no body")
	}
	if id, cl := r.DeclID(inst); id != "example.test/shapes.Map" || cl != 0 {
		t.Errorf("DeclID(instance) = (%q, %d)", id, cl)
	}
	// A generic function that nothing instantiates is built from its type
	// parameters when the builder allows it; otherwise it must be listed. It
	// is never in neither.
	_, limited := limitedByID(r)["example.test/shapes.Unused"]
	builtGeneric := false
	for _, fn := range r.Funcs {
		if id, _ := r.DeclID(fn); id == "example.test/shapes.Unused" {
			builtGeneric = len(fn.Blocks) > 0
		}
	}
	t.Logf("uninstantiated generic: built=%v limited=%v", builtGeneric, limited)
	if builtGeneric == limited {
		t.Errorf("uninstantiated generic function: built=%v limited=%v", builtGeneric, limited)
	}
	// Method of an instantiated generic type.
	foundMethod := false
	for _, fn := range r.Funcs {
		if id, _ := r.DeclID(fn); id == "(example.test/shapes.Pair).Value" && fn.Origin() != nil {
			foundMethod = len(fn.Blocks) > 0
		}
	}
	if !foundMethod {
		t.Error("instance of Pair.Value not built")
	}
}

func TestBuilderPanicLimitsOnlyThatPackage(t *testing.T) {
	prog := loadProg(t, appDir(t, "taint_layers"))
	h := hooks{buildPackage: func(p *ssa.Package) {
		if p.Pkg.Path() == layers+"/service" {
			panic("injected builder failure")
		}
		p.Build()
	}}
	r := build(prog, h)
	lim := limitedByID(r)
	l, ok := lim["example.test/taint_layers/service.Lookup"]
	if !ok || l.Reason != "analysis failed" || l.File != "service/service.go" {
		t.Fatalf("service.Lookup: %+v (%v)", l, ok)
	}
	for _, fn := range r.Funcs {
		if fn.Pkg != nil && fn.Pkg.Pkg.Path() == layers+"/service" {
			t.Errorf("failed package still has %s", fn)
		}
	}
	// Every other package is still built with bodies.
	for _, id := range []string{layers + "/repository.FindByName", "(" + layers + "/handler.Handler).Search", layers + ".main"} {
		if fn := funcByID(t, r, id); len(fn.Blocks) == 0 {
			t.Errorf("%s lost its body", id)
		}
		if _, ok := lim[id]; ok {
			t.Errorf("%s limited by another package's panic", id)
		}
	}
	if len(r.Limited) != 1 {
		t.Errorf("limited = %v, want only service.Lookup", r.Limited)
	}
	noted := false
	for _, n := range r.Notes {
		noted = noted || (strings.Contains(n, "service") && strings.Contains(n, "analysis failed"))
	}
	if !noted {
		t.Errorf("no note names the failed package: %v", r.Notes)
	}
	// A later, unhooked build is unaffected: the failed run left no state.
	if again := Build(prog); len(again.Limited) != 0 || len(again.Funcs) <= len(r.Funcs) {
		t.Errorf("clean rebuild: %d limited, %d funcs (hooked run: %d)", len(again.Limited), len(again.Funcs), len(r.Funcs))
	}
}

func TestBuilderPanicInSeveralPackages(t *testing.T) {
	prog := loadProg(t, appDir(t, "taint_layers"))
	r := build(prog, hooks{buildPackage: func(p *ssa.Package) {
		if strings.HasSuffix(p.Pkg.Path(), "/service") || strings.HasSuffix(p.Pkg.Path(), "/repository") {
			panic("injected")
		}
		p.Build()
	}})
	lim := limitedByID(r)
	for _, id := range []string{layers + "/service.Lookup", layers + "/repository.FindByName"} {
		if l := lim[id]; l.Reason != "analysis failed" {
			t.Errorf("%s: %+v", id, l)
		}
	}
	if fn := funcByID(t, r, "("+layers+"/handler.Handler).Search"); len(fn.Blocks) == 0 {
		t.Error("handler lost its body")
	}
}

func TestDeclaredFunctionIsNeverDroppedSilently(t *testing.T) {
	// Every FuncDecl with a body of the plain packages shows up as built or
	// limited, whatever the package.
	for _, root := range []string{dir(t, "testdata", "shapes"), dir(t, "testdata", "mixed")} {
		prog, r := buildApp(t, root)
		covered := map[string]bool{}
		for _, fn := range r.Funcs {
			id, _ := r.DeclID(fn)
			covered[id] = true
		}
		lim := limitedByID(r)
		for _, pkg := range prog.Plain {
			for _, f := range prog.FunctionsOf(pkg) {
				if !covered[f.ID] && lim[f.ID].Function == "" {
					t.Errorf("%s dropped silently", f.ID)
				}
			}
		}
	}
}
