package load

import (
	"errors"
	"go/types"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func appDir(t *testing.T, name string) string {
	t.Helper()
	dir, err := filepath.Abs(filepath.Join("..", "..", "..", "..", "tests", "fixtures", "go", "apps", name))
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func hermetic(t *testing.T) {
	t.Helper()
	t.Setenv("GOPROXY", "off")
	t.Setenv("GOTOOLCHAIN", "local")
	t.Setenv("GOFLAGS", "")
	t.Setenv("GOENV", "off")
	t.Setenv("GOMODCACHE", t.TempDir())
}

func TestLoadVendoredModuleResolvesTypes(t *testing.T) {
	hermetic(t)
	prog, err := Load(appDir(t, "gin"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(prog.Unresolved) != 0 {
		t.Fatalf("Unresolved = %v, want empty (diagnostics: %v)", prog.Unresolved, prog.Diagnostics)
	}
	var got string
	for _, pkg := range prog.Packages {
		for id, obj := range pkg.TypesInfo.Defs {
			if id.Name == "r" && obj != nil {
				if _, ok := obj.(*types.Var); ok {
					got = obj.Type().String()
				}
			}
		}
	}
	if got != "*github.com/gin-gonic/gin.Engine" {
		t.Fatalf("type of r = %q (diagnostics: %v)", got, prog.Diagnostics)
	}
}

func TestLoadMissingDepIsUnresolved(t *testing.T) {
	hermetic(t)
	prog, err := Load(appDir(t, "nodeps"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"github.com/gin-gonic/gin"}; !reflect.DeepEqual(prog.Unresolved, want) {
		t.Fatalf("Unresolved = %v, want %v (diagnostics: %v)", prog.Unresolved, want, prog.Diagnostics)
	}
	if len(prog.Packages) == 0 || len(prog.Packages[0].Syntax) == 0 {
		t.Fatalf("packages still need syntax, got %d packages", len(prog.Packages))
	}
	found := false
	for _, f := range prog.Functions() {
		found = found || f.Name == "health"
	}
	if !found {
		t.Fatal("function health missing from an unresolved module")
	}
}

func TestWorkspaceLoadsBothModules(t *testing.T) {
	hermetic(t)
	prog, err := Load(appDir(t, "workspace"), nil)
	if err != nil {
		t.Fatal(err)
	}
	var dirs []string
	for _, m := range prog.Modules {
		dirs = append(dirs, m.Dir)
	}
	if want := []string{"svc/a", "svc/b"}; !reflect.DeepEqual(dirs, want) {
		t.Fatalf("module dirs = %v, want %v", dirs, want)
	}
	names := map[string]bool{}
	for _, f := range prog.Functions() {
		names[f.Name] = true
	}
	if !names["Hello"] || !names["World"] {
		t.Fatalf("functions = %v (diagnostics: %v)", names, prog.Diagnostics)
	}
}

func TestSkipDirIsNotLoaded(t *testing.T) {
	hermetic(t)
	prog, err := Load(appDir(t, "grpcsvc"), []string{"orders"})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range prog.Functions() {
		if strings.HasPrefix(f.File, "orders/") {
			t.Fatalf("function %s from skipped dir was loaded", f.ID)
		}
	}
	for _, p := range prog.Packages {
		if strings.HasSuffix(p.PkgPath, "/orders") {
			t.Fatalf("package %s from skipped dir was loaded", p.PkgPath)
		}
	}
	// And the same load without the skip does include it.
	prog, err = Load(appDir(t, "grpcsvc"), nil)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range prog.Functions() {
		found = found || f.ID == "example.test/grpcsvc/orders.Register"
	}
	if !found {
		t.Fatal("orders.Register missing without --skip")
	}
}

func TestMethodFunctionIDsUseReceiver(t *testing.T) {
	hermetic(t)
	prog, err := Load(appDir(t, "grpcsvc"), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range prog.Functions() {
		if f.Name == "GetOrder" {
			if f.ID != "(example.test/grpcsvc.orderServer).GetOrder" || f.Receiver == nil || *f.Receiver != "orderServer" {
				t.Fatalf("method fact = %+v", f)
			}
			return
		}
	}
	t.Fatal("GetOrder not found")
}

func TestModuleOf(t *testing.T) {
	req := map[string]bool{"github.com/labstack/echo/v4": true}
	cases := map[string]string{
		"github.com/labstack/echo/v4/middleware": "github.com/labstack/echo/v4",
		"github.com/gin-gonic/gin/binding":       "github.com/gin-gonic/gin",
		"golang.org/x/net/http2":                 "golang.org/x/net",
		"google.golang.org/grpc/codes":           "google.golang.org/grpc",
		"example.com/lib/v3/sub":                 "example.com/lib/v3",
	}
	for in, want := range cases {
		if got := moduleOf(in, req); got != want {
			t.Errorf("moduleOf(%q) = %q, want %q", in, got, want)
		}
	}
}

func hasString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func TestNonDottedImportIsUnresolved(t *testing.T) {
	hermetic(t)
	prog, err := Load(appDir(t, "nodots"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"corp/lib"}; !reflect.DeepEqual(prog.Unresolved, want) {
		t.Fatalf("Unresolved = %v, want %v (diagnostics: %v, notes: %v)", prog.Unresolved, want, prog.Diagnostics, prog.Notes)
	}
}

func TestFailedLoadMarksModuleAndRequires(t *testing.T) {
	hermetic(t)
	prog, err := Load(appDir(t, "newergo"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !hasString(prog.Notes, "load-failed .") {
		t.Fatalf("notes = %v, diagnostics = %v", prog.Notes, prog.Diagnostics)
	}
	if want := []string{"github.com/acme/lib"}; !reflect.DeepEqual(prog.Unresolved, want) {
		t.Fatalf("Unresolved = %v, want %v", prog.Unresolved, want)
	}
	found := false
	for _, d := range prog.Diagnostics {
		found = found || strings.HasPrefix(d, "load failed: .: ")
	}
	if !found {
		t.Fatalf("no 'load failed' diagnostic: %v", prog.Diagnostics)
	}
}

func TestWorkspaceFailureFallsBackPerModule(t *testing.T) {
	hermetic(t)
	prog, err := Load(appDir(t, "wsfail"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !hasString(prog.Notes, "load-failed new") || hasString(prog.Notes, "load-failed ok") {
		t.Fatalf("notes = %v, diagnostics = %v", prog.Notes, prog.Diagnostics)
	}
	if !hasString(prog.Unresolved, "github.com/acme/lib") {
		t.Fatalf("Unresolved = %v", prog.Unresolved)
	}
	ok := false
	for _, f := range prog.Functions() {
		ok = ok || f.Name == "Fine"
	}
	if !ok {
		t.Fatal("healthy workspace module was not loaded after the fallback")
	}
}

func TestNoGoModUnderRoot(t *testing.T) {
	hermetic(t)
	prog, err := Load(appDir(t, "nogomod"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !hasString(prog.Notes, "load-failed .") || !hasString(prog.Diagnostics, "load failed: .: no go.mod under root") {
		t.Fatalf("notes = %v, diagnostics = %v", prog.Notes, prog.Diagnostics)
	}
}

func TestEmptyRootIsSilent(t *testing.T) {
	hermetic(t)
	dir := t.TempDir()
	prog, err := Load(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(prog.Notes) != 0 || len(prog.Diagnostics) != 0 || len(prog.Unresolved) != 0 {
		t.Fatalf("expected silence, got %v %v %v", prog.Notes, prog.Diagnostics, prog.Unresolved)
	}
}

func TestStdListFailureIsConservative(t *testing.T) {
	hermetic(t)
	orig := stdLister
	stdLister = func() (map[string]bool, error) { return nil, errors.New("boom") }
	defer func() { stdLister = orig }()
	prog, err := Load(appDir(t, "nodots"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"corp/lib"}; !reflect.DeepEqual(prog.Unresolved, want) {
		t.Fatalf("Unresolved = %v, want %v", prog.Unresolved, want)
	}
	found := false
	for _, d := range prog.Diagnostics {
		found = found || strings.Contains(d, "std package list unavailable: boom")
	}
	if !found {
		t.Fatalf("no std diagnostic: %v", prog.Diagnostics)
	}
}

func TestRepeatedInitFunctionsGetUniqueIDs(t *testing.T) {
	hermetic(t)
	dir := t.TempDir()
	write := func(name, src string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module example.test/multi\n\ngo 1.26\n")
	write("a.go", "package main\n\nfunc init() {}\n\nfunc main() {}\n")
	write("b.go", "package main\n\nfunc init() {}\n\nfunc _() {}\n")
	prog, err := Load(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	n := 0
	for _, f := range prog.Functions() {
		if f.Name == "init" || f.Name == "_" {
			n++
		}
		if ids[f.ID] {
			t.Fatalf("duplicate function id %q", f.ID)
		}
		ids[f.ID] = true
	}
	want := map[string]bool{
		"example.test/multi.init#a.go:3": true,
		"example.test/multi.init#b.go:3": true,
		"example.test/multi._#b.go:5":    true,
	}
	for id := range want {
		if !ids[id] {
			t.Fatalf("missing id %q in %v", id, ids)
		}
	}
	if n != 3 {
		t.Fatalf("init and blank functions = %d, want 3 (diagnostics: %v)", n, prog.Diagnostics)
	}
}

func TestPlainHoldsTheNonTestVariantOfEveryPackage(t *testing.T) {
	hermetic(t)
	prog, err := Load(appDir(t, "taint_layers"), nil)
	if err != nil {
		t.Fatal(err)
	}
	var repoTest, repoPlain bool
	for _, p := range prog.Packages {
		if strings.HasSuffix(p.PkgPath, "/repository") {
			// Packages keeps the test variant (it lists the _test.go files).
			repoTest = strings.Contains(p.ID, " [")
		}
	}
	for _, p := range prog.Plain {
		if strings.Contains(p.ID, " [") {
			t.Errorf("Plain holds a test variant: %s", p.ID)
		}
		for _, f := range p.GoFiles {
			if strings.HasSuffix(f, "_test.go") {
				t.Errorf("Plain %s lists test file %s", p.ID, f)
			}
		}
		if strings.HasSuffix(p.PkgPath, "/repository") {
			repoPlain = true
		}
	}
	if !repoTest || !repoPlain {
		t.Fatalf("repository: test variant in Packages = %v, plain variant in Plain = %v", repoTest, repoPlain)
	}
	if len(prog.Plain) != 4 {
		var ids []string
		for _, p := range prog.Plain {
			ids = append(ids, p.ID)
		}
		t.Fatalf("Plain = %v, want main, handler, repository and service", ids)
	}
	for i := 1; i < len(prog.Plain); i++ {
		if prog.Plain[i-1].PkgPath >= prog.Plain[i].PkgPath {
			t.Fatalf("Plain not sorted: %s, %s", prog.Plain[i-1].PkgPath, prog.Plain[i].PkgPath)
		}
	}
}

func TestIsStandardIsDecidedByTheLoader(t *testing.T) {
	hermetic(t)
	dir := t.TempDir()
	files := map[string]string{
		"go.mod":                       "module example.test/std\n\ngo 1.22\n\nrequire (\n\tcorp/kit v1.0.0\n\texample.test/dot v1.0.0\n)\n",
		"a.go":                         "package app\n\nimport (\n\t\"net/http\"\n\n\t\"corp/kit\"\n\t\"example.test/dot\"\n)\n\nvar _ = http.StatusOK\nvar _ = kit.X\nvar _ = dot.X\n",
		"vendor/modules.txt":           "# corp/kit v1.0.0\n## explicit; go 1.22\ncorp/kit\n# example.test/dot v1.0.0\n## explicit; go 1.22\nexample.test/dot\n",
		"vendor/corp/kit/k.go":         "package kit\n\nconst X = 1\n",
		"vendor/example.test/dot/d.go": "package dot\n\nconst X = 1\n",
	}
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	prog, err := Load(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{
		"net/http": true, "encoding/json": true, "fmt": true, "unsafe": true,
		"corp/kit": false, "example.test/dot": false, "example.test/std": false, "no/such/pkg": false,
	}
	for path, w := range want {
		if got := prog.IsStandard(path); got != w {
			t.Errorf("IsStandard(%q) = %v, want %v", path, got, w)
		}
	}
}
