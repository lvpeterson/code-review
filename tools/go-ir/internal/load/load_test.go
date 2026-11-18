package load

import (
	"go/types"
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
