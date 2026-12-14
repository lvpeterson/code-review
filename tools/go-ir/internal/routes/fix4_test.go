package routes

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/tools/go/packages"

	"github.com/appsec-review/go-ir/internal/facts"
	"github.com/appsec-review/go-ir/internal/load"
)

func TestLossFromFilelessModulePackage(t *testing.T) {
	root := t.TempDir()
	mods := []facts.Module{{Dir: ".", Path: "example.test/x"}}
	lossy := func(p *packages.Package) bool {
		s := &scan{prog: &load.Program{Root: root, Modules: mods, Packages: []*packages.Package{p}}}
		s.noteLoss()
		return s.lossy
	}
	lerr := []packages.Error{{Kind: packages.ListError, Msg: "x"}}
	if !lossy(&packages.Package{ID: "example.test/x/sub", PkgPath: "example.test/x/sub", Errors: lerr}) {
		t.Fatal("file-less module package with ListError (by import path) must be lossy")
	}
	if !lossy(&packages.Package{ID: "example.test/x/sub [example.test/x/sub.test]", Errors: lerr}) {
		t.Fatal("file-less module test variant (by ID) must be lossy")
	}
	if !lossy(&packages.Package{Dir: filepath.Join(root, "sub"), Errors: lerr}) {
		t.Fatal("file-less module package with a Dir must be lossy")
	}
	if lossy(&packages.Package{ID: "example.test/xother/dep", PkgPath: "example.test/xother/dep", Errors: lerr}) {
		t.Fatal("a path that only shares a string prefix with the module is a dependency")
	}
	if lossy(&packages.Package{ID: "github.com/dep/y", PkgPath: "github.com/dep/y", Errors: lerr}) {
		t.Fatal("file-less dependency package with ListError must not be lossy")
	}
	other := t.TempDir()
	if lossy(&packages.Package{GoFiles: []string{filepath.Join(other, "x.go")}, Errors: lerr}) {
		t.Fatal("dependency package with files elsewhere must not be lossy")
	}
}

func TestLossWithRelativeRoot(t *testing.T) {
	abs := t.TempDir()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(filepath.Dir(abs)); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(wd)
	rel := filepath.Base(abs)
	p := &packages.Package{GoFiles: []string{filepath.Join(abs, "main.go")},
		Errors: []packages.Error{{Kind: packages.ParseError, Msg: "x"}}}
	s := &scan{prog: &load.Program{Root: rel, Packages: []*packages.Package{p}}}
	s.noteLoss()
	if !s.lossy {
		t.Fatal("a relative Root must still see a module ParseError")
	}
}

func fiberKnown(t *testing.T, body string) Result {
	t.Helper()
	return one(t, "fiber", "package main\n\nimport \"github.com/gofiber/fiber/v2\"\n\n"+
		"type cfg struct {\n\tPrefix string\n\tPrefixes []string\n\tMw fiber.Handler\n}\n\n"+
		"func main() {\n\tapp := fiber.New()\n\tconf := cfg{}\n\t_ = conf\n"+body+"\n}\n\n"+
		"func auth(c *fiber.Ctx) error { return c.Next() }\n")
}

func TestFiberLoneArgumentShapes(t *testing.T) {
	for _, c := range []struct {
		name, body string
		uses       int
	}{
		{"constant string", "\tapp.Use(\"/a\")", 0},
		{"composite literal", "\tapp.Use([]string{\"/a\"})", 0},
		{"resolved string value", "\tapp.Use(conf.Prefix)", 0},
		{"resolved string slice value", "\tapp.Use(conf.Prefixes)", 0},
		{"function value", "\tapp.Use(conf.Mw)", 1},
		{"named function", "\tapp.Use(auth)", 1},
		{"func literal", "\tapp.Use(func(c *fiber.Ctx) error { return c.Next() })", 1},
	} {
		r := fiberKnown(t, c.body)
		if len(r.Uses) != c.uses {
			dump(t, r)
			t.Fatalf("%s: uses = %+v, want %d", c.name, r.Uses, c.uses)
		}
		for _, u := range r.Uses {
			if u.Prefix != "" || u.Conditional {
				t.Fatalf("%s: %+v", c.name, u)
			}
		}
	}
}

func TestFiberLoneUnresolvedValueIsMiddleware(t *testing.T) {
	r := fiberUnresolved(t, "\tapp.Use(conf.Prefix)")
	if len(r.Uses) != 1 || r.Uses[0].Prefix != "" {
		dump(t, r)
		t.Fatalf("unresolved lone value is middleware: %+v", r.Uses)
	}
}
