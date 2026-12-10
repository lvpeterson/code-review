package stubs

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/appsec-review/go-ir/internal/tables"
)

const (
	repoTables    = "../../../../languages/go/data/go_tables.json"
	repoSignature = "../../../../tests/fixtures/go/taint_third_party_signatures.json"
)

// checker type-checks stubs against the compiler's view of the standard
// library and against each other.
type checker struct {
	t     *testing.T
	fset  *token.FileSet
	std   types.Importer
	cache map[string]*types.Package
}

func newChecker(t *testing.T) *checker {
	fset := token.NewFileSet()
	return &checker{t: t, fset: fset, std: importer.ForCompiler(fset, "source", nil), cache: map[string]*types.Package{}}
}

func (c *checker) Import(path string) (*types.Package, error) {
	if p, ok := c.cache[path]; ok {
		return p, nil
	}
	if _, ok := Lookup(path); !ok {
		return c.std.Import(path)
	}
	p, errs := c.check(path)
	if len(errs) > 0 {
		return nil, errs[0]
	}
	return p, nil
}

func (c *checker) check(path string) (*types.Package, []error) {
	if p, ok := c.cache[path]; ok {
		return p, nil
	}
	files, _ := Lookup(path)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	var syntax []*ast.File
	for _, n := range names {
		f, err := parser.ParseFile(c.fset, path+"/"+n, files[n], parser.SkipObjectResolution)
		if err != nil {
			return nil, []error{err}
		}
		syntax = append(syntax, f)
	}
	var errs []error
	conf := types.Config{Importer: c, Error: func(err error) { errs = append(errs, err) }}
	pkg, _ := conf.Check(path, c.fset, syntax, nil)
	if len(errs) == 0 {
		c.cache[path] = pkg
	}
	return pkg, errs
}

func TestEveryStubTypeChecks(t *testing.T) {
	paths := Paths()
	if len(paths) < 30 {
		t.Fatalf("only %d stubs: %v", len(paths), paths)
	}
	c := newChecker(t)
	for _, p := range paths {
		if _, errs := c.check(p); len(errs) > 0 {
			t.Errorf("%s: %v", p, errs[0])
		}
	}
}

func TestStubBodiesAreOnlyPanic(t *testing.T) {
	// Declarations only: every function body is exactly panic("stub").
	fset := token.NewFileSet()
	n := 0
	for _, p := range Paths() {
		files, _ := Lookup(p)
		for name, text := range files {
			f, err := parser.ParseFile(fset, name, text, parser.SkipObjectResolution)
			if err != nil {
				t.Fatalf("%s/%s: %v", p, name, err)
			}
			for _, d := range f.Decls {
				fd, ok := d.(*ast.FuncDecl)
				if !ok {
					continue
				}
				n++
				ok = fd.Body != nil && len(fd.Body.List) == 1
				if ok {
					es, isExpr := fd.Body.List[0].(*ast.ExprStmt)
					call, isCall := ast.Expr(nil), false
					if isExpr {
						call, isCall = es.X.(*ast.CallExpr)
					}
					if isCall {
						c := call.(*ast.CallExpr)
						id, isID := c.Fun.(*ast.Ident)
						lit, isLit := ast.Expr(nil), false
						if len(c.Args) == 1 {
							lit, isLit = c.Args[0].(*ast.BasicLit)
						}
						ok = isID && id.Name == "panic" && isLit && lit.(*ast.BasicLit).Value == `"stub"`
					} else {
						ok = false
					}
				}
				if !ok {
					t.Errorf("%s/%s: %s has a body other than panic(\"stub\")", p, name, fd.Name.Name)
				}
			}
		}
	}
	if n < 1000 {
		t.Errorf("only %d functions checked", n)
	}
}

func TestLookupIsExactAndHandlesMajorVersions(t *testing.T) {
	for _, p := range []string{
		"github.com/gin-gonic/gin", "github.com/labstack/echo/v4", "github.com/labstack/echo/v5",
		"github.com/go-chi/chi/v5", "github.com/gorilla/mux", "github.com/gofiber/fiber/v2", "github.com/gofiber/fiber/v3",
		"gorm.io/gorm", "github.com/jmoiron/sqlx", "github.com/jackc/pgx/v5", "github.com/jackc/pgx/v5/pgxpool",
		"github.com/Masterminds/squirrel", "go.mongodb.org/mongo-driver/mongo", "go.mongodb.org/mongo-driver/bson",
		"go.mongodb.org/mongo-driver/mongo/options", "go.mongodb.org/mongo-driver/v2/mongo",
		"go.mongodb.org/mongo-driver/v2/bson", "go.mongodb.org/mongo-driver/v2/mongo/options",
		"github.com/go-resty/resty/v2", "github.com/go-ldap/ldap/v3", "gopkg.in/yaml.v2", "gopkg.in/yaml.v3",
		"go.yaml.in/yaml/v2", "go.yaml.in/yaml/v3", "github.com/google/uuid", "github.com/golang-jwt/jwt/v4",
		"github.com/golang-jwt/jwt/v5", "github.com/sirupsen/logrus", "go.uber.org/zap",
	} {
		files, ok := Lookup(p)
		if !ok || len(files) == 0 {
			t.Errorf("no stub for %s", p)
		}
	}
	// A path of another major version is never answered with a stub of
	// another one, and odd paths find nothing.
	for _, p := range []string{
		"github.com/labstack/echo/v6", "github.com/labstack/echo", "github.com/gin-gonic/gin/v2", "gorm.io/gorm/v2",
		"github.com/gofiber/fiber/v4", "github.com/jackc/pgx/v4", "", "../x", "/github.com/gin-gonic/gin", "net/http",
		"github.com/gin-gonic/gin/render",
	} {
		if _, ok := Lookup(p); ok {
			t.Errorf("unexpected stub for %q", p)
		}
	}
	e4, _ := Lookup("github.com/labstack/echo/v4")
	e5, _ := Lookup("github.com/labstack/echo/v5")
	if e4["echo.go"] == e5["echo.go"] {
		t.Error("echo v4 and v5 share a stub")
	}
}

func TestStdImports(t *testing.T) {
	std := StdImports()
	if !sort.StringsAreSorted(std) {
		t.Error("not sorted")
	}
	has := map[string]bool{}
	for _, p := range std {
		has[p] = true
		if first, _, _ := strings.Cut(p, "/"); strings.Contains(first, ".") {
			t.Errorf("not a standard package: %s", p)
		}
	}
	for _, want := range []string{"net/http", "context", "database/sql", "io", "mime/multipart", "net/url", "time"} {
		if !has[want] {
			t.Errorf("StdImports lacks %s", want)
		}
	}
	// Every standard import of every stub is listed.
	fset := token.NewFileSet()
	for _, p := range Paths() {
		files, _ := Lookup(p)
		for name, text := range files {
			f, _ := parser.ParseFile(fset, name, text, parser.ImportsOnly)
			for _, imp := range f.Imports {
				path, _ := strconv.Unquote(imp.Path.Value)
				if first, _, _ := strings.Cut(path, "/"); !strings.Contains(first, ".") && !has[path] {
					t.Errorf("%s imports %s, not in StdImports", p, path)
				}
			}
		}
	}
}

func intIn(n *int, params int) bool { return n == nil || (*n >= 0 && *n < params) }

// TestEveryCatalogSymbolExistsInItsStub checks every third-party catalog row
// that applies to a stub: the symbol exists, and every argument index lies
// inside its signature (-1 only on a variadic one).
func TestEveryCatalogSymbolExistsInItsStub(t *testing.T) {
	tb, err := tables.Read(repoTables)
	if err != nil {
		t.Fatal(err)
	}
	tx := &tb.Taint
	c := newChecker(t)
	sections := map[string][]tables.Row{
		"sources": tx.Sources, "sinks": tx.Sinks, "conversions": tx.Conversions, "sanitizers": tx.Sanitizers,
		"propagators": tx.Propagators, "identity": tx.Identity, "data_access": tx.DataAccess.Matchers,
		"persist": tx.Persist, "serializers": tx.Serializers,
	}
	checked := 0
	covered := map[string]bool{}
	for _, sp := range Paths() {
		pkg, errs := c.check(sp)
		if len(errs) > 0 {
			t.Fatalf("%s: %v", sp, errs[0])
		}
		for sec, rows := range sections {
			for _, row := range rows {
				if row.Name == "*" || (row.Recv != nil && *row.Recv == "*") {
					continue
				}
				recv := ""
				if row.Recv != nil {
					recv = *row.Recv
				}
				applies := false
				for _, m := range tx.MatchAll(sec, sp, recv, row.Name) {
					if m.Pkg == row.Pkg && fmt.Sprint(m.Args, m.Yields, m.When) == fmt.Sprint(row.Args, row.Yields, row.When) {
						applies = true
					}
				}
				if !applies {
					continue
				}
				checked++
				covered[row.Pkg] = true
				label := fmt.Sprintf("%s: %s %s.%s", sp, sec, recv, row.Name)
				obj := lookupSymbol(pkg, recv, row.Name)
				if obj == nil {
					t.Errorf("%s is missing from the stub", label)
					continue
				}
				sig, _ := obj.Type().Underlying().(*types.Signature)
				if sig == nil {
					if len(row.Args) > 0 && row.Yields != "" && strings.HasPrefix(row.Yields, "arg:") {
						t.Errorf("%s is not a function but has arguments", label)
					}
					continue
				}
				np := sig.Params().Len()
				for _, a := range row.Args {
					if a == -1 && !sig.Variadic() {
						t.Errorf("%s: -1 on a function that is not variadic (%s)", label, sig)
					} else if a >= np {
						t.Errorf("%s: argument %d outside %s", label, a, sig)
					}
				}
				if !intIn(row.KeyArg, np) || !intIn(row.WriterArg, np) || !intIn(row.TargetArg, np) {
					t.Errorf("%s: key, writer or target index outside %s", label, sig)
				}
				if strings.HasPrefix(row.Yields, "arg:") {
					n, _ := strconv.Atoi(strings.TrimPrefix(row.Yields, "arg:"))
					if n >= np {
						t.Errorf("%s: yields %s outside %s", label, row.Yields, sig)
					}
				}
				if row.Result != nil && *row.Result >= sig.Results().Len() {
					t.Errorf("%s: result %d outside %s", label, *row.Result, sig)
				}
			}
		}
	}
	if checked < 1400 {
		t.Errorf("only %d catalog rows matched a stub", checked)
	}
	for _, want := range []string{"github.com/gin-gonic/gin", "github.com/labstack/echo/v5", "github.com/gofiber/fiber",
		"gorm.io/gorm", "github.com/jmoiron/sqlx", "github.com/Masterminds/squirrel", "go.mongodb.org/mongo-driver/mongo",
		"github.com/sirupsen/logrus", "go.uber.org/zap", "github.com/go-resty/resty", "gopkg.in/yaml.v2"} {
		if !covered[want] {
			t.Errorf("no catalog row of %s was checked", want)
		}
	}
}

func lookupSymbol(pkg *types.Package, recv, name string) types.Object {
	if recv == "" {
		return pkg.Scope().Lookup(name)
	}
	tn, ok := pkg.Scope().Lookup(recv).(*types.TypeName)
	if !ok {
		return nil
	}
	obj, _, _ := types.LookupFieldOrMethod(types.NewPointer(tn.Type()), true, pkg, name)
	if obj == nil {
		obj, _, _ = types.LookupFieldOrMethod(tn.Type(), true, pkg, name)
	}
	return obj
}

// TestStubSignaturesAgreeWithDocumentedArity compares every stub function with
// the documented signature table (parameter count, variadic) of the catalog
// fixtures. The table leaves out trailing option parameters of some APIs, so
// a stub may have more parameters, never fewer.
func TestStubSignaturesAgreeWithDocumentedArity(t *testing.T) {
	data, err := os.ReadFile(repoSignature)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Entries []struct {
			Pkg      string   `json:"pkg"`
			Recv     *string  `json:"recv"`
			Name     string   `json:"name"`
			Params   []string `json:"params"`
			Variadic bool     `json:"variadic"`
			Evidence string   `json:"evidence"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	c := newChecker(t)
	stubSet := map[string]bool{}
	for _, p := range Paths() {
		stubSet[p] = true
	}
	n := 0
	for _, e := range doc.Entries {
		if !stubSet[e.Pkg] {
			continue
		}
		pkg, _ := c.check(e.Pkg)
		recv := ""
		if e.Recv != nil {
			recv = *e.Recv
		}
		obj := lookupSymbol(pkg, recv, e.Name)
		if obj == nil {
			continue // the table also lists names the real API lacks
		}
		sig, _ := obj.Type().Underlying().(*types.Signature)
		if sig == nil {
			continue
		}
		n++
		if sig.Params().Len() < len(e.Params) {
			t.Errorf("%s %s.%s: stub has %d parameters, the documented signature %d (%v)", e.Pkg, recv, e.Name, sig.Params().Len(), len(e.Params), e.Params)
		}
		if e.Variadic && !sig.Variadic() {
			t.Errorf("%s %s.%s: documented variadic, stub is not", e.Pkg, recv, e.Name)
		}
	}
	if n < 300 {
		t.Errorf("only %d documented signatures compared", n)
	}
}
