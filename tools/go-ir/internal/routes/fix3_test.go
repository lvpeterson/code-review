package routes

import (
	"testing"

	"golang.org/x/tools/go/packages"

	"github.com/appsec-review/go-ir/internal/load"
)

func fiberUnresolved(t *testing.T, body string) Result {
	t.Helper()
	return app(t, "nodeps", map[string]string{
		"go.mod": "module example.test/x\n\ngo 1.26\n\nrequire github.com/gofiber/fiber/v2 v2.52.0\n",
		"main.go": "package main\n\nimport \"github.com/gofiber/fiber/v2\"\n\n" +
			"func main() {\n\tapp := fiber.New()\n\tconf := fiber.Config{}\n" + body + "\n}\n\n" +
			"func auth(c *fiber.Ctx) error { return c.Next() }\n",
	})
}

func TestFiberLoneUnresolvedArgumentIsMiddleware(t *testing.T) {
	r := fiberUnresolved(t, "\tapp.Use(conf.Mw)")
	if len(r.Uses) != 1 || r.Uses[0].Middleware.Name != "Mw" || r.Uses[0].Prefix != "" {
		dump(t, r)
		t.Fatalf("a single argument is middleware, never a prefix: %+v", r.Uses)
	}
	r = fiberUnresolved(t, "\tapp.Use(conf.Prefix, auth)")
	if len(r.Uses) != 1 || r.Uses[0].Middleware.Name != "auth" || !r.Uses[0].Conditional {
		dump(t, r)
		t.Fatalf("two arguments: the first is an unknown prefix: %+v", r.Uses)
	}
}

func TestLossOnlyFromModulePackages(t *testing.T) {
	root := t.TempDir()
	pkg := func(file string, kind packages.ErrorKind) *packages.Package {
		return &packages.Package{GoFiles: []string{file}, Errors: []packages.Error{{Kind: kind, Msg: "x"}}}
	}
	cases := []struct {
		name string
		p    *packages.Package
		want bool
	}{
		{"dependency list error", pkg("/elsewhere/dep/x.go", packages.ListError), false},
		{"vendored parse error", pkg(root+"/vendor/dep/x.go", packages.ParseError), false},
		{"module type error", pkg(root+"/main.go", packages.TypeError), false},
		{"module parse error", pkg(root+"/main.go", packages.ParseError), true},
		{"module list error", pkg(root+"/sub/x.go", packages.ListError), true},
	}
	for _, c := range cases {
		s := &scan{prog: &load.Program{Root: root, Packages: []*packages.Package{c.p}}}
		s.noteLoss()
		if s.lossy != c.want {
			t.Fatalf("%s: lossy = %v, want %v", c.name, s.lossy, c.want)
		}
	}
}

func TestLoopWithReturnThenRouteRegistration(t *testing.T) {
	r := one(t, "gin", ginHead+
		"func main() {\n\tr := gin.Default()\n\tsetup(r, []bool{true})\n}\n\n"+
		"func setup(r *gin.Engine, xs []bool) {\n\tfor _, x := range xs {\n\t\tif x {\n\t\t\treturn\n\t\t}\n\t}\n\tr.Use(auth)\n\tr.GET(\"/g\", h)\n}\n\n"+ginHandle)
	if len(r.Uses) != 1 || !r.Uses[0].Conditional {
		dump(t, r)
		t.Fatalf("uses = %+v", r.Uses)
	}
	g := routeByPath(t, r, "/g")
	if g.Seq == nil || *g.Seq <= *r.Uses[0].Seq {
		t.Fatalf("route registered after the conditional use: %+v", g)
	}
}

func TestMountOfGroupDerivedFromWithDoesNotDuplicateMiddleware(t *testing.T) {
	r := one(t, "chi", chiHead+
		"func main() {\n\tr := chi.NewRouter()\n\tx := r.With(a)\n\tg := x.Route(\"/g\", func(rr chi.Router) {\n\t\trr.Get(\"/m\", h)\n\t})\n\tx.Mount(\"/h\", g)\n}\n\n"+httpH+mwFuncs)
	sub := routerOfRoute(t, r, "/m")
	count := 0
	for _, m := range sub.Middleware {
		if m.Name == "a" {
			count++
		}
	}
	if count != 1 {
		dump(t, r)
		t.Fatalf("middleware = %v, want one a", mwNames(sub.Middleware))
	}
}
