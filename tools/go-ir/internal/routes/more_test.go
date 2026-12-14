package routes

import (
	"go/ast"
	"testing"

	"github.com/appsec-review/go-ir/internal/load"
)

func TestOfResolvesByTypeThenByName(t *testing.T) {
	cases := []struct {
		app, res string
	}{{"gin", "type"}, {"nodeps", "name"}}
	for _, c := range cases {
		hermetic(t)
		prog, err := load.Load(repoPath(t, "tests", "fixtures", "go", "apps", c.app), nil)
		if err != nil {
			t.Fatal(err)
		}
		tb := catalog(t)
		found := false
		for _, pkg := range prog.Packages {
			for _, file := range pkg.Syntax {
				ast.Inspect(file, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					sel, ok := call.Fun.(*ast.SelectorExpr)
					if !ok || sel.Sel.Name != "GET" && sel.Sel.Name != "Run" {
						return true
					}
					fw, kind, res, ok := Of(tb, sel.X, pkg.TypesInfo, file)
					if !ok || fw != "gin" || kind != "engine" && kind != "group" || res != c.res {
						t.Errorf("%s: Of(%s) = %q %q %q %v, want gin engine/group %s", c.app, sel.Sel.Name, fw, kind, res, ok, c.res)
					}
					found = true
					return true
				})
			}
		}
		if !found {
			t.Fatalf("%s: no call found", c.app)
		}
	}
}

func TestNoRouteHandlerIsNotARoute(t *testing.T) {
	r := one(t, "gin", ginHead+"func main() {\n\tr := gin.Default()\n\tr.GET(\"/a\", h)\n\tr.NoRoute(h)\n}\n\n"+ginHandle)
	if len(r.Routes) != 1 {
		dump(t, r)
		t.Fatalf("routes = %d", len(r.Routes))
	}
}

func TestChiGroupLiteralAndFunctionNote(t *testing.T) {
	r := one(t, "chi", chiHead+
		"func main() {\n\tr := chi.NewRouter()\n\tr.Group(func(r chi.Router) {\n\t\tr.Use(a)\n\t\tr.Get(\"/g\", h)\n\t})\n"+
		"\tr.Route(\"/api\", http.NotFound)\n}\n\n"+httpH+mwFuncs)
	g := routerOfRoute(t, r, "/g")
	if g.Prefix != "" || !g.Complete || g.Parent == nil || routerByID(r, *g.Parent).Kind != "mux" {
		dump(t, r)
		t.Fatalf("group = %+v", g)
	}
	if len(r.Uses) != 1 || r.Uses[0].Router != g.ID || r.Uses[0].Conditional {
		t.Fatalf("uses = %+v", r.Uses)
	}
	if !hasNote(r, "sub-router function NotFound not followed at main.go:") {
		t.Fatalf("notes = %v", r.Notes)
	}
}

func TestFiberMountOfSubApp(t *testing.T) {
	r := one(t, "fiber", "package main\n\nimport \"github.com/gofiber/fiber/v2\"\n\n"+
		"func main() {\n\tapp := fiber.New()\n\tsub := fiber.New()\n\tsub.Get(\"/x\", h)\n\tapp.Mount(\"/sub\", sub)\n}\n\n"+
		"func h(c *fiber.Ctx) error { return nil }\n")
	sub := routerOfRoute(t, r, "/x")
	if sub.Prefix != "/sub" || !sub.Complete || sub.Parent == nil || routerByID(r, *sub.Parent).Kind != "app" {
		dump(t, r)
		t.Fatalf("sub app = %+v", sub)
	}
}

func TestChiUnresolvedModuleIsNameResolved(t *testing.T) {
	r := app(t, "nodeps", map[string]string{
		"go.mod": "module example.test/x\n\ngo 1.26\n\nrequire github.com/go-chi/chi/v5 v5.1.0\n",
		"main.go": chiHead +
			"func main() {\n\tr := chi.NewRouter()\n\tr.Route(\"/api\", func(r chi.Router) {\n\t\tr.Use(a)\n\t\tr.Get(\"/x\", h)\n\t})\n" +
			"\tr.Mount(\"/admin\", adminRouter())\n\thttp.ListenAndServe(\":80\", wrap(r))\n}\n\n" +
			"func adminRouter() chi.Router {\n\tr := chi.NewRouter()\n\tr.Get(\"/inner\", h)\n\treturn r\n}\n\n" + httpH + mwFuncs +
			"func wrap(next http.Handler) http.Handler { return next }\n",
	})
	if got := paths(r); !reflectEq(got, []string{"/inner", "/x"}) {
		dump(t, r)
		t.Fatalf("paths = %v", got)
	}
	for _, x := range r.Routers {
		if x.Resolution != "name" {
			t.Fatalf("router %+v", x)
		}
	}
	x := routerOfRoute(t, r, "/x")
	if x.Prefix != "/api" || !x.Complete || len(r.Uses) != 1 || r.Uses[0].Router != x.ID {
		t.Fatalf("x = %+v uses = %+v", x, r.Uses)
	}
	inner := routerOfRoute(t, r, "/inner")
	if inner.Prefix != "/admin" || !inner.Complete {
		t.Fatalf("inner = %+v", inner)
	}
	if len(r.Wrappers) != 1 || r.Wrappers[0].Router != *inner.Parent {
		t.Fatalf("wrappers = %+v", r.Wrappers)
	}
}

func TestWrappedMountThroughStripPrefixKeepsMiddlewareOutermostFirst(t *testing.T) {
	r := one(t, "nethttp", httpHead+
		"func main() {\n\troot := http.NewServeMux()\n\tsub := http.NewServeMux()\n\tsub.HandleFunc(\"/x\", outer(inner(h)))\n"+
		"\troot.Handle(\"/api/\", gate(http.StripPrefix(\"/api\", sub)))\n}\n\n"+
		"func outer(next http.HandlerFunc) http.HandlerFunc { return next }\n"+
		"func inner(next http.HandlerFunc) http.HandlerFunc { return next }\n"+
		"func gate(next http.Handler) http.Handler { return next }\n"+httpH)
	x := routeByPath(t, r, "/x")
	if !reflectEq(mwNames(x.Middleware), []string{"outer", "inner"}) {
		t.Fatalf("middleware = %v", mwNames(x.Middleware))
	}
	sub := routerByID(r, *x.Router)
	if sub.Prefix != "/api" || !reflectEq(mwNames(sub.Middleware), []string{"gate"}) || !sub.Complete {
		dump(t, r)
		t.Fatalf("sub = %+v", sub)
	}
}

func TestNonLiteralStripPrefixMakesMountIncomplete(t *testing.T) {
	r := one(t, "nethttp", httpHead+
		"var prefix = \"/api\"\n\nfunc main() {\n\troot := http.NewServeMux()\n\tsub := http.NewServeMux()\n\tsub.HandleFunc(\"/x\", h)\n"+
		"\troot.Handle(\"/api/\", http.StripPrefix(prefix, sub))\n}\n\n"+httpH)
	sub := routerOfRoute(t, r, "/x")
	if sub.Complete || sub.Prefix != "" || sub.Parent == nil {
		dump(t, r)
		t.Fatalf("sub = %+v", sub)
	}
}

func TestRouteWithNonLiteralPathNotesAndConstPathResolves(t *testing.T) {
	r := one(t, "gin", ginHead+
		"const base = \"/v1\"\n\nfunc main() {\n\tr := gin.Default()\n\tvar p string\n\tr.GET(base+\"/c\", h)\n\tr.GET(p, h)\n}\n\n"+ginHandle)
	routeByPath(t, r, "/v1/c")
	if !hasNote(r, "main.go:") {
		t.Fatalf("notes = %v", r.Notes)
	}
}
