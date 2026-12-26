package routes

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"

	"github.com/appsec-review/go-ir/internal/load"
)

func TestFiberUnresolvedVariablePrefixIsNotMiddleware(t *testing.T) {
	r := app(t, "nodeps", map[string]string{
		"go.mod": "module example.test/x\n\ngo 1.26\n\nrequire github.com/gofiber/fiber/v2 v2.52.0\n",
		"main.go": "package main\n\nimport \"github.com/gofiber/fiber/v2\"\n\n" +
			"func main() {\n\tapp := fiber.New()\n\tconf := fiber.Config{}\n\tapp.Use(conf.Prefix, auth)\n\tapp.Use(auth)\n\tapp.Get(\"/a\", h)\n}\n\n" +
			"func h(c *fiber.Ctx) error { return nil }\nfunc auth(c *fiber.Ctx) error { return c.Next() }\n",
	})
	if len(r.Uses) != 2 {
		dump(t, r)
		t.Fatalf("uses = %d, the prefix must not become a middleware", len(r.Uses))
	}
	var withPrefix, plain int
	for _, u := range r.Uses {
		if u.Middleware.Name != "auth" {
			t.Fatalf("use %+v", u)
		}
		if u.Conditional {
			withPrefix++
		} else {
			plain++
		}
	}
	if withPrefix != 1 || plain != 1 {
		dump(t, r)
		t.Fatalf("conditional/plain = %d/%d", withPrefix, plain)
	}
}

func TestChiChainedWithAccumulatesAcrossMountAndParameter(t *testing.T) {
	r := one(t, "chi", chiHead+
		"func main() {\n\tr := chi.NewRouter()\n\tx := r.With(a).With(b)\n\tsetup(x)\n\tsub := chi.NewRouter()\n\tsub.Get(\"/m\", h)\n\tx.Mount(\"/mnt\", sub)\n}\n\n"+
		"func setup(r chi.Router) {\n\tr.Get(\"/p\", h)\n}\n\n"+httpH+mwFuncs)
	p := routeByPath(t, r, "/p")
	if !reflectEq(mwNames(p.Middleware), []string{"a", "b"}) {
		dump(t, r)
		t.Fatalf("/p middleware = %v", mwNames(p.Middleware))
	}
	sub := routerOfRoute(t, r, "/m")
	got := map[string]bool{}
	for _, n := range mwNames(sub.Middleware) {
		got[n] = true
	}
	if !got["a"] || !got["b"] {
		dump(t, r)
		t.Fatalf("mounted router middleware = %v", mwNames(sub.Middleware))
	}
}

func TestRouteLevelAmbiguousWrapperIsUnknown(t *testing.T) {
	r := one(t, "nethttp", httpHead+
		"func main() {\n\tmux := http.NewServeMux()\n\tother := http.HandlerFunc(h)\n\tmux.HandleFunc(\"/x\", chain(other, h))\n}\n\n"+
		"func chain(a, b http.HandlerFunc) http.HandlerFunc { return b }\n"+httpH)
	x := routeByPath(t, r, "/x")
	if len(x.Middleware) != 1 || x.Middleware[0].Behaviour == nil || *x.Middleware[0].Behaviour != "unknown" ||
		x.Middleware[0].Reason == nil || *x.Middleware[0].Reason != "ambiguous wrapper: more than one handler argument" {
		dump(t, r)
		t.Fatalf("middleware = %+v", x.Middleware)
	}
	if !hasNote(r, "ambiguous wrapper chain at main.go:") {
		t.Fatalf("notes = %v", r.Notes)
	}
}

func TestOnlyLoadFailedNotesMakeParametersIncomplete(t *testing.T) {
	for notes, want := range map[string]bool{"load-failed .": true, "static route /x at a.go:1": false, "": false} {
		s := &scan{prog: &load.Program{}}
		if notes != "" {
			s.prog.Notes = []string{notes}
		}
		s.noteLoss()
		if s.lossy != want {
			t.Fatalf("notes %q: lossy = %v, want %v", notes, s.lossy, want)
		}
	}
	// an unresolved dependency alone (diagnostics, unresolved module) keeps linking
	r := app(t, "nodeps", map[string]string{"main.go": ginHead +
		"func main() {\n\tr := gin.Default()\n\tsetup(r)\n}\n\nfunc setup(r *gin.Engine) {\n\tr.GET(\"/y\", h)\n}\n\n" + ginHandle})
	if y := routerOfRoute(t, r, "/y"); !y.Complete || y.Parent == nil {
		dump(t, r)
		t.Fatalf("setup router with an unresolved dependency: %+v", y)
	}
}

func parseBody(t *testing.T, src string) *ast.BlockStmt {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), "x.go", "package p\n\nfunc f() {\n"+src+"\n}\n", 0)
	if err != nil {
		t.Fatal(err)
	}
	return f.Decls[0].(*ast.FuncDecl).Body
}

func TestWalkRootIsVisitedOnceWithItsOwnState(t *testing.T) {
	s := &scan{litParent: map[*ast.FuncLit]*litSite{}}
	body := parseBody(t, "if x {\n\tg()\n}\nh()\nfunc() { k() }()")
	type seen struct {
		name string
		st   wstate
	}
	collect := func(root ast.Node) []seen {
		var out []seen
		s.walk(root, wstate{}, func(c *ast.CallExpr, st wstate) {
			if id, ok := c.Fun.(*ast.Ident); ok {
				out = append(out, seen{id.Name, st})
			}
		})
		return out
	}
	// root is an IfStmt: its body is conditional, nothing is visited twice
	got := collect(body.List[0])
	if len(got) != 1 || got[0].name != "g" || !got[0].st.cond {
		t.Fatalf("if root: %+v", got)
	}
	// root is a CallExpr: it is visited once, with the state it was given
	got = collect(body.List[1].(*ast.ExprStmt).X)
	if len(got) != 1 || got[0].name != "h" || got[0].st.cond {
		t.Fatalf("call root: %+v", got)
	}
	// root is a FuncLit that is not an inline sub-router body: its calls are conditional and unordered
	lit := body.List[2].(*ast.ExprStmt).X.(*ast.CallExpr).Fun
	got = collect(lit)
	if len(got) != 1 || got[0].name != "k" || !got[0].st.cond || !got[0].st.lit {
		t.Fatalf("literal root: %+v", got)
	}
}

func TestLoopWithReturnMakesLaterRegistrationsConditional(t *testing.T) {
	r := one(t, "gin", ginHead+
		"func main() {\n\tr := gin.Default()\n\twithReturn(r, []bool{true})\n\twithBreak(r, []bool{true})\n\tnestedBreak(r, []bool{true})\n\tswitchBreak(r, 1)\n}\n\n"+
		"func withReturn(r *gin.Engine, xs []bool) {\n\tfor _, x := range xs {\n\t\tif x {\n\t\t\treturn\n\t\t}\n\t}\n\tr.Use(auth)\n}\n\n"+
		"func withBreak(r *gin.Engine, xs []bool) {\n\tfor _, x := range xs {\n\t\tif x {\n\t\t\tbreak\n\t\t}\n\t}\n\tr.Use(mw2)\n}\n\n"+
		"func nestedBreak(r *gin.Engine, xs []bool) {\n\tif len(xs) > 0 {\n\t\tfor range xs {\n\t\t\tbreak\n\t\t}\n\t}\n\tr.Use(h)\n}\n\n"+
		"func switchBreak(r *gin.Engine, n int) {\n\tswitch n {\n\tcase 1:\n\t\tbreak\n\t}\n\tr.Use(bare)\n}\n\n"+
		"func bare(c *gin.Context) {}\n"+ginHandle)
	byName := map[string]bool{}
	for _, u := range r.Uses {
		byName[u.Middleware.Name] = u.Conditional
	}
	if !byName["auth"] {
		dump(t, r)
		t.Fatalf("a loop that can return makes the rest conditional: %v", byName)
	}
	for _, n := range []string{"mw2", "h", "bare"} {
		if byName[n] {
			dump(t, r)
			t.Fatalf("%s: break/continue only leave their own loop or switch: %v", n, byName)
		}
	}
}

func TestUnresolvedHandlerShapesKeepTheirTextAndAreEmitted(t *testing.T) {
	r := one(t, "nethttp", httpHead+
		"var handlers = map[string]http.Handler{}\n\n"+
		"func main() {\n\tmux := http.NewServeMux()\n"+
		"\tmux.Handle(\"/opaque\", handlers[\"opaque\"])\n"+
		"\tmux.Handle(\"/spec/\", http.FileServer(http.Dir(\"docs\")))\n}\n"+httpH)
	got := map[string]string{}
	for _, rt := range r.Routes {
		got[rt.Path] = rt.HandlerName
	}
	if got["/opaque"] != "handlers[\"opaque\"]" || got["/spec/"] != "Dir" || len(got) != 2 {
		dump(t, r)
		t.Fatalf("handler names = %v", got)
	}
}

func TestInterfaceConversionOfCompositeStillSeenThrough(t *testing.T) {
	r := one(t, "nethttp", httpHead+
		"type srv struct{}\n\nfunc (*srv) ServeHTTP(w http.ResponseWriter, r *http.Request) {}\n\n"+
		"func main() {\n\tmux := http.NewServeMux()\n"+
		"\tmux.Handle(\"/s\", http.Handler(&srv{}))\n}\n"+httpH)
	if len(r.Routes) != 1 || r.Routes[0].HandlerName != "&srv{}" {
		dump(t, r)
		t.Fatalf("routes = %+v", r.Routes)
	}
}
