package routes

import "testing"

func TestConditionalServerHandlerWriteIsConditionalWrapper(t *testing.T) {
	r := one(t, "nethttp", httpHead+
		"var cfg struct{ Auth bool }\n\n"+
		"func main() {\n\tmux := http.NewServeMux()\n\tmux.HandleFunc(\"/a\", h)\n"+
		"\tsrv := &http.Server{Handler: mux}\n\tif cfg.Auth {\n\t\tsrv.Handler = authMW(mux)\n\t}\n\t_ = srv.ListenAndServe()\n}\n\n"+
		"func authMW(next http.Handler) http.Handler { return next }\n"+httpH)
	// the literal's bare handler and the wrapped write are both possible: a bare wrapper
	// (empty middleware list) and the wrapped one, both conditional
	if len(r.Wrappers) != 2 || !r.Wrappers[0].Conditional || !r.Wrappers[1].Conditional ||
		len(r.Wrappers[0].Middleware)+len(r.Wrappers[1].Middleware) != 1 {
		dump(t, r)
		t.Fatalf("a Handler written in a branch gives conditional wrappers: %+v", r.Wrappers)
	}
	// two unconditional writes: the last may not be the one that runs, so still conditional
	r = one(t, "nethttp", httpHead+
		"func main() {\n\tmux := http.NewServeMux()\n\tmux.HandleFunc(\"/a\", h)\n"+
		"\tsrv := &http.Server{Handler: authMW(mux)}\n\tsrv.Handler = authMW(mux)\n\t_ = srv.ListenAndServe()\n}\n\n"+
		"func authMW(next http.Handler) http.Handler { return next }\n"+httpH)
	for _, w := range r.Wrappers {
		if !w.Conditional {
			t.Fatalf("several Handler values: %+v", r.Wrappers)
		}
	}
}

func TestServerHandlerFromFieldIsNoted(t *testing.T) {
	r := one(t, "nethttp", httpHead+
		"type app struct{ srv *http.Server }\n\nfunc (a *app) run() { _ = a.srv.ListenAndServe() }\n\nfunc main() {}\n")
	if !hasNote(r, "server handler not followed at main.go:") {
		t.Fatalf("notes = %v", r.Notes)
	}
}

func TestFiberNonConstantPrefixMakesUseConditional(t *testing.T) {
	r := one(t, "fiber", "package main\n\nimport \"github.com/gofiber/fiber/v2\"\n\n"+
		"func main() {\n\tapp := fiber.New()\n\tprefix := \"/\" + name()\n\tapp.Use(prefix, auth)\n\tapp.Get(\"/a\", h)\n}\n\n"+
		"func name() string { return \"x\" }\n"+
		"func h(c *fiber.Ctx) error { return nil }\nfunc auth(c *fiber.Ctx) error { return c.Next() }\n")
	if len(r.Uses) != 1 || !r.Uses[0].Conditional || r.Uses[0].Middleware.Name != "auth" {
		dump(t, r)
		t.Fatalf("uses = %+v", r.Uses)
	}
}

func TestInvisibleCallSitesLeaveParameterRoutersIncomplete(t *testing.T) {
	r := one(t, "gin", ginHead+
		"var registerLater = viaInit\n\n"+
		"type registrar interface{ Register(r *gin.Engine) }\n\ntype impl struct{}\n\n"+
		"func (impl) Register(r *gin.Engine) {\n\tr.GET(\"/iface\", h)\n}\n\n"+
		"type server struct{}\n\nfunc (s *server) routes(r *gin.Engine) {\n\tr.GET(\"/mexpr\", h)\n}\n\n"+
		"func viaInit(r *gin.Engine) {\n\tr.GET(\"/init\", h)\n}\n\n"+
		"func main() {\n\tr := gin.Default()\n\tvar rg registrar = impl{}\n\trg.Register(r)\n"+
		"\t(*server).routes(&server{}, r)\n\tviaInit(r)\n}\n\n"+ginHandle)
	for _, p := range []string{"/iface", "/init"} {
		if routerOfRoute(t, r, p).Complete {
			dump(t, r)
			t.Fatalf("%s: callers are not visible, router must be incomplete", p)
		}
	}
	m := routerOfRoute(t, r, "/mexpr")
	if !m.Complete || m.Parent == nil {
		dump(t, r)
		t.Fatalf("method expression call site is a visible site (receiver shifted): %+v", m)
	}
}

func TestParameterRoutersIncompleteWhenAPackageFailedToParse(t *testing.T) {
	r := app(t, "gin", map[string]string{
		"main.go":   ginHead + "func main() {\n\tr := gin.Default()\n\tsetup(r)\n}\n\nfunc setup(r *gin.Engine) {\n\tr.GET(\"/a\", h)\n}\n\n" + ginHandle,
		"broken.go": "package main\n\nfunc broken( {{{\n",
	})
	if routerOfRoute(t, r, "/a").Complete {
		dump(t, r)
		t.Fatal("callers may be lost with the broken file")
	}
}

func TestEarlyReturnMakesLaterRegistrationsConditional(t *testing.T) {
	r := one(t, "gin", ginHead+
		"var cfg struct{ Auth bool }\n\n"+
		"func main() {\n\tr := gin.Default()\n\taddAuth(r)\n\tr.GET(\"/a\", h)\n}\n\n"+
		"func addAuth(r *gin.Engine) {\n\tif !cfg.Auth {\n\t\treturn\n\t}\n\tr.Use(auth)\n}\n\n"+
		"func panics(r *gin.Engine) {\n\tif cfg.Auth {\n\t\tpanic(\"x\")\n\t}\n\tr.Use(mw2)\n}\n\n"+ginHandle)
	byName := map[string]bool{}
	for _, u := range r.Uses {
		byName[u.Middleware.Name] = u.Conditional
	}
	if !byName["auth"] {
		dump(t, r)
		t.Fatalf("use after an early return is conditional: %v", byName)
	}
	if byName["mw2"] {
		t.Fatalf("a branch that panics does not make the rest conditional: %v", byName)
	}
}

func TestChiWithMiddlewareSurvivesParameterAndMount(t *testing.T) {
	r := one(t, "chi", chiHead+
		"func main() {\n\tr := chi.NewRouter()\n\tx := r.With(a)\n\tsetup(x)\n\tsub := chi.NewRouter()\n\tsub.Get(\"/m\", h)\n\tx.Mount(\"/mnt\", sub)\n}\n\n"+
		"func setup(r chi.Router) {\n\tr.Get(\"/p\", h)\n}\n\n"+httpH+mwFuncs)
	p := routeByPath(t, r, "/p")
	if !reflectEq(mwNames(p.Middleware), []string{"a"}) {
		dump(t, r)
		t.Fatalf("/p middleware = %v", mwNames(p.Middleware))
	}
	sub := routerOfRoute(t, r, "/m")
	if !reflectEq(mwNames(sub.Middleware), []string{"a"}) {
		dump(t, r)
		t.Fatalf("mounted router middleware = %v", mwNames(sub.Middleware))
	}
}

func TestTLSHandlerIndexAndAmbiguousWrapper(t *testing.T) {
	r := one(t, "nethttp", httpHead+
		"func main() {\n\tmux := http.NewServeMux()\n\tmux.HandleFunc(\"/a\", h)\n"+
		"\thttp.ListenAndServeTLS(\":443\", \"c\", \"k\", authMW(mux))\n}\n\n"+
		"func authMW(next http.Handler) http.Handler { return next }\n"+httpH)
	if len(r.Wrappers) != 1 || r.Wrappers[0].Conditional || r.Wrappers[0].Middleware[0].Name != "authMW" {
		dump(t, r)
		t.Fatalf("ListenAndServeTLS uses its fourth argument: %+v", r.Wrappers)
	}
	r = one(t, "nethttp", httpHead+
		"func main() {\n\tmux := http.NewServeMux()\n\tother := http.NewServeMux()\n\tmux.HandleFunc(\"/a\", h)\n"+
		"\thttp.ListenAndServe(\":80\", chain(other, mux))\n}\n\n"+
		"func chain(a, b http.Handler) http.Handler { return b }\n"+httpH)
	if len(r.Wrappers) != 1 || !r.Wrappers[0].Conditional {
		dump(t, r)
		t.Fatalf("two handler arguments: unknown which is wrapped: %+v", r.Wrappers)
	}
}

func TestStaticRoutesAreNoted(t *testing.T) {
	r := one(t, "gin", ginHead+"func main() {\n\tr := gin.Default()\n\tr.Static(\"/assets\", \"./public\")\n}\n\n"+ginHandle)
	if !hasNote(r, "static route /assets at main.go:") {
		t.Fatalf("notes = %v", r.Notes)
	}
}
