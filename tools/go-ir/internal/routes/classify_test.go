package routes

import (
	"testing"
)

func behaviourOf(t *testing.T, r Result, name string) (string, bool, string) {
	t.Helper()
	for _, rt := range r.Routes {
		for _, m := range rt.Middleware {
			if m.Name == name {
				return derefStr(m.Behaviour), m.ReadsCredentials, derefStr(m.Reason)
			}
		}
	}
	for _, u := range r.Uses {
		if u.Middleware.Name == name {
			return derefStr(u.Middleware.Behaviour), u.Middleware.ReadsCredentials, derefStr(u.Middleware.Reason)
		}
	}
	for _, w := range r.Wrappers {
		for _, m := range w.Middleware {
			if m.Name == name {
				return derefStr(m.Behaviour), m.ReadsCredentials, derefStr(m.Reason)
			}
		}
	}
	dump(t, r)
	t.Fatalf("no middleware ref %q", name)
	return "", false, ""
}

func derefStr(p *string) string {
	if p == nil {
		return "<nil>"
	}
	return *p
}

func TestNetHTTPMiddlewareAndHandlerFacts(t *testing.T) {
	r := one(t, "nethttp", httpHead+
		"func main() {\n\tmux := http.NewServeMux()\n"+
		"\tmux.HandleFunc(\"/admin\", denyingMW(http.HandlerFunc(admin)))\n"+
		"\tmux.HandleFunc(\"/open\", passMW(guarded))\n"+
		"\tmux.HandleFunc(\"/loose\", failOpenMW(http.HandlerFunc(page)))\n}\n\n"+
		httpH+
		"func denyingMW(next http.Handler) http.Handler {\n\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"+
		"\t\tif r.Header.Get(\"Authorization\") == \"\" {\n\t\t\thttp.Error(w, \"no\", 401)\n\t\t\treturn\n\t\t}\n\t\tnext.ServeHTTP(w, r)\n\t})\n}\n\n"+
		"func passMW(next http.HandlerFunc) http.HandlerFunc {\n\treturn func(w http.ResponseWriter, r *http.Request) {\n\t\tprintln(r.URL.Path)\n\t\tnext(w, r)\n\t}\n}\n\n"+
		"type tok struct{ Valid bool }\n\nfunc parse(s string) (*tok, error) { return &tok{}, nil }\n\n"+
		"func failOpenMW(next http.Handler) http.Handler {\n\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"+
		"\t\tt, err := parse(r.Header.Get(\"Authorization\"))\n\t\tif err != nil {\n\t\t\tnext.ServeHTTP(w, r)\n\t\t\treturn\n\t\t}\n"+
		"\t\tif !t.Valid {\n\t\t\thttp.Error(w, \"x\", 403)\n\t\t\treturn\n\t\t}\n\t\tnext.ServeHTTP(w, r)\n\t})\n}\n\n"+
		"func admin(w http.ResponseWriter, r *http.Request) {\n\t_ = r.URL.Query().Get(\"q\")\n\tw.Write(nil)\n}\n\n"+
		"func guarded(w http.ResponseWriter, r *http.Request) {\n\tif r.Header.Get(\"Authorization\") == \"\" {\n\t\thttp.Error(w, \"no\", 401)\n\t\treturn\n\t}\n}\n\n"+
		"func page(w http.ResponseWriter, r *http.Request) {\n\tw.Write(nil)\n}\n")
	for name, want := range map[string]struct {
		b     string
		creds bool
	}{
		"denyingMW": {"denies", true}, "passMW": {"never_denies", false}, "failOpenMW": {"fail_open", true},
	} {
		b, creds, reason := behaviourOf(t, r, name)
		if b != want.b || creds != want.creds || reason != "<nil>" {
			t.Errorf("%s = %s creds=%v reason=%s, want %s creds=%v", name, b, creds, reason, want.b, want.creds)
		}
	}
	admin := routeByPath(t, r, "/admin")
	if admin.HandlerAuth != "none" || len(admin.ExtraParams) != 1 || admin.ExtraParams[0] != "q" || admin.ResponseKind != nil {
		t.Errorf("admin = %+v", admin)
	}
	if got := routeByPath(t, r, "/open").HandlerAuth; got != "denies" {
		t.Errorf("guarded handler_auth = %q", got)
	}
}

func TestLibraryAndUnresolvedMiddlewareStayNull(t *testing.T) {
	r := app(t, "gin", map[string]string{
		"main.go": ginHead + "func main() {\n\tr := gin.Default()\n\tr.Use(gin.Recovery())\n\tr.GET(\"/a\", auth, h)\n}\n\n" + ginHandle,
		"vendor/github.com/gin-gonic/gin/extra.go": "package gin\n\nfunc Recovery() HandlerFunc { return func(*Context) {} }\n",
	})
	b, creds, reason := behaviourOf(t, r, "Recovery")
	if b != "<nil>" || creds || reason != "<nil>" {
		t.Fatalf("library middleware = %s %v %s", b, creds, reason)
	}
	// a body that is in the program is classified; this one is empty, so gin lets it through
	if b, _, _ := behaviourOf(t, r, "auth"); b != "never_denies" {
		t.Fatalf("local empty middleware = %s", b)
	}
	// without the dependency nothing resolves: no analysis, null
	n := app(t, "nodeps", map[string]string{"main.go": ginHead +
		"func main() {\n\tr := gin.Default()\n\tr.Use(gin.Logger())\n\tr.GET(\"/a\", h)\n}\n\n" + ginHandle})
	if b, _, _ := behaviourOf(t, n, "Logger"); b != "<nil>" {
		t.Fatalf("unresolved library middleware = %s", b)
	}
}

func TestInlineMiddlewareAndHandlerLiterals(t *testing.T) {
	r := one(t, "gin", ginHead+
		"func main() {\n\tr := gin.Default()\n"+
		"\tr.Use(func(c *gin.Context) {\n\t\tif c.GetHeader(\"Authorization\") == \"\" {\n\t\t\tc.AbortWithStatus(401)\n\t\t\treturn\n\t\t}\n\t\tc.Next()\n\t})\n"+
		"\tr.GET(\"/x\", func(c *gin.Context) {\n\t\tif c.GetHeader(\"Authorization\") == \"\" {\n\t\t\tc.AbortWithStatus(403)\n\t\t\treturn\n\t\t}\n\t\tc.JSON(200, gin.H{})\n\t})\n"+
		"\tr.GET(\"/y\", makeHandler(\"cfg\"))\n}\n\n"+
		"func makeHandler(cfg string) gin.HandlerFunc { return func(c *gin.Context) {} }\n\n"+ginHandle)
	if b, creds, _ := behaviourOf(t, r, "<inline middleware>"); b != "denies" || !creds {
		t.Fatalf("inline middleware = %s %v", b, creds)
	}
	x := routeByPath(t, r, "/x")
	if x.HandlerAuth != "denies" || x.ResponseKind == nil || *x.ResponseKind != "json" {
		t.Fatalf("/x = %+v", x)
	}
	if y := routeByPath(t, r, "/y"); y.HandlerAuth != "unknown" {
		t.Fatalf("handler built by a call is not analysed: %+v", y)
	}
}

func TestSyntaxErrorInHandlerIsUnknown(t *testing.T) {
	r := one(t, "gin", ginHead+
		"func main() {\n\tr := gin.Default()\n\tr.GET(\"/bad\", bad)\n\tr.GET(\"/fine\", fine)\n}\n\n"+
		"func bad(c *gin.Context) {\n\tif c.GetHeader(\"Authorization\") == \"\" {\n\t\tc.AbortWithStatus(401) return\n\t}\n}\n\n"+
		"func fine(c *gin.Context) {}\n")
	if got := routeByPath(t, r, "/bad").HandlerAuth; got != "unknown" {
		dump(t, r)
		t.Fatalf("handler with a syntax error: %q", got)
	}
	if got := routeByPath(t, r, "/fine").HandlerAuth; got != "none" {
		t.Fatalf("fine handler: %q", got)
	}
}

func TestGrpcInterceptorFactsFromFixture(t *testing.T) {
	r := fixture(t, "grpcsvc")
	if len(r.Wrappers) != 1 || len(r.Wrappers[0].Middleware) != 1 {
		dump(t, r)
		t.Fatalf("wrappers = %+v", r.Wrappers)
	}
	m := r.Wrappers[0].Middleware[0]
	// the fixture interceptor denies on the method name, not on credentials
	if m.Behaviour == nil || *m.Behaviour != "unknown" || m.Reason == nil || *m.Reason != "deny exit not conditioned on request data" {
		t.Fatalf("interceptor = %+v", m)
	}
}
