package routes

import (
	"reflect"
	"strings"
	"testing"
)

const (
	ginHead   = "package main\n\nimport \"github.com/gin-gonic/gin\"\n\n"
	ginHandle = "func h(c *gin.Context)    {}\nfunc auth(c *gin.Context) {}\nfunc mw2(c *gin.Context)  {}\n"
	httpHead  = "package main\n\nimport \"net/http\"\n\n"
	httpH     = "func h(w http.ResponseWriter, r *http.Request) {}\n"
	chiHead   = "package main\n\nimport (\n\t\"net/http\"\n\n\t\"github.com/go-chi/chi/v5\"\n)\n\n"
	mwFuncs   = "func a(next http.Handler) http.Handler { return next }\nfunc b(next http.Handler) http.Handler { return next }\n"
	grpcHead  = "package main\n\nimport (\n\t\"context\"\n\n\t\"google.golang.org/grpc\"\n\t\"google.golang.org/grpc/reflection\"\n\n\tpb \"example.test/grpcsvc/pb\"\n)\n\n"
)

func reflectEq(a, b any) bool { return reflect.DeepEqual(a, b) }

func one(t *testing.T, vendor, src string) Result {
	t.Helper()
	return app(t, vendor, map[string]string{"main.go": src})
}

func TestGinSetupInOtherFunctionIsComplete(t *testing.T) {
	r := fixture(t, "gin")
	health := routerOfRoute(t, r, "/health")
	if !health.Complete || health.Parent == nil || routerByID(r, *health.Parent).Kind != "engine" {
		dump(t, r)
		t.Fatalf("setupRoutes parameter router = %+v, want a complete child of the engine", health)
	}
	api := routerOfRoute(t, r, "/orders/:id")
	if !api.Complete || api.Prefix != "/api" || api.Parent == nil || *api.Parent != health.ID {
		dump(t, r)
		t.Fatalf("group router = %+v", api)
	}
	if routerByID(r, *health.Parent).Parent != nil || !routerByID(r, *health.Parent).Complete {
		t.Fatalf("engine = %+v", routerByID(r, *health.Parent))
	}
	for _, rt := range r.Routes {
		wantKind := ""
		if rt.Path == "/orders/:id" {
			wantKind = "json"
		}
		gotKind := ""
		if rt.ResponseKind != nil {
			gotKind = *rt.ResponseKind
		}
		if rt.Resolution != "type" || rt.HandlerAuth != "none" || gotKind != wantKind || len(rt.ExtraParams) != 0 {
			t.Fatalf("route facts: %+v", rt)
		}
	}
	// requireAuth reads the Authorization header and aborts with 401 before c.Next()
	if len(r.Uses) != 1 || r.Uses[0].Middleware.Behaviour == nil || *r.Uses[0].Middleware.Behaviour != "denies" ||
		r.Uses[0].Middleware.Reason != nil || !r.Uses[0].Middleware.ReadsCredentials || r.Uses[0].Middleware.Function == nil {
		t.Fatalf("uses: %+v", r.Uses)
	}
}

func TestChiMountReturnedRouter(t *testing.T) {
	r := one(t, "chi", chiHead+
		"func main() {\n\tr := chi.NewRouter()\n"+
		"\tr.Route(\"/api\", func(r chi.Router) {\n\t\tr.Use(a)\n\t\tr.With(b).Get(\"/x\", h)\n\t})\n"+
		"\tr.Mount(\"/admin\", adminRouter())\n\tr.Get(\"/top\", h)\n}\n\n"+
		"func adminRouter() chi.Router {\n\tr := chi.NewRouter()\n\tr.Get(\"/inner\", h)\n\treturn r\n}\n\n"+httpH+mwFuncs)
	inner := routerOfRoute(t, r, "/inner")
	if inner.Prefix != "/admin" || !inner.Complete || inner.Parent == nil || routerByID(r, *inner.Parent).Kind != "mux" {
		dump(t, r)
		t.Fatalf("mounted router = %+v, want complete /admin child of the mux", inner)
	}
	x := routeByPath(t, r, "/x")
	if !reflectEq(mwNames(x.Middleware), []string{"b"}) {
		t.Fatalf("/x middleware = %v", mwNames(x.Middleware))
	}
	with := routerByID(r, *x.Router)
	sub := routerByID(r, *with.Parent)
	if sub.Prefix != "/api" || !sub.Complete || !with.Complete || sub.Kind != "subrouter" {
		dump(t, r)
		t.Fatalf("sub = %+v with = %+v", sub, with)
	}
	if len(r.Uses) != 1 || r.Uses[0].Router != sub.ID || r.Uses[0].Conditional {
		t.Fatalf("uses = %+v", r.Uses)
	}
	top := routerOfRoute(t, r, "/top")
	if top.Prefix != "" || !top.Complete || top.Parent != nil {
		t.Fatalf("top = %+v", top)
	}
	// order across the literal, the returned router and the main body
	seqs := []int{seqOf(t, r.Uses[0].Seq), seqOf(t, x.Seq), seqOf(t, routeByPath(t, r, "/inner").Seq), seqOf(t, routeByPath(t, r, "/top").Seq)}
	// router creations share the counter, so only the order is fixed
	if !(seqs[0] < seqs[1] && seqs[1] < seqs[2] && seqs[2] < seqs[3]) {
		t.Fatalf("seqs = %v", seqs)
	}
}

func TestReturnedRouterHasNoCreationSeq(t *testing.T) {
	r := one(t, "chi", chiHead+
		"func main() {\n\tr := chi.NewRouter()\n\tr.Mount(\"/admin\", adminRouter())\n}\n\n"+
		"func adminRouter() chi.Router {\n\tr := chi.NewRouter()\n\tr.Get(\"/inner\", h)\n\treturn r\n}\n\n"+httpH+mwFuncs)
	inner := routerOfRoute(t, r, "/inner")
	if inner.Seq != nil {
		dump(t, r)
		t.Fatalf("returned router seq = %d, want null", *inner.Seq)
	}
	if routeByPath(t, r, "/inner").Seq == nil {
		t.Fatalf("route on the returned router should still be ordered")
	}
}

func TestRouterCreationSeqIsOnTheRegistrationCounter(t *testing.T) {
	r := one(t, "gin", ginHead+
		"func main() {\n\tr := gin.Default()\n\tapi := r.Group(\"/api\")\n\tr.Use(auth)\n\tapi.GET(\"/x\", h)\n}\n\n"+ginHandle)
	x := routeByPath(t, r, "/x")
	api := routerByID(r, *x.Router)
	root := routerByID(r, *api.Parent)
	if root.Seq == nil || api.Seq == nil || len(r.Uses) != 1 {
		dump(t, r)
		t.Fatalf("root seq %v group seq %v uses %d", root.Seq, api.Seq, len(r.Uses))
	}
	if !(*root.Seq < *api.Seq && *api.Seq < seqOf(t, r.Uses[0].Seq) && seqOf(t, r.Uses[0].Seq) < seqOf(t, x.Seq)) {
		t.Fatalf("seqs root %d group %d use %d route %d", *root.Seq, *api.Seq, seqOf(t, r.Uses[0].Seq), seqOf(t, x.Seq))
	}
}

func TestGinUseAfterRouteOrder(t *testing.T) {
	r := one(t, "gin", ginHead+
		"func main() {\n\tr := gin.Default()\n\tr.GET(\"/a\", h)\n\tsetup(r)\n\tr.Use(auth)\n\tr.GET(\"/c\", h)\n}\n\n"+
		"func setup(r *gin.Engine) {\n\tr.GET(\"/b\", h)\n}\n\n"+ginHandle)
	a, b, c := routeByPath(t, r, "/a"), routeByPath(t, r, "/b"), routeByPath(t, r, "/c")
	u := r.Uses[0]
	if !(seqOf(t, a.Seq) < seqOf(t, b.Seq) && seqOf(t, b.Seq) < seqOf(t, u.Seq) && seqOf(t, u.Seq) < seqOf(t, c.Seq)) {
		dump(t, r)
		t.Fatalf("seqs a=%v b=%v use=%v c=%v", a.Seq, b.Seq, u.Seq, c.Seq)
	}
	if u.Conditional {
		t.Fatal("use is not conditional")
	}
}

func TestConditionalUse(t *testing.T) {
	r := one(t, "gin", ginHead+
		"var cfg struct{ Auth bool }\n\n"+
		"func main() {\n\tr := gin.Default()\n\tif cfg.Auth {\n\t\tr.Use(auth)\n\t}\n"+
		"\tif cfg.Auth {\n\t\taddMW(r)\n\t}\n\tr.GET(\"/a\", h)\n\tswitch {\n\tcase cfg.Auth:\n\t\tr.Use(mw2)\n\t}\n}\n\n"+
		"func addMW(r *gin.Engine) {\n\tr.Use(h)\n}\n\n"+ginHandle)
	byName := map[string]bool{}
	for _, u := range r.Uses {
		byName[u.Middleware.Name] = u.Conditional
	}
	for _, n := range []string{"auth", "h", "mw2"} {
		if !byName[n] {
			dump(t, r)
			t.Fatalf("use %s should be conditional: %v", n, byName)
		}
	}
	if routeByPath(t, r, "/a").Seq == nil {
		t.Fatal("route outside the branch keeps its seq")
	}
}

func TestNetHTTPRootWrapperThroughLocal(t *testing.T) {
	r := one(t, "nethttp", httpHead+
		"func main() {\n\tmux := http.NewServeMux()\n\tmux.HandleFunc(\"/a\", h)\n"+
		"\thandler := authMW(mux)\n\tsrv := &http.Server{Addr: \":8080\", Handler: handler}\n\t_ = srv.ListenAndServe()\n}\n\n"+
		"func authMW(next http.Handler) http.Handler { return next }\n"+httpH)
	if len(r.Wrappers) != 1 {
		dump(t, r)
		t.Fatalf("wrappers = %+v", r.Wrappers)
	}
	w := r.Wrappers[0]
	mux := routerOfRoute(t, r, "/a")
	if w.Router != mux.ID || !reflectEq(mwNames(w.Middleware), []string{"authMW"}) || w.Conditional {
		t.Fatalf("wrapper = %+v, mux = %+v", w, mux)
	}
	// authMW is in the program and returns next without calling it: analysed, unknown
	if w.Middleware[0].Function == nil || w.Middleware[0].Behaviour == nil || *w.Middleware[0].Behaviour != "unknown" {
		t.Fatalf("wrapper ref = %+v", w.Middleware[0])
	}
}

func TestNetHTTPListenAndServeWrappersAndStripPrefix(t *testing.T) {
	r := one(t, "nethttp", httpHead+
		"func main() {\n\tmux := http.NewServeMux()\n\tmux.HandleFunc(\"GET /items/{id}\", requireToken(logMW(h)))\n"+
		"\troot := http.NewServeMux()\n\troot.Handle(\"/api/\", http.StripPrefix(\"/api\", mux))\n"+
		"\thttp.ListenAndServe(\":8080\", authMW(root))\n}\n\n"+
		"func requireToken(next http.HandlerFunc) http.HandlerFunc { return next }\n"+
		"func logMW(next http.HandlerFunc) http.HandlerFunc { return next }\n"+
		"func authMW(next http.Handler) http.Handler { return next }\n"+httpH)
	rt := routeByPath(t, r, "/items/{id}")
	if !reflectEq(rt.Methods, []string{"GET"}) || !reflectEq(mwNames(rt.Middleware), []string{"requireToken", "logMW"}) || rt.HandlerName != "h" {
		dump(t, r)
		t.Fatalf("route = %+v", rt)
	}
	mux := routerByID(r, *rt.Router)
	if mux.Prefix != "/api" || !mux.Complete || mux.Parent == nil {
		t.Fatalf("mounted mux = %+v", mux)
	}
	if len(r.Wrappers) != 1 || r.Wrappers[0].Router != *mux.Parent {
		t.Fatalf("wrappers = %+v", r.Wrappers)
	}
}

func TestNetHTTPDefaultMuxAndMethodSniffing(t *testing.T) {
	r := one(t, "nethttp", httpHead+
		"func main() {\n\thttp.HandleFunc(\"/a\", sniff)\n\thttp.HandleFunc(\"POST /b\", h)\n\thttp.ListenAndServe(\":80\", logMW(nil))\n}\n\n"+
		"func logMW(next http.Handler) http.Handler { return next }\n"+
		"func sniff(w http.ResponseWriter, r *http.Request) {\n\tif r.Method == http.MethodGet {\n\t}\n}\n"+httpH)
	if len(r.Routers) != 1 || r.Routers[0].Kind != "mux" || !r.Routers[0].Complete {
		dump(t, r)
		t.Fatalf("routers = %+v", r.Routers)
	}
	if got := routeByPath(t, r, "/a").Methods; !reflectEq(got, []string{"GET"}) {
		t.Fatalf("sniffed methods = %v", got)
	}
	if got := routeByPath(t, r, "/b").Methods; !reflectEq(got, []string{"POST"}) {
		t.Fatalf("pattern methods = %v", got)
	}
	if len(r.Wrappers) != 1 || r.Wrappers[0].Router != r.Routers[0].ID {
		t.Fatalf("wrappers = %+v", r.Wrappers)
	}
	if routeByPath(t, r, "/a").Seq != nil {
		t.Fatal("the default mux has no creating function: seq null")
	}
}

func TestGrpcServiceNameFromDesc(t *testing.T) {
	r := app(t, "grpcsvc", map[string]string{
		"pb/pb.go": "// Code generated by protoc-gen-go-grpc. DO NOT EDIT.\n\npackage pb\n\nimport \"google.golang.org/grpc\"\n\n" +
			"const svcName = \"acme.orders.v1.Orders\"\n\n" +
			"type OrdersServer interface{}\n\n" +
			"func RegisterOrdersServer(s grpc.ServiceRegistrar, srv OrdersServer) {\n\ts.RegisterService(&Orders_ServiceDesc, srv)\n}\n\n" +
			"var Orders_ServiceDesc = grpc.ServiceDesc{\n\tServiceName: svcName,\n" +
			"\tMethods: []grpc.MethodDesc{{MethodName: \"Get\"}},\n}\n",
		"main.go": grpcHead + "func main() {\n\ts := grpc.NewServer()\n\tpb.RegisterOrdersServer(s, &srv{})\n\treflection.Register(s)\n}\n\n" +
			"type srv struct{}\n\nfunc (s *srv) Get(ctx context.Context, id string) (string, error) { return \"\", nil }\n" +
			"func (s *srv) helper(ctx context.Context) {}\n",
	})
	if got := paths(r); !reflectEq(got, []string{"/acme.orders.v1.Orders/Get"}) {
		dump(t, r)
		t.Fatalf("paths = %v", got)
	}
	rt := r.Routes[0]
	if rt.Handler == nil || !strings.HasSuffix(*rt.Handler, "(example.test/grpcsvc.srv).Get") || rt.HandlerName != "Get" || rt.Methods != nil {
		t.Fatalf("route = %+v", rt)
	}
	srv := routerByID(r, *rt.Router)
	if srv.Framework != "grpc" || srv.Kind != "grpc_server" || !srv.Complete {
		t.Fatalf("server = %+v", srv)
	}
	if !hasNote(r, "grpc reflection registered at main.go:") {
		t.Fatalf("notes = %v", r.Notes)
	}
}

const grpcImpl = "type srv struct{}\n\n" +
	"func (s *srv) Get(ctx context.Context, id string) (string, error) { return \"\", nil }\n" +
	"func (s *srv) Watch(id string, stream grpc.ServerStream) error { return nil }\n"

const grpcDesc = "var desc = grpc.ServiceDesc{\n\tServiceName: \"acme.Orders\",\n" +
	"\tMethods: []grpc.MethodDesc{{MethodName: \"Get\"}},\n\tStreams: []grpc.StreamDesc{{StreamName: \"Watch\"}},\n}\n\n"

func grpcApp(t *testing.T, option, impl string) Result {
	t.Helper()
	head := "package main\n\nimport (\n\t\"context\"\n\n\t\"google.golang.org/grpc\"\n)\n\n"
	return app(t, "grpcsvc", map[string]string{"main.go": head +
		"func main() {\n\ts := grpc.NewServer(" + option + ")\n\timpl := &srv{}\n\ts.RegisterService(&desc, impl)\n}\n\n" +
		grpcDesc + impl +
		"func authU(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {\n\treturn handler(ctx, req)\n}\n" +
		"func authS(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {\n\treturn handler(srv, ss)\n}\n"})
}

func TestGrpcInterceptorKindCoverage(t *testing.T) {
	r := grpcApp(t, "grpc.UnaryInterceptor(authU)", grpcImpl)
	if got := paths(r); !reflectEq(got, []string{"/acme.Orders/Get", "/acme.Orders/Watch"}) {
		dump(t, r)
		t.Fatalf("paths = %v", got)
	}
	if len(r.Wrappers) != 1 || !r.Wrappers[0].Conditional || !hasNote(r, "gRPC interceptors cover only unary RPCs; main.go:") {
		dump(t, r)
		t.Fatalf("unary interceptor must not cover the stream method: %+v", r.Wrappers)
	}
	r = grpcApp(t, "grpc.UnaryInterceptor(authU), grpc.StreamInterceptor(authS)", grpcImpl)
	if len(r.Wrappers) != 1 || r.Wrappers[0].Conditional || hasNote(r, "gRPC interceptors cover only") {
		dump(t, r)
		t.Fatalf("both kinds covered: %+v", r.Wrappers)
	}
	r = grpcApp(t, "grpc.ChainStreamInterceptor(authS)", grpcImpl)
	if !r.Wrappers[0].Conditional || !hasNote(r, "gRPC interceptors cover only stream RPCs; main.go:") {
		t.Fatalf("stream-only: %+v %v", r.Wrappers, r.Notes)
	}
	unaryOnly := "type srv struct{}\n\n" +
		"func (s *srv) Get(ctx context.Context, id string) (string, error) { return \"\", nil }\n" +
		"func (s *srv) Watch(id string, stream grpc.ServerStream) error { return nil }\n"
	r = grpcApp(t, "grpc.UnaryInterceptor(authU), grpc.StreamInterceptor(authS)", unaryOnly)
	if r.Wrappers[0].Conditional {
		t.Fatalf("both kinds present and known: %+v", r.Wrappers)
	}
	odd := "type srv struct{}\n\n" +
		"func (s *srv) Get(ctx context.Context, id string) (string, error) { return \"\", nil }\n" +
		"func (s *srv) Watch(a, b, c string) {}\n"
	r = grpcApp(t, "grpc.UnaryInterceptor(authU), grpc.StreamInterceptor(authS)", odd)
	if !r.Wrappers[0].Conditional || !hasNote(r, "gRPC interceptors cover only stream/unary RPCs; main.go:") {
		dump(t, r)
		t.Fatalf("an unknown-kind method is never covered: %+v %v", r.Wrappers, r.Notes)
	}
}

func TestNameFallbackWhenUnresolved(t *testing.T) {
	r := fixture(t, "nodeps")
	if len(r.Routes) != 1 || r.Routes[0].Path != "/health" {
		dump(t, r)
		t.Fatalf("routes = %+v", r.Routes)
	}
	for _, x := range r.Routers {
		if x.Resolution != "name" {
			t.Fatalf("router resolution = %q", x.Resolution)
		}
	}
	for _, x := range r.Routes {
		if x.Resolution != "name" {
			t.Fatalf("route resolution = %q", x.Resolution)
		}
	}
	r = app(t, "nodeps", map[string]string{"main.go": ginHead +
		"func main() {\n\tr := gin.Default()\n\tapi := r.Group(\"/api\", auth)\n\tapi.Use(mw2)\n\tapi.GET(\"/x\", h)\n\tsetup(r)\n}\n\n" +
		"func setup(r *gin.Engine) {\n\tr.GET(\"/y\", h)\n}\n\n" + ginHandle})
	if len(r.Routes) != 2 || len(r.Uses) != 1 {
		dump(t, r)
		t.Fatalf("routes/uses = %d/%d", len(r.Routes), len(r.Uses))
	}
	for _, x := range r.Routers {
		if x.Resolution != "name" {
			t.Fatalf("router %s resolution = %q", x.ID, x.Resolution)
		}
		for _, m := range x.Middleware {
			if m.Resolution != "name" {
				t.Fatalf("router middleware resolution = %q", m.Resolution)
			}
		}
	}
	for _, x := range r.Routes {
		if x.Resolution != "name" {
			t.Fatalf("route resolution = %q", x.Resolution)
		}
	}
	if r.Uses[0].Middleware.Resolution != "name" {
		t.Fatalf("use resolution = %q", r.Uses[0].Middleware.Resolution)
	}
	y := routerOfRoute(t, r, "/y")
	if !y.Complete || y.Parent == nil {
		dump(t, r)
		t.Fatalf("name-resolved parameter linking: %+v", y)
	}
}

func TestParameterWithSeveralOrUnknownCallSitesIsIncomplete(t *testing.T) {
	r := one(t, "gin", ginHead+
		"func main() {\n\tr := gin.Default()\n\tg := r.Group(\"/g\")\n\tshared(r)\n\tshared2(g)\n"+
		"\tf := viaValue\n\tf(r)\n\tviaTwo(r, g)\n}\n\n"+
		"func shared(r *gin.Engine) {\n\tr.GET(\"/s\", h)\n}\n\n"+
		"func shared2(g *gin.RouterGroup) {\n\tg.GET(\"/s2\", h)\n}\n\n"+
		"func viaValue(r *gin.Engine) {\n\tr.GET(\"/v\", h)\n}\n\n"+
		"func viaTwo(r *gin.Engine, g *gin.RouterGroup) {\n\tg.GET(\"/g2\", h)\n}\n\n"+
		"func nobody(r *gin.Engine) {\n\tr.GET(\"/n\", h)\n}\n\n"+ginHandle)
	for _, p := range []string{"/v", "/n"} {
		if routerOfRoute(t, r, p).Complete {
			dump(t, r)
			t.Fatalf("%s must be incomplete", p)
		}
	}
	for _, p := range []string{"/s", "/s2", "/g2"} {
		if !routerOfRoute(t, r, p).Complete {
			dump(t, r)
			t.Fatalf("%s has exactly one known call site", p)
		}
	}
	two := one(t, "gin", ginHead+
		"func main() {\n\tr := gin.Default()\n\tg := r.Group(\"/g\")\n\tshared(r)\n\tshared(g)\n}\n\n"+
		"func shared(r gin.IRoutes) {\n\tr.GET(\"/s\", h)\n}\n\n"+ginHandle)
	if routerOfRoute(t, two, "/s").Complete {
		dump(t, two)
		t.Fatal("two different routers reach one parameter: incomplete")
	}
}

func TestSeqNullInLoopGoroutineAndLiteral(t *testing.T) {
	r := one(t, "gin", ginHead+
		"func main() {\n\tr := gin.Default()\n\tfor i := 0; i < 2; i++ {\n\t\tr.GET(\"/loop\", h)\n\t}\n"+
		"\tgo func() {\n\t\tr.GET(\"/go\", h)\n\t}()\n\tgo setup(r)\n\tr.GET(\"/plain\", h)\n"+
		"\ttwice(r)\n\ttwice(r)\n\tr.GET(\"/after\", h)\n}\n\n"+
		"func setup(r *gin.Engine) {\n\tr.GET(\"/viago\", h)\n}\n\n"+
		"func twice(r *gin.Engine) {\n\tr.GET(\"/twice\", h)\n}\n\n"+ginHandle)
	for _, p := range []string{"/loop", "/go", "/viago", "/twice"} {
		if routeByPath(t, r, p).Seq != nil {
			dump(t, r)
			t.Fatalf("%s must have a null seq", p)
		}
	}
	for _, p := range []string{"/plain", "/after"} {
		if routeByPath(t, r, p).Seq == nil {
			t.Fatalf("%s keeps a seq", p)
		}
	}
}

func TestEchoPreGroupAndHandlerPosition(t *testing.T) {
	r := one(t, "echo", "package main\n\nimport \"github.com/labstack/echo/v4\"\n\n"+
		"func main() {\n\te := echo.New()\n\te.Pre(mw0)\n\tg := e.Group(\"/v1\", mw1)\n\tg.GET(\"/u/:id\", h, mw2)\n}\n\n"+
		"func h(c echo.Context) error { return nil }\n"+
		"func mw0(next echo.HandlerFunc) echo.HandlerFunc { return next }\n"+
		"func mw1(next echo.HandlerFunc) echo.HandlerFunc { return next }\n"+
		"func mw2(next echo.HandlerFunc) echo.HandlerFunc { return next }\n")
	rt := routeByPath(t, r, "/u/:id")
	g := routerByID(r, *rt.Router)
	if rt.HandlerName != "h" || !reflectEq(mwNames(rt.Middleware), []string{"mw2"}) || g.Prefix != "/v1" || !g.Complete ||
		!reflectEq(mwNames(g.Middleware), []string{"mw1"}) || routerByID(r, *g.Parent).Kind != "app" {
		dump(t, r)
		t.Fatalf("route = %+v group = %+v", rt, g)
	}
	if len(r.Uses) != 1 || r.Uses[0].Kind != "pre" || r.Uses[0].Middleware.Name != "mw0" {
		t.Fatalf("uses = %+v", r.Uses)
	}
}

func TestFiberUsePrefixRouteFunctionAndLiteral(t *testing.T) {
	r := one(t, "fiber", "package main\n\nimport \"github.com/gofiber/fiber/v2\"\n\n"+
		"func main() {\n\tapp := fiber.New()\n\tapp.Get(\"/a\", h)\n\tapp.Use(\"/api\", auth)\n\tapp.Use(logger)\n"+
		"\tapp.Route(\"/v2\", routesV2)\n\tapp.Route(\"/v3\", func(r fiber.Router) {\n\t\tr.Get(\"/lit\", h)\n\t})\n}\n\n"+
		"func routesV2(r fiber.Router) {\n\tr.Get(\"/fn\", h)\n}\n\n"+
		"func h(c *fiber.Ctx) error { return nil }\n"+
		"func auth(c *fiber.Ctx) error { return c.Next() }\n"+
		"func logger(c *fiber.Ctx) error { return c.Next() }\n")
	if len(r.Uses) != 2 || r.Uses[0].Prefix != "/api" || r.Uses[1].Prefix != "" {
		dump(t, r)
		t.Fatalf("uses = %+v", r.Uses)
	}
	fn := routerOfRoute(t, r, "/fn")
	sub := routerByID(r, *fn.Parent)
	if !fn.Complete || sub.Prefix != "/v2" || !sub.Complete || sub.Kind != "subrouter" {
		dump(t, r)
		t.Fatalf("followed sub-router function = %+v parent %+v", fn, sub)
	}
	if lit := routerOfRoute(t, r, "/lit"); lit.Prefix != "/v3" || !lit.Complete {
		t.Fatalf("literal sub-router = %+v", lit)
	}
	if hasNote(r, "sub-router function") {
		t.Fatalf("a followed function needs no note: %v", r.Notes)
	}
	if !(seqOf(t, routeByPath(t, r, "/a").Seq) < seqOf(t, r.Uses[0].Seq) && seqOf(t, r.Uses[1].Seq) < seqOf(t, routeByPath(t, r, "/fn").Seq)) {
		t.Fatal("fiber order")
	}
}

func TestGorillaChainsAndSubrouter(t *testing.T) {
	r := one(t, "gorillamux", "package main\n\nimport (\n\t\"net/http\"\n\n\t\"github.com/gorilla/mux\"\n)\n\n"+
		"func main() {\n\tr := mux.NewRouter()\n\ts := r.PathPrefix(\"/api\").Subrouter()\n\ts.Use(auth)\n"+
		"\ts.HandleFunc(\"/x\", h).Methods(\"POST\")\n\tr.HandleFunc(\"/y\", h)\n"+
		"\tr.Path(\"/p\").Methods(\"GET\", \"HEAD\").HandlerFunc(h)\n\tr.PathPrefix(\"/pre\").Path(\"/q\").HandlerFunc(h)\n}\n\n"+
		httpH+"func auth(next http.Handler) http.Handler { return next }\n")
	if len(r.Routes) != 4 {
		dump(t, r)
		t.Fatalf("routes = %d", len(r.Routes))
	}
	x := routeByPath(t, r, "/x")
	sub := routerByID(r, *x.Router)
	if !reflectEq(x.Methods, []string{"POST"}) || sub.Kind != "subrouter" || sub.Prefix != "/api" || !sub.Complete {
		t.Fatalf("x = %+v sub = %+v", x, sub)
	}
	if routeByPath(t, r, "/y").Methods != nil {
		t.Fatal("no Methods matcher: any method")
	}
	if got := routeByPath(t, r, "/p").Methods; !reflectEq(got, []string{"GET", "HEAD"}) {
		t.Fatalf("p methods = %v", got)
	}
	routeByPath(t, r, "/pre/q")
	if len(r.Uses) != 1 || r.Uses[0].Router != sub.ID {
		t.Fatalf("uses = %+v", r.Uses)
	}
}

func TestRouterFieldPackageVarAndConstructor(t *testing.T) {
	r := one(t, "gin", ginHead+
		"var global = gin.New()\n\n"+
		"type server struct {\n\trouter *gin.Engine\n}\n\n"+
		"func newServer() *server {\n\treturn &server{router: gin.Default()}\n}\n\n"+
		"func (s *server) routes() {\n\ts.router.Use(auth)\n\ts.router.GET(\"/field\", h)\n}\n\n"+
		"func build() *gin.Engine {\n\te := gin.New()\n\te.GET(\"/built\", h)\n\treturn e\n}\n\n"+
		"func main() {\n\ts := newServer()\n\ts.routes()\n\tglobal.GET(\"/global\", h)\n\tb := build()\n\tb.GET(\"/main\", h)\n}\n\n"+ginHandle)
	field := routerOfRoute(t, r, "/field")
	if !field.Complete || field.Parent != nil {
		dump(t, r)
		t.Fatalf("field router = %+v, want one complete engine", field)
	}
	if !routerOfRoute(t, r, "/global").Complete {
		t.Fatal("package variable router with one initializer is complete")
	}
	built, mainR := routerOfRoute(t, r, "/built"), routerOfRoute(t, r, "/main")
	if built.ID != mainR.ID || !built.Complete {
		t.Fatalf("returned router: %+v vs %+v", built, mainR)
	}
	if routeByPath(t, r, "/global").Seq == nil {
		t.Fatal("a package variable router is walked from main")
	}
}

func TestPackageVariableRouterIsOrderedByInitThenMain(t *testing.T) {
	r := one(t, "gin", ginHead+
		"var router = gin.New()\n\nfunc main() {\n\trouter.GET(\"/a\", h)\n}\n\n"+
		"func init() {\n\trouter.Use(auth)\n}\n\n"+ginHandle)
	if len(r.Uses) != 1 || r.Uses[0].Seq == nil || routeByPath(t, r, "/a").Seq == nil ||
		*r.Uses[0].Seq >= *routeByPath(t, r, "/a").Seq {
		dump(t, r)
		t.Fatalf("init runs before main: %+v", r.Uses)
	}
}

func TestUnresolvedReceiverNote(t *testing.T) {
	r := one(t, "chi", chiHead+"func main() {\n\tmystery().Get(\"/x\", h)\n}\n\n"+httpH)
	if len(r.Routes) != 0 || !hasNote(r, "possible route on unresolved router at main.go:") {
		dump(t, r)
		t.Fatalf("routes = %+v notes = %v", r.Routes, r.Notes)
	}
}

func TestVariadicUseIsConditional(t *testing.T) {
	r := one(t, "gin", ginHead+
		"func main() {\n\tr := gin.Default()\n\tmws := []gin.HandlerFunc{auth}\n\tr.Use(mws...)\n\tr.GET(\"/a\", h)\n}\n\n"+ginHandle)
	if len(r.Uses) != 1 || !r.Uses[0].Conditional || r.Uses[0].Middleware.Name != "mws..." {
		dump(t, r)
		t.Fatalf("uses = %+v", r.Uses)
	}
}

func TestGeneratedAndTestFilesGiveNoRoutes(t *testing.T) {
	body := ginHead + "func reg() {\n\tr := gin.Default()\n\tr.GET(\"/hidden\", h)\n}\n\nfunc h(c *gin.Context) {}\n"
	r := app(t, "gin", map[string]string{
		"gen.go":    "// Code generated by tool. DO NOT EDIT.\n\n" + strings.Replace(body, "hidden", "gen", 1),
		"a_test.go": strings.Replace(body, "hidden", "test", 1),
		"real.go":   strings.Replace(strings.Replace(body, "h)", "realH)", 1), "func h(", "func realH(", 1),
	})
	if got := paths(r); !reflectEq(got, []string{"/hidden"}) {
		dump(t, r)
		t.Fatalf("paths = %v", got)
	}
}

// A router served by more than one serve call gets one root wrapper per call; a
// bare call has an empty (not null) middleware list.
func TestNetHTTPBareServeIsAnEmptyRootWrapper(t *testing.T) {
	r := one(t, "nethttp", httpHead+
		"func main() {\n\tmux := http.NewServeMux()\n\tsub := http.NewServeMux()\n"+
		"\tmux.HandleFunc(\"/a\", h)\n\tsub.HandleFunc(\"/b\", h)\n\tmux.Handle(\"/sub/\", sub)\n"+
		"\tgo http.ListenAndServe(\":81\", mux)\n"+
		"\tsrv := &http.Server{Addr: \":80\", Handler: authMW(mux)}\n\t_ = srv.ListenAndServe()\n}\n\n"+
		"func authMW(next http.Handler) http.Handler { return next }\n"+httpH)
	if len(r.Wrappers) != 2 {
		dump(t, r)
		t.Fatalf("wrappers = %+v", r.Wrappers)
	}
	mux := routerOfRoute(t, r, "/a")
	var bare, wrapped int
	for _, w := range r.Wrappers {
		if w.Router != mux.ID {
			t.Fatalf("wrapper on %s, want the root mux %s", w.Router, mux.ID)
		}
		if w.Middleware == nil {
			t.Fatalf("middleware list must be empty, not nil: %+v", w)
		}
		if len(w.Middleware) == 0 {
			bare++
		} else {
			wrapped++
		}
	}
	if bare != 1 || wrapped != 1 {
		t.Fatalf("bare=%d wrapped=%d", bare, wrapped)
	}
	// a single bare serve is still recorded, with an empty list
	r = one(t, "nethttp", httpHead+
		"func main() {\n\tmux := http.NewServeMux()\n\tmux.HandleFunc(\"/a\", h)\n"+
		"\thttp.ListenAndServe(\":80\", mux)\n}\n\n"+httpH)
	if len(r.Wrappers) != 1 || r.Wrappers[0].Middleware == nil || len(r.Wrappers[0].Middleware) != 0 {
		dump(t, r)
		t.Fatalf("wrappers = %+v", r.Wrappers)
	}
}

// An RPC whose signature is neither unary nor stream has kind "unknown": a stream
// interceptor (the only kind registered here) must not be taken as covering it.
func TestGrpcStreamInterceptorDoesNotCoverUnknownKind(t *testing.T) {
	impl := "type srv struct{}\n\n" +
		"func (s *srv) Get(a, b, c string) {}\n" +
		"func (s *srv) Watch(id string, stream grpc.ServerStream) error { return nil }\n"
	r := grpcApp(t, "grpc.StreamInterceptor(authS)", impl)
	if len(r.Wrappers) != 1 || !r.Wrappers[0].Conditional || !hasNote(r, "gRPC interceptors cover only stream RPCs; main.go:") {
		dump(t, r)
		t.Fatalf("an unknown-kind method is never covered: %+v %v", r.Wrappers, r.Notes)
	}
}

func TestNetHTTPBareDefaultMuxServe(t *testing.T) {
	const tail = "func authMW(next http.Handler) http.Handler { return next }\n" + httpH
	for _, c := range []struct {
		name, body string
		bare, all  int // wrappers with no middleware, wrappers in all
	}{
		{"nil handler beside a wrapped DefaultServeMux",
			"\thttp.HandleFunc(\"/a\", h)\n\tgo http.ListenAndServe(\":81\", nil)\n\thttp.ListenAndServe(\":80\", authMW(http.DefaultServeMux))\n", 1, 2},
		{"nil handler beside a wrapped nil",
			"\thttp.HandleFunc(\"/a\", h)\n\tgo http.ListenAndServe(\":81\", nil)\n\thttp.ListenAndServe(\":80\", authMW(nil))\n", 1, 2},
		{"TLS nil handler",
			"\thttp.HandleFunc(\"/a\", h)\n\tgo http.ListenAndServeTLS(\":81\", \"c\", \"k\", nil)\n\thttp.ListenAndServe(\":80\", authMW(nil))\n", 1, 2},
		{"Serve nil handler",
			"\thttp.HandleFunc(\"/a\", h)\n\tgo http.Serve(nil, nil)\n\thttp.ListenAndServe(\":80\", authMW(nil))\n", 1, 2},
		{"ServeTLS nil handler",
			"\thttp.HandleFunc(\"/a\", h)\n\tgo http.ServeTLS(nil, nil, \"c\", \"k\")\n\thttp.ListenAndServe(\":80\", authMW(nil))\n", 1, 2},
		{"server literal without Handler",
			"\thttp.HandleFunc(\"/a\", h)\n\tsrv := &http.Server{Addr: \":81\"}\n\tgo srv.ListenAndServe()\n\thttp.ListenAndServe(\":80\", authMW(nil))\n", 1, 2},
		{"server literal with nil Handler",
			"\thttp.HandleFunc(\"/a\", h)\n\tsrv := &http.Server{Addr: \":81\", Handler: nil}\n\tgo srv.ListenAndServe()\n\thttp.ListenAndServe(\":80\", authMW(nil))\n", 1, 2},
		{"a single wrapped serve",
			"\thttp.HandleFunc(\"/a\", h)\n\thttp.ListenAndServe(\":80\", authMW(http.DefaultServeMux))\n", 0, 1},
	} {
		r := one(t, "nethttp", httpHead+"func main() {\n"+c.body+"}\n\n"+tail)
		mux := routerOfRoute(t, r, "/a")
		bare := 0
		for _, w := range r.Wrappers {
			if w.Router != mux.ID {
				dump(t, r)
				t.Fatalf("%s: wrapper on router %s, routes use %s", c.name, w.Router, mux.ID)
			}
			if len(w.Middleware) == 0 {
				bare++
			}
		}
		if bare != c.bare || len(r.Wrappers) != c.all {
			dump(t, r)
			t.Fatalf("%s: %d bare of %d wrappers, want %d of %d", c.name, bare, len(r.Wrappers), c.bare, c.all)
		}
	}
}

func TestNetHTTPConditionalHandlerKeepsBareDefaultMuxServe(t *testing.T) {
	const tail = "func authMW(next http.Handler) http.Handler { return next }\n" + httpH
	for _, c := range []struct {
		name, body string
		bare, all  int
	}{
		{"conditional assignment",
			"\thttp.HandleFunc(\"/a\", h)\n\tsrv := &http.Server{Addr: \":81\"}\n\tif len(tail0) > 0 {\n\t\tsrv.Handler = authMW(http.DefaultServeMux)\n\t}\n\t_ = srv.ListenAndServe()\n\thttp.ListenAndServe(\":80\", authMW(http.DefaultServeMux))\n", 1, 3},
		{"unconditional assignment",
			"\thttp.HandleFunc(\"/a\", h)\n\tsrv := &http.Server{Addr: \":81\"}\n\tsrv.Handler = authMW(http.DefaultServeMux)\n\t_ = srv.ListenAndServe()\n", 0, 1},
	} {
		r := one(t, "nethttp", httpHead+"var tail0 = \"\"\n\nfunc main() {\n"+c.body+"}\n\n"+tail)
		bare := 0
		for _, w := range r.Wrappers {
			if len(w.Middleware) == 0 {
				bare++
			}
		}
		if bare != c.bare || len(r.Wrappers) != c.all {
			dump(t, r)
			t.Fatalf("%s: %d bare of %d wrappers, want %d of %d", c.name, bare, len(r.Wrappers), c.bare, c.all)
		}
	}
}

// A package with tests is loaded twice, with two sets of objects. A handler of such a package is still its
// declaration; a function outside the module and an interface method are no declaration.
func TestHandlerOfAPackageWithTestsIsResolved(t *testing.T) {
	r := app(t, "nethttp", map[string]string{
		"go.mod":          "module example.test/twice\n\ngo 1.26\n",
		"api/api.go":      "package api\n\nimport \"net/http\"\n\ntype API struct{}\n\nfunc (a *API) GetDoc(w http.ResponseWriter, r *http.Request) {}\nfunc Plain(w http.ResponseWriter, r *http.Request) {}\n",
		"api/api_test.go": "package api\n\nimport \"testing\"\n\nfunc TestX(t *testing.T) { Plain(nil, nil) }\n",
		"main.go": "package main\n\nimport (\n\t\"net/http\"\n\t\"net/http/pprof\"\n\n\t\"example.test/twice/api\"\n)\n\n" +
			"type getter interface{ GetDoc(http.ResponseWriter, *http.Request) }\n\n" +
			"func main() {\n\ta := &api.API{}\n\tvar g getter = a\n\tmux := http.NewServeMux()\n\tmux.HandleFunc(\"/m\", a.GetDoc)\n" +
			"\tmux.HandleFunc(\"/f\", api.Plain)\n\tmux.HandleFunc(\"/i\", g.GetDoc)\n\tmux.HandleFunc(\"/p\", pprof.Index)\n\thttp.ListenAndServe(\":1\", mux)\n}\n",
	})
	for path, want := range map[string]string{"/m": "(example.test/twice/api.API).GetDoc", "/f": "example.test/twice/api.Plain", "/i": "", "/p": ""} {
		got := ""
		if h := routeByPath(t, r, path).Handler; h != nil {
			got = *h
		}
		if got != want {
			t.Errorf("%s: handler = %q, want %q", path, got, want)
		}
	}
}
