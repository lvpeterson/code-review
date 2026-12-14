package mw_test

import (
	"go/ast"
	"go/types"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/tools/go/packages"

	"github.com/appsec-review/go-ir/internal/load"
	"github.com/appsec-review/go-ir/internal/mw"
	"github.com/appsec-review/go-ir/internal/tables"
)

func repoPath(t *testing.T, parts ...string) string {
	t.Helper()
	p, err := filepath.Abs(filepath.Join(append([]string{"..", "..", "..", ".."}, parts...)...))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func copyVendor(t *testing.T, from, to string) {
	t.Helper()
	err := filepath.Walk(from, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(from, p)
		dst := filepath.Join(to, rel)
		if info.IsDir() {
			return os.MkdirAll(dst, 0o755)
		}
		if strings.HasSuffix(p, ".go") && !strings.Contains(filepath.ToSlash(rel), "vendor/") {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(dst, data, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
}

type world struct {
	prog *load.Program
	tb   *tables.Tables
}

// build writes a module from a fixture app's go.mod and stub vendor tree plus
// the given files, and loads it.
func build(t *testing.T, vendorFrom string, files map[string]string) *world {
	t.Helper()
	t.Setenv("GOPROXY", "off")
	t.Setenv("GOTOOLCHAIN", "local")
	t.Setenv("GOFLAGS", "")
	t.Setenv("GOENV", "off")
	t.Setenv("GOMODCACHE", t.TempDir())
	dir := t.TempDir()
	copyVendor(t, repoPath(t, "tests", "fixtures", "go", "apps", vendorFrom), dir)
	for name, src := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	prog, err := load.Load(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	tb, err := tables.Read(repoPath(t, "languages", "go", "data", "go_tables.json"))
	if err != nil {
		t.Fatal(err)
	}
	return &world{prog, tb}
}

func (w *world) decl(t *testing.T, name string) (*ast.FuncDecl, *types.Func, *packages.Package) {
	t.Helper()
	for _, p := range w.prog.Packages {
		for _, f := range p.Syntax {
			for _, d := range f.Decls {
				if fd, ok := d.(*ast.FuncDecl); ok && fd.Name.Name == name && fd.Body != nil {
					fn, _ := p.TypesInfo.Defs[fd.Name].(*types.Func)
					return fd, fn, p
				}
			}
		}
	}
	t.Fatalf("no function %s", name)
	return nil, nil, nil
}

func (w *world) classify(t *testing.T, name, fw string) mw.Result {
	t.Helper()
	fd, fn, p := w.decl(t, name)
	return mw.Classify(fd.Body, fn, p, w.prog, w.tb, fw)
}

func (w *world) handler(t *testing.T, name, fw string) string {
	t.Helper()
	fd, fn, p := w.decl(t, name)
	return mw.ClassifyHandler(fd.Body, fn, p, w.prog, w.tb, fw)
}

const httpHead = "package main\n\nimport \"net/http\"\n\nfunc main() {}\n\n"

const ginExtra = `package gin

func (c *Context) Query(key string) string                  { return "" }
func (c *Context) PostForm(key string) string               { return "" }
func (c *Context) Cookie(name string) (string, error)       { return "", nil }
func (c *Context) AbortWithStatusJSON(code int, obj any)    {}
func (c *Context) HTML(code int, name string, obj any)      {}
func Recovery() HandlerFunc                                 { return func(*Context) {} }
`

func ginApp(t *testing.T, src string) *world {
	return build(t, "gin", map[string]string{
		"main.go": "package main\n\nimport \"github.com/gin-gonic/gin\"\n\nfunc main() {}\n\n" + src,
		"vendor/github.com/gin-gonic/gin/extra.go": ginExtra,
	})
}

func httpApp(t *testing.T, src string) *world {
	return build(t, "nethttp", map[string]string{"main.go": httpHead + src, "handlers.go": "package main\n"})
}

func want(t *testing.T, got mw.Result, behaviour string, creds bool, reason string) {
	t.Helper()
	if got.Behaviour != behaviour || got.ReadsCredentials != creds || got.Reason != reason {
		t.Fatalf("got %+v, want behaviour=%q reads_credentials=%v reason=%q", got, behaviour, creds, reason)
	}
}

func TestDenies(t *testing.T) {
	w := httpApp(t, `
func hdr(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			http.Error(w, "no", 401)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func viaLocal(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := r.Header.Get("X-Api-Key")
		if key == "" {
			http.Error(w, "no", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func notCredential(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Author") == "" {
			http.Error(w, "no", 401)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func otherData(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "TRACE" {
			http.Error(w, "no", 403)
			return
		}
		next.ServeHTTP(w, r)
	})
}
`)
	want(t, w.classify(t, "hdr", "net_http"), "denies", true, "")
	want(t, w.classify(t, "viaLocal", "net_http"), "denies", false, "")
	want(t, w.classify(t, "notCredential", "net_http"), "unknown", false, "deny not tied to credentials")
	want(t, w.classify(t, "otherData", "net_http"), "unknown", false, "deny exit not conditioned on request data")

	g := ginApp(t, `
func ginAuth(c *gin.Context) {
	if c.GetHeader("Authorization") == "" {
		c.AbortWithStatus(401)
		return
	}
	c.Next()
}

func ginCookie(c *gin.Context) {
	if _, err := c.Cookie("session"); err != nil {
		c.AbortWithStatusJSON(403, gin.H{"error": "no"})
		return
	}
}
`)
	want(t, g.classify(t, "ginAuth", "gin"), "denies", true, "")
	want(t, g.classify(t, "ginCookie", "gin"), "denies", true, "")
}

func TestNeverDenies(t *testing.T) {
	w := httpApp(t, `
func logMW(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		println(r.URL.Path)
		next.ServeHTTP(w, r)
	})
}

func earlyNoDeny(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/skip" {
			return
		}
		next.ServeHTTP(w, r)
	})
}

func noNext(w http.ResponseWriter, r *http.Request, next http.Handler) {
	println(r.URL.Path)
}
`)
	want(t, w.classify(t, "logMW", "net_http"), "never_denies", false, "")
	want(t, w.classify(t, "earlyNoDeny", "net_http"), "unknown", false, "early return without calling next")
	want(t, w.classify(t, "noNext", "net_http"), "unknown", false, "falls off the end without calling next")

	g := ginApp(t, `
func ginLog(c *gin.Context) {
	println(c.Request.URL.Path)
}
`)
	want(t, g.classify(t, "ginLog", "gin"), "never_denies", false, "")
}

func TestFailOpen(t *testing.T) {
	w := httpApp(t, `
type tok struct{ Valid bool }

func parse(s string) (*tok, error) { return &tok{}, nil }

func failOpen(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t, err := parse(r.Header.Get("Authorization"))
		if err != nil {
			next.ServeHTTP(w, r)
			return
		}
		if !t.Valid {
			http.Error(w, "x", 403)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func failClosed(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t, err := parse(r.Header.Get("Authorization"))
		if err != nil {
			http.Error(w, "bad", 401)
			return
		}
		if !t.Valid {
			http.Error(w, "x", 403)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func mixedCondition(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t, err := parse(r.Header.Get("Authorization"))
		if err != nil || !t.Valid {
			http.Error(w, "x", 401)
			return
		}
		next.ServeHTTP(w, r)
	})
}
`)
	want(t, w.classify(t, "failOpen", "net_http"), "fail_open", true, "")
	want(t, w.classify(t, "failClosed", "net_http"), "denies", true, "")
	want(t, w.classify(t, "mixedCondition", "net_http"), "denies", true, "")
}

func TestDenyInHelperOtherPackage(t *testing.T) {
	w := build(t, "nethttp", map[string]string{
		"go.mod": "module example.test/helper\n\ngo 1.26\n",
		"main.go": "package main\n\nimport (\n\t\"net/http\"\n\n\t\"example.test/helper/authz\"\n)\n\nfunc main() {}\n\n" + `
func viaHelper(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			authz.Deny(w)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func viaBenign(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			authz.Note(w)
			return
		}
		next.ServeHTTP(w, r)
	})
}
`,
		"authz/authz.go": "package authz\n\nimport \"net/http\"\n\nfunc Deny(w http.ResponseWriter) { http.Error(w, \"no\", http.StatusUnauthorized) }\n\nfunc Note(w http.ResponseWriter) { w.Header().Set(\"X-Note\", \"1\") }\n",
		"handlers.go":    "package main\n",
	})
	want(t, w.classify(t, "viaHelper", "net_http"), "denies", true, "")
	want(t, w.classify(t, "viaBenign", "net_http"), "unknown", true, "early return without calling next")
}

func TestFactoryReturnsLiteral(t *testing.T) {
	g := ginApp(t, `
func Auth(secret string) gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.GetHeader("Authorization") != secret {
			c.AbortWithStatus(401)
			return
		}
		c.Next()
	}
}

func Plain(prefix string) gin.HandlerFunc {
	return func(c *gin.Context) {
		println(prefix)
		c.Next()
	}
}
`)
	want(t, g.classify(t, "Auth", "gin"), "denies", true, "")
	want(t, g.classify(t, "Plain", "gin"), "never_denies", false, "")

	w := httpApp(t, `
func Require(secret string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != secret {
				http.Error(w, "no", 401)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
`)
	want(t, w.classify(t, "Require", "net_http"), "denies", true, "")
}

func TestLibraryMiddlewareIsNull(t *testing.T) {
	g := ginApp(t, "func noop() {}\n")
	// A body that is not in the program (a library function, an unresolved
	// name) is not analysed: no behaviour, Python consults the catalog.
	if got := mw.Classify(nil, nil, nil, g.prog, g.tb, "gin"); got != (mw.Result{}) {
		t.Fatalf("nil body: %+v", got)
	}
	orphan := &ast.BlockStmt{}
	if got := mw.Classify(orphan, nil, nil, g.prog, g.tb, "gin"); got != (mw.Result{}) {
		t.Fatalf("foreign body: %+v", got)
	}
	if got := mw.ClassifyHandler(nil, nil, nil, g.prog, g.tb, "gin"); got != "unknown" {
		t.Fatalf("nil handler body: %q", got)
	}
}

const grpcStubs = `package status

import "google.golang.org/grpc/codes"

func Errorf(c codes.Code, format string, a ...any) error { return &statusError{code: c, msg: format} }
`

const codesStubs = `package codes

const PermissionDenied Code = 7
`

const mdStub = `package metadata

import "context"

type MD map[string][]string

func (m MD) Get(k string) []string { return m[k] }

func FromIncomingContext(ctx context.Context) (MD, bool) { return nil, false }
`

func TestGrpcInterceptorDenies(t *testing.T) {
	w := build(t, "grpcsvc", map[string]string{
		"main.go": `package main

import (
	"context"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func main() {}

func unaryAuth(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	vals := md.Get("authorization")
	if len(vals) == 0 {
		return nil, status.Error(codes.Unauthenticated, "missing credentials")
	}
	return handler(ctx, req)
}

func streamAuth(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
	md, _ := metadata.FromIncomingContext(context.Background())
	if len(md.Get("authorization")) == 0 {
		return status.Errorf(codes.PermissionDenied, "no")
	}
	return handler(srv, ss)
}

func methodOnly(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	if info.FullMethod == "/x.Y/Z" {
		return nil, status.Error(codes.Unauthenticated, "no")
	}
	return handler(ctx, req)
}

func logOnly(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	return handler(ctx, req)
}
`,
		"vendor/google.golang.org/grpc/status/more.go":   grpcStubs,
		"vendor/google.golang.org/grpc/codes/more.go":    codesStubs,
		"vendor/google.golang.org/grpc/metadata/stub.go": mdStub,
		"vendor/modules.txt": "# google.golang.org/grpc v1.65.0\n## explicit; go 1.26\ngoogle.golang.org/grpc\n" +
			"google.golang.org/grpc/codes\ngoogle.golang.org/grpc/metadata\ngoogle.golang.org/grpc/reflection\ngoogle.golang.org/grpc/status\n",
		"interceptor.go": "package main\n",
		"service.go":     "package main\n",
		"orders/orders.go": "package orders\n",
	})
	want(t, w.classify(t, "unaryAuth", "grpc"), "denies", false, "")
	want(t, w.classify(t, "streamAuth", "grpc"), "denies", false, "")
	want(t, w.classify(t, "methodOnly", "grpc"), "unknown", false, "deny exit not conditioned on request data")
	want(t, w.classify(t, "logOnly", "grpc"), "never_denies", false, "")
}

func TestHandlerAuth(t *testing.T) {
	g := ginApp(t, `
func guarded(c *gin.Context) {
	if c.GetHeader("Authorization") == "" {
		c.AbortWithStatus(403)
		return
	}
	c.JSON(200, gin.H{})
}

func open(c *gin.Context) { c.JSON(200, gin.H{}) }

func odd(c *gin.Context) {
	if c.Param("id") == "0" {
		c.AbortWithStatus(403)
		return
	}
}

func checks(c *gin.Context) {
	requireLogin(c)
}

func requireLogin(c *gin.Context) {}
`)
	if got := g.handler(t, "guarded", "gin"); got != "denies" {
		t.Fatalf("guarded = %q", got)
	}
	if got := g.handler(t, "open", "gin"); got != "none" {
		t.Fatalf("open = %q", got)
	}
	if got := g.handler(t, "odd", "gin"); got != "unknown" {
		t.Fatalf("odd = %q", got)
	}
	if got := g.handler(t, "checks", "gin"); got != "unknown" {
		t.Fatalf("checks = %q", got)
	}
}

func TestResponseKind(t *testing.T) {
	w := build(t, "gin", map[string]string{
		"main.go": `package main

import (
	"encoding/json"
	"html/template"
	"net/http"
)

func main() {}

var tpl = template.Must(template.New("x").Parse("x"))

const pageKey = "page"

func asJSON(w http.ResponseWriter, r *http.Request) {
	_ = json.NewEncoder(w).Encode(map[string]string{"q": r.URL.Query().Get("q")})
}

func asPage(w http.ResponseWriter, r *http.Request) {
	_ = tpl.Execute(w, nil)
	_ = r.PostForm
}

func both(w http.ResponseWriter, r *http.Request) {
	_ = json.NewEncoder(w)
	_ = tpl.Execute(w, nil)
}

func neither(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusNoContent)
}
`,
		"extras.go": `package main

import "github.com/gin-gonic/gin"

func listing(c *gin.Context) {
	_ = c.Query(pageKey)
	_ = c.Query("sort")
	_ = c.PostForm("name")
	_ = c.Query("sort")
	_ = c.Query("not a name")
	c.JSON(200, gin.H{})
}
`,
		"vendor/github.com/gin-gonic/gin/extra.go": ginExtra,
	})
	kinds := map[string]string{"asJSON": "json", "asPage": "template", "both": "mixed", "neither": ""}
	for name, want := range kinds {
		fd, _, p := w.decl(t, name)
		if got := mw.ResponseKind(fd.Body, p.TypesInfo); got != want {
			t.Errorf("%s: response kind %q, want %q", name, got, want)
		}
	}
	fd, _, p := w.decl(t, "listing")
	if got := mw.ResponseKind(fd.Body, p.TypesInfo); got != "json" {
		t.Errorf("listing: response kind %q", got)
	}
	got := mw.ExtraParams(fd.Body, p.TypesInfo)
	if strings.Join(got, ",") != "page,sort,name" {
		t.Errorf("extra params = %v", got)
	}
	fd, _, p = w.decl(t, "asJSON")
	if got := mw.ExtraParams(fd.Body, p.TypesInfo); strings.Join(got, ",") != "q" {
		t.Errorf("asJSON extra params = %v", got)
	}
	if got := mw.ResponseKind(nil, nil); got != "" {
		t.Errorf("nil body kind %q", got)
	}
}

func TestFactoryWithSeveralReturnPathsIsUnknown(t *testing.T) {
	w := httpApp(t, `
type cfg struct{ Disabled bool }

func returnsNext(c cfg) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		if c.Disabled {
			return next
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") == "" {
				http.Error(w, "no", 401)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func singlePath(c cfg) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") == "" {
				http.Error(w, "no", 401)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
`)
	want(t, w.classify(t, "returnsNext", "net_http"), "unknown", true, "factory has multiple return paths")
	want(t, w.classify(t, "singlePath", "net_http"), "denies", true, "")

	g := ginApp(t, `
func twoLiterals(on bool) gin.HandlerFunc {
	if !on {
		return func(c *gin.Context) { c.Next() }
	}
	return func(c *gin.Context) {
		if c.GetHeader("Authorization") == "" {
			c.AbortWithStatus(401)
			return
		}
		c.Next()
	}
}

func earlyReturn(on bool) gin.HandlerFunc {
	if !on {
		return nil
	}
	return func(c *gin.Context) {
		if c.GetHeader("Authorization") == "" {
			c.AbortWithStatus(401)
			return
		}
		c.Next()
	}
}
`)
	want(t, g.classify(t, "twoLiterals", "gin"), "unknown", true, "factory has multiple return paths")
	want(t, g.classify(t, "earlyReturn", "gin"), "unknown", true, "factory has multiple return paths")
}

func TestDenyFallingThroughToNext(t *testing.T) {
	w := httpApp(t, `
type tok struct{ Valid bool }

func parse(s string) (*tok, error) { return &tok{}, nil }

func errNoReturn(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := parse(r.Header.Get("Authorization"))
		if err != nil {
			http.Error(w, "bad", 401)
		}
		next.ServeHTTP(w, r)
	})
}

func credNoReturn(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			http.Error(w, "no", 401)
		}
		next.ServeHTTP(w, r)
	})
}

func otherNoReturn(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "TRACE" {
			http.Error(w, "no", 403)
		}
		next.ServeHTTP(w, r)
	})
}

func denyAfterNext(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r)
		http.Error(w, "late", 401)
	})
}
`)
	want(t, w.classify(t, "errNoReturn", "net_http"), "fail_open", true, "")
	want(t, w.classify(t, "credNoReturn", "net_http"), "fail_open", true, "")
	want(t, w.classify(t, "otherNoReturn", "net_http"), "unknown", false, "deny falls through to next")
	if got := w.classify(t, "denyAfterNext", "net_http"); got.Behaviour != "never_denies" {
		t.Fatalf("a deny after next is not a bypass: %+v", got)
	}

	g := ginApp(t, `
func ginAbortFallsOff(c *gin.Context) {
	if c.GetHeader("Authorization") == "" {
		c.AbortWithStatus(401)
	}
}
`)
	// gin: falling off the end after an abort is a deny, not an implicit next
	want(t, g.classify(t, "ginAbortFallsOff", "gin"), "denies", true, "")
}

func TestConditionalDenyHelperIsUnknown(t *testing.T) {
	w := httpApp(t, `
func maybeDeny(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/x" {
		http.Error(w, "no", 403)
	}
}

func alwaysDeny(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Why", "auth")
	http.Error(w, "no", 403)
}

func viaMaybe(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			maybeDeny(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func viaAlways(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			alwaysDeny(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}
`)
	want(t, w.classify(t, "viaMaybe", "net_http"), "unknown", true, "helper denies on some paths only")
	want(t, w.classify(t, "viaAlways", "net_http"), "denies", true, "")
}

func TestUnmodelledConstructsAreUnknown(t *testing.T) {
	w := httpApp(t, `
func check(w http.ResponseWriter, r *http.Request) string {
	http.Error(w, "no", 401)
	return ""
}

func labelled(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	outer:
		for _, p := range []string{"a", "b"} {
			for range p {
				if p == "" {
					continue outer
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func labelledHandler(w http.ResponseWriter, r *http.Request) {
outer:
	for _, p := range []string{"a"} {
		for range p {
			continue outer
		}
	}
}

func switchInit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch v := check(w, r); v {
		case "":
			return
		}
		next.ServeHTTP(w, r)
	})
}

func benignInit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch v := r.Header.Get("X-Mode"); v {
		case "a":
			println(v)
		}
		next.ServeHTTP(w, r)
	})
}
`)
	want(t, w.classify(t, "labelled", "net_http"), "unknown", false, "labelled control flow is not modelled")
	want(t, w.classify(t, "switchInit", "net_http"), "unknown", false, "call in a loop or switch header is not modelled")
	want(t, w.classify(t, "benignInit", "net_http"), "never_denies", false, "")
	if got := w.handler(t, "labelledHandler", "net_http"); got != "unknown" {
		t.Fatalf("handler with labelled flow = %q", got)
	}
}

func TestGinWriterWithoutAbortDoesNotStopTheChain(t *testing.T) {
	g := ginApp(t, `
func writerReturn(c *gin.Context) {
	if c.GetHeader("Authorization") == "" {
		c.JSON(401, gin.H{"error": "no"})
		return
	}
	c.Next()
}

func abortJSON(c *gin.Context) {
	if c.GetHeader("Authorization") == "" {
		c.AbortWithStatusJSON(401, gin.H{"error": "no"})
		return
	}
	c.Next()
}

func writerThenAbort(c *gin.Context) {
	if c.GetHeader("Authorization") == "" {
		c.JSON(401, gin.H{"error": "no"})
		c.Abort()
		return
	}
	c.Next()
}

func writerOther(c *gin.Context) {
	if c.Request.Method == "TRACE" {
		c.JSON(403, gin.H{"error": "no"})
		return
	}
	c.Next()
}

func writerFallsOff(c *gin.Context) {
	if c.GetHeader("Authorization") == "" {
		c.JSON(401, gin.H{"error": "no"})
	}
}

func writerHandler(c *gin.Context) {
	if c.GetHeader("Authorization") == "" {
		c.JSON(401, gin.H{"error": "no"})
		return
	}
}
`)
	want(t, g.classify(t, "writerReturn", "gin"), "fail_open", true, "")
	want(t, g.classify(t, "abortJSON", "gin"), "denies", true, "")
	want(t, g.classify(t, "writerThenAbort", "gin"), "denies", true, "")
	want(t, g.classify(t, "writerOther", "gin"), "unknown", false, "gin response without Abort continues the chain")
	want(t, g.classify(t, "writerFallsOff", "gin"), "fail_open", true, "")
	// a route handler that writes the 401 and returns does deny
	if got := g.handler(t, "writerHandler", "gin"); got != "denies" {
		t.Fatalf("writer-and-return handler = %q", got)
	}
}

func TestConditionalHelperOnAFallThroughPathIsUnknown(t *testing.T) {
	w := httpApp(t, `
func maybeDeny(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/x" {
		http.Error(w, "no", 403)
	}
}

func viaMaybeFall(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			maybeDeny(w, r)
		}
		next.ServeHTTP(w, r)
	})
}
`)
	want(t, w.classify(t, "viaMaybeFall", "net_http"), "unknown", true, "helper denies on some paths only")
}

func TestFiberHasNoImplicitNext(t *testing.T) {
	w := build(t, "fiber", map[string]string{
		"main.go": `package main

import "github.com/gofiber/fiber/v2"

func main() {}

func passOn(c *fiber.Ctx) error { return c.Next() }

func denies(c *fiber.Ctx) error {
	if c.Get("Authorization") == "" {
		return c.SendStatus(401)
	}
	return c.Next()
}

func noNext(c *fiber.Ctx) error {
	println(c.Get("X-Trace"))
	return nil
}

func earlyNil(c *fiber.Ctx) error {
	if c.Get("X-Skip") != "" {
		return nil
	}
	return c.Next()
}
`,
		"handlers.go": "package main\n",
	})
	want(t, w.classify(t, "passOn", "fiber"), "never_denies", false, "")
	want(t, w.classify(t, "denies", "fiber"), "denies", true, "")
	want(t, w.classify(t, "noNext", "fiber"), "unknown", false, "fiber middleware ends without Next")
	want(t, w.classify(t, "earlyNil", "fiber"), "unknown", false, "fiber middleware ends without Next")
}

const scopedWant = "deny condition is conjunctive, path-scoped or inverted"

// A deny counts as credential-tied only when every term of its condition (and of
// every enclosing condition) is credential-derived and the credential test is an
// absence or invalid test.
func TestDenyConditionPolarityAndScope(t *testing.T) {
	w := build(t, "nethttp", map[string]string{"main.go": `package main

import (
	"net/http"
	"strings"
)

func main() {}

func presenceConj(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if tok := r.Header.Get("Authorization"); tok != "" && tok != "secret" {
			http.Error(w, "no", 401)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func pathScoped(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/admin") && r.Header.Get("Authorization") == "" {
			http.Error(w, "no", 401)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func methodScoped(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			if r.Header.Get("Authorization") == "" {
				http.Error(w, "no", 401)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func elseScoped(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "OPTIONS" {
			next.ServeHTTP(w, r)
			return
		} else if r.Header.Get("Authorization") == "" {
			http.Error(w, "no", 401)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func presenceDeny(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			http.Error(w, "no", 401)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func disjunctionWithOther(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" || r.Method == "TRACE" {
			http.Error(w, "no", 401)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func basicTerms(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if user, pass, ok := r.BasicAuth(); !ok || user != "admin" || pass != "secret" {
			http.Error(w, "no", 401)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func absentOrInvalid(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := r.Header.Get("Authorization")
		if tok == "" || !strings.HasPrefix(tok, "Bearer ") || len(tok) < 8 {
			http.Error(w, "no", 401)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func validElse(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := r.Header.Get("Authorization")
		if tok != "" {
			next.ServeHTTP(w, r)
		} else {
			http.Error(w, "no", 401)
		}
	})
}

func handlerNested(w http.ResponseWriter, r *http.Request) {
	if r.Method == "POST" {
		if r.Header.Get("Authorization") == "" {
			http.Error(w, "no", 401)
			return
		}
	}
}

func handlerClean(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") == "" {
		http.Error(w, "no", 401)
		return
	}
}
`, "handlers.go": "package main\n"})
	for _, name := range []string{"presenceConj", "pathScoped", "methodScoped", "elseScoped", "presenceDeny", "disjunctionWithOther"} {
		want(t, w.classify(t, name, "net_http"), "unknown", true, scopedWant)
	}
	for _, name := range []string{"basicTerms", "absentOrInvalid", "validElse"} {
		got := w.classify(t, name, "net_http")
		if got.Behaviour != "denies" || got.Reason != "" {
			t.Fatalf("%s = %+v, want denies", name, got)
		}
	}
	if got := w.handler(t, "handlerNested", "net_http"); got != "unknown" {
		t.Fatalf("handlerNested = %q, want unknown", got)
	}
	if got := w.handler(t, "handlerClean", "net_http"); got != "denies" {
		t.Fatalf("handlerClean = %q, want denies", got)
	}
}

const passWant = "requests can pass before the credential check at main.go:"

// passLine is the line (in the generated main.go) of the first bare `return` at the
// given indent inside the function, which in these shapes is the passing branch's.
func passLine(t *testing.T, src, fn string) string {
	t.Helper()
	lines := strings.Split(httpHead+src, "\n")
	in := false
	for i, l := range lines {
		if strings.HasPrefix(l, "func "+fn+"(") {
			in = true
		}
		if in && strings.TrimSpace(l) == "return" {
			return strconv.Itoa(i + 1)
		}
	}
	t.Fatalf("no return in %s", fn)
	return ""
}

func TestPassBeforeCredentialCheckIsNotDenies(t *testing.T) {
	src := `
func options(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "OPTIONS" {
			next.ServeHTTP(w, r)
			return
		}
		if r.Header.Get("Authorization") == "" {
			http.Error(w, "no", 401)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func optional(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := r.Header.Get("Authorization")
		if tok == "" {
			next.ServeHTTP(w, r)
			return
		}
		if tok != "good" {
			http.Error(w, "x", 401)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func health(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			next.ServeHTTP(w, r)
			return
		}
		if r.Header.Get("Authorization") == "" {
			http.Error(w, "no", 401)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func normal(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			http.Error(w, "no", 401)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func errFallsThrough(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := parse(r.Header.Get("Authorization"))
		if err != nil {
			next.ServeHTTP(w, r)
			return
		}
		if r.Header.Get("Authorization") != "x" {
			http.Error(w, "no", 401)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func parse(s string) (string, error) { return s, nil }
`
	w := httpApp(t, src)
	for _, name := range []string{"options", "optional", "health"} {
		got := w.classify(t, name, "net_http")
		if got.Behaviour != "unknown" || got.Reason != passWant+passLine(t, src, name) {
			t.Fatalf("%s = %+v, want unknown with %q", name, got, passWant+passLine(t, src, name))
		}
	}
	if got := w.classify(t, "normal", "net_http"); got.Behaviour != "denies" || got.Reason != "" {
		t.Fatalf("normal = %+v, want denies", got)
	}
	// a pass inside an err branch stays the fail_open case
	if got := w.classify(t, "errFallsThrough", "net_http"); got.Behaviour != "fail_open" {
		t.Fatalf("errFallsThrough = %+v, want fail_open", got)
	}
}

func TestPassBeforeCredentialCheckGin(t *testing.T) {
	w := ginApp(t, `
func options(c *gin.Context) {
	if c.Request.Method == "OPTIONS" {
		c.Next()
		return
	}
	if c.GetHeader("Authorization") == "" {
		c.AbortWithStatus(401)
		return
	}
	c.Next()
}

func bareReturn(c *gin.Context) {
	if c.Request.URL.Path == "/health" {
		return
	}
	if c.GetHeader("Authorization") == "" {
		c.AbortWithStatus(401)
		return
	}
	c.Next()
}

func normal(c *gin.Context) {
	if c.GetHeader("Authorization") == "" {
		c.AbortWithStatus(401)
		return
	}
	c.Next()
}
`)
	for _, name := range []string{"options", "bareReturn"} {
		got := w.classify(t, name, "gin")
		if got.Behaviour != "unknown" || !strings.HasPrefix(got.Reason, passWant) {
			t.Fatalf("%s = %+v, want unknown with a pass-before-check reason", name, got)
		}
	}
	if got := w.classify(t, "normal", "gin"); got.Behaviour != "denies" || got.Reason != "" {
		t.Fatalf("normal = %+v, want denies", got)
	}
}

// A middleware whose helpers deny further down, or in a condition, is not proven to never deny.
func TestMiddlewareThatDeniesSeveralCallsDownIsUnknown(t *testing.T) {
	w := build(t, "gin", map[string]string{"main.go": `package main

import "github.com/gin-gonic/gin"

type Auth struct{}

func (a *Auth) RequireAdmin(c *gin.Context) { a.evaluateOr401(c) }
func (a *Auth) OptionalAdmin(c *gin.Context) {
	if !a.evaluate(c) {
		c.Next()
	}
}
func (a *Auth) evaluateOr401(c *gin.Context) {
	if !a.evaluate(c) {
		a.abort401(c)
	}
}
func (a *Auth) evaluate(c *gin.Context) bool {
	if c.GetHeader("X-Origin") != "" {
		a.abort401(c)
		return true
	}
	return c.GetHeader("Authorization") != ""
}
func (a *Auth) abort401(c *gin.Context) { c.AbortWithStatus(401) }
func (a *Auth) Loop(c *gin.Context)     { a.ping(c) }
func (a *Auth) ping(c *gin.Context)     { a.pong(c) }
func (a *Auth) pong(c *gin.Context)     { a.ping(c) }

func main() {}
`})
	want(t, w.classify(t, "RequireAdmin", "gin"), "unknown", false, "a helper further down may deny")
	want(t, w.classify(t, "OptionalAdmin", "gin"), "unknown", false, "a helper further down may deny")
	want(t, w.classify(t, "Loop", "gin"), "never_denies", false, "")
}

// Outside gin the chain goes on whatever a helper writes: a middleware that always calls next never denies.
func TestDenyInAHelperDoesNotStopANetHTTPChain(t *testing.T) {
	w := httpApp(t, `
func requireLogin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		check(w, r)
		next.ServeHTTP(w, r)
	})
}
func check(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") == "" {
		reject(w)
	}
}
func reject(w http.ResponseWriter) { http.Error(w, "no", 401) }
`)
	if got := w.classify(t, "requireLogin", "net_http"); got.Behaviour != "never_denies" {
		t.Fatalf("got %+v, want never_denies", got)
	}
}
