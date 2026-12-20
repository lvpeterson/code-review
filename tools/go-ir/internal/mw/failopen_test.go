package mw_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/appsec-review/go-ir/internal/mw"
)

// GO-ERR-004: Result.FailOpen is true only when the error that decides the passing branch comes from a
// call that resolves, by type, to a token parse or session lookup row. A fail_open verdict without that
// proof carries null; denies and never_denies carry false; unknown carries null.

const jwtStub = `package jwt

type Token struct{ Valid bool }
type Keyfunc func(*Token) (interface{}, error)
type Claims interface{}

func Parse(s string, kf Keyfunc) (*Token, error)                  { return nil, nil }
func ParseWithClaims(s string, c Claims, kf Keyfunc) (*Token, error) { return nil, nil }
`

const sessionsStub = `package sessions

import "net/http"

type Session struct{ Values map[any]any }
type CookieStore struct{}

func NewCookieStore(keyPairs ...[]byte) *CookieStore { return &CookieStore{} }
func (s *CookieStore) Get(r *http.Request, name string) (*Session, error) { return nil, nil }
`

type modDef struct{ path, version, stub string }

func jwtMod(major string) modDef {
	return modDef{"github.com/golang-jwt/jwt/" + major, "v" + strings.TrimPrefix(major, "v") + ".0.0", jwtStub}
}

var sessMod = modDef{"github.com/gorilla/sessions", "v1.2.2", sessionsStub}

// modApp loads a module made from the fixture app base, with extra stub modules added to go.mod and the vendor tree.
func modApp(t *testing.T, base string, mods []modDef, files map[string]string) *world {
	t.Helper()
	root := repoPath(t, "tests", "fixtures", "go", "apps", base)
	gomod, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	list, _ := os.ReadFile(filepath.Join(root, "vendor", "modules.txt"))
	gm, ml := string(gomod), string(list)
	out := map[string]string{}
	for _, m := range mods {
		gm += "\nrequire " + m.path + " " + m.version + "\n"
		ml += "# " + m.path + " " + m.version + "\n## explicit; go 1.26\n" + m.path + "\n"
		out["vendor/"+m.path+"/stub.go"] = m.stub
	}
	out["go.mod"], out["vendor/modules.txt"] = gm, ml
	for k, v := range files {
		out[k] = v
	}
	return build(t, base, out)
}

func fo(r mw.Result) string {
	switch {
	case r.FailOpen == nil:
		return "null"
	case *r.FailOpen:
		return "true"
	}
	return "false"
}

func wantFO(t *testing.T, w *world, name, fw, behaviour, failOpen string) {
	t.Helper()
	got := w.classify(t, name, fw)
	if got.Behaviour != behaviour || fo(got) != failOpen {
		t.Fatalf("%s: got behaviour=%q fail_open=%s, want %q %s (%+v)", name, got.Behaviour, fo(got), behaviour, failOpen, got)
	}
}

const jwtHTTPHead = `package main

import (
	"net/http"

	"github.com/golang-jwt/jwt/v5"
)

func main() {}

func kf(*jwt.Token) (interface{}, error) { return nil, nil }

func audit(r *http.Request) error { return nil }

func parseToken(raw string) (*jwt.Token, error) { return jwt.Parse(raw, kf) }

`

func TestFailOpenHTTPProven(t *testing.T) {
	w := modApp(t, "nethttp", []modDef{jwtMod("v5")}, map[string]string{"main.go": jwtHTTPHead + `
func parseThenNext(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := r.Header.Get("Authorization")
		if raw == "" {
			http.Error(w, "no", 401)
			return
		}
		_, err := jwt.Parse(raw, kf)
		if err != nil {
			next.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func parseNoReturn(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := r.Header.Get("Authorization")
		if raw == "" {
			http.Error(w, "no", 401)
			return
		}
		_, err := jwt.Parse(raw, kf)
		if err != nil {
			http.Error(w, "bad", 401)
		}
		next.ServeHTTP(w, r)
	})
}

func errNilSetsUser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := r.Header.Get("Authorization")
		if raw == "" {
			http.Error(w, "no", 401)
			return
		}
		_, err := jwt.Parse(raw, kf)
		if err == nil {
			r.Header.Set("X-User", "u")
		}
		next.ServeHTTP(w, r)
	})
}

func namedParseErr(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := r.Header.Get("Authorization")
		if raw == "" {
			http.Error(w, "no", 401)
			return
		}
		token, parseErr := jwt.Parse(raw, kf)
		if parseErr != nil || token == nil {
			next.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func claimsParse(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := r.Header.Get("Authorization")
		if raw == "" {
			http.Error(w, "no", 401)
			return
		}
		if _, err := jwt.ParseWithClaims(raw, nil, kf); err != nil {
			next.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}
`})
	for _, n := range []string{"parseThenNext", "parseNoReturn", "errNilSetsUser", "namedParseErr", "claimsParse"} {
		wantFO(t, w, n, "net_http", "fail_open", "true")
	}
}

func TestFailOpenImportForms(t *testing.T) {
	src := func(imp, id string) string {
		return `package main

import (
	"net/http"

	` + imp + `
)

func main() {}

func kf(*` + id + `.Token) (interface{}, error) { return nil, nil }

func aliased(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := r.Header.Get("Authorization")
		if raw == "" {
			http.Error(w, "no", 401)
			return
		}
		_, err := ` + id + `.Parse(raw, kf)
		if err != nil {
			next.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}
`
	}
	a := modApp(t, "nethttp", []modDef{jwtMod("v5")}, map[string]string{"main.go": src(`jw "github.com/golang-jwt/jwt/v5"`, "jw")})
	wantFO(t, a, "aliased", "net_http", "fail_open", "true")
	b := modApp(t, "nethttp", []modDef{jwtMod("v4")}, map[string]string{"main.go": src(`"github.com/golang-jwt/jwt/v4"`, "jwt")})
	wantFO(t, b, "aliased", "net_http", "fail_open", "true")
}

func TestFailOpenNotProven(t *testing.T) {
	w := modApp(t, "nethttp", []modDef{jwtMod("v5")}, map[string]string{"main.go": jwtHTTPHead + `
func helperParse(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := r.Header.Get("Authorization")
		if raw == "" {
			http.Error(w, "no", 401)
			return
		}
		_, err := parseToken(raw)
		if err != nil {
			next.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func optionalCookie(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			http.Error(w, "no", 401)
			return
		}
		_, err := r.Cookie("session")
		if err != nil {
			next.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func shadowedErr(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := r.Header.Get("Authorization")
		if raw == "" {
			http.Error(w, "no", 401)
			return
		}
		_, err := jwt.Parse(raw, kf)
		if err != nil {
			if err := audit(r); err != nil {
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func denyNoReturnOutsideErr(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			http.Error(w, "no", 401)
		}
		next.ServeHTTP(w, r)
	})
}
`})
	wantFO(t, w, "helperParse", "net_http", "fail_open", "null")
	wantFO(t, w, "optionalCookie", "net_http", "fail_open", "null")
	wantFO(t, w, "shadowedErr", "net_http", "fail_open", "null")
	wantFO(t, w, "denyNoReturnOutsideErr", "net_http", "fail_open", "null")
}

func TestFailOpenFalseAndNull(t *testing.T) {
	w := modApp(t, "nethttp", []modDef{jwtMod("v5")}, map[string]string{"main.go": jwtHTTPHead + `
func logAccess(r *http.Request) error { return nil }

func errDenies(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := r.Header.Get("Authorization")
		if raw == "" {
			http.Error(w, "no", 401)
			return
		}
		_, err := jwt.Parse(raw, kf)
		if err != nil {
			http.Error(w, "bad", 401)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func errRedirects(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := r.Header.Get("Authorization")
		if raw == "" {
			http.Error(w, "no", 401)
			return
		}
		_, err := jwt.Parse(raw, kf)
		if err != nil {
			http.Redirect(w, r, "/login", 302)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func loggerErrThenNext(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := r.Header.Get("Authorization")
		if raw == "" {
			http.Error(w, "no", 401)
			return
		}
		if err := logAccess(r); err != nil {
			next.ServeHTTP(w, r)
			return
		}
		_, err := jwt.Parse(raw, kf)
		if err != nil {
			http.Error(w, "bad", 401)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func noDenyPath(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := jwt.Parse(r.Header.Get("Authorization"), kf)
		if err != nil {
			next.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func noNext(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	})
}
`})
	wantFO(t, w, "errDenies", "net_http", "denies", "false")
	wantFO(t, w, "errRedirects", "net_http", "denies", "false")
	wantFO(t, w, "loggerErrThenNext", "net_http", "unknown", "null")
	wantFO(t, w, "noDenyPath", "net_http", "never_denies", "false")
	wantFO(t, w, "noNext", "net_http", "unknown", "null")
}

func TestFailOpenSessionLookup(t *testing.T) {
	w := modApp(t, "nethttp", []modDef{sessMod}, map[string]string{"main.go": `package main

import (
	"net/http"

	"github.com/gorilla/sessions"
)

func main() {}

var store = sessions.NewCookieStore([]byte("k"))

func lookupThenNext(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, cerr := r.Cookie("session_id")
		if cerr != nil {
			http.Error(w, "no", 401)
			return
		}
		_, err := store.Get(r, c.Value)
		if err != nil {
			next.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}
`})
	wantFO(t, w, "lookupThenNext", "net_http", "fail_open", "true")
}

func TestFailOpenGin(t *testing.T) {
	w := modApp(t, "gin", []modDef{jwtMod("v5")}, map[string]string{"main.go": `package main

import (
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

func main() {}

func kf(*jwt.Token) (interface{}, error) { return nil, nil }

func nextInErr(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	_, err := jwt.Parse(raw, kf)
	if err != nil {
		c.Next()
		return
	}
	c.Next()
}

func abortNoReturn(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	_, err := jwt.Parse(raw, kf)
	if err != nil {
		c.AbortWithStatus(401)
	}
	c.Next()
}

func textNoReturn(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	_, err := jwt.Parse(raw, kf)
	if err != nil {
		c.String(401, "bad")
	}
	c.Next()
}

func fallsOff(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	_, err := jwt.Parse(raw, kf)
	if err != nil {
		c.String(401, "bad")
	}
}

func aborts(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	_, err := jwt.Parse(raw, kf)
	if err != nil {
		c.AbortWithStatus(401)
		return
	}
	c.Next()
}
`})
	wantFO(t, w, "nextInErr", "gin", "fail_open", "true")
	wantFO(t, w, "fallsOff", "gin", "fail_open", "true")
	wantFO(t, w, "aborts", "gin", "denies", "false")
	wantFO(t, w, "abortNoReturn", "gin", "fail_open", "null")
	wantFO(t, w, "textNoReturn", "gin", "fail_open", "true")
}

func TestFailOpenEchoFiberGrpc(t *testing.T) {
	e := modApp(t, "echo", []modDef{jwtMod("v5")}, map[string]string{"main.go": `package main

import (
	"github.com/golang-jwt/jwt/v5"
	"github.com/labstack/echo/v4"
)

func main() {}

func kf(*jwt.Token) (interface{}, error) { return nil, nil }

func echoMW(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		raw := c.Request().Header.Get("Authorization")
		if raw == "" {
			return echo.NewHTTPError(401)
		}
		_, err := jwt.Parse(raw, kf)
		if err != nil {
			return next(c)
		}
		return next(c)
	}
}
`})
	wantFO(t, e, "echoMW", "echo", "fail_open", "true")

	f := modApp(t, "fiber", []modDef{jwtMod("v5")}, map[string]string{"main.go": `package main

import (
	"github.com/gofiber/fiber/v2"
	"github.com/golang-jwt/jwt/v5"
)

func main() {}

func kf(*jwt.Token) (interface{}, error) { return nil, nil }

func fiberMW(c *fiber.Ctx) error {
	raw := c.Get("Authorization")
	if raw == "" {
		return c.SendStatus(401)
	}
	_, err := jwt.Parse(raw, kf)
	if err != nil {
		return c.Next()
	}
	return c.Next()
}
`})
	wantFO(t, f, "fiberMW", "fiber", "fail_open", "true")

	g := modApp(t, "grpcsvc", []modDef{jwtMod("v5")}, map[string]string{"main.go": `package main

import (
	"context"

	"github.com/golang-jwt/jwt/v5"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func main() {}

func kf(*jwt.Token) (interface{}, error) { return nil, nil }

func unary(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	vals := md.Get("authorization")
	if len(vals) == 0 {
		return nil, status.Error(codes.Unauthenticated, "missing credentials")
	}
	_, err := jwt.Parse(vals[0], kf)
	if err != nil {
		return handler(ctx, req)
	}
	return handler(ctx, req)
}
`, "vendor/google.golang.org/grpc/metadata/stub.go": mdStub})
	wantFO(t, g, "unary", "grpc", "fail_open", "true")
}

func TestAuthLookupRows(t *testing.T) {
	w := httpApp(t, "")
	for _, c := range []struct {
		pkg, recv, name string
		want            bool
	}{
		{"github.com/golang-jwt/jwt/v5", "", "Parse", true},
		{"github.com/golang-jwt/jwt/v4", "Parser", "ParseWithClaims", true},
		{"github.com/golang-jwt/jwt/v5", "Parser", "ParseUnverified", true},
		{"github.com/golang-jwt/jwt/v5", "", "ParseUnverified", false}, // only a method of *Parser
		{"github.com/dgrijalva/jwt-go", "", "ParseUnverified", false},
		{"github.com/coreos/go-oidc/v3/oidc", "IDTokenVerifier", "Verify", true},
		{"github.com/gorilla/sessions", "CookieStore", "Get", true},
		{"github.com/gorilla/sessions", "Store", "Get", true},
		{"github.com/golang-jwt/jwt/v5", "", "NewParser", false},
		{"github.com/gin-gonic/gin", "Context", "Get", false}, // an identity row without verified_by
		{"example.test/app", "", "Parse", false},
		{"", "", "Parse", false},
	} {
		if got := w.tb.IsAuthLookup(c.pkg, c.recv, c.name); got != c.want {
			t.Errorf("IsAuthLookup(%q, %q, %q) = %v, want %v", c.pkg, c.recv, c.name, got, c.want)
		}
	}
}

// The proof holds only on the branch that tests the lookup error, or directly after it: a later check that can
// still reject the failed token, a control statement between the lookup and its error test, a field named like
// the error variable and a taken address all lower fail_open to null. Plain fail-open shapes stay true.
func TestFailOpenProofIsLocalToTheErrorBranch(t *testing.T) {
	const (
		p    = "tok, err := jwt.Parse(raw, kf)\n\t\t"
		deny = "{\n\t\t\thttp.Error(w, \"no\", 401)\n\t\t\treturn\n\t\t}"
		logb = "{\n\t\t\tlog.Println(err)\n\t\t}"
		next = "{\n\t\t\tnext.ServeHTTP(w, r)\n\t\t\treturn\n\t\t}"
	)
	cases := []struct {
		name, body, want string
	}{
		{"logThenTokenDeny", p + "if err != nil " + logb + "\n\t\tif tok == nil || !tok.Valid " + deny, "null"},
		{"logThenErrDeny", p + "if err != nil " + logb + "\n\t\tif err != nil " + deny, "null"},
		{"logThenNilNext", p + "if err != nil " + logb + "\n\t\tif err == nil " + next + "\n\t\thttp.Error(w, \"no\", 401)\n\t\treturn", "null"},
		{"errBranchKeyCheck", p + "if err != nil {\n\t\t\tif r.Header.Get(\"X-API-Key\") == \"\" {\n\t\t\t\thttp.Error(w, \"no\", 401)\n\t\t\t\treturn\n\t\t\t}\n\t\t}", "null"},
		{"errBranchSecondParse", p + "if err != nil {\n\t\t\t_, err = jwt.Parse(r.Header.Get(\"X-Token\"), kf)\n\t\t\tif err != nil {\n\t\t\t\thttp.Error(w, \"no\", 401)\n\t\t\t\treturn\n\t\t\t}\n\t\t}", "null"},
		{"eitherTokenEnough", p + "_, err2 := jwt.Parse(r.Header.Get(\"X-Token\"), kf)\n\t\tif err != nil && err2 != nil " + deny, "null"},
		{"pathException", p + "if err != nil && r.URL.Path != \"/health\" " + deny, "null"},
		{"flagThenDeny", "ok := true\n\t\t_, err := jwt.Parse(raw, kf)\n\t\tif err != nil {\n\t\t\tok = false\n\t\t}\n\t\tif !ok " + deny, "null"},
		{"logThenSwitchDeny", p + "if err != nil " + logb + "\n\t\tswitch {\n\t\tcase tok == nil:\n\t\t\thttp.Error(w, \"no\", 401)\n\t\t\treturn\n\t\t}", "null"},
		{"logThenHelperDeny", p + "if err != nil " + logb + "\n\t\tif denied(w, tok) {\n\t\t\treturn\n\t\t}", "null"},
		{"validDeniesFirst", p + "if !tok.Valid " + deny + "\n\t\tif err != nil " + logb, "null"},
		{"ifBetween", p + "if r.Method == \"OPTIONS\" {\n\t\t\tlog.Println(\"preflight\")\n\t\t}\n\t\tif err != nil " + next, "null"},
		{"switchBetween", p + "switch r.Method {\n\t\tcase \"OPTIONS\":\n\t\t\tlog.Println(\"preflight\")\n\t\t}\n\t\tif err != nil " + next, "null"},
		{"loopBetween", p + "for i := 0; i < 1; i++ {\n\t\t\tlog.Println(i)\n\t\t}\n\t\tif err != nil " + next, "null"},
		{"fieldNamedErr", "_, err := jwt.Parse(raw, kf)\n\t\t_ = err\n\t\tst := struct{ err error }{}\n\t\tif st.err != nil " + next, "null"},
		{"addressTaken", "_, err := jwt.Parse(raw, kf)\n\t\tloadPrefs(&err)\n\t\tif err != nil " + next, "null"},
		{"continueInLoop", "for _, k := range []string{raw, raw + \"x\"} {\n\t\t\t_, err := jwt.Parse(k, kf)\n\t\t\tif err != nil {\n\t\t\t\tcontinue\n\t\t\t}\n\t\t\tnext.ServeHTTP(w, r)\n\t\t\treturn\n\t\t}\n\t\thttp.Error(w, \"no\", 401)\n\t\treturn", "null"},
		{"initElseIf", "if tok, err := jwt.Parse(raw, kf); tok == nil || !tok.Valid {\n\t\t\thttp.Error(w, \"no\", 401)\n\t\t\treturn\n\t\t} else if err != nil {\n\t\t\tlog.Println(err)\n\t\t}", "null"},
		{"initSwitch", "switch tok, err := jwt.Parse(raw, kf); {\n\t\tcase tok == nil:\n\t\t\thttp.Error(w, \"no\", 401)\n\t\t\treturn\n\t\tdefault:\n\t\t\tif err != nil {\n\t\t\t\tlog.Println(err)\n\t\t\t}\n\t\t}", "null"},
		{"publicPathParse", "if r.URL.Path == \"/public\" {\n\t\t\t_, err := jwt.Parse(raw, kf)\n\t\t\tif err != nil {\n\t\t\t\tnext.ServeHTTP(w, r)\n\t\t\t\treturn\n\t\t\t}\n\t\t}\n\t\t_, err := jwt.Parse(raw, kf)\n\t\tif err != nil {\n\t\t\thttp.Error(w, \"no\", 401)\n\t\t\treturn\n\t\t}", "null"},
		{"negatedTest", "_, err := jwt.Parse(raw, kf)\n\t\tif !(err == nil) {\n\t\t\thttp.Error(w, \"no\", 401)\n\t\t\treturn\n\t\t}", "null"},
		{"initThenNext", "if _, err := jwt.Parse(raw, kf); err != nil {\n\t\t\tnext.ServeHTTP(w, r)\n\t\t\treturn\n\t\t}", "true"},
		{"nextInErrBranch", p + "if err != nil " + next, "true"},
		{"logOnlyThenNext", p + "if err != nil " + logb, "true"},
		{"denyNoReturn", p + "if err != nil {\n\t\t\thttp.Error(w, \"bad\", 401)\n\t\t}", "true"},
		{"errNilAndValid", p + "if err == nil && tok.Valid {\n\t\t\tr.Header.Set(\"X-User\", \"u\")\n\t\t}", "true"},
		{"laterRoleCheck", p + "if err != nil " + next + "\n\t\tif r.Header.Get(\"X-Role\") != \"admin\" " + deny, "true"},
	}
	src := `package main

import (
	"log"
	"net/http"

	"github.com/golang-jwt/jwt/v5"
)

func main() {}

func kf(*jwt.Token) (interface{}, error) { return nil, nil }

func loadPrefs(e *error) {}

func denied(w http.ResponseWriter, t *jwt.Token) bool {
	if t == nil {
		http.Error(w, "no", 401)
		return true
	}
	return false
}
`
	for _, c := range cases {
		src += "\nfunc " + c.name + `(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := r.Header.Get("Authorization")
		if raw == "" {
			http.Error(w, "no", 401)
			return
		}
		` + c.body + `
		next.ServeHTTP(w, r)
	})
}
`
	}
	w := modApp(t, "nethttp", []modDef{jwtMod("v5")}, map[string]string{"main.go": src})
	for _, c := range cases {
		wantFO(t, w, c.name, "net_http", "fail_open", c.want)
	}
}

func TestFailOpenLaterCheckPerFramework(t *testing.T) {
	g := modApp(t, "gin", []modDef{jwtMod("v5")}, map[string]string{"main.go": `package main

import (
	"log"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

func main() {}

func kf(*jwt.Token) (interface{}, error) { return nil, nil }

func later(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	if err != nil {
		log.Println(err)
	}
	if tok == nil || !tok.Valid {
		c.AbortWithStatus(401)
		return
	}
	c.Next()
}
`})
	wantFO(t, g, "later", "gin", "fail_open", "null")

	e := modApp(t, "echo", []modDef{jwtMod("v5")}, map[string]string{"main.go": `package main

import (
	"log"

	"github.com/golang-jwt/jwt/v5"
	"github.com/labstack/echo/v4"
)

func main() {}

func kf(*jwt.Token) (interface{}, error) { return nil, nil }

func later(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		raw := c.Request().Header.Get("Authorization")
		if raw == "" {
			return echo.NewHTTPError(401)
		}
		tok, err := jwt.Parse(raw, kf)
		if err != nil {
			log.Println(err)
		}
		if tok == nil || !tok.Valid {
			return echo.NewHTTPError(401)
		}
		return next(c)
	}
}
`})
	wantFO(t, e, "later", "echo", "fail_open", "null")

	f := modApp(t, "fiber", []modDef{jwtMod("v5")}, map[string]string{"main.go": `package main

import (
	"log"

	"github.com/gofiber/fiber/v2"
	"github.com/golang-jwt/jwt/v5"
)

func main() {}

func kf(*jwt.Token) (interface{}, error) { return nil, nil }

func later(c *fiber.Ctx) error {
	raw := c.Get("Authorization")
	if raw == "" {
		return c.SendStatus(401)
	}
	tok, err := jwt.Parse(raw, kf)
	if err != nil {
		log.Println(err)
	}
	if tok == nil || !tok.Valid {
		return c.SendStatus(401)
	}
	return c.Next()
}
`})
	wantFO(t, f, "later", "fiber", "fail_open", "null")

	r := modApp(t, "grpcsvc", []modDef{jwtMod("v5")}, map[string]string{"main.go": `package main

import (
	"context"
	"log"

	"github.com/golang-jwt/jwt/v5"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func main() {}

func kf(*jwt.Token) (interface{}, error) { return nil, nil }

func later(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	vals := md.Get("authorization")
	if len(vals) == 0 {
		return nil, status.Error(codes.Unauthenticated, "missing credentials")
	}
	tok, err := jwt.Parse(vals[0], kf)
	if err != nil {
		log.Println(err)
	}
	if tok == nil || !tok.Valid {
		return nil, status.Error(codes.Unauthenticated, "bad token")
	}
	return handler(ctx, req)
}
`, "vendor/google.golang.org/grpc/metadata/stub.go": mdStub})
	wantFO(t, r, "later", "grpc", "fail_open", "null")
}

// G1: in gin a return without Abort does not stop the chain, so it reaches the next handler.
const ginReturnHead = `package main

import (
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

func main() {}

func kf(*jwt.Token) (interface{}, error) { return nil, nil }

func audit(c *gin.Context) error { return nil }

type failer interface{ Fail(c *gin.Context) }

var fl failer

func denyHelper(c *gin.Context) { c.AbortWithStatus(401) }

func gate(c *gin.Context) {
	if c.GetHeader("Authorization") == "" {
		c.AbortWithStatus(401)
		return
	}
}

`

func TestFailOpenGinReturnWithoutAbort(t *testing.T) {
	w := modApp(t, "gin", []modDef{jwtMod("v5")}, map[string]string{"main.go": ginReturnHead + `
func errReturn(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	_, err := jwt.Parse(raw, kf)
	if err != nil {
		return
	}
	c.Next()
}

func errJSONReturn(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	_, err := jwt.Parse(raw, kf)
	if err != nil {
		c.JSON(401, gin.H{"e": "bad"})
		return
	}
	c.Next()
}

func errReturnOther(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	err := audit(c)
	if err != nil {
		return
	}
	c.Next()
}

func neverAborts(c *gin.Context) {
	_, err := jwt.Parse(c.GetHeader("Authorization"), kf)
	if err != nil {
		return
	}
	c.Next()
}

func abortReturn(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	_, err := jwt.Parse(raw, kf)
	if err != nil {
		c.AbortWithStatusJSON(401, gin.H{"e": "bad"})
		return
	}
	c.Next()
}

func abortPlain(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	_, err := jwt.Parse(raw, kf)
	if err != nil {
		c.Abort()
		c.JSON(401, gin.H{})
		return
	}
	c.Next()
}

func abortError(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	_, err := jwt.Parse(raw, kf)
	if err != nil {
		c.AbortWithError(401, err)
		return
	}
	c.Next()
}

func helperAbort(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	_, err := jwt.Parse(raw, kf)
	if err != nil {
		denyHelper(c)
		return
	}
	c.Next()
}

func unresolvedHelper(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	_, err := jwt.Parse(raw, kf)
	if err != nil {
		fl.Fail(c)
		return
	}
	c.Next()
}

func deferredAbort(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	defer c.AbortWithStatus(401)
	_, err := jwt.Parse(raw, kf)
	if err != nil {
		return
	}
	c.Next()
}

func panics(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	_, err := jwt.Parse(raw, kf)
	if err != nil {
		panic(err)
	}
	c.Next()
}

func abortedEarlier(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	_, err := jwt.Parse(raw, kf)
	if err != nil {
		c.AbortWithStatus(401)
		if true {
			return
		}
		return
	}
	c.Next()
}

func checksAborted(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	if c.IsAborted() {
		return
	}
	_, err := jwt.Parse(raw, kf)
	if err != nil {
		c.AbortWithStatus(401)
		return
	}
	c.Next()
}

func checksAbortedHelper(c *gin.Context) {
	gate(c)
	if c.IsAborted() {
		return
	}
	c.Next()
}

func limitHelper(c *gin.Context) { c.AbortWithStatus(429) }

func abort429(c *gin.Context) {
	if c.GetHeader("X-Limit") != "" {
		c.AbortWithStatus(429)
		return
	}
	c.Next()
}

func abort429Helper(c *gin.Context) {
	if c.GetHeader("X-Limit") != "" {
		limitHelper(c)
		return
	}
	c.Next()
}

func skipOptions(c *gin.Context) {
	if c.Request.Method == "OPTIONS" {
		return
	}
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	c.Next()
}
`})
	wantFO(t, w, "errReturn", "gin", "fail_open", "true")
	wantFO(t, w, "errJSONReturn", "gin", "fail_open", "true")
	// an error that is not a credential lookup: never a proven fail-open
	if got := w.classify(t, "errReturnOther", "gin"); got.FailOpen != nil && *got.FailOpen {
		t.Fatalf("errReturnOther: proven fail-open %+v", got)
	}
	wantFO(t, w, "neverAborts", "gin", "never_denies", "false")
	wantFO(t, w, "abortReturn", "gin", "denies", "false")
	wantFO(t, w, "abortPlain", "gin", "denies", "false")
	wantFO(t, w, "abortError", "gin", "denies", "false")
	wantFO(t, w, "helperAbort", "gin", "denies", "false")
	wantFO(t, w, "unresolvedHelper", "gin", "unknown", "null")
	// a deferred abort falls through to Next in the model (unknown, as before): never a fail-open
	if got := w.classify(t, "deferredAbort", "gin"); got.Behaviour == "fail_open" {
		t.Fatalf("deferredAbort: %+v", got)
	}
	wantFO(t, w, "panics", "gin", "denies", "false")
	wantFO(t, w, "abortedEarlier", "gin", "denies", "false")
	wantFO(t, w, "checksAborted", "gin", "denies", "false")
	if got := w.classify(t, "checksAbortedHelper", "gin"); got.Behaviour == "fail_open" {
		t.Fatalf("checksAbortedHelper: %+v", got)
	}
	// an abort with a status that is not an auth deny (429) still stops the chain: as before, not never_denies
	wantFO(t, w, "abort429", "gin", "unknown", "null")
	wantFO(t, w, "abort429Helper", "gin", "unknown", "null")
	// a skip that is not an error or an auth failure is no definite finding
	if got := w.classify(t, "skipOptions", "gin"); got.Behaviour == "fail_open" && got.FailOpen != nil && *got.FailOpen {
		t.Fatalf("skipOptions: definite finding %+v", got)
	}
}

// G1: outside gin a return without next stops the request, so the same shape is unchanged.
func TestFailOpenReturnWithoutNextOutsideGin(t *testing.T) {
	h := modApp(t, "nethttp", []modDef{jwtMod("v5")}, map[string]string{"main.go": jwtHTTPHead + `
func errReturn(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := r.Header.Get("Authorization")
		if raw == "" {
			http.Error(w, "no", 401)
			return
		}
		_, err := jwt.Parse(raw, kf)
		if err != nil {
			return
		}
		next.ServeHTTP(w, r)
	})
}
`})
	wantFO(t, h, "errReturn", "net_http", "denies", "false")
	wantFO(t, h, "errReturn", "chi", "denies", "false")

	e := modApp(t, "echo", []modDef{jwtMod("v5")}, map[string]string{"main.go": `package main

import (
	"github.com/golang-jwt/jwt/v5"
	"github.com/labstack/echo/v4"
)

func main() {}

func kf(*jwt.Token) (interface{}, error) { return nil, nil }

func errReturn(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		raw := c.Request().Header.Get("Authorization")
		if raw == "" {
			return echo.NewHTTPError(401)
		}
		_, err := jwt.Parse(raw, kf)
		if err != nil {
			return nil
		}
		return next(c)
	}
}
`})
	wantFO(t, e, "errReturn", "echo", "denies", "false")
}

const ginG1Fix = `package main

import (
	"context"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

func kf(*jwt.Token) (interface{}, error) { return nil, nil }

func audit(c *gin.Context) error { return nil }

func validTok(raw string) bool { return raw != "" }

func h(c *gin.Context) {}

var errBad error

type lib interface {
	NewAuth() gin.HandlerFunc
	Check(c *gin.Context) bool
	Fail(c *gin.Context)
}

var L lib

type respFail interface{ Fail(code int) }

type libGin struct {
	respFail
	C *gin.Context
}

func logVia(ctx context.Context) { _ = ctx }

func failVia(c *gin.Context) { L.Fail(c) }

func checkAuth(c *gin.Context) bool {
	if c.GetHeader("X-Key") == "" {
		c.AbortWithStatus(401)
		return false
	}
	return true
}

func gate(c *gin.Context) {
	if c.GetHeader("Authorization") == "" {
		c.AbortWithStatus(401)
		return
	}
}

func errReturn(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	_, err := jwt.Parse(raw, kf)
	if err != nil {
		return
	}
	c.Next()
}

func errJSONReturn(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	_, err := jwt.Parse(raw, kf)
	if err != nil {
		c.JSON(401, gin.H{"e": "bad"})
		return
	}
	c.Next()
}

func factoryErrReturn() gin.HandlerFunc {
	return func(c *gin.Context) {
		raw := c.GetHeader("Authorization")
		if raw == "" {
				c.AbortWithStatus(401)
				return
		}
		_, err := jwt.Parse(raw, kf)
		if err != nil {
			return
		}
		c.Next()
	}
}

func factoryNoNext() gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.GetHeader("Authorization") == "" {
			c.AbortWithStatus(401)
			return
		}
	}
}

func factoryDelegates() gin.HandlerFunc {
	return L.NewAuth()
}

func factoryHeld() gin.HandlerFunc {
	f := func(c *gin.Context) {
		if c.GetHeader("Authorization") == "" {
			c.AbortWithStatus(401)
			return
		}
	}
	return f
}

func factoryNamed() gin.HandlerFunc {
	return gate
}

func closureDeny(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	_, err := jwt.Parse(raw, kf)
	deny := func(m string) { c.AbortWithStatusJSON(401, gin.H{"e": m}) }
	if err != nil {
		deny("x")
		return
	}
	c.Next()
}

func closureDenyOnly(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	_, err := jwt.Parse(raw, kf)
	deny := func(m string) { c.AbortWithStatusJSON(401, gin.H{"e": m}) }
	if err != nil {
		deny("x")
		return
	}
	c.Next()
}

func deferAbort(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	_, err := jwt.Parse(raw, kf)
	defer func() {
		if err != nil {
			c.AbortWithStatus(401)
		}
	}()
	if err != nil {
		return
	}
	c.Next()
}

func closureLogs(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	_, err := jwt.Parse(raw, kf)
	logf := func(m string) { println(m) }
	if err != nil {
		logf("x")
		return
	}
	c.Next()
}

func condHelper(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	if !L.Check(c) {
		return
	}
	c.Next()
}

func switchHelper(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	switch {
	case !L.Check(c):
		return
	}
	c.Next()
}

func condHelperHeader(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	if !L.Check(c) && c.GetHeader("X-Key") == "" {
		return
	}
	c.Next()
}

func condResolved(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	if !checkAuth(c) {
		return
	}
	c.Next()
}

func condHelperOnly(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	_ = raw
	if !L.Check(c) {
		return
	}
	c.Next()
}

func failViaHelper(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	_, err := jwt.Parse(raw, kf)
	if err != nil {
		failVia(c)
		return
	}
	c.Next()
}

func wrapperFail(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	_, err := jwt.Parse(raw, kf)
	if err != nil {
		g := libGin{C: c}
		g.Fail(401)
		return
	}
	c.Next()
}

func ctxOnly(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	_, err := jwt.Parse(raw, kf)
	if err != nil {
		logVia(c.Request.Context())
		return
	}
	c.Next()
}

func nestedAbort(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	_, err := jwt.Parse(raw, kf)
	if err != nil {
		if err == errBad {
			c.AbortWithStatusJSON(419, gin.H{})
		} else {
			c.AbortWithStatusJSON(400, gin.H{})
		}
		return
	}
	c.Next()
}

func nestedAbortOnly(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	_, err := jwt.Parse(raw, kf)
	if err != nil {
		if err == errBad {
			c.AbortWithStatusJSON(419, gin.H{})
		} else {
			c.AbortWithStatusJSON(400, gin.H{})
		}
		return
	}
	c.Next()
}

func orAborted(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	_, err := jwt.Parse(raw, kf)
	if err != nil || c.IsAborted() {
		return
	}
	c.Next()
}

func tokInvalid(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	if err != nil {
		c.AbortWithStatus(401)
		return
	}
	if !tok.Valid {
		return
	}
	c.Next()
}

func validFn(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	if !validTok(raw) {
		return
	}
	c.Next()
}

func auditErr(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	err := audit(c)
	if err != nil {
		return
	}
	c.Next()
}

func validReturn(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	if err != nil {
		c.AbortWithStatus(401)
		return
	}
	if tok.Valid {
		return
	}
	c.Next()
}

func optionsReturn(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	if c.Request.Method == "OPTIONS" {
		return
	}
	c.Next()
}

func main() {
	r := gin.Default()
	r.GET("/errReturn", errReturn, h)
	r.GET("/errJSONReturn", errJSONReturn, h)
	r.GET("/factoryErrReturn", factoryErrReturn(), h)
	r.GET("/factoryNoNext", factoryNoNext(), h)
	r.GET("/factoryDelegates", factoryDelegates(), h)
	r.GET("/factoryHeld", factoryHeld(), h)
	r.GET("/factoryNamed", factoryNamed(), h)
	r.GET("/closureDeny", closureDeny, h)
	r.GET("/closureDenyOnly", closureDenyOnly, h)
	r.GET("/deferAbort", deferAbort, h)
	r.GET("/closureLogs", closureLogs, h)
	r.GET("/condHelper", condHelper, h)
	r.GET("/switchHelper", switchHelper, h)
	r.GET("/condHelperHeader", condHelperHeader, h)
	r.GET("/condResolved", condResolved, h)
	r.GET("/condHelperOnly", condHelperOnly, h)
	r.GET("/failViaHelper", failViaHelper, h)
	r.GET("/wrapperFail", wrapperFail, h)
	r.GET("/ctxOnly", ctxOnly, h)
	r.GET("/nestedAbort", nestedAbort, h)
	r.GET("/nestedAbortOnly", nestedAbortOnly, h)
	r.GET("/orAborted", orAborted, h)
	r.GET("/tokInvalid", tokInvalid, h)
	r.GET("/validFn", validFn, h)
	r.GET("/auditErr", auditErr, h)
	r.GET("/validReturn", validReturn, h)
	r.GET("/optionsReturn", optionsReturn, h)
}
`

// G1 fix round 1: an abort the analysis cannot read gives unknown, never a definite fail-open or a never_denies.
// The same shapes and results as test_front_end_gin_unreadable_abort_is_unknown in the front end tests.
func TestFailOpenGinUnreadableAbortIsUnknown(t *testing.T) {
	w := modApp(t, "gin", []modDef{jwtMod("v5")}, map[string]string{"main.go": ginG1Fix})
	for _, c := range []struct{ name, behaviour, failOpen string }{
		{"errReturn", "fail_open", "true"},
		{"errJSONReturn", "fail_open", "true"},
		{"factoryErrReturn", "fail_open", "true"},
		{"factoryNoNext", "unknown", "null"},
		{"factoryDelegates", "unknown", "null"},
		{"factoryHeld", "unknown", "null"},
		{"factoryNamed", "unknown", "null"},
		{"closureDeny", "unknown", "null"},
		{"closureDenyOnly", "unknown", "null"},
		{"deferAbort", "unknown", "null"},
		{"closureLogs", "fail_open", "true"},
		{"condHelper", "unknown", "null"},
		{"switchHelper", "unknown", "null"},
		{"condHelperHeader", "unknown", "null"},
		{"condResolved", "unknown", "null"},
		{"condHelperOnly", "unknown", "null"},
		{"failViaHelper", "unknown", "null"},
		{"wrapperFail", "unknown", "null"},
		{"ctxOnly", "fail_open", "true"},
		{"nestedAbort", "denies", "false"},
		{"nestedAbortOnly", "unknown", "null"},
		{"orAborted", "fail_open", "true"},
		{"tokInvalid", "fail_open", "null"},
		{"validFn", "fail_open", "null"},
		{"auditErr", "fail_open", "null"},
		{"validReturn", "denies", "false"},
		{"optionsReturn", "denies", "false"},
	} {
		wantFO(t, w, c.name, "gin", c.behaviour, c.failOpen)
	}
}

const ginG1Fix2 = `package main

import (
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

var errBad error

type lib interface {
	Check(c *gin.Context) error
	Checks(c *gin.Context) []bool
	Fail(c *gin.Context)
}

var L lib

func kf(*jwt.Token) (interface{}, error) { return nil, nil }

func run(f func()) { f() }

func expired(t *jwt.Token) bool { return t == nil }

func h(c *gin.Context) {}

func checkAuth(c *gin.Context) bool {
	if c.GetHeader("X-Key") == "" {
		c.AbortWithStatus(401)
		return false
	}
	return true
}

func methodValue(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	deny := c.AbortWithStatusJSON
	if err != nil {
		deny(401, gin.H{})
		return
	}
	c.Next()
}

func methodValueArg(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	if err != nil {
		run(c.Abort)
		return
	}
	c.Next()
}

func callback(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	if err != nil {
		run(func() { c.AbortWithStatus(401) })
		return
	}
	c.Next()
}

func typeSwitchHead(c *gin.Context) {
	switch L.Check(c).(type) {
	case nil:
	default:
		return
	}
	c.Next()
}

func rangeHead(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	for _, ok := range L.Checks(c) {
		if !ok {
			return
		}
	}
	c.Next()
}

func handedThenOpen(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	if raw == "x" {
		L.Fail(c)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	if err != nil {
		c.Next()
		return
	}
	c.Next()
}

func checkThenOpen(c *gin.Context) {
	if !checkAuth(c) {
		return
	}
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	if err != nil {
		c.Next()
		return
	}
	c.Next()
}

func handedThenDeny(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	if raw == "x" {
		L.Fail(c)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	if err != nil {
		c.AbortWithStatus(401)
		return
	}
	c.Next()
}

func switchErr(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	switch {
	case err != nil:
		return
	}
	c.Next()
}

func switchErrTag(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	switch err {
	case nil:
		c.Set("u", tok)
	case errBad:
		return
	}
	c.Next()
}

func switchInvalid(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	if err != nil {
		c.AbortWithStatus(401)
		return
	}
	switch {
	case !tok.Valid:
		return
	}
	c.Next()
}

func switchDenies(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	switch {
	case err != nil:
		c.AbortWithStatus(401)
		return
	}
	c.Next()
}

func expiredReturn(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	if err != nil {
		c.AbortWithStatus(401)
		return
	}
	if expired(tok) {
		return
	}
	c.Next()
}

func main() {
	r := gin.New()
	r.GET("/methodValue", methodValue, h)
	r.GET("/methodValueArg", methodValueArg, h)
	r.GET("/callback", callback, h)
	r.GET("/typeSwitchHead", typeSwitchHead, h)
	r.GET("/rangeHead", rangeHead, h)
	r.GET("/handedThenOpen", handedThenOpen, h)
	r.GET("/checkThenOpen", checkThenOpen, h)
	r.GET("/handedThenDeny", handedThenDeny, h)
	r.GET("/switchErr", switchErr, h)
	r.GET("/switchErrTag", switchErrTag, h)
	r.GET("/switchInvalid", switchInvalid, h)
	r.GET("/switchDenies", switchDenies, h)
	r.GET("/expiredReturn", expiredReturn, h)
}
`

// G1 fix round 2: aborts held as values or handed over in a type switch or range header, an open path beside an
// unreadable one, and error tests in a switch. Same shapes as test_front_end_gin_g1_round_two.
func TestFailOpenGinG1RoundTwo(t *testing.T) {
	w := modApp(t, "gin", []modDef{jwtMod("v5")}, map[string]string{"main.go": ginG1Fix2})
	for _, c := range []struct{ name, behaviour, failOpen string }{
		{"methodValue", "unknown", "null"},
		{"methodValueArg", "unknown", "null"},
		{"callback", "unknown", "null"},
		{"typeSwitchHead", "unknown", "null"},
		{"rangeHead", "unknown", "null"},
		{"handedThenOpen", "fail_open", "true"},
		{"checkThenOpen", "fail_open", "true"},
		{"handedThenDeny", "unknown", "null"},
		{"switchErr", "fail_open", "null"},
		{"switchErrTag", "fail_open", "null"},
		{"switchInvalid", "fail_open", "null"},
		{"switchDenies", "denies", "false"},
		{"expiredReturn", "fail_open", "null"},
	} {
		wantFO(t, w, c.name, "gin", c.behaviour, c.failOpen)
	}
}

const ginG1Fix3 = `package main

import (
	"log"

	L "example.com/closed/lib"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

var keys []string

type denier struct{ fail func() }
type job struct{}

func (job) IsAborted() bool { return true }

var theJob job
var errc chan error

func h(c *gin.Context)                           {}
func kf(*jwt.Token) (interface{}, error)         { return nil, nil }
func unauthorized(err error)                     { panic(err) }
func same(c *gin.Context) *gin.Context           { return c }

func okFieldVal(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	d := denier{fail: c.Abort}
	if err != nil {
		d.fail()
		return
	}
	c.Next()
}

func okFieldOnly(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	d := denier{fail: c.Abort}
	if raw == "" {
		d.fail()
		return
	}
	c.Next()
}

func okMapVal(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	m := map[string]func(){"x": c.Abort}
	if err != nil {
		m["x"]()
		return
	}
	c.Next()
}

func okNestedValue(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	mk := func() func() { return c.Abort }
	if err != nil {
		mk()()
		return
	}
	c.Next()
}

func okClosureInner(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	deny := func() {
		d := c.Abort
		d()
	}
	if err != nil {
		deny()
		return
	}
	c.Next()
}

func okVarCtx(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	var ctx = c
	if err != nil {
		L.Fail(ctx)
		return
	}
	c.Next()
}

func okReturnCtx(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	if err != nil {
		L.Fail(same(c))
		return
	}
	c.Next()
}

func okRangeChecks(c *gin.Context) {
	for _, f := range []func() bool{func() bool { c.AbortWithStatus(401); return false }} {
		if !f() {
			return
		}
	}
	c.Next()
}

func okSelectHead(c *gin.Context) {
	select {
	case ok := <-L.Results(c):
		if !ok {
			return
		}
	}
	c.Next()
}

func okSelectPre(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	select {
	case err := <-L.Errs(c):
		if err != nil {
			return
		}
	}
	c.Next()
}

func okGoto(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	if raw == "" || err != nil {
		goto deny
	}
	c.Next()
	return
deny:
	c.AbortWithStatus(401)
}

func okFieldNoRet(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	d := denier{fail: c.Abort}
	if raw == "" {
		d.fail()
	} else {
		c.Next()
	}
}

func okPanicHelper(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	if err != nil {
		unauthorized(err)
		return
	}
	c.Next()
}

func okLogPanic(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	if err != nil {
		log.Panicln(err)
		return
	}
	c.Next()
}

func okDenyNoRet(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	deny := func() { c.AbortWithStatus(401) }
	if raw == "" {
		deny()
	} else {
		c.Next()
	}
}

func okDenyNoRetErr(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	deny := func() { c.AbortWithStatus(401) }
	if err != nil {
		deny()
	} else {
		c.Next()
	}
}

func okElse400(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	if err != nil {
		c.AbortWithStatus(400)
	} else {
		c.Next()
	}
}

func badNextThenAbort(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if c.Param("pub") != "" {
		c.Next()
		c.AbortWithStatus(500)
		return
	}
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	if err != nil {
		c.AbortWithStatus(401)
		return
	}
	c.Next()
}

func badJobAborted(c *gin.Context) {
	if theJob.IsAborted() {
		return
	}
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	if err != nil {
		c.AbortWithStatus(401)
		return
	}
	c.Next()
}

func badCopyAbort(c *gin.Context) {
	if c.Param("pub") != "" {
		c.Copy().AbortWithStatus(500)
		return
	}
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	if err != nil {
		c.AbortWithStatus(401)
		return
	}
	c.Next()
}

func badGoAbort500(c *gin.Context) {
	if c.Param("pub") != "" {
		go c.AbortWithStatus(500)
		return
	}
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	if err != nil {
		c.AbortWithStatus(401)
		return
	}
	c.Next()
}

func badNextIsAborted(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if c.Param("pub") != "" {
		c.Next()
		if c.IsAborted() {
			return
		}
		return
	}
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	if err != nil {
		c.AbortWithStatus(401)
		return
	}
	c.Next()
}

func badFieldPlusLog(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	d := denier{fail: c.Abort}
	if raw == "x" {
		d.fail()
		return
	}
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	if err != nil {
		log.Println(err)
	}
	c.Next()
}

func badRecoverLogEnd(c *gin.Context) {
	defer func() {
		if r := recover(); r != nil {
			c.AbortWithStatus(500)
		}
	}()
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	if err != nil {
		log.Println(err)
	}
}

func badClosureLogEnd(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	deny := func() { c.AbortWithStatus(401) }
	if raw == "x" {
		deny()
		return
	}
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	if err != nil {
		log.Println(err)
	}
}

func badNeverRecover(c *gin.Context) {
	defer func() {
		if r := recover(); r != nil {
			c.AbortWithStatus(401)
		}
	}()
	raw := c.GetHeader("Authorization")
	c.Set("u", raw)
	c.Next()
}

func badNever(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		log.Println("no token")
	}
	c.Next()
}

func badSelectErr(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	select {
	case err := <-errc:
		if err != nil {
			return
		}
	default:
	}
	c.Next()
}

func main() {
	r := gin.New()
	r.GET("/okFieldVal", okFieldVal, h)
	r.GET("/okFieldOnly", okFieldOnly, h)
	r.GET("/okMapVal", okMapVal, h)
	r.GET("/okNestedValue", okNestedValue, h)
	r.GET("/okClosureInner", okClosureInner, h)
	r.GET("/okVarCtx", okVarCtx, h)
	r.GET("/okReturnCtx", okReturnCtx, h)
	r.GET("/okRangeChecks", okRangeChecks, h)
	r.GET("/okSelectHead", okSelectHead, h)
	r.GET("/okSelectPre", okSelectPre, h)
	r.GET("/okGoto", okGoto, h)
	r.GET("/okFieldNoRet", okFieldNoRet, h)
	r.GET("/okPanicHelper", okPanicHelper, h)
	r.GET("/okLogPanic", okLogPanic, h)
	r.GET("/okDenyNoRet", okDenyNoRet, h)
	r.GET("/okDenyNoRetErr", okDenyNoRetErr, h)
	r.GET("/okElse400", okElse400, h)
	r.GET("/badNextThenAbort", badNextThenAbort, h)
	r.GET("/badJobAborted", badJobAborted, h)
	r.GET("/badCopyAbort", badCopyAbort, h)
	r.GET("/badGoAbort500", badGoAbort500, h)
	r.GET("/badNextIsAborted", badNextIsAborted, h)
	r.GET("/badFieldPlusLog", badFieldPlusLog, h)
	r.GET("/badRecoverLogEnd", badRecoverLogEnd, h)
	r.GET("/badClosureLogEnd", badClosureLogEnd, h)
	r.GET("/badNeverRecover", badNeverRecover, h)
	r.GET("/badNever", badNever, h)
	r.GET("/badSelectErr", badSelectErr, h)
}
`

// G1 fix round 3: aborts kept in a field, map or inner closure, select heads, goto, panics, and aborts that prove
// nothing (after Next, on a copy, in a goroutine, on another type). Same shapes as test_front_end_gin_g1_round_three.
func TestFailOpenGinG1RoundThree(t *testing.T) {
	w := modApp(t, "gin", []modDef{jwtMod("v5")}, map[string]string{"main.go": ginG1Fix3})
	for _, c := range []struct{ name, behaviour, failOpen string }{
		{"okFieldVal", "unknown", "null"},
		{"okFieldOnly", "unknown", "null"},
		{"okMapVal", "unknown", "null"},
		{"okNestedValue", "unknown", "null"},
		{"okClosureInner", "unknown", "null"},
		{"okVarCtx", "unknown", "null"},
		{"okReturnCtx", "unknown", "null"},
		{"okRangeChecks", "unknown", "null"},
		{"okSelectHead", "unknown", "null"},
		{"okSelectPre", "unknown", "null"},
		{"okGoto", "unknown", "null"},
		{"okFieldNoRet", "unknown", "null"},
		{"okPanicHelper", "unknown", "null"},
		{"okLogPanic", "unknown", "null"},
		{"okDenyNoRet", "unknown", "null"},
		{"okDenyNoRetErr", "unknown", "null"},
		{"okElse400", "denies", "false"},
		{"badNextThenAbort", "unknown", "null"},
		{"badJobAborted", "unknown", "null"},
		{"badCopyAbort", "unknown", "null"},
		{"badGoAbort500", "unknown", "null"},
		{"badNextIsAborted", "unknown", "null"},
		{"badFieldPlusLog", "fail_open", "true"},
		{"badRecoverLogEnd", "fail_open", "true"},
		{"badClosureLogEnd", "fail_open", "true"},
		{"badNeverRecover", "never_denies", "false"},
		{"badNever", "never_denies", "false"},
		{"badSelectErr", "fail_open", "null"},
	} {
		wantFO(t, w, c.name, "gin", c.behaviour, c.failOpen)
	}
}
