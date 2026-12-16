package tables

import (
	"strings"
	"testing"
)

func TestReadRepoTables(t *testing.T) {
	tb, err := Read("../../../../languages/go/data/go_tables.json")
	if err != nil {
		t.Fatal(err)
	}
	gin, ok := tb.Frameworks["gin"]
	if !ok {
		t.Fatal("no gin framework")
	}
	if v := gin.Verbs["GET"]; len(v.Methods) != 1 || v.Methods[0] != "GET" || v.MethodArg != nil {
		t.Fatalf("gin GET verb = %+v", v)
	}
	if v := gin.Verbs["NoRoute"]; v.PathArg != nil {
		t.Fatalf("gin NoRoute path_arg = %v, want null", *v.PathArg)
	}
	if v := gin.Verbs["Handle"]; v.PathArg == nil || *v.PathArg != 1 || v.MethodArg == nil || *v.MethodArg != 0 {
		t.Fatalf("gin Handle verb = %+v", v)
	}
	if h := tb.Frameworks["net_http"].HandlerPosition; h != "last" {
		t.Fatalf("net_http handler_position = %q", h)
	}
	if !tb.Frameworks["net_http"].PatternEmbedsMethod {
		t.Fatal("net_http pattern_embeds_method not read")
	}
	if len(tb.MiddlewareCatalog) == 0 || len(tb.AuthNameVocabulary.Names) == 0 || len(tb.BenignMiddleware) == 0 {
		t.Fatal("catalog sections empty")
	}
	for name, fw := range tb.Frameworks {
		if len(fw.ImportPaths) == 0 {
			t.Errorf("%s has no import paths", name)
		}
	}
}

func TestWatchMatchingFollowsThePythonReader(t *testing.T) {
	tb, err := Read("../../../../languages/go/data/go_tables.json")
	if err != nil {
		t.Fatal(err)
	}
	w := &tb.Watch
	for _, p := range []string{"github.com/golang-jwt/jwt", "github.com/golang-jwt/jwt/v4", "github.com/golang-jwt/jwt/v5"} {
		if _, ok := w.Call(p, "", "Parse"); !ok {
			t.Errorf("%s Parse: no row", p)
		}
	}
	for _, c := range [][3]string{{"github.com/other/jwt", "", "Parse"}, {"github.com/golang-jwt/jwt/v5", "Parser", "Parse"},
		{"github.com/golang-jwt/jwt/v5", "", "Other"}, {"", "", "Parse"}} {
		if _, ok := w.Call(c[0], c[1], c[2]); ok {
			t.Errorf("%v matched", c)
		}
	}
	if r, ok := w.Type("crypto/tls", "Config"); !ok || len(r.Rules) == 0 {
		t.Errorf("tls.Config row = %+v %v", r, ok)
	}
	if _, ok := w.Type("example.com/tls", "Config"); ok {
		t.Error("foreign tls.Config matched")
	}
	for name, want := range map[string]bool{"dbPassword": true, "API_KEY": true, "apiKey": true, "private_key": true, "AuthToken": true,
		"passwordless": false, "tokenizer": false, "keyboard": false, "": false, "count": false} {
		if got := w.IsSecretName(name); got != want {
			t.Errorf("IsSecretName(%q) = %v", name, got)
		}
	}
	if got := strings.Join(NameTokens("HTTPServerAPI_key2x"), ","); got != "http,server,api,key,2,x" {
		t.Errorf("tokens = %s", got)
	}
}

func TestWatchRowsOfTheErrorAndLoggingRules(t *testing.T) {
	tb, err := Read("../../../../languages/go/data/go_tables.json")
	if err != nil {
		t.Fatal(err)
	}
	has := func(pkg, recv, name, rule string) bool {
		r, ok := tb.Watch.Call(pkg, recv, name)
		for _, x := range r.Rules {
			if ok && x == rule {
				return true
			}
		}
		return false
	}
	for _, c := range [][4]string{
		{"golang.org/x/crypto/bcrypt", "", "CompareHashAndPassword", "GO-ERR-001"},
		{"github.com/golang-jwt/jwt/v5", "Parser", "ParseWithClaims", "GO-ERR-001"},
		{"database/sql", "Tx", "Commit", "GO-ERR-001"},
		{"github.com/gin-gonic/gin", "Context", "AbortWithStatusJSON", "GO-ERR-002"},
		{"github.com/gofiber/fiber/v2", "Ctx", "Status", "GO-ERR-002"},
		{"github.com/labstack/echo/v4", "", "New", "GO-ERR-003"},
		{"log/slog", "", "Info", "GO-LOG-003"},
		{"net/http/httputil", "", "DumpRequest", "GO-LOG-002"},
	} {
		if !has(c[0], c[1], c[2], c[3]) {
			t.Errorf("%v: no row", c)
		}
	}
	// every taint log sink is a watch row of the logging rules
	for _, s := range tb.Taint.Sinks {
		if s.Class != "log" {
			continue
		}
		recv := ""
		if s.Recv != nil {
			recv = *s.Recv
		}
		if !has(s.Pkg, recv, s.Name, "GO-LOG-002") || !has(s.Pkg, recv, s.Name, "GO-LOG-003") {
			t.Errorf("log sink %s %s %s has no watch row", s.Pkg, recv, s.Name)
		}
	}
}

func TestWatchRowsOfTheInventoryAndRequestSizeRules(t *testing.T) {
	tb, err := Read("../../../../languages/go/data/go_tables.json")
	if err != nil {
		t.Fatal(err)
	}
	has := func(pkg, recv, name, rule string) bool {
		r, ok := tb.Watch.Call(pkg, recv, name)
		for _, x := range r.Rules {
			if ok && x == rule {
				return true
			}
		}
		return false
	}
	for _, c := range [][4]string{
		{"github.com/swaggo/gin-swagger", "", "WrapHandler", "GO-INV-002"},
		{"github.com/swaggo/http-swagger/v2", "", "Handler", "GO-INV-002"},
		{"github.com/gin-gonic/gin", "RouterGroup", "StaticFile", "GO-INV-002"},
		{"net/http", "", "FileServer", "GO-INV-002"},
		{"google.golang.org/grpc/reflection", "", "Register", "GO-INV-004"},
		{"io", "", "ReadAll", "GO-RES-002"},
		{"io/ioutil", "", "ReadAll", "GO-RES-002"},
		{"encoding/json", "", "NewDecoder", "GO-RES-002"},
		{"net/http", "", "MaxBytesReader", "GO-RES-002"},
		{"net/http", "Request", "ParseMultipartForm", "GO-RES-002"},
	} {
		if !has(c[0], c[1], c[2], c[3]) {
			t.Errorf("%v: no row", c)
		}
	}
}
