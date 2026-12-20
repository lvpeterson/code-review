package watch

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/appsec-review/go-ir/internal/facts"
	"github.com/appsec-review/go-ir/internal/load"
	"github.com/appsec-review/go-ir/internal/tables"
)

func hermetic(t *testing.T) {
	t.Helper()
	t.Setenv("GOPROXY", "off")
	t.Setenv("GOTOOLCHAIN", "local")
	t.Setenv("GOFLAGS", "")
	t.Setenv("GOENV", "off")
	t.Setenv("GOMODCACHE", t.TempDir())
}

// extraCalls are watch.calls rows a test adds to the catalog (method rows, which the shipped catalog
// does not have yet); loadTables reads them instead of the shipped rows and the test clears them.
var extraCalls []map[string]any

func loadTables(t *testing.T) *tables.Tables {
	t.Helper()
	path := filepath.Join("..", "..", "..", "..", "languages", "go", "data", "go_tables.json")
	if len(extraCalls) > 0 {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		w := doc["watch"].(map[string]any)
		rows := []any{} // only the test's rows: the shipped table grows with every rule
		for _, r := range extraCalls {
			rows = append(rows, r)
		}
		w["calls"] = rows
		raw, _ = json.Marshal(doc)
		path = filepath.Join(t.TempDir(), "tables.json")
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	tb, err := tables.Read(path)
	if err != nil {
		t.Fatal(err)
	}
	return tb
}

const jwtStub = `package jwt

type Token struct{ Method any }
type Keyfunc func(*Token) (any, error)

func Parse(s string, k Keyfunc, opts ...any) (*Token, error) { return nil, nil }
`

const bcryptStub = `package bcrypt

func GenerateFromPassword(p []byte, cost int) ([]byte, error) { return nil, nil }
`

// stubs are the third-party packages a source may import; each is vendored as a module of its own.
var stubs = map[string]string{
	"github.com/golang-jwt/jwt/v5": jwtStub,
	"github.com/golang-jwt/jwt":    jwtStub,
	"golang.org/x/crypto/bcrypt":   bcryptStub,
}

type out struct {
	calls []facts.Call
	comps []facts.Composite
	cmps  []facts.Compare
	asg   []facts.Assign
}

// runFiles writes a module with the given files (path -> source; main.go gets package main) and the
// third-party stubs named in vendor, loads it and runs the emitter.
func runFiles(t *testing.T, files map[string]string, vendor ...string) out {
	t.Helper()
	hermetic(t)
	root := t.TempDir()
	put := func(rel, body string) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	gomod := "module example.test/w\n\ngo 1.26\n"
	var mods strings.Builder
	if len(vendor) > 0 {
		gomod += "\nrequire (\n"
		for _, v := range vendor {
			ver := "v1.0.0"
			if strings.HasSuffix(v, "/v5") {
				ver = "v5.0.0"
			}
			gomod += "\t" + v + " " + ver + "\n"
			fmt.Fprintf(&mods, "# %s %s\n## explicit; go 1.26\n%s\n", v, ver, v)
			put("vendor/"+v+"/stub.go", stubs[v])
		}
		gomod += ")\n"
		put("vendor/modules.txt", mods.String())
	}
	put("go.mod", gomod)
	for rel, body := range files {
		put(rel, body)
	}
	prog, err := load.Load(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	var o out
	o.calls, o.comps, o.cmps, o.asg = Run(prog, loadTables(t))
	return o
}

func one(t *testing.T, src string, vendor ...string) out {
	t.Helper()
	return runFiles(t, map[string]string{"main.go": src}, vendor...)
}

func asJSON(o out) string {
	b, _ := json.Marshal(o.calls)
	c, _ := json.Marshal(o.comps)
	d, _ := json.Marshal(o.cmps)
	e, _ := json.Marshal(o.asg)
	return string(b) + string(c) + string(d) + string(e)
}

func constOf(v facts.Value) string {
	if v.Const == nil {
		return "<nil>"
	}
	return fmt.Sprint(v.Const)
}

func compNamed(o out, name string) []facts.Composite {
	var r []facts.Composite
	for _, c := range o.comps {
		if c.TypeName == name {
			r = append(r, c)
		}
	}
	return r
}

func TestTLSConfigShapes(t *testing.T) {
	cases := []struct {
		name, src, field, want string
	}{
		{"literal", `package main
import "crypto/tls"
func main() { _ = &tls.Config{InsecureSkipVerify: true} }`, "InsecureSkipVerify", "true"},
		{"named const", `package main
import "crypto/tls"
const skip = true
func main() { _ = &tls.Config{InsecureSkipVerify: skip} }`, "InsecureSkipVerify", "true"},
		{"version const", `package main
import "crypto/tls"
func main() { _ = tls.Config{MinVersion: tls.VersionTLS10} }`, "MinVersion", "769"},
		{"package var", `package main
import "crypto/tls"
var skip = true
func main() { _ = tls.Config{InsecureSkipVerify: skip} }`, "InsecureSkipVerify", "true"},
		{"package var assigned elsewhere", `package main
import "crypto/tls"
var skip = true
func init() { skip = false }
func main() { _ = tls.Config{InsecureSkipVerify: skip} }`, "InsecureSkipVerify", "<nil>"},
		{"parameter", `package main
import "crypto/tls"
func mk(skip bool) *tls.Config { return &tls.Config{InsecureSkipVerify: skip} }
func main() { mk(true) }`, "InsecureSkipVerify", "<nil>"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			o := one(t, c.src)
			cs := compNamed(o, "Config")
			if len(cs) != 1 {
				t.Fatalf("got %d composites: %+v", len(cs), o.comps)
			}
			f := cs[0]
			if f.Resolution != "type" || f.Origin != "literal" || f.Pkg == nil || *f.Pkg != "crypto/tls" {
				t.Fatalf("composite = %+v", f)
			}
			if got := constOf(f.Fields[c.field]); got != c.want {
				t.Fatalf("%s const = %s, want %s (%+v)", c.field, got, c.want, f.Fields[c.field])
			}
		})
	}
}

func TestFieldAssignmentAfterConstruction(t *testing.T) {
	o := one(t, `package main
import "crypto/tls"
func main() {
	cfg := &tls.Config{}
	cfg.InsecureSkipVerify = true
}`)
	cs := compNamed(o, "Config")
	if len(cs) != 2 {
		t.Fatalf("composites: %+v", o.comps)
	}
	lit, as := cs[0], cs[1]
	if lit.Origin != "literal" || lit.Var == nil || *lit.Var != "cfg" {
		t.Fatalf("literal = %+v", lit)
	}
	if as.Origin != "assign" || as.Var == nil || *as.Var != "cfg" || len(as.Fields) != 1 ||
		constOf(as.Fields["InsecureSkipVerify"]) != "true" || as.Resolution != "type" || as.Line != 5 {
		t.Fatalf("assign = %+v", as)
	}
	if as.Function == nil || !strings.HasSuffix(*as.Function, ".main") {
		t.Fatalf("function = %v", as.Function)
	}
}

func TestNestedCompositesEachGetAFact(t *testing.T) {
	o := one(t, `package main
import ("crypto/tls"; "net/http")
func main() {
	_ = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
}`)
	if len(o.comps) != 2 {
		t.Fatalf("composites: %+v", o.comps)
	}
	tr, cfg := compNamed(o, "Transport")[0], compNamed(o, "Config")[0]
	if tr.Fields["TLSClientConfig"].Kind != "composite" || cfg.Var == nil || *cfg.Var != "TLSClientConfig" {
		t.Fatalf("transport = %+v, config var = %v", tr, cfg.Var)
	}
}

func TestPackageVariableConstant(t *testing.T) {
	src := `package main
import "crypto/aes"
var key = []byte("k1")
func main() { aes.NewCipher(key) }`
	o := one(t, src)
	if len(o.calls) != 1 || constOf(o.calls[0].Args[0]) != "k1" || o.calls[0].Args[0].Kind != "const" {
		t.Fatalf("calls: %+v", o.calls)
	}
	o = one(t, `package main
import "crypto/aes"
var key = []byte("k1")
func init() { key = []byte("k2") }
func main() { aes.NewCipher(key) }`)
	if len(o.calls) != 1 || o.calls[0].Args[0].Const != nil {
		t.Fatalf("assigned var: %+v", o.calls)
	}
	o = one(t, `package main
import "crypto/aes"
var key = []byte("k1")
func main() { k := &key; _ = k; aes.NewCipher(key) }`)
	if o.calls[0].Args[0].Const != nil {
		t.Fatalf("address-taken var: %+v", o.calls)
	}
	o = one(t, `package main
import "crypto/aes"
func main() { aes.NewCipher([]byte("lit")) }`)
	if constOf(o.calls[0].Args[0]) != "lit" {
		t.Fatalf("conversion: %+v", o.calls)
	}
}

func TestLocalVariableConstant(t *testing.T) {
	const pre = "package main\nimport (\"crypto/aes\"; \"crypto/rand\"; \"io\"; \"hash\"; \"crypto/hmac\"; \"crypto/sha256\")\n" +
		"var _ = rand.Reader\nvar _ io.Reader\nvar _ hash.Hash\nvar _ = hmac.New\nvar _ = sha256.New\n"
	cases := []struct{ name, body, want string }{
		{"short var bytes", `key := []byte("k1"); aes.NewCipher(key)`, "k1"},
		{"short var string converted", `key := "k2"; aes.NewCipher([]byte(key))`, "k2"},
		{"var decl", `var key = []byte("k3"); aes.NewCipher(key)`, "k3"},
		{"var decl typed", `var key []byte = []byte("k4"); aes.NewCipher(key)`, "k4"},
		{"from a constant", `const c = "k5"; key := []byte(c); aes.NewCipher(key)`, "k5"},
		{"from another local", `a := "k6"; key := []byte(a); aes.NewCipher(key)`, "k6"},
		{"reassigned", `key := []byte("k7"); key = []byte("other"); aes.NewCipher(key)`, ""},
		{"address taken", `key := []byte("k8"); p := &key; _ = p; aes.NewCipher(key)`, ""},
		{"index assigned", `key := []byte("k9"); key[0] = 1; aes.NewCipher(key)`, ""},
		{"index incremented", `key := []byte("k10"); key[0]++; aes.NewCipher(key)`, ""},
		{"filled by rand.Read", `key := []byte("k11"); rand.Read(key); aes.NewCipher(key)`, ""},
		{"filled by io.ReadFull", `key := []byte("k12"); io.ReadFull(rand.Reader, key); aes.NewCipher(key)`, ""},
		{"copy destination", `key := []byte("k13"); copy(key, []byte("zz")); aes.NewCipher(key)`, ""},
		{"closure writes it", `key := []byte("k14"); f := func() { key = nil }; f(); aes.NewCipher(key)`, ""},
		{"closure fills it", `key := []byte("k15"); f := func() { rand.Read(key) }; f(); aes.NewCipher(key)`, ""},
		{"parameter", `aes.NewCipher(p)`, ""},
		{"from a call", `key := mk(); aes.NewCipher(key)`, ""},
		{"range variable", `for _, key := range [][]byte{[]byte("k16")} { aes.NewCipher(key) }`, ""},
		{"shadowed copy is its own variable", `key := []byte("k17"); { key := mk(); _ = key }; aes.NewCipher(key)`, "k17"},
		{"hmac key", `key := []byte("k18"); hmac.New(sha256.New, key)`, "k18"},
	}
	for _, c := range cases {
		src := pre + "func mk() []byte { return nil }\nfunc main() { var p []byte; _ = p; " + c.body + " }\n"
		o := one(t, src)
		var arg *facts.Value
		for i := range o.calls {
			n := o.calls[i].Name
			if n == "NewCipher" || n == "New" && o.calls[i].Pkg != nil && *o.calls[i].Pkg == "crypto/hmac" {
				if a := o.calls[i].Args; len(a) > 0 {
					arg = &a[len(a)-1]
				}
			}
		}
		if arg == nil {
			t.Fatalf("%s: no call: %+v", c.name, o.calls)
		}
		got := ""
		if arg.Const != nil {
			got = constOf(*arg)
		}
		if got != c.want || (c.want != "" && arg.Kind != "const") {
			t.Errorf("%s: const = %q kind %s, want %q", c.name, got, arg.Kind, c.want)
		}
	}
}

func TestPackageVariableFromAnotherPackage(t *testing.T) {
	o := runFiles(t, map[string]string{
		"main.go": `package main
import ("crypto/aes"; "example.test/w/conf")
func main() { aes.NewCipher(conf.Key) }`,
		"conf/conf.go": `package conf
var Key = []byte("shared")`,
	})
	if len(o.calls) != 1 || constOf(o.calls[0].Args[0]) != "shared" {
		t.Fatalf("calls: %+v", o.calls)
	}
}

func TestBcryptCost(t *testing.T) {
	o := one(t, `package main
import "golang.org/x/crypto/bcrypt"
func main() { bcrypt.GenerateFromPassword([]byte("p"), 8) }`, "golang.org/x/crypto/bcrypt")
	if len(o.calls) != 1 || constOf(o.calls[0].Args[1]) != "8" || o.calls[0].Resolution != "type" {
		t.Fatalf("calls: %+v", o.calls)
	}
}

func TestErrorIgnored(t *testing.T) {
	src := `package main
import "crypto/rand"
func main() {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	rand.Read(b)
	if _, err := rand.Read(b); err != nil { return }
	n, err := rand.Read(b)
	_, _ = n, err
	go rand.Read(b)
	defer rand.Read(b)
	_, e2 := rand.Read(b)
	_ = e2
	n2, _ := rand.Read(b)
	_ = n2
}`
	o := one(t, src)
	want := []bool{true, true, false, false, true, true, false, true}
	if len(o.calls) != len(want) {
		t.Fatalf("calls: %d", len(o.calls))
	}
	for i, c := range o.calls {
		if c.ErrorIgnored != want[i] {
			t.Errorf("call %d (line %d) error_ignored = %v, want %v", i, c.Line, c.ErrorIgnored, want[i])
		}
	}
	if !o.calls[4].InGo || !o.calls[5].Deferred || o.calls[0].InGo {
		t.Errorf("go/defer flags: %+v %+v", o.calls[4], o.calls[5])
	}
	if got := o.calls[2].AssignedTo; len(got) != 2 || got[0] != "_" || got[1] != "err" {
		t.Errorf("assigned_to = %v", got)
	}
	// the one-result form of the brief does not type-check, and still counts as ignored
	o = one(t, `package main
import "crypto/rand"
func main() { b := make([]byte, 4); _ = rand.Read(b) }`)
	if len(o.calls) != 1 || !o.calls[0].ErrorIgnored {
		t.Fatalf("calls: %+v", o.calls)
	}
}

func TestErrorText(t *testing.T) {
	o := one(t, `package main
import ("errors"; "fmt"; "net/http")
type myErr struct{}
func (*myErr) Error() string { return "x" }
func h(w http.ResponseWriter, r *http.Request) {
	err := errors.New("x")
	http.Error(w, err.Error(), 500)
	http.Error(w, fmt.Sprintf("%v", err), 500)
	http.Error(w, "failed: "+err.Error(), 500)
	http.Error(w, fmt.Sprintf("n=%d", 3), 500)
	http.Error(w, "plain", 500)
	http.Error(w, fmt.Sprintf("%s", &myErr{}), 500)
	http.Error(w, fmt.Sprintf("%d", err), 500)
}
func main() {}`)
	want := []bool{true, true, true, false, false, true, false}
	if len(o.calls) != len(want) {
		t.Fatalf("calls: %d", len(o.calls))
	}
	for i, c := range o.calls {
		if got := c.Args[1].ErrorText; got != want[i] {
			t.Errorf("call %d (line %d) error_text = %v, want %v (%s)", i, c.Line, got, want[i], c.Args[1].Text)
		}
		if c.Args[0].ErrorText || c.Args[2].ErrorText {
			t.Errorf("call %d: other args flagged", i)
		}
	}
	if c := o.calls[0]; c.Pkg == nil || *c.Pkg != "net/http" || c.Name != "Error" || c.Resolution != "type" {
		t.Errorf("call = %+v", c)
	}
}

func TestCompares(t *testing.T) {
	o := one(t, `package main
func main() {
	token, expected, count := "a", "b", 1
	if token == expected {}
	if count == 3 {}
	if token != "x" {}
	if count != len(expected) {}
}`)
	if len(o.cmps) != 2 {
		t.Fatalf("compares: %+v", o.cmps)
	}
	c := o.cmps[0]
	if c.Op != "==" || c.Line != 4 || c.Left.Names[0] != "token" || c.Right.Names[0] != "expected" || c.Resolution != "type" {
		t.Fatalf("compare = %+v", c)
	}
	if o.cmps[1].Op != "!=" || constOf(o.cmps[1].Right) != "x" {
		t.Fatalf("compare 2 = %+v", o.cmps[1])
	}
}

func TestSecretNameTokens(t *testing.T) {
	tb := loadTables(t)
	for _, n := range []string{"dbPassword", "API_KEY", "signingSecret", "apiKey", "private_key", "AuthToken", "HMACKey", "userDSN", "dbPass", "DB_PASS", "passphrase"} {
		if !tb.Watch.IsSecretName(n) {
			t.Errorf("%s should be a secret name", n)
		}
	}
	for _, n := range []string{"passwordless", "tokenizer", "keyboard", "", "count", "Passwords", "passport", "bypass", "compass"} {
		if tb.Watch.IsSecretName(n) {
			t.Errorf("%s should not be a secret name", n)
		}
	}
}

func TestAssigns(t *testing.T) {
	o := one(t, `package main
const apiKey = "abc123"
var dbPassword = "pw"
var jwtSecret = []byte("changeme")
var empty = ""
const (
	authToken = "t1"
	sessionToken
)
type cfg struct{ Password string }
func main() {
	secret := "s3"
	var token = "t3"
	c := cfg{Password: "p4"}
	c.Password = "p5"
	secret = os() + "x"
	_, _, _ = token, secret, c
	count := "n"
	_ = count
}
func os() string { return "" }`)
	type k struct{ target, scope, val string }
	var got []k
	for _, a := range o.asg {
		got = append(got, k{a.Target, a.Scope, constOf(a.Value)})
	}
	want := []k{{"apiKey", "package", "abc123"}, {"dbPassword", "package", "pw"}, {"jwtSecret", "package", "changeme"},
		{"authToken", "package", "t1"}, {"sessionToken", "package", "t1"}, {"secret", "local", "s3"}, {"token", "local", "t3"},
		{"Password", "field", "p4"}, {"Password", "field", "p5"}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("assigns:\n got %v\nwant %v", got, want)
	}
	if o.asg[0].Function != nil || o.asg[5].Function == nil {
		t.Fatalf("functions: %v %v", o.asg[0].Function, o.asg[5].Function)
	}
}

func TestMapWithSecretKeys(t *testing.T) {
	o := one(t, `package main
func main() {
	_ = map[string]string{"password": "x", "user": "u"}
	_ = map[string]string{"user": "u"}
}`)
	cs := compNamed(o, "map")
	if len(cs) != 1 || cs[0].Pkg != nil || constOf(cs[0].Fields["password"]) != "x" || len(cs[0].Fields) != 2 {
		t.Fatalf("composites: %+v", o.comps)
	}
}

func TestFuncLiteralArgument(t *testing.T) {
	o := one(t, `package main
import jwt "github.com/golang-jwt/jwt/v5"
func load() []byte { return nil }
func main() {
	key := load()
	jwt.Parse("t", func(t *jwt.Token) (any, error) { return key, nil })
	jwt.Parse("t", func(t *jwt.Token) (any, error) {
		return []byte("k"), nil
	})
	f := func() bool { return true }
	_ = f
}`, "github.com/golang-jwt/jwt/v5")
	if len(o.calls) != 2 {
		t.Fatalf("calls: %+v", o.calls)
	}
	a := o.calls[0].Args[1]
	if a.Kind != "func" || a.Span == nil || *a.Span != [2]int{6, 6} || a.Returns != nil {
		t.Fatalf("keyfunc = %+v", a)
	}
	if len(a.Names) != 1 || a.Names[0] != "key" {
		t.Fatalf("names = %v", a.Names)
	}
	if b := o.calls[1].Args[1]; b.Span == nil || *b.Span != [2]int{7, 9} || b.Returns == nil || fmt.Sprint(*b.Returns) != "[k nil]" {
		t.Fatalf("keyfunc 2 = %+v", b)
	}
	if o.calls[0].Pkg == nil || *o.calls[0].Pkg != "github.com/golang-jwt/jwt/v5" || o.calls[0].Resolution != "type" {
		t.Fatalf("call = %+v", o.calls[0])
	}
}

func TestReturnsOfFuncValues(t *testing.T) {
	o := one(t, `package main
import "crypto/tls"
func main() {
	_ = tls.Config{VerifyConnection: func(tls.ConnectionState) error { return nil }}
}`)
	f := o.comps[0].Fields["VerifyConnection"]
	if f.Returns == nil || fmt.Sprint(*f.Returns) != "[nil]" || f.Span == nil {
		t.Fatalf("field = %+v", f)
	}
	o = one(t, `package main
import jwt "github.com/golang-jwt/jwt/v5"
func main() { jwt.Parse("", func(*jwt.Token) (any, error) { return nil, nil }, func() bool { return true }) }`, "github.com/golang-jwt/jwt/v5")
	if r := o.calls[0].Args[2].Returns; r == nil || fmt.Sprint(*r) != "[true]" {
		t.Fatalf("returns = %+v", o.calls[0].Args[2])
	}
}

func TestUnresolvedThirdPartyIsStillEmittedByName(t *testing.T) {
	o := one(t, `package main
import old "github.com/dgrijalva/jwt-go"
func main() { old.Parse("t", nil); old.Other("x") }`)
	if len(o.calls) != 1 {
		t.Fatalf("calls: %+v", o.calls)
	}
	c := o.calls[0]
	if c.Resolution != "name" || c.Pkg == nil || *c.Pkg != "github.com/dgrijalva/jwt-go" || c.Name != "Parse" {
		t.Fatalf("call = %+v", c)
	}
	// the version element is ignored by the row, in the code as in the table
	o = one(t, `package main
import "github.com/golang-jwt/jwt/v4"
func main() { jwt.Parse("t", nil) }`)
	if len(o.calls) != 1 || o.calls[0].Resolution != "name" || *o.calls[0].Pkg != "github.com/golang-jwt/jwt/v4" {
		t.Fatalf("calls: %+v", o.calls)
	}
}

func TestDotImportAndAlias(t *testing.T) {
	o := one(t, `package main
import . "crypto/tls"
import j "github.com/golang-jwt/jwt/v5"
func main() {
	_ = Config{InsecureSkipVerify: true}
	j.Parse("t", nil)
}`, "github.com/golang-jwt/jwt/v5")
	if len(compNamed(o, "Config")) != 1 || len(o.calls) != 1 {
		t.Fatalf("comps %+v calls %+v", o.comps, o.calls)
	}
	// a dot import that did not resolve
	o = one(t, `package main
import . "github.com/dgrijalva/jwt-go"
func main() { Parse("t", nil) }`)
	if len(o.calls) != 1 || o.calls[0].Resolution != "name" {
		t.Fatalf("calls: %+v", o.calls)
	}
}

func TestUntypedPartsStillEmit(t *testing.T) {
	// the file does not type-check (undefined names), the watched literal and call are still found
	o := one(t, `package main
import ("crypto/tls"; "net/http")
func main() {
	_ = tls.Config{InsecureSkipVerify: true, RootCAs: missing}
	http.Error(w, undefinedFn(), 500)
}`)
	if len(o.comps) != 1 || len(o.calls) != 1 {
		t.Fatalf("comps %+v calls %+v", o.comps, o.calls)
	}
	if constOf(o.comps[0].Fields["InsecureSkipVerify"]) != "true" {
		t.Fatalf("field: %+v", o.comps[0].Fields)
	}
}

func TestTestFilesTestdataAndGeneratedAreSkipped(t *testing.T) {
	body := func(pkg string) string {
		return "package " + pkg + "\nimport \"crypto/tls\"\nvar _ = tls.Config{InsecureSkipVerify: true}\nconst apiKey = \"abc123\"\n"
	}
	o := runFiles(t, map[string]string{
		"main.go":           "package main\nfunc main() {}\n",
		"main_test.go":      body("main"),
		"x_test.go":         body("main_test"),
		"testdata/a/a.go":   body("a"),
		"gen.go":            "// Code generated by tool. DO NOT EDIT.\n\n" + body("main"),
		"vendor_skip/ok.go": body("vendor_skip"),
	})
	if len(o.comps) != 1 || o.comps[0].File != "vendor_skip/ok.go" || len(o.asg) != 1 {
		t.Fatalf("comps %+v asg %+v", o.comps, o.asg)
	}
}

func TestFileWithTestsIsEmittedOnce(t *testing.T) {
	o := runFiles(t, map[string]string{
		"main.go": `package main
import "crypto/tls"
var c = tls.Config{InsecureSkipVerify: true}
func main() {}`,
		"main_test.go": `package main
import "testing"
func TestX(t *testing.T) { _ = c }`,
		"p/p.go": `package p
import "crypto/aes"
func F(k []byte) { aes.NewCipher(k) }`,
		"p/p_test.go": `package p
import "testing"
func TestF(t *testing.T) { F(nil) }`,
		"p/q_test.go": `package p_test
import "testing"
func TestG(t *testing.T) {}`,
	})
	if len(o.comps) != 1 || len(o.calls) != 1 {
		t.Fatalf("comps %+v calls %+v", o.comps, o.calls)
	}
}

func TestOutputIsDeterministicAndSorted(t *testing.T) {
	files := map[string]string{
		"b.go": "package main\nimport \"crypto/aes\"\nfunc b(k []byte) { aes.NewCipher(k); aes.NewCipher(k) }\n",
		"a.go": "package main\nimport \"crypto/aes\"\nfunc a(k []byte) { aes.NewCipher(k) }\nfunc main() {}\n",
	}
	a, b := runFiles(t, files), runFiles(t, files)
	if asJSON(a) != asJSON(b) || len(a.calls) != 3 || a.calls[0].File != "a.go" {
		t.Fatalf("calls: %+v", a.calls)
	}
}

func TestClosureLine(t *testing.T) {
	o := one(t, `package main
import "crypto/aes"
func main() {
	f := func() {
		aes.NewCipher(nil)
	}
	f()
}
var g = func() { aes.NewCipher(nil) }`)
	if len(o.calls) != 2 {
		t.Fatalf("calls: %+v", o.calls)
	}
	if c := o.calls[0]; c.ClosureLine == nil || *c.ClosureLine != 4 || c.Function == nil {
		t.Fatalf("closure call = %+v", c)
	}
	if c := o.calls[1]; c.ClosureLine == nil || *c.ClosureLine != 9 || c.Function != nil {
		t.Fatalf("package closure call = %+v", c)
	}
}

func callsNamed(o out, name string) []facts.Call {
	var r []facts.Call
	for _, c := range o.calls {
		if c.Name == name {
			r = append(r, c)
		}
	}
	return r
}

func TestPackageSliceWrittenAtRunTimeIsNotConst(t *testing.T) {
	cases := []struct {
		name, body string
		want       string
	}{
		{"rand.Read", `func init() { rand.Read(key) }`, "<nil>"},
		{"copy", `func init() { copy(key, []byte("zz")) }`, "<nil>"},
		{"index assign", `func init() { key[0] = 1 }`, "<nil>"},
		{"append first arg", `func init() { _ = append(key[:0], 1) }`, "<nil>"},
		{"other call", `func fill(b []byte) {}
func init() { fill(key) }`, "<nil>"},
		{"slice passed", `func fill(b []byte) {}
func init() { fill(key[:2]) }`, "<nil>"},
		{"only the watched call", ``, "k1"},
		{"len and conversion are reads", `func init() { _ = len(key); _ = string(key) }`, "k1"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			o := one(t, `package main
import ("crypto/aes"; "crypto/rand")
var key = []byte("k1")
var _ = rand.Reader
`+c.body+`
func main() { aes.NewCipher(key) }`)
			cs := callsNamed(o, "NewCipher")
			if len(cs) != 1 || constOf(cs[0].Args[0]) != c.want {
				t.Fatalf("const = %v, want %s (%+v)", constOf(cs[0].Args[0]), c.want, cs)
			}
		})
	}
	// a string is a value: passing it to a call cannot change it
	o := one(t, `package main
import "crypto/aes"
var pw = "p"
func use(string) {}
func main() { use(pw); aes.NewCipher([]byte(pw)) }`)
	if cs := callsNamed(o, "NewCipher"); len(cs) != 1 || constOf(cs[0].Args[0]) != "p" {
		t.Fatalf("string var: %+v", cs)
	}
}

func TestWatchedFunctionAsValue(t *testing.T) {
	o := one(t, `package main
import ("crypto/rand"; "github.com/golang-jwt/jwt/v5")
func main() {
	parse := jwt.Parse
	parse("t", nil)
	var f = rand.Read
	f(nil)
	g := (rand.Read)
	_ = g
	rand.Read(nil)
}`, "github.com/golang-jwt/jwt/v5")
	if len(o.calls) != 4 {
		t.Fatalf("calls: %+v", o.calls)
	}
	byLine := map[int]facts.Call{}
	for _, c := range o.calls {
		byLine[c.Line] = c
	}
	for line, as := range map[int]string{4: "parse", 6: "f", 8: "g"} {
		c, ok := byLine[line]
		if !ok || c.Resolution != "name" || len(c.Args) != 0 || c.ErrorIgnored || len(c.AssignedTo) != 1 || c.AssignedTo[0] != as {
			t.Errorf("line %d: %+v", line, c)
		}
	}
	if c := byLine[10]; c.Resolution != "type" || len(c.Args) != 1 {
		t.Errorf("direct call: %+v", c)
	}
	if c := byLine[4]; c.Pkg == nil || *c.Pkg != "github.com/golang-jwt/jwt/v5" || c.Name != "Parse" {
		t.Errorf("jwt value: %+v", c)
	}
}

func TestErrorTextWrappedAndFormatted(t *testing.T) {
	cases := []struct {
		expr string
		want bool
	}{
		{`strings.TrimSpace(err.Error())`, true},
		{`string([]byte(err.Error()))`, true},
		{`strings.ToLower(err.Error())`, true},
		{`fmt.Sprintf("%[1]v", err)`, true},
		{`fmt.Sprintf("%[2]s %[1]d", 1, err)`, true},
		{`fmt.Sprintf("%q", err)`, true},
		{`fmt.Sprintf(format, err)`, true},
		{`fmt.Sprintf(err.Error())`, true},
		{`strconv.Itoa(len(err.Error()))`, true},
		{`err.Error()[:3]`, true},
		{`fmt.Sprintf("%d", err)`, false},
		{`fmt.Sprintf("100%%v", err)`, false},
		{`fmt.Sprintf("n=%d", 3)`, false},
		{`strings.TrimSpace("plain")`, false},
		{`strings.ToLower(name)`, false},
	}
	var b strings.Builder
	b.WriteString(`package main
import ("errors"; "fmt"; "net/http"; "strconv"; "strings")
var format = os()
func os() string { return "" }
var name = "n"
var _ = strconv.Itoa
var _ = fmt.Sprint
var _ = strings.ToLower
func h(w http.ResponseWriter, err error) {
	_ = errors.New
`)
	for _, c := range cases {
		b.WriteString("	http.Error(w, " + c.expr + ", 500)\n")
	}
	b.WriteString("}\nfunc main() {}")
	o := one(t, b.String())
	hs := callsNamed(o, "Error")
	if len(hs) != len(cases) {
		t.Fatalf("calls: %d", len(hs))
	}
	for i, c := range hs {
		if got := c.Args[1].ErrorText; got != cases[i].want {
			t.Errorf("%s: error_text = %v, want %v", cases[i].expr, got, cases[i].want)
		}
	}
}

func TestFieldAssignmentOnUnresolvedWatchedLiteral(t *testing.T) {
	o := one(t, `package main
import tls "crypto/tls/v2"
func main() {
	cfg := &tls.Config{}
	cfg.InsecureSkipVerify = true
	other := 1
	_ = other
}`)
	cs := compNamed(o, "Config")
	if len(cs) != 2 {
		t.Fatalf("composites: %+v", o.comps)
	}
	as := cs[1]
	if as.Origin != "assign" || as.Resolution != "name" || as.Var == nil || *as.Var != "cfg" || as.Pkg == nil || *as.Pkg != "crypto/tls/v2" ||
		constOf(as.Fields["InsecureSkipVerify"]) != "true" || as.Line != 5 {
		t.Fatalf("assign = %+v", as)
	}
}

func TestMethodRowOnUnresolvedReceiver(t *testing.T) {
	extraCalls = []map[string]any{
		{"pkg": "github.com/x/sessions", "recv": "Session", "name": "Save", "rules": []string{"go-test"}},
		{"pkg": "github.com/x/sessions", "recv": "Store", "name": "Save", "rules": []string{"go-test"}},
	}
	t.Cleanup(func() { extraCalls = nil })
	o := one(t, `package main
import "github.com/x/sessions"
func param(s *sessions.Session) { s.Save() }
func lit() { s := &sessions.Session{}; s.Save() }
func other(s *sessions.Other) { s.Save() }
func unknown() { x := mystery(); x.Save() }
func main() {}`)
	var lines []int
	for _, c := range callsNamed(o, "Save") {
		if c.Resolution != "name" || c.Pkg == nil || *c.Pkg != "github.com/x/sessions" || c.Recv == nil {
			t.Fatalf("call = %+v", c)
		}
		lines = append(lines, c.Line)
		if (c.Line == 3 || c.Line == 4) && *c.Recv != "Session" {
			t.Errorf("line %d recv = %s", c.Line, *c.Recv)
		}
	}
	// param and lit: the Session row only; other: none; unknown: both rows
	want := []int{3, 4, 6, 6}
	if fmt.Sprint(lines) != fmt.Sprint(want) {
		t.Fatalf("lines = %v, want %v", lines, want)
	}
}

func TestMethodRowAliasedAndPromotedReceivers(t *testing.T) {
	extraCalls = []map[string]any{
		{"pkg": "github.com/x/sessions", "recv": "Session", "name": "Save", "rules": []string{"go-test"}},
	}
	t.Cleanup(func() { extraCalls = nil })
	o := one(t, `package main
import "github.com/x/sessions"
type Sess = sessions.Session
type Local struct{}
type S struct{ *sessions.Session }
type Store struct{}
func (Store) Save() error { return nil }
type Plain struct{ n int }
func alias(s *Sess) { s.Save() }
func local(s *Local) { s.Save() }
func promoted(s S) { s.Save() }
func promotedPtr(s *S) { s.Save() }
func store(s Store) { s.Save() }
func plain(s Plain) { s.Save() }
func main() {}`)
	var lines []int
	for _, c := range callsNamed(o, "Save") {
		if c.Resolution != "name" || c.Recv == nil || *c.Recv != "Session" {
			t.Fatalf("call = %+v", c)
		}
		lines = append(lines, c.Line)
	}
	// alias, promoted, promotedPtr emit; local and plain (no such method), store (resolved method) do not
	want := []int{9, 11, 12}
	if fmt.Sprint(lines) != fmt.Sprint(want) {
		t.Fatalf("lines = %v, want %v", lines, want)
	}
}
