package object

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

const nullRespSrc = `package app

import (
	"encoding/json"
	"net/http"
)

type User struct {
	Name         string
	PasswordHash string
}
type Env struct {
	Code int
	Data any
}
type Page[T any] struct{ Items []T }
type Plain struct {
	A int
	B []string
}
type Wrap struct{ In Plain }
type Inner struct{ X any }
type Outer struct{ I Inner }
type L0 struct{ N L1 }
type L1 struct{ N L2 }
type L2 struct{ N L3 }
type L3 struct{ N L4 }
type L4 struct{ X any }
type Err struct{ E error }

func load() *User { return &User{} }

func writeJSON(w http.ResponseWriter, v any) { json.NewEncoder(w).Encode(v) }

func ViaHelper(w http.ResponseWriter, r *http.Request)   { writeJSON(w, load()) }
func AnonKnown(w http.ResponseWriter, r *http.Request)   { json.NewEncoder(w).Encode(struct{ U *User }{load()}) }
func AnonAny(w http.ResponseWriter, r *http.Request)     { json.NewEncoder(w).Encode(struct{ D any }{load()}) }
func EnvAny(w http.ResponseWriter, r *http.Request)      { json.NewEncoder(w).Encode(Env{Data: load()}) }
func PageUser(w http.ResponseWriter, r *http.Request)    { json.NewEncoder(w).Encode(Page[User]{}) }
func PageAny(w http.ResponseWriter, r *http.Request)     { json.NewEncoder(w).Encode(Page[any]{}) }
func NestedAny(w http.ResponseWriter, r *http.Request)   { json.NewEncoder(w).Encode(Outer{}) }
func TooDeep(w http.ResponseWriter, r *http.Request)     { json.NewEncoder(w).Encode(L0{}) }
func ErrField(w http.ResponseWriter, r *http.Request)    { json.NewEncoder(w).Encode(Err{}) }
func PlainOK(w http.ResponseWriter, r *http.Request)     { json.NewEncoder(w).Encode(Plain{}) }
func WrapOK(w http.ResponseWriter, r *http.Request)      { json.NewEncoder(w).Encode(Wrap{}) }
func Strings(w http.ResponseWriter, r *http.Request)     { json.NewEncoder(w).Encode(map[string]string{"a": "b"}) }
func Constants(w http.ResponseWriter, r *http.Request) {
	e := json.NewEncoder(w)
	e.Encode("text")
	e.Encode(42)
	e.Encode(map[string]any{"ok": true, "n": 1})
	e.Encode([]string{"a"})
}
func JustError(w http.ResponseWriter, err error) { json.NewEncoder(w).Encode(err) }
`

func TestNullTypeResponses(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{"go.mod": "module example.test/nr\n\ngo 1.22\n", "a.go": nullRespSrc} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	rn := runDir(t, dir)
	const m = "example.test/nr."
	got := map[string][]string{}
	for _, r := range rn.res.Responses {
		ty := "-"
		if r.Type != nil {
			ty = strings.TrimPrefix(*r.Type, m)
		}
		got[short(r.Function)] = append(got[short(r.Function)], ty)
	}
	for _, v := range got {
		sort.Strings(v)
	}
	want := map[string]string{
		"writeJSON": "-",           // interface parameter: the type cannot be named
		"AnonKnown": "User",        // anonymous struct: its field is followed
		"AnonAny":   "-",           // anonymous struct with an any field
		"EnvAny":    "-,Env",       // known envelope, any field
		"PageUser":  "Page,User",   // generic envelope resolved through its type arguments
		"PageAny":   "-,Page",      // generic envelope with an unresolved argument
		"NestedAny": "-,Outer",     // any field two levels below
		"TooDeep":   "L0",          // the any field is four levels down
		"ErrField":  "Err",         // an error field holds no stored struct
		"PlainOK":   "Plain",
		"WrapOK":    "Wrap",
		"Strings":   "",
		"Constants": "",
		"JustError": "",
	}
	for fn, w := range want {
		if g := strings.Join(got[fn], ","); g != w {
			t.Errorf("%s: responses %q, want %q", fn, g, w)
		}
	}
	for fn := range got {
		if _, ok := want[fn]; !ok {
			t.Errorf("unexpected responses in %s: %v", fn, got[fn])
		}
	}
}
