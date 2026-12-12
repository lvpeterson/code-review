package object

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

const unseenKit = `package kit

import "time"

type Env struct {
	Code int
	Data any
}
type Page[T any] struct{ Items []T }
type Plain struct {
	ID   int
	Name string
	At   time.Time
}
type Nest struct{ P Plain }
type Deep struct{ E Env }
`

const unseenSrc = `package app

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"example.test/kit"
)

type H map[string]any

type User struct {
	Name         string
	PasswordHash string
}
type Stamp struct {
	At   time.Time
	Name string
}
type Dto struct {
	Name string
	Tags []string
	P    kit.Plain
}

var sink map[string]any
var sinkS []any

type holder struct{ m map[string]any }

func load() *User { return &User{} }

func fill(m map[string]any)    { m["u"] = load() }
func fillS(s []any)            { s[0] = load() }
func keep(m map[string]any)    { sink = m }
func enc(w http.ResponseWriter, v any) { json.NewEncoder(w).Encode(v) }

// ---- R8: structs of packages outside the module and outside the standard library ----
func KitEnv(w http.ResponseWriter, r *http.Request)  { json.NewEncoder(w).Encode(kit.Env{Data: load()}) }
func KitEnvP(w http.ResponseWriter, r *http.Request) { json.NewEncoder(w).Encode(&kit.Env{Data: load()}) }
func KitDeep(w http.ResponseWriter, r *http.Request) { json.NewEncoder(w).Encode(kit.Deep{}) }
func KitPageAny(w http.ResponseWriter, r *http.Request) {
	json.NewEncoder(w).Encode(kit.Page[any]{})
}
func KitPlain(w http.ResponseWriter, r *http.Request) { json.NewEncoder(w).Encode(kit.Plain{}) }
func KitNest(w http.ResponseWriter, r *http.Request)  { json.NewEncoder(w).Encode(kit.Nest{}) }
func KitPageUser(w http.ResponseWriter, r *http.Request) {
	json.NewEncoder(w).Encode(kit.Page[User]{})
}
func TimeField(w http.ResponseWriter, r *http.Request) { json.NewEncoder(w).Encode(Stamp{}) }
func ProjectDto(w http.ResponseWriter, r *http.Request) {
	json.NewEncoder(w).Encode(Dto{})
}

// ---- R9: a literal whose contents cannot all be seen ----
func MapToCall(w http.ResponseWriter, r *http.Request) {
	h := map[string]any{"a": 1}
	fill(h)
	json.NewEncoder(w).Encode(h)
}
func MapStored(w http.ResponseWriter, r *http.Request) {
	h := map[string]any{"a": 1}
	sink = h
	json.NewEncoder(w).Encode(h)
}
func MapStoredCall(w http.ResponseWriter, r *http.Request) {
	h := map[string]any{"a": 1}
	keep(h)
	json.NewEncoder(w).Encode(h)
}
func MapInStruct(w http.ResponseWriter, r *http.Request) {
	h := map[string]any{"a": 1}
	x := &holder{m: h}
	_ = x
	json.NewEncoder(w).Encode(h)
}
func MapClosure(w http.ResponseWriter, r *http.Request) {
	h := map[string]any{"a": 1}
	f := func() { h["u"] = load() }
	f()
	json.NewEncoder(w).Encode(h)
}
func MapGo(w http.ResponseWriter, r *http.Request) {
	h := map[string]any{"a": 1}
	go fill(h)
	json.NewEncoder(w).Encode(h)
}
func MapUnnamed(w http.ResponseWriter, r *http.Request, v any) {
	h := map[string]any{"a": 1}
	h["v"] = v
	json.NewEncoder(w).Encode(h)
}
func MapViaHelper(w http.ResponseWriter, r *http.Request) {
	h := H{"a": 1}
	fill(h)
	enc(w, h)
}
func SliceToCall(w http.ResponseWriter, r *http.Request) {
	s := []any{1, "a"}
	fillS(s)
	json.NewEncoder(w).Encode(s)
}
func SliceStored(w http.ResponseWriter, r *http.Request) {
	s := []any{1}
	sinkS = s
	json.NewEncoder(w).Encode(s)
}
func MapInMap(w http.ResponseWriter, r *http.Request) {
	in := map[string]any{"a": 1}
	fill(in)
	json.NewEncoder(w).Encode(map[string]any{"in": in})
}

// ---- ordinary responses stay quiet ----
func GinHConst(w http.ResponseWriter, r *http.Request) {
	json.NewEncoder(w).Encode(H{"ok": true, "n": 1, "msg": "done"})
}
func GinHStrings(w http.ResponseWriter, r *http.Request) {
	s := r.URL.Path
	json.NewEncoder(w).Encode(H{"path": s, "list": []string{"a"}})
}
func GinHError(w http.ResponseWriter, r *http.Request) {
	err := errors.New("x")
	json.NewEncoder(w).Encode(H{"error": err, "text": err.Error()})
}
func MapOnlySerialized(w http.ResponseWriter, r *http.Request) {
	h := map[string]any{"a": 1}
	h["b"] = "two"
	h["c"] = errors.New("e")
	json.NewEncoder(w).Encode(h)
}
func MapReadAndSerialized(w http.ResponseWriter, r *http.Request) {
	h := map[string]any{"a": 1}
	if _, ok := h["a"]; ok && len(h) > 0 {
		for k := range h {
			_ = k
		}
		delete(h, "z")
	}
	json.NewEncoder(w).Encode(h)
}
func MapViaHelperOnly(w http.ResponseWriter, r *http.Request) {
	enc(w, H{"ok": true})
}
func SliceOnlySerialized(w http.ResponseWriter, r *http.Request) {
	s := []any{1, "a", true}
	json.NewEncoder(w).Encode(s)
}
`

func TestUnseenContentsAreUnknown(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"go.mod":                          "module example.test/ur\n\ngo 1.22\n\nrequire example.test/kit v1.0.0\n",
		"a.go":                           unseenSrc,
		"vendor/modules.txt":              "# example.test/kit v1.0.0\n## explicit; go 1.22\nexample.test/kit\n",
		"vendor/example.test/kit/kit.go": unseenKit,
	}
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	rn := runDir(t, dir)
	got := map[string][]string{}
	for _, r := range rn.res.Responses {
		ty := "-"
		if r.Type != nil {
			ty = strings.TrimPrefix(*r.Type, "example.test/ur.")
		}
		got[short(r.Function)] = append(got[short(r.Function)], ty)
	}
	for _, v := range got {
		sort.Strings(v)
	}
	want := map[string]string{
		// R8
		"KitEnv": "-", "KitEnvP": "-", "KitDeep": "-", "KitPageAny": "-",
		"KitPlain": "", "KitNest": "", "KitPageUser": "User",
		"TimeField": "Stamp", "ProjectDto": "Dto",
		// R9
		"MapToCall": "-", "MapStored": "-", "MapStoredCall": "-", "MapInStruct": "-",
		"MapClosure": "-", "MapGo": "-", "MapUnnamed": "-", "enc": "-",
		"SliceToCall": "-", "SliceStored": "-", "MapInMap": "-",
		// quiet
		"GinHConst": "", "GinHStrings": "", "GinHError": "", "MapOnlySerialized": "",
		"MapReadAndSerialized": "", "SliceOnlySerialized": "",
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
