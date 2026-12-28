package object

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// Fix round 3, part B: unseen slice contents (B2), recursive types (B4), dotless module paths (B6) and the
// ordinary literals that must stay quiet.

const fix3bCorp = `package kit

type Env struct {
	Code int
	Data any
}
type Plain struct {
	ID   int
	Name string
}
`

const fix3bRec = `package rec

type TreeM map[string]TreeM
type TreeS []TreeS
type TreeP *TreeP
type TreeF func() TreeF
type TreeC chan TreeC
type TreeI interface{ M() TreeI }
type GM[T any] map[string]GM[T]
type GS[T any] struct {
	Next *GS[T]
	Kids []GS[T]
}

// Node holds every recursive kind and nothing that hides a value.
type Node struct {
	M TreeM
	S TreeS
	P TreeP
	F TreeF
	C TreeC
	G GM[int]
	T GS[int]
}

// HNode reaches its hidden field only after the recursive ones.
type HNode struct {
	M    TreeM
	S    TreeS
	Data any
}
type INode struct {
	M TreeM
	I TreeI
}
`

const fix3bSrc = `package app

import (
	"encoding/json"
	"log"
	"net/http"

	"corp/kit"
)

type H map[string]any

type User struct {
	Name         string
	PasswordHash string
}
type Dto struct {
	Name string
	Tags []string
}

var sink map[string]any

func load() *User { return &User{} }

func fill(m map[string]any) { m["u"] = load() }
func fillE(p *any)          { *p = load() }

// ---- B6: a module path without a dot ----
func CorpEnv(w http.ResponseWriter, r *http.Request)   { json.NewEncoder(w).Encode(kit.Env{Data: load()}) }
func CorpEnvP(w http.ResponseWriter, r *http.Request)  { json.NewEncoder(w).Encode(&kit.Env{Data: load()}) }
func CorpPlain(w http.ResponseWriter, r *http.Request) { json.NewEncoder(w).Encode(kit.Plain{}) }

// ---- B2: a write through a slice ----
func SliceIndex(w http.ResponseWriter, r *http.Request) {
	s := []any{1}
	s[0] = load()
	json.NewEncoder(w).Encode(s)
}
func SliceMake(w http.ResponseWriter, r *http.Request) {
	out := make([]any, 2)
	out[0] = load()
	out[1] = 5
	json.NewEncoder(w).Encode(out)
}
func SliceAddr(w http.ResponseWriter, r *http.Request) {
	s := []any{1}
	fillE(&s[0])
	json.NewEncoder(w).Encode(s)
}
func SliceOfMaps(w http.ResponseWriter, r *http.Request) {
	s := make([]map[string]any, 1)
	s[0] = map[string]any{"u": load()}
	json.NewEncoder(w).Encode(s)
}
func SliceSub(w http.ResponseWriter, r *http.Request) {
	s := []any{1, 2}
	t := s[:1]
	t[0] = load()
	json.NewEncoder(w).Encode(s)
}
func SliceCopy(w http.ResponseWriter, r *http.Request) {
	s := []any{nil}
	copy(s, []any{load()})
	json.NewEncoder(w).Encode(s)
}
func SliceParam(w http.ResponseWriter, r *http.Request, v any) {
	s := make([]any, 1)
	s[0] = v
	json.NewEncoder(w).Encode(s)
}
func SliceLoad(w http.ResponseWriter, r *http.Request) {
	s := []any{1, "a"}
	x := s[0]
	_ = x
	for _, e := range s {
		_ = e
	}
	json.NewEncoder(w).Encode(s)
}
func SliceConst(w http.ResponseWriter, r *http.Request) {
	s := make([]any, 2)
	s[0] = "a"
	s[1] = 5
	json.NewEncoder(w).Encode(s)
}
func SliceDto(w http.ResponseWriter, r *http.Request) {
	ds := make([]Dto, 1)
	ds[0] = Dto{Name: "x"}
	ds[0].Tags = []string{"t"}
	json.NewEncoder(w).Encode(ds)
}

// ---- B-noise: literals written in place stay quiet ----
func NestedMap(w http.ResponseWriter, r *http.Request) {
	json.NewEncoder(w).Encode(H{"error": H{"code": 1}})
}
func NestedSlice(w http.ResponseWriter, r *http.Request) {
	json.NewEncoder(w).Encode(H{"n": []any{1}})
}
func SliceOfH(w http.ResponseWriter, r *http.Request) {
	json.NewEncoder(w).Encode([]H{{"a": 1}})
}
func LogThenEncode(w http.ResponseWriter, r *http.Request) {
	h := H{"a": 1}
	log.Println(h)
	json.NewEncoder(w).Encode(h)
}
func NestedBuilt(w http.ResponseWriter, r *http.Request) {
	in := H{"code": 1}
	in["msg"] = "x"
	json.NewEncoder(w).Encode(H{"error": in})
}

// an inner container with a value that cannot be named still makes the response unresolved
func NestedUnnamed(w http.ResponseWriter, r *http.Request, v any) {
	json.NewEncoder(w).Encode(H{"in": H{"v": v}})
}
func SliceOfHUnnamed(w http.ResponseWriter, r *http.Request, v any) {
	json.NewEncoder(w).Encode([]H{{"a": v}})
}
func NestedUser(w http.ResponseWriter, r *http.Request) {
	json.NewEncoder(w).Encode(H{"in": H{"u": load()}})
}
func NestedCall(w http.ResponseWriter, r *http.Request) {
	in := map[string]any{"a": 1}
	out := map[string]any{"in": in}
	fill(in)
	json.NewEncoder(w).Encode(out)
}
func NestedLookup(w http.ResponseWriter, r *http.Request) {
	out := H{"in": H{"a": 1}}
	out["in"].(H)["u"] = load()
	json.NewEncoder(w).Encode(out)
}
func SliceOfHMutated(w http.ResponseWriter, r *http.Request) {
	s := []H{{"a": 1}}
	s[0]["u"] = load()
	json.NewEncoder(w).Encode(s)
}
func LogThenFill(w http.ResponseWriter, r *http.Request) {
	h := H{"a": 1}
	log.Println(h)
	fill(h)
	json.NewEncoder(w).Encode(h)
}
func NestedStored(w http.ResponseWriter, r *http.Request) {
	out := H{"in": H{"a": 1}}
	sink = out
	json.NewEncoder(w).Encode(out)
}
`

const fix3bRecSrc = `package app

import (
	"encoding/json"
	"net/http"

	"example.test/rec"
)

type MTree map[string]MTree
type MSlice []MSlice
type MNode struct {
	Name string
	K    MTree
	S    MSlice
}
type MHidden struct {
	K    MTree
	Data any
}

// ---- B4: recursive named types of every kind ----
func RecNode(w http.ResponseWriter, r *http.Request)   { json.NewEncoder(w).Encode(rec.Node{}) }
func RecHidden(w http.ResponseWriter, r *http.Request) { json.NewEncoder(w).Encode(rec.HNode{}) }
func RecIface(w http.ResponseWriter, r *http.Request)  { json.NewEncoder(w).Encode(rec.INode{}) }
func ModNode(w http.ResponseWriter, r *http.Request)   { json.NewEncoder(w).Encode(MNode{}) }
func ModHidden(w http.ResponseWriter, r *http.Request) { json.NewEncoder(w).Encode(MHidden{}) }

`

func writeTree(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestFix3bResponses(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		"go.mod":               "module example.test/fb\n\ngo 1.22\n\nrequire corp/kit v1.0.0\n",
		"a.go":                 fix3bSrc,
		"vendor/modules.txt":   "# corp/kit v1.0.0\n## explicit; go 1.22\ncorp/kit\n",
		"vendor/corp/kit/k.go": fix3bCorp,
	})
	rn := runDir(t, dir)
	got := map[string][]string{}
	for _, r := range rn.res.Responses {
		ty := "-"
		if r.Type != nil {
			ty = strings.TrimPrefix(*r.Type, "example.test/fb.")
		}
		got[short(r.Function)] = append(got[short(r.Function)], ty)
	}
	for _, v := range got {
		sort.Strings(v)
	}
	want := map[string]string{
		// B6
		"CorpEnv": "-", "CorpEnvP": "-", "CorpPlain": "",
		// B2
		"SliceIndex": "-", "SliceMake": "-", "SliceAddr": "-", "SliceOfMaps": "-", "SliceSub": "-",
		"SliceCopy": "-", "SliceParam": "-",
		"SliceLoad": "", "SliceConst": "", "SliceDto": "Dto",
		// B-noise
		"NestedMap": "", "NestedSlice": "", "SliceOfH": "", "LogThenEncode": "", "NestedBuilt": "",
		"NestedUnnamed": "-", "SliceOfHUnnamed": "-", "NestedUser": "User", "NestedCall": "-", "NestedLookup": "-",
		"SliceOfHMutated": "-", "LogThenFill": "-", "NestedStored": "-",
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

func TestFix3bRecursiveTypes(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		"go.mod":                       "module example.test/fb\n\ngo 1.22\n\nrequire example.test/rec v1.0.0\n",
		"a.go":                         fix3bRecSrc,
		"vendor/modules.txt":           "# example.test/rec v1.0.0\n## explicit; go 1.22\nexample.test/rec\n",
		"vendor/example.test/rec/r.go": fix3bRec,
	})
	rn := runDir(t, dir)
	got := map[string]string{}
	for _, r := range rn.res.Responses {
		ty := "-"
		if r.Type != nil {
			ty = strings.TrimPrefix(*r.Type, "example.test/fb.")
		}
		got[short(r.Function)] += ty
	}
	want := map[string]string{"RecNode": "", "RecHidden": "-", "RecIface": "-", "ModNode": "MNode", "ModHidden": "-MHidden"}
	for fn, w := range want {
		if got[fn] != w {
			t.Errorf("%s: responses %q, want %q", fn, got[fn], w)
		}
	}
}
