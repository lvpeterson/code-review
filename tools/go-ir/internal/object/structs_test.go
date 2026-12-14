package object

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/appsec-review/go-ir/internal/facts"
)

func structLine(s facts.Struct) string {
	var fs []string
	for _, f := range s.Fields {
		fs = append(fs, fmt.Sprintf("%s json=%s jh=%v bh=%v ref=%s emb=%v", f.Name, orNil(f.JSON), f.JSONHidden, f.BindingHidden, orNil(f.TypeRef), f.Embedded))
	}
	return fmt.Sprintf("%s | %s | persisted=%v res=%s | %s", s.ID, s.Name, s.Persisted, s.Resolution, strings.Join(fs, "; "))
}

func TestFixtureStructs(t *testing.T) {
	rn := runDir(t, appRoot(t, "taint_objects"))
	const m = "example.test/taint_objects/models."
	want := []string{
		"example.test/taint_objects/ginapp.DTO | DTO | persisted=false res=type | Name json=name jh=false bh=false ref=- emb=false",
		m + "Account | Account | persisted=true res=type | ID json=id jh=false bh=false ref=- emb=false; UserID json=user_id jh=false bh=false ref=- emb=false",
		m + "Address | Address | persisted=false res=type | City json=city jh=false bh=false ref=- emb=false",
		m + "Profile | Profile | persisted=false res=type | Address json=address jh=false bh=false ref=" + m + "Address emb=false; Owner json=owner jh=false bh=false ref=" + m + "User emb=false; Tags json=tags jh=false bh=false ref=" + m + "Tag emb=false",
		m + "Tag | Tag | persisted=false res=type | Label json=label jh=false bh=false ref=- emb=false",
		m + "User | User | persisted=true res=name | Model json=- jh=false bh=false ref=- emb=true; Name json=name jh=false bh=false ref=- emb=false; Email json=email jh=false bh=false ref=- emb=false; OwnerID json=owner_id jh=false bh=false ref=- emb=false; Role json=role jh=false bh=false ref=- emb=false; PasswordHash json=password_hash jh=false bh=false ref=- emb=false; Secret json=- jh=true bh=true ref=- emb=false",
		m + "UserInput | UserInput | persisted=false res=type | Name json=name jh=false bh=false ref=- emb=false; Email json=email jh=false bh=false ref=- emb=false; Role json=role jh=false bh=true ref=- emb=false",
	}
	var got []string
	for _, s := range rn.res.Structs {
		got = append(got, structLine(s))
		if s.File == "" || s.Line == 0 {
			t.Errorf("%s has no position", s.ID)
		}
	}
	if !sort.StringsAreSorted(got) {
		t.Errorf("structs are not sorted by id")
	}
	if d := diff(got, want); d != "" {
		t.Errorf("structs differ:\n%s", d)
	}
}

func TestFixtureResponses(t *testing.T) {
	rn := runDir(t, appRoot(t, "taint_objects"))
	const m = "example.test/taint_objects/models."
	const dto = "example.test/taint_objects/ginapp.DTO"
	byFn := map[string][]string{}
	for _, r := range rn.res.Responses {
		byFn[short(r.Function)] = append(byFn[short(r.Function)], strOrEmpty(r.Type))
		// gin is a bundled stub (resolution name); encoding/json is the real package (resolution type)
		okAPI := (r.API == "(*gin.Context).JSON" && r.Resolution == "name") || (r.API == "(*json.Encoder).Encode" && r.Resolution == "type")
		if !okAPI || r.File == "" || r.Line == 0 {
			t.Errorf("unexpected response %+v", r)
		}
	}
	special := map[string][]string{
		"RespUser": {m + "User"}, "RespPointer": {m + "User"}, "RespH": {m + "User"},
		"RespDTO": {m + "UserInput"}, "NetEarly": {m + "User", m + "User"}, "LeakOnMismatch": {m + "User", m + "User"},
		"RespAny": {""}, "DTOOut": {dto}, "DTOEarly": {dto}, "PtrDTO": {dto}, "IDCompareDTO": {dto}, "DTOFall": {dto}, "ReturnDTO": {dto}, "RespNested": {m + "Profile"}, "ShowByName": {m + "User"},
	}
	for fn, want := range special {
		if strings.Join(byFn[fn], ",") != strings.Join(want, ",") {
			t.Errorf("%s: got %v, want %v", fn, byFn[fn], want)
		}
	}
	for _, fn := range []string{"RespNoStruct"} {
		if len(byFn[fn]) != 0 {
			t.Errorf("%s: got %v, want none", fn, byFn[fn])
		}
	}
	for fn, types := range byFn {
		if _, ok := special[fn]; !ok && (len(types) != 1 || types[0] != m+"User") {
			t.Errorf("%s: got %v, want one User response", fn, types)
		}
	}
	found := false
	for _, n := range rn.res.Notes {
		found = found || n == "response values of unknown struct type: 1 call(s)"
	}
	if !found {
		t.Errorf("notes %v lack the unknown-type note", rn.res.Notes)
	}
	if !sort.SliceIsSorted(rn.res.Responses, func(i, j int) bool {
		a, b := rn.res.Responses[i], rn.res.Responses[j]
		return a.File < b.File || (a.File == b.File && a.Line < b.Line)
	}) {
		t.Error("responses are not sorted by position")
	}
}

// The package keeps no state: no package-level variable in its non-test files.
func TestNoPackageLevelVariables(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		file, err := parser.ParseFile(token.NewFileSet(), f, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range file.Decls {
			if gd, ok := d.(*ast.GenDecl); ok && gd.Tok == token.VAR {
				t.Errorf("%s: package-level var", f)
			}
		}
	}
}
