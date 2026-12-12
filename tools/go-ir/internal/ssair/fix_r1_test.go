package ssair

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/appsec-review/go-ir/internal/routes"
	"github.com/appsec-review/go-ir/internal/tables"
)

// Review fix I3: a package that cannot be built lists its package-level initialisers per file, not only its
// functions.
func TestFixR1IllTypedPackageListsInitsPerFile(t *testing.T) {
	root := t.TempDir()
	for name, src := range map[string]string{
		"go.mod": "module example.test/r1\n\ngo 1.22\n",
		"a.go":   "package r1\n\nvar a1 = 1\n\nvar a2 = 2\n",
		"b.go":   "package r1\n\nvar b1 int = \"s\"\n\nfunc F() {}\n",
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	_, r := buildApp(t, root)
	var got []string
	for _, l := range r.Limited {
		if strings.HasSuffix(l.Function, ".init") {
			got = append(got, l.File+":"+strconv.Itoa(l.StartLine)+"-"+strconv.Itoa(l.EndLine))
		}
	}
	sort.Strings(got)
	if want := "a.go:3-5,b.go:3-3"; strings.Join(got, ",") != want {
		t.Errorf("init entries = %v, want %s (limited %v)", got, want, r.Limited)
	}
}

// Fix 1b (B4): an unresolved import limits only the functions that use it, not every function that mentions a
// package.
func TestUnresolvedImportLimitsOnlyItsUsers(t *testing.T) {
	root := t.TempDir()
	for name, src := range map[string]string{
		"go.mod": "module example.test/imp\n\ngo 1.22\n",
		"a.go": "package imp\n\nimport (\n\t\"net/http\"\n\t\"strings\"\n\n\t\"example.test/private/bus\"\n)\n\n" +
			"func OnlyHTTP(w http.ResponseWriter) { w.Write(nil) }\n" +
			"func OnlyStr(q string) string { return strings.ToLower(q) }\n" +
			"func Nothing() int { return 1 }\n" +
			"func UsesBus() { bus.Publish(\"x\") }\n" +
			"func Serve() {\n\thttp.HandleFunc(\"/u\", func(w http.ResponseWriter, r *http.Request) { UsesBus() })\n\t_ = http.ListenAndServe(\":1\", nil)\n}\n",
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	prog := loadProg(t, root)
	tb, err := tables.Read("../../../../languages/go/data/go_tables.json")
	if err != nil {
		t.Fatal(err)
	}
	enc := func() []byte {
		rs := routes.Extract(prog, tb)
		if len(rs.Routes) != 1 || rs.Routes[0].Path != "/u" {
			t.Errorf("routes = %+v, want the one /u route", rs.Routes)
		}
		b, err := json.Marshal([]any{rs.Routers, rs.Routes, rs.Uses, rs.Wrappers, rs.Notes, prog.Unresolved, prog.Diagnostics, prog.Functions()})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	before := enc()
	r := Build(prog)
	if !bytes.Equal(before, enc()) {
		t.Errorf("route facts changed by the SSA build")
	}
	var got []string
	for _, l := range r.Limited {
		got = append(got, l.Function[strings.LastIndex(l.Function, ".")+1:])
	}
	sort.Strings(got)
	if want := "UsesBus"; strings.Join(got, ",") != want {
		t.Errorf("limited = %v, want only %s", got, want)
	}
}
