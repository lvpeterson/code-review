package ssair

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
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
