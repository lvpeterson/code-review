package routes

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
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

func repoPath(t *testing.T, parts ...string) string {
	t.Helper()
	p, err := filepath.Abs(filepath.Join(append([]string{"..", "..", "..", ".."}, parts...)...))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func catalog(t *testing.T) *tables.Tables {
	t.Helper()
	tb, err := tables.Read(repoPath(t, "languages", "go", "data", "go_tables.json"))
	if err != nil {
		t.Fatal(err)
	}
	return tb
}

func extract(t *testing.T, root string) Result {
	t.Helper()
	hermetic(t)
	prog, err := load.Load(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	return Extract(prog, catalog(t))
}

func fixture(t *testing.T, name string) Result {
	t.Helper()
	return extract(t, repoPath(t, "tests", "fixtures", "go", "apps", name))
}

func copyTree(t *testing.T, from, to string) {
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
			return nil // sources come from the test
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

// app builds a module in a temp dir from the go.mod and stub vendor tree of a
// fixture app plus the given source files, and extracts its facts.
func app(t *testing.T, vendorFrom string, files map[string]string) Result {
	t.Helper()
	dir := t.TempDir()
	copyTree(t, repoPath(t, "tests", "fixtures", "go", "apps", vendorFrom), dir)
	for name, src := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return extract(t, dir)
}

func dump(t *testing.T, r Result) {
	t.Helper()
	var b strings.Builder
	sp := func(p *int) string {
		if p == nil {
			return "null"
		}
		return fmt.Sprint(*p)
	}
	for _, x := range r.Routers {
		par := "-"
		if x.Parent != nil {
			par = *x.Parent
		}
		fmt.Fprintf(&b, "\nrouter %s %s/%s parent=%s prefix=%q complete=%v mw=%v %s:%d res=%s", x.ID, x.Framework, x.Kind, par,
			x.Prefix, x.Complete, mwNames(x.Middleware), x.File, x.Line, x.Resolution)
	}
	for _, x := range r.Routes {
		rt := "-"
		if x.Router != nil {
			rt = *x.Router
		}
		h := "-"
		if x.Handler != nil {
			h = *x.Handler
		}
		fmt.Fprintf(&b, "\nroute %s %v %q handler=%s(%s) mw=%v seq=%s %s:%d res=%s", rt, x.Methods, x.Path, x.HandlerName, h,
			mwNames(x.Middleware), sp(x.Seq), x.File, x.Line, x.Resolution)
	}
	for _, x := range r.Uses {
		fmt.Fprintf(&b, "\nuse %s %s prefix=%q %s seq=%s cond=%v %s:%d res=%s", x.Router, x.Kind, x.Prefix, x.Middleware.Name,
			sp(x.Seq), x.Conditional, x.File, x.Line, x.Middleware.Resolution)
	}
	for _, x := range r.Wrappers {
		fmt.Fprintf(&b, "\nwrapper %s mw=%v cond=%v %s:%d", x.Router, mwNames(x.Middleware), x.Conditional, x.File, x.Line)
	}
	for _, n := range r.Notes {
		fmt.Fprintf(&b, "\nnote %s", n)
	}
	t.Log(b.String())
}

func routerByID(r Result, id string) *facts.Router {
	for i := range r.Routers {
		if r.Routers[i].ID == id {
			return &r.Routers[i]
		}
	}
	return nil
}

func routeByPath(t *testing.T, r Result, path string) facts.Route {
	t.Helper()
	for _, rt := range r.Routes {
		if rt.Path == path {
			return rt
		}
	}
	dump(t, r)
	t.Fatalf("no route %q", path)
	return facts.Route{}
}

func routerOfRoute(t *testing.T, r Result, path string) *facts.Router {
	t.Helper()
	rt := routeByPath(t, r, path)
	if rt.Router == nil {
		t.Fatalf("route %q has no router", path)
	}
	return routerByID(r, *rt.Router)
}

func paths(r Result) []string {
	var out []string
	for _, rt := range r.Routes {
		out = append(out, rt.Path)
	}
	sort.Strings(out)
	return out
}

func seqOf(t *testing.T, p *int) int {
	t.Helper()
	if p == nil {
		t.Fatal("seq is null")
	}
	return *p
}

func mwNames(refs []facts.MiddlewareRef) []string {
	out := []string{}
	for _, m := range refs {
		out = append(out, m.Name)
	}
	return out
}

func hasNote(r Result, prefix string) bool {
	for _, n := range r.Notes {
		if strings.HasPrefix(n, prefix) {
			return true
		}
	}
	return false
}
