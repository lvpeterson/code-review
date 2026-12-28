package taint

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"golang.org/x/tools/go/ssa"

	"github.com/appsec-review/go-ir/internal/load"
	"github.com/appsec-review/go-ir/internal/ssair"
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

func loadTables(t *testing.T) *tables.Tables {
	t.Helper()
	tb, err := tables.Read(filepath.Join("..", "..", "..", "..", "languages", "go", "data", "go_tables.json"))
	if err != nil {
		t.Fatal(err)
	}
	return tb
}

// flowWant is one expected flow: markers name lines (`// @name`) of the case's files.
type flowWant struct {
	class, src, sink string
	unknown          bool
	res              string   // "" means "type"
	hops             []string // markers of the hop lines, in order; nil means "not checked"
}

type tcase struct {
	name  string
	files map[string]string // relative to cases/<name>/
	want  []flowWant
}

// loaded is one module that was loaded, built and analysed.
type loaded struct {
	prog   *load.Program
	r      *ssair.Result
	tb     *tables.Tables
	res    *Result
	marker map[string]map[string]string // case -> marker -> "file:line"
}

var markerRe = regexp.MustCompile(`// @(\w+)`)

func writeFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// scanMarkers maps every `// @name` comment of the files to "rel/file.go:line", per case directory.
func scanMarkers(files map[string]string) map[string]map[string]string {
	out := map[string]map[string]string{}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		parts := strings.Split(n, "/")
		if len(parts) < 3 || parts[0] != "cases" {
			continue
		}
		c := parts[1]
		if out[c] == nil {
			out[c] = map[string]string{}
		}
		for i, line := range strings.Split(files[n], "\n") {
			for _, m := range markerRe.FindAllStringSubmatch(line, -1) {
				if _, dup := out[c][m[1]]; dup {
					panic("duplicate marker " + c + ":" + m[1])
				}
				out[c][m[1]] = fmt.Sprintf("%s:%d", n, i+1)
			}
		}
	}
	return out
}

func buildModule(t *testing.T, name string, files map[string]string, b Budget) *loaded {
	t.Helper()
	hermetic(t)
	root := t.TempDir()
	writeFiles(t, root, files)
	prog, err := load.Load(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := ssair.Build(prog)
	tb := loadTables(t)
	l := &loaded{prog: prog, r: r, tb: tb, marker: scanMarkers(files)}
	l.res = Run(r, tb, b)
	return l
}

func flowText(class, srcAt, sinkAt string, unk bool, res string) string {
	if res == "" {
		res = "type"
	}
	return fmt.Sprintf("%s | %s -> %s | unknown=%v | %s", class, srcAt, sinkAt, unk, res)
}

func gotKeys(res *Result, sinkPrefix string) []string {
	var out []string
	for _, f := range res.Flows {
		if !strings.HasPrefix(f.Sink.File, sinkPrefix) {
			continue
		}
		out = append(out, flowText(f.Class, fmt.Sprintf("%s:%d", f.Source.File, f.Source.Line),
			fmt.Sprintf("%s:%d", f.Sink.File, f.Sink.Line), f.ViaUnknown, f.Resolution))
	}
	sort.Strings(out)
	return out
}

func wantKeys(t *testing.T, l *loaded, c tcase) []string {
	t.Helper()
	var out []string
	for _, w := range c.want {
		src, ok1 := l.marker[c.name][w.src]
		sink, ok2 := l.marker[c.name][w.sink]
		if !ok1 || !ok2 {
			t.Fatalf("case %s: unknown marker in %+v", c.name, w)
		}
		out = append(out, flowText(w.class, src, sink, w.unknown, w.res))
	}
	sort.Strings(out)
	return out
}

// diff reports the lines only in a or only in b.
func diff(got, want []string) string {
	var sb strings.Builder
	set := func(x []string) map[string]int {
		m := map[string]int{}
		for _, s := range x {
			m[s]++
		}
		return m
	}
	g, w := set(got), set(want)
	for _, s := range got {
		if g[s] > w[s] {
			fmt.Fprintf(&sb, "  unexpected: %s\n", s)
			g[s]--
		}
	}
	for _, s := range want {
		if w[s] > g[s] {
			fmt.Fprintf(&sb, "  missing:    %s\n", s)
			w[s]--
		}
	}
	return sb.String()
}

func hopStrings(f Flow) []string {
	var out []string
	for _, h := range f.Hops {
		out = append(out, fmt.Sprintf("%s:%d", h.File, h.Line))
	}
	return out
}

const flowsGoMod = "module example.test/flows\n\ngo 1.26\n"

// shared holds the big case module, loaded once for the whole test binary (tests run one after another).
var shared struct{ l *loaded }

func sharedModule(t *testing.T) *loaded {
	t.Helper()
	if shared.l == nil {
		files := map[string]string{"go.mod": flowsGoMod}
		for _, c := range cases() {
			for n, body := range c.files {
				files["cases/"+c.name+"/"+n] = body
			}
		}
		shared.l = buildModule(t, "flows", files, Budget{})
	}
	return shared.l
}

func declIDs(l *loaded) map[string]bool {
	out := map[string]bool{}
	for _, fn := range l.r.Funcs {
		if id, _ := l.r.DeclID(fn); id != "" {
			out[id] = true
		}
	}
	return out
}

func staticModuleCallees(fn *ssa.Function) []*ssa.Function {
	var out []*ssa.Function
	for _, b := range fn.Blocks {
		for _, in := range b.Instrs {
			if c, ok := in.(ssa.CallInstruction); ok {
				if cal := c.Common().StaticCallee(); cal != nil && len(cal.Blocks) > 0 {
					out = append(out, cal)
				}
			}
		}
	}
	return out
}

func inPast() time.Time { return time.Now().Add(-time.Hour) }
