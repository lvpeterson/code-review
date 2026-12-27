package tables

import (
	"encoding/json"
	"fmt"
	"go/importer"
	"go/token"
	"go/types"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"
)

const (
	repoTables  = "../../../../languages/go/data/go_tables.json"
	repoCases   = "../../../../tests/fixtures/go/taint_match_cases.json"
	repoSpecAPI = "../../../../tests/fixtures/go/taint_spec_apis.json"
)

var sections = []string{"sources", "sinks", "conversions", "sanitizers", "propagators", "identity",
	"data_access", "persist", "serializers"}

func readTaint(t *testing.T) *Tables {
	t.Helper()
	tb, err := Read(repoTables)
	if err != nil {
		t.Fatal(err)
	}
	return tb
}

type lookup struct {
	Spec    string         `json:"spec"`
	Section string         `json:"section"`
	Pkg     *string        `json:"pkg"`
	Recv    *string        `json:"recv"`
	Name    string         `json:"name"`
	Expect  map[string]any `json:"expect"`
}

func readLookups(t *testing.T, path, key string) []lookup {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	var out []lookup
	if err := json.Unmarshal(raw[key], &out); err != nil {
		t.Fatal(err)
	}
	if len(out) == 0 {
		t.Fatalf("%s: no %s", path, key)
	}
	return out
}

func str(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func rowAsMap(t *testing.T, r Row) map[string]any {
	t.Helper()
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func checkLookup(t *testing.T, tb *Tables, l lookup) {
	t.Helper()
	row, ok := tb.Taint.Match(l.Section, str(l.Pkg), str(l.Recv), l.Name)
	if w, has := l.Expect["when"].(string); has && l.Expect != nil {
		ok = false
		for _, r := range tb.Taint.MatchAll(l.Section, str(l.Pkg), str(l.Recv), l.Name) {
			if r.When == w {
				row, ok = r, true
				break
			}
		}
	}
	if l.Expect == nil {
		if ok {
			t.Errorf("%s %v %v.%s: matched %+v, want none", l.Section, str(l.Pkg), str(l.Recv), l.Name, row)
		}
		return
	}
	if !ok {
		t.Errorf("%s %s %s.%s: no row (%s)", l.Section, str(l.Pkg), str(l.Recv), l.Name, l.Spec)
		return
	}
	got := rowAsMap(t, row)
	for k, want := range l.Expect {
		if !reflect.DeepEqual(got[k], want) {
			t.Errorf("%s %s %s.%s: %s = %#v, want %#v", l.Section, str(l.Pkg), str(l.Recv), l.Name, k, got[k], want)
		}
	}
}

func TestTaintSharedLookupCases(t *testing.T) {
	tb := readTaint(t)
	for _, l := range readLookups(t, repoCases, "cases") {
		checkLookup(t, tb, l)
	}
}

func TestTaintEverySpecAPIHasItsRow(t *testing.T) {
	tb := readTaint(t)
	seen := map[string]bool{}
	for _, l := range readLookups(t, repoSpecAPI, "apis") {
		checkLookup(t, tb, l)
		seen[l.Section] = true
	}
	for _, s := range sections {
		if !seen[s] {
			t.Errorf("no spec API for section %s", s)
		}
	}
}

func TestTaintNoPackageMatchesNothing(t *testing.T) {
	tb := readTaint(t)
	if _, ok := tb.Taint.Match("sinks", "", "DB", "Query"); ok {
		t.Error("an empty package matched")
	}
	if _, ok := tb.Taint.Match("nope", "net/http", "", "Get"); ok {
		t.Error("an unknown section matched")
	}
}

func TestPkgCandidates(t *testing.T) {
	cases := map[string][]string{
		"github.com/labstack/echo/v4":          {"github.com/labstack/echo/v4", "github.com/labstack/echo"},
		"go.mongodb.org/mongo-driver/v2/mongo": {"go.mongodb.org/mongo-driver/v2/mongo", "go.mongodb.org/mongo-driver/mongo"},
		"gopkg.in/yaml.v2":                     {"gopkg.in/yaml.v2"},
		"github.com/gin-gonic/gin/v1":          {"github.com/gin-gonic/gin/v1"},
		"github.com/gin-gonic/gin/v01":         {"github.com/gin-gonic/gin/v01"},
		"github.com/gin-gonic/gin/v0":          {"github.com/gin-gonic/gin/v0"},
		"github.com/gin-gonic/gin/v2x":         {"github.com/gin-gonic/gin/v2x"},
		"github.com/gin-gonic/gin/v10":         {"github.com/gin-gonic/gin/v10", "github.com/gin-gonic/gin"},
		"github.com/gin-gonic/gin/v":           {"github.com/gin-gonic/gin/v"},
		"github.com/jackc/pgx/v5/pgxpool":      {"github.com/jackc/pgx/v5/pgxpool", "github.com/jackc/pgx/pgxpool"},
		"net/http":                             {"net/http"},
		"v2/example.com":                       {"v2/example.com"},
		"github.com/gin-gonic/gin/٢":           {"github.com/gin-gonic/gin/٢"},
		"github.com/gin-gonic/gin/v٢":          {"github.com/gin-gonic/gin/v٢"},
		"example.com/a/v2/b/v3":                {"example.com/a/v2/b/v3", "example.com/a/b/v3", "example.com/a/v2/b"},
	}
	for in, want := range cases {
		if got := PkgCandidates(in); !reflect.DeepEqual(got, want) {
			t.Errorf("PkgCandidates(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTaintExactPathWinsOverVersionLessRow(t *testing.T) {
	tb := readTaint(t)
	exact, ok := tb.Taint.Match("sinks", "github.com/jackc/pgx/v5", "Conn", "Query")
	if !ok || exact.Pkg != "github.com/jackc/pgx/v5" || !reflect.DeepEqual(exact.Args, []int{1}) {
		t.Fatalf("exact = %+v", exact)
	}
	loose, ok := tb.Taint.Match("sinks", "github.com/jackc/pgx", "Conn", "Query")
	if !ok || loose.Pkg != "github.com/jackc/pgx" || !reflect.DeepEqual(loose.Args, []int{0, 1}) {
		t.Fatalf("loose = %+v", loose)
	}
	later, ok := tb.Taint.Match("sinks", "github.com/jackc/pgx/v9", "Conn", "Query")
	if !ok || later.Pkg != "github.com/jackc/pgx" {
		t.Fatalf("later major = %+v", later)
	}
}

func TestTaintAnAPIWithTwoSinkClassesReturnsEveryRow(t *testing.T) {
	tb := readTaint(t)
	for _, pkg := range []string{"text/template", "html/template"} {
		for _, c := range []struct {
			recv, name string
			args       []int
		}{{"Template", "ParseFiles", []int{-1}}, {"", "ParseFiles", []int{-1}}, {"Template", "ParseGlob", []int{0}},
			{"", "ParseGlob", []int{0}}, {"Template", "ParseFS", []int{-1}}, {"", "ParseFS", []int{-1}}} {
			rows := tb.Taint.MatchAll("sinks", pkg, c.recv, c.name)
			if len(rows) != 2 || rows[0].Class != "template" || rows[1].Class != "path" ||
				!reflect.DeepEqual(rows[0].Args, c.args) || !reflect.DeepEqual(rows[1].Args, c.args) {
				t.Errorf("%s %s.%s: %+v", pkg, c.recv, c.name, rows)
			}
			if first, ok := tb.Taint.Match("sinks", pkg, c.recv, c.name); !ok || first.Class != "template" {
				t.Errorf("Match returned %+v", first)
			}
		}
	}
	multi := map[string]bool{}
	for _, r := range tb.Taint.Sinks {
		if r.Class == "alloc" {
			continue // an alloc row (a LIMIT placeholder, Limit) sits beside the sql row of the same API
		}
		n := 0
		for _, q := range tb.Taint.MatchAll("sinks", r.Pkg, str(r.Recv), r.Name) {
			if q.Class != "alloc" {
				n++
			}
		}
		if n > 1 {
			multi[r.Name] = true
		}
	}
	if len(multi) != 4 || !multi["ParseFiles"] || !multi["ParseGlob"] || !multi["ParseFS"] || !multi["Select"] {
		t.Errorf("APIs with several sink rows: %v", multi)
	}
	if rows := tb.Taint.MatchAll("sinks", "os", "", "NoSuchFunction"); len(rows) != 0 {
		t.Errorf("unexpected rows %+v", rows)
	}
	if rows := tb.Taint.MatchAll("sinks", "", "", "ParseFiles"); len(rows) != 0 {
		t.Errorf("unknown package matched: %+v", rows)
	}
}

func TestTaintMatchByName(t *testing.T) {
	tb := readTaint(t)
	pkgs := map[string]bool{}
	for _, r := range tb.Taint.MatchByName("sinks", "DB", "Exec") {
		pkgs[r.Pkg] = true
	}
	for _, want := range []string{"database/sql", "gorm.io/gorm", "github.com/jinzhu/gorm"} {
		if !pkgs[want] {
			t.Errorf("MatchByName(DB.Exec) lacks %s: %v", want, pkgs)
		}
	}
	if rows := tb.Taint.MatchByName("sinks", "", "Command"); len(rows) == 0 || rows[0].Pkg != "os/exec" {
		t.Errorf("MatchByName(Command) = %+v", rows)
	}
	if rows := tb.Taint.MatchByName("propagators", "", "Join"); len(rows) != 0 {
		t.Errorf("wildcard rows leaked into MatchByName: %+v", rows)
	}
}

func rowsOf(tb *Tables, section string) []Row {
	if section == "data_access" {
		return tb.Taint.DataAccess.Matchers
	}
	r, _ := tb.Taint.rows(section)
	return r
}

type dupKey struct{ pkg, recv, name, class string }

func TestTaintShapeAndDuplicates(t *testing.T) {
	tb := readTaint(t)
	for _, sec := range sections {
		rows := rowsOf(tb, sec)
		if len(rows) == 0 {
			t.Fatalf("section %s empty", sec)
		}
		seen := map[dupKey][]Row{}
		var keys []string
		for _, r := range rows {
			k := dupKey{r.Pkg, str(r.Recv), r.Name, ""}
			switch sec {
			case "sinks":
				k.class = r.Class + "/" + r.When
			case "identity":
				k.class = r.Yields
			}
			// two rows may share even this key only when their version ranges do not overlap
			for _, o := range seen[k] {
				if rangesOverlap(o, r) {
					t.Errorf("duplicate %s row %+v (version ranges overlap)", sec, k)
				}
			}
			seen[k] = append(seen[k], r)
			keys = append(keys, fmt.Sprintf("%s\x00%s\x00%s", k.pkg, k.recv, k.name))
			wild := r.Name == "*" || str(r.Recv) == "*"
			if wild && (sec != "propagators" || r.Name != "*") {
				t.Errorf("wildcard outside a package-wide propagator: %s %+v", sec, r)
			}
			if r.Pkg == "" || r.Name == "" || strings.HasPrefix(str(r.Recv), "*") && str(r.Recv) != "*" {
				t.Errorf("bad matcher %s %+v", sec, r)
			}
		}
		if !sort.StringsAreSorted(keys) {
			t.Errorf("section %s is not sorted by (pkg, recv, name)", sec)
		}
	}
	if got := tb.Taint.DataAccess.RepositoryPrefixes; !reflect.DeepEqual(got, []string{"Get", "Find", "Load", "Fetch", "Read", "Delete", "Remove", "Update"}) {
		t.Errorf("repository_prefixes = %v", got)
	}
}

// TestTaintNoJSONFieldIsDropped decodes the rows generically and checks that every key and every row
// reached the Go struct, so a field added to the JSON cannot be silently ignored.
func TestTaintNoJSONFieldIsDropped(t *testing.T) {
	data, err := os.ReadFile(repoTables)
	if err != nil {
		t.Fatal(err)
	}
	var raw struct {
		Taint map[string]json.RawMessage `json:"taint"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	known := map[string]bool{}
	rt := reflect.TypeOf(Row{})
	for i := 0; i < rt.NumField(); i++ {
		known[strings.Split(rt.Field(i).Tag.Get("json"), ",")[0]] = true
	}
	tb := readTaint(t)
	for _, sec := range sections {
		body := raw.Taint[sec]
		if sec == "data_access" {
			var da struct {
				Matchers json.RawMessage `json:"matchers"`
			}
			if err := json.Unmarshal(body, &da); err != nil {
				t.Fatal(err)
			}
			body = da.Matchers
		}
		var generic []map[string]any
		if err := json.Unmarshal(body, &generic); err != nil {
			t.Fatal(err)
		}
		if got := len(rowsOf(tb, sec)); got != len(generic) {
			t.Errorf("%s: %d rows decoded, %d in the file", sec, got, len(generic))
		}
		for _, g := range generic {
			for k := range g {
				if !known[k] {
					t.Errorf("%s: JSON key %q has no Row field (%v)", sec, k, g)
				}
			}
		}
	}
}

var schemaClasses = map[string]bool{
	"sql": true, "command": true, "nosql": true, "ldap": true, "template": true, "xss_html": true,
	"xss_context": true, "xss_text_template": true, "xss_write": true, "path": true, "redirect": true,
	"ssrf": true, "log": true, "deser": true, "alloc": true, "object_id": true, "model_write": true,
}

func TestTaintClassesAndSanitizers(t *testing.T) {
	tb := readTaint(t)
	have := map[string]bool{}
	for _, r := range tb.Taint.Sinks {
		if !schemaClasses[r.Class] {
			t.Errorf("sink class %q is not a schema class: %+v", r.Class, r)
		}
		have[r.Class] = true
	}
	for _, r := range tb.Taint.Conversions {
		if !schemaClasses[r.Class] {
			t.Errorf("conversion class %q", r.Class)
		}
		have[r.Class] = true
	}
	for c := range schemaClasses {
		if c == "object_id" || c == "model_write" {
			if have[c] {
				t.Errorf("class %s must not be a sink or conversion class", c)
			}
			continue
		}
		if !have[c] {
			t.Errorf("class %s has no sink or conversion", c)
		}
	}
	for _, r := range tb.Taint.Sanitizers {
		if len(r.Cleans) == 0 {
			t.Errorf("sanitizer cleans nothing: %+v", r)
		}
		for _, c := range r.Cleans {
			if !schemaClasses[c] || c == "object_id" || c == "model_write" {
				t.Errorf("sanitizer %s.%s cleans %s", r.Pkg, r.Name, c)
			}
		}
	}
	html, ok := tb.Taint.Match("sanitizers", "html", "", "EscapeString")
	if !ok {
		t.Fatal("no html.EscapeString")
	}
	for _, c := range html.Cleans {
		if c == "xss_context" || c == "template" {
			t.Errorf("html.EscapeString cleans %s", c)
		}
	}
	for _, c := range [][3]string{{"path/filepath", "", "Clean"}, {"strings", "", "ReplaceAll"}, {"strings", "", "Replace"}, {"fmt", "", "Sprintf"}, {"net/url", "", "Parse"}} {
		if _, ok := tb.Taint.Match("sanitizers", c[0], c[1], c[2]); ok {
			t.Errorf("%v must not be a sanitizer", c)
		}
	}
	for _, name := range []string{"Atoi", "ParseInt", "ParseFloat", "ParseBool"} {
		r, ok := tb.Taint.Match("sanitizers", "strconv", "", name)
		// every class but object_id, model_write and alloc: a parsed number is what alloc is about
		if !ok || len(r.Cleans) != len(schemaClasses)-3 {
			t.Errorf("strconv.%s = %+v", name, r)
		}
	}
}

// TestTaintLookupOrder: no package-wide propagator hides a source, sink or sanitizer when the lookup
// goes source, sink, sanitizer, propagator.
func TestTaintLookupOrder(t *testing.T) {
	tb := readTaint(t)
	classify := func(r Row) string {
		for _, sec := range []string{"sources", "sinks", "sanitizers", "propagators"} {
			if _, ok := tb.Taint.Match(sec, callPath(r), str(r.Recv), r.Name); ok {
				return sec
			}
		}
		return ""
	}
	for _, sec := range []string{"sources", "sinks", "sanitizers"} {
		for _, r := range rowsOf(tb, sec) {
			if got := classify(r); got != sec {
				t.Errorf("%s row %s %s.%s resolves to %q", sec, r.Pkg, str(r.Recv), r.Name, got)
			}
		}
	}
}

// ---- real standard-library signatures -------------------------------------------------------------

type stdChecker struct {
	t    *testing.T
	imp  types.Importer
	pkgs map[string]*types.Package
}

func (c *stdChecker) pkg(path string) *types.Package {
	if p, ok := c.pkgs[path]; ok {
		return p
	}
	p, err := c.imp.Import(path)
	if err != nil {
		c.t.Errorf("import %s: %v", path, err)
		p = nil
	}
	c.pkgs[path] = p
	return p
}

func isStd(pkg string) bool { return !strings.Contains(strings.Split(pkg, "/")[0], ".") }

func (c *stdChecker) object(r Row) types.Object {
	p := c.pkg(r.Pkg)
	if p == nil {
		return nil
	}
	if r.Recv == nil {
		return p.Scope().Lookup(r.Name)
	}
	tn, ok := p.Scope().Lookup(*r.Recv).(*types.TypeName)
	if !ok {
		return nil
	}
	obj, _, _ := types.LookupFieldOrMethod(tn.Type(), true, p, r.Name)
	return obj
}

func typeStr(t types.Type) string { return types.TypeString(t, nil) }

// argTypes lists the acceptable parameter types, per class, at an argument index of a sink.
var argTypes = map[string][]string{
	"sql":               {"string"},
	"command":           {"string", "[]string"},
	"path":              {"string"},
	"ssrf":              {"string", "*net/url.URL", "*net/http.Request", "net/netip.AddrPort"},
	"redirect":          {"string"},
	"template":          {"string", "[]string"},
	"log":               {"string", "[]any", "[]interface{}", "any", "interface{}"},
	"xss_write":         {"[]byte", "string", "[]any", "[]interface{}", "any", "interface{}"},
	"xss_text_template": {"any", "interface{}"},
	"nosql":             {"any", "interface{}"},
	"ldap":              {"string"},
	"deser":             {"[]byte", "any", "interface{}"},
	// alloc: a number, or the variadic arguments of a query whose LIMIT placeholder is the sink
	"alloc": {"int", "int64", "uint64", "any", "interface{}", "[]any", "[]interface{}"},
}

// argNames lists the acceptable parameter names per class: a row that points at a parameter of the right
// type but the wrong meaning (the HTTP method instead of the URL) is caught here.
var argNames = map[string][]string{
	"sql":               {"query"},
	"command":           {"name", "arg", "argv0", "argv"},
	"path":              {"name", "path", "filename", "filenames", "patterns", "dir", "dirname", "root", "pattern", "oldpath", "newpath", "oldname", "newname"},
	"ssrf":              {"url", "address", "addr", "req", "target"},
	"redirect":          {"url", "value"},
	"template":          {"text", "filenames", "pattern", "patterns"},
	"log":               {"format", "v", "s", "msg"},
	"xss_write":         {"", "b", "s", "a", "format"},
	"xss_text_template": {"data"},
	"deser":             {"in"},
	"alloc":             {"args", "limit", "i", "values", "arguments"},
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func TestTaintStdlibRowsMatchRealSignatures(t *testing.T) {
	if testing.Short() {
		t.Skip("type-checks the standard library from source")
	}
	tb := readTaint(t)
	c := &stdChecker{t: t, imp: importer.ForCompiler(token.NewFileSet(), "source", nil), pkgs: map[string]*types.Package{}}
	checked := 0
	for _, sec := range sections {
		for _, r := range rowsOf(tb, sec) {
			if !isStd(r.Pkg) || r.Name == "*" {
				continue
			}
			label := fmt.Sprintf("%s %s %s.%s", sec, r.Pkg, str(r.Recv), r.Name)
			obj := c.object(r)
			if obj == nil {
				t.Errorf("%s: no such API in the standard library", label)
				continue
			}
			checked++
			if sec == "conversions" {
				if _, ok := obj.(*types.TypeName); !ok {
					t.Errorf("%s: not a type", label)
				}
				continue
			}
			if v, ok := obj.(*types.Var); ok {
				if !v.IsField() {
					t.Errorf("%s: a variable, not a field", label)
				}
				if (sec == "sources" || sec == "identity") && r.Yields != "field" {
					t.Errorf("%s: field row must yield field, got %s", label, r.Yields)
				}
				continue
			}
			fn, ok := obj.(*types.Func)
			if !ok {
				t.Errorf("%s: neither a field nor a function (%T)", label, obj)
				continue
			}
			sig := fn.Type().(*types.Signature)
			if (sec == "sources" || sec == "identity") && r.Yields == "field" {
				t.Errorf("%s: yields field but the API is a function", label)
			}
			if sig.Recv() != nil {
				rt := sig.Recv().Type()
				if p, ok := rt.(*types.Pointer); ok {
					rt = p.Elem()
				}
				if n, ok := rt.(*types.Named); ok && r.Recv != nil && n.Obj().Name() != *r.Recv {
					t.Errorf("%s: declared on %s, not %s", label, n.Obj().Name(), *r.Recv)
				}
			} else if r.Recv != nil {
				t.Errorf("%s: a function, not a method", label)
			}
			params := sig.Params()
			checkArg := func(what string, idx int, accept, names []string) {
				if idx == -1 {
					if !sig.Variadic() {
						t.Errorf("%s: %s -1 but the function is not variadic", label, what)
					} else if last := params.At(params.Len() - 1).Name(); names != nil && !contains(names, last) {
						t.Errorf("%s: %s -1 is parameter %q, want one of %v", label, what, last, names)
					}
					return
				}
				if idx < 0 || idx >= params.Len() {
					t.Errorf("%s: %s %d out of range (%d parameters)", label, what, idx, params.Len())
					return
				}
				got := typeStr(params.At(idx).Type())
				if names != nil && !contains(names, params.At(idx).Name()) {
					t.Errorf("%s: %s %d is parameter %q, want one of %v", label, what, idx, params.At(idx).Name(), names)
				}
				if accept != nil && !contains(accept, got) {
					t.Errorf("%s: %s %d has type %s, want one of %v", label, what, idx, got, accept)
				}
				if sig.Variadic() && idx == params.Len()-1 {
					t.Errorf("%s: %s %d is the variadic parameter; use -1", label, what, idx)
				}
			}
			switch sec {
			case "sinks":
				for _, a := range r.Args {
					checkArg("arg", a, argTypes[r.Class], argNames[r.Class])
				}
				if r.KeyArg != nil {
					checkArg("key_arg", *r.KeyArg, []string{"string"}, []string{"key"})
				}
				if r.QueryArg != nil {
					checkArg("query_arg", *r.QueryArg, []string{"string"}, []string{"query", "sql"})
				}
				if r.WriterArg != nil {
					checkArg("writer_arg", *r.WriterArg, []string{"io.Writer"}, nil)
				}
				if r.TargetArg != nil {
					checkArg("target_arg", *r.TargetArg, []string{"any", "interface{}", "reflect.Value"}, nil)
				}
			case "data_access", "persist", "serializers":
				for _, a := range r.Args {
					checkArg("arg", a, nil, nil)
				}
			case "sources":
				if r.KeyArg != nil {
					checkArg("key_arg", *r.KeyArg, []string{"string"}, []string{"key", "name"})
				}
				if strings.HasPrefix(r.Yields, "arg:") {
					var n int
					fmt.Sscanf(r.Yields, "arg:%d", &n)
					checkArg("yields", n, nil, nil)
				} else if r.Yields == "result" && sig.Results().Len() == 0 {
					t.Errorf("%s: yields a result but has none", label)
				}
			case "identity":
				if r.KeyArg != nil {
					checkArg("key_arg", *r.KeyArg, nil, nil)
				}
			case "sanitizers":
				if r.Result == nil || *r.Result >= sig.Results().Len() {
					t.Errorf("%s: result %v out of range", label, r.Result)
				}
			}
		}
	}
	if checked < 150 {
		t.Errorf("only %d standard-library rows were checked", checked)
	}
	t.Logf("checked %d standard-library rows against go/types", checked)
}

// ---- third-party signatures typed from the public documentation ----------------------------------

const repoSignatures = "../../../../tests/fixtures/go/taint_third_party_signatures.json"

type sigEntry struct {
	Pkg      string           `json:"pkg"`
	Version  string           `json:"version"`
	Recv     *string          `json:"recv"`
	Name     string           `json:"name"`
	Params   []string         `json:"params"`
	Variadic bool             `json:"variadic"`
	Evidence string           `json:"evidence"`
	Expect   []map[string]any `json:"expect"`
}

func (e sigEntry) label() string {
	return fmt.Sprintf("%s %s %s.%s", e.Pkg, e.Version, str(e.Recv), e.Name)
}

// param names the parameter an index points at; -1 is the variadic parameter.
func (e sigEntry) param(t *testing.T, idx int, what string) string {
	t.Helper()
	if idx == -1 {
		if !e.Variadic {
			t.Errorf("%s: %s is -1 but the function is not variadic", e.label(), what)
			return "?"
		}
		return e.Params[len(e.Params)-1]
	}
	if idx < 0 || idx >= len(e.Params) {
		t.Errorf("%s: %s index %d out of range (%v)", e.label(), what, idx, e.Params)
		return "?"
	}
	return e.Params[idx]
}

func (e sigEntry) argNames(t *testing.T, args []int, what string) []string {
	seen := map[string]bool{}
	var out []string
	for _, a := range args {
		if n := e.param(t, a, what); !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

func sortedStrings(v any) []string {
	var out []string
	if l, ok := v.([]any); ok {
		for _, x := range l {
			out = append(out, x.(string))
		}
	}
	sort.Strings(out)
	return out
}

func posList(v any) []int {
	out := []int{}
	if l, ok := v.([]any); ok {
		for _, x := range l {
			out = append(out, int(x.(float64)))
		}
	}
	sort.Ints(out)
	return out
}

func checkExpect(t *testing.T, tb *Tables, e sigEntry, x map[string]any) {
	t.Helper()
	sec := x["section"].(string)
	rows := tb.Taint.MatchAll(sec, e.Pkg, str(e.Recv), e.Name)
	var keep []Row
	for _, r := range rows {
		if c, ok := x["class"].(string); ok && r.Class != c {
			continue
		}
		if w, ok := x["when"].(string); ok && sec == "sinks" && r.When != w {
			continue
		}
		if sec == "identity" && x["absent"] == nil {
			if (x["yields"] == "arg") != strings.HasPrefix(r.Yields, "arg:") || (x["yields"] != "arg" && r.Yields != x["yields"]) {
				continue
			}
		}
		keep = append(keep, r)
	}
	rows = keep
	label := e.label() + " " + sec
	if abs, _ := x["absent"].(bool); abs {
		if len(rows) != 0 {
			t.Errorf("%s: unexpected rows %+v", label, rows)
		}
		return
	}
	if len(rows) != 1 {
		t.Errorf("%s: %d rows, want exactly one (missing row fails)", label, len(rows))
		return
	}
	r := rows[0]
	posIs := func(what string, got *int, want any) {
		if got == nil || float64(*got) != want.(float64) {
			t.Errorf("%s: exact %s position %v, want %v", label, what, got, want)
		}
	}
	keyOK := func() {
		if k, ok := x["key"].(string); ok {
			if r.KeyArg == nil || e.param(t, *r.KeyArg, "key_arg") != k {
				t.Errorf("%s: key_arg %v, want parameter %s", label, r.KeyArg, k)
			}
			posIs("key", r.KeyArg, x["key_pos"])
		}
	}
	switch sec {
	case "sinks", "data_access", "persist", "serializers":
		if got, want := e.argNames(t, r.Args, "args"), sortedStrings(x["args"]); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: args point at %v, want %v", label, got, want)
		}
		got := append([]int{}, r.Args...)
		sort.Ints(got)
		if want := posList(x["pos"]); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: exact positions %v, want %v", label, got, want)
		}
		if w, ok := x["when"].(string); ok && r.When != w {
			t.Errorf("%s: when %q, want %q", label, r.When, w)
		}
		keyOK()
		if _, ok := x["key"]; !ok && sec == "sinks" && r.KeyArg != nil {
			t.Errorf("%s: unexpected key_arg", label)
		}
		if q, ok := x["query"].(string); ok {
			if r.QueryArg == nil || e.param(t, *r.QueryArg, "query_arg") != q {
				t.Errorf("%s: query_arg %v, want parameter %s", label, r.QueryArg, q)
			}
			posIs("query", r.QueryArg, x["query_pos"])
		} else if sec == "sinks" && r.QueryArg != nil {
			t.Errorf("%s: unexpected query_arg", label)
		}
		if w, ok := x["writer"].(string); ok {
			if r.WriterArg == nil || e.param(t, *r.WriterArg, "writer_arg") != w {
				t.Errorf("%s: writer_arg %v, want %s", label, r.WriterArg, w)
			}
			posIs("writer", r.WriterArg, x["writer_pos"])
		}
		if w, ok := x["target"].(string); ok {
			if r.TargetArg == nil || e.param(t, *r.TargetArg, "target_arg") != w {
				t.Errorf("%s: target_arg %v, want %s", label, r.TargetArg, w)
			}
			posIs("target", r.TargetArg, x["target_pos"])
		}
		if sec == "sinks" {
			if _, ok := x["writer"]; !ok && r.WriterArg != nil {
				t.Errorf("%s: unexpected writer_arg %d", label, *r.WriterArg)
			}
			if _, ok := x["target"]; !ok && r.TargetArg != nil {
				t.Errorf("%s: unexpected target_arg %d", label, *r.TargetArg)
			}
		}
	case "sources", "identity":
		if sec == "sources" {
			if r.Kind != x["kind"] {
				t.Errorf("%s: kind %q, want %v", label, r.Kind, x["kind"])
			}
			if r.ObjectID != x["object_id"].(bool) {
				t.Errorf("%s: object_id %v", label, r.ObjectID)
			}
			if _, ok := x["key"]; !ok && r.KeyArg != nil {
				t.Errorf("%s: unexpected key_arg", label)
			}
		} else if vb, _ := x["verified_by"].(string); r.VerifiedBy != vb {
			t.Errorf("%s: verified_by %q, want %q", label, r.VerifiedBy, vb)
		}
		if x["yields"] == "arg" {
			var n int
			if _, err := fmt.Sscanf(r.Yields, "arg:%d", &n); err != nil {
				t.Errorf("%s: yields %q, want arg:<n>", label, r.Yields)
			} else {
				if got := e.param(t, n, "yields"); got != x["target"] {
					t.Errorf("%s: yields parameter %s, want %v", label, got, x["target"])
				}
				if float64(n) != x["target_pos"].(float64) {
					t.Errorf("%s: exact target position %d, want %v", label, n, x["target_pos"])
				}
			}
		} else if r.Yields != x["yields"] {
			t.Errorf("%s: yields %q, want %v", label, r.Yields, x["yields"])
		}
		keyOK()
	case "sanitizers":
		if !sameSet(r.Cleans, sortedStrings(x["cleans"])) {
			t.Errorf("%s: cleans %v", label, r.Cleans)
		}
		if r.Result == nil || float64(*r.Result) != x["result"] {
			t.Errorf("%s: result %v", label, r.Result)
		}
	default:
		t.Errorf("%s: unknown section", label)
	}
}

func sameSet(a, b []string) bool {
	a = append([]string{}, a...)
	sort.Strings(a)
	return reflect.DeepEqual(a, b)
}

func TestTaintThirdPartyRowsMatchDocumentedSignatures(t *testing.T) {
	tb := readTaint(t)
	data, err := os.ReadFile(repoSignatures)
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Entries []sigEntry `json:"entries"`
	}
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Entries) < 500 {
		t.Fatalf("only %d signature entries", len(f.Entries))
	}
	for _, e := range f.Entries {
		for _, x := range e.Expect {
			checkExpect(t, tb, e, x)
		}
	}
}

func TestTaintUnverifiedIdentityRowsAreAbsent(t *testing.T) {
	tb := readTaint(t)
	for _, r := range tb.Taint.Identity {
		if r.Name == "ParseUnverified" || r.Name == "ExtractClaimsFromToken" || (r.Name == "Claims" && str(r.Recv) == "Token") ||
			r.Name == "GetSubject" || r.Name == "GetIssuer" || r.Name == "GetAudience" {
			t.Errorf("unsafe identity row %+v", r)
		}
		verifying := r.Name == "Parse" || r.Name == "ParseWithClaims" || r.Name == "Verify" || r.Name == "VerifyRequest" ||
			r.Name == "VerifyToken" || (r.Pkg == "github.com/go-chi/jwtauth" && r.Name == "FromContext")
		if verifying != (r.VerifiedBy == "err_or_valid") {
			t.Errorf("verified_by on %+v", r)
		}
	}
	// T3-l: a verified parse covers the returned token and, for ParseWithClaims, the claims target
	for _, pkg := range []string{"github.com/golang-jwt/jwt", "github.com/dgrijalva/jwt-go"} {
		for _, recv := range []string{"", "Parser"} {
			for name, want := range map[string][]string{"ParseWithClaims": {"arg:1", "result"}, "Parse": {"result"}} {
				var got []string
				for _, r := range tb.Taint.MatchAll("identity", pkg, recv, name) {
					got = append(got, r.Yields)
				}
				sort.Strings(got)
				if !reflect.DeepEqual(got, want) {
					t.Errorf("%s %s.%s yields %v, want %v", pkg, recv, name, got, want)
				}
			}
		}
	}
}

func TestTaintVersionRowKeepsEveryClass(t *testing.T) {
	tb := readTaint(t)
	classes := map[[3]string]map[string]bool{}
	for _, r := range tb.Taint.Sinks {
		k := [3]string{r.Pkg, str(r.Recv), r.Name}
		if classes[k] == nil {
			classes[k] = map[string]bool{}
		}
		classes[k][r.Class] = true
	}
	for k, cs := range classes {
		for _, base := range PkgCandidates(k[0])[1:] {
			for c := range classes[[3]string{base, k[1], k[2]}] {
				if !cs[c] {
					t.Errorf("%v loses class %s of the version-less row", k, c)
				}
			}
		}
	}
}

// ---- max_major (T3-h) -----------------------------------------------------------------------------

func TestTaintMaxMajorLimitsVersionLessRows(t *testing.T) {
	data, err := os.ReadFile("../../../../tests/fixtures/go/taint_max_major_cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Taint Taint `json:"taint"`
		Cases []struct {
			Section string  `json:"section"`
			Pkg     string  `json:"pkg"`
			Recv    *string `json:"recv"`
			Name    string  `json:"name"`
			Expect  *string `json:"expect"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	if err := f.Taint.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, indexed := range []bool{true, false} {
		tt := f.Taint
		if indexed {
			tt.buildIndex()
		}
		for _, c := range f.Cases {
			row, ok := tt.Match(c.Section, c.Pkg, str(c.Recv), c.Name)
			switch {
			case c.Expect == nil && ok:
				t.Errorf("indexed=%v %s %s.%s: matched %q, want none", indexed, c.Pkg, str(c.Recv), c.Name, row.Comment)
			case c.Expect != nil && (!ok || row.Comment != *c.Expect):
				t.Errorf("indexed=%v %s %s.%s: got %q (%v), want %q", indexed, c.Pkg, str(c.Recv), c.Name, row.Comment, ok, *c.Expect)
			}
		}
	}
}

// isAbsentRootClient: the one other [V] fact about fiber v3 is that its root has no client functions, so those entries
// (all expectations absent) may be labelled docs.
func isAbsentRootClient(e sigEntry) bool {
	if e.Recv != nil || !contains([]string{"Get", "Post", "Put", "Patch", "Delete", "Head"}, e.Name) {
		return false
	}
	for _, x := range e.Expect {
		if x["absent"] != true {
			return false
		}
	}
	return true
}

func TestTaintSignatureEvidenceLabels(t *testing.T) {
	data, err := os.ReadFile(repoSignatures)
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Entries []sigEntry `json:"entries"`
	}
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, e := range f.Entries {
		counts[e.Evidence]++
		if e.Evidence == "docs" && (str(e.Recv) == "ValueBinder" || strings.Contains(e.Pkg, "v4/pgxpool") || (e.Pkg == fiber+"/v3" && str(e.Recv) != "Ctx" && str(e.Recv) != "Req" && str(e.Recv) != "Res" && !isAbsentRootClient(e)) || (e.Pkg == fiber+"/v3/client" && (e.Recv != nil || e.Name != "Get" && e.Name != "Post")) || e.Pkg == "github.com/gin-gonic/gin") {
			t.Errorf("%s: not marked [V] by name", e.label())
		}
	}
	if len(counts) != 3 || counts["docs"] == 0 || counts["docs-summary"] == 0 || counts["unverified"] == 0 {
		t.Errorf("evidence labels %v: want exactly docs, docs-summary and unverified", counts)
	}
	t.Logf("evidence labels: %v", counts)
}

// T3-m, T3-q: max_major hides a version-less row from later majors, so the same section, path and name must exist
// with min_major 3, except for names confirmed missing or changed in fiber v3.0.0.
func TestTaintEveryFiberMaxMajorRowHasAV3Row(t *testing.T) {
	tb := readTaint(t)
	missingInV3 := map[string]bool{"AllParams": true, "ParamsInt": true, "QueryInt": true, "QueryBool": true, "QueryFloat": true,
		"BodyParser": true, "CookieParser": true, "ParamsParser": true, "QueryParser": true, "ReqHeaderParser": true,
		"RedirectBack": true, "RedirectToRoute": true, "Redirect": true, "Format": true}
	root := map[string]bool{"Get": true, "Post": true, "Put": true, "Patch": true, "Delete": true, "Head": true}
	type key struct{ sec, pkg, recv, name string }
	v3 := map[key]bool{}
	for _, sec := range sections {
		for _, r := range rowsOf(tb, sec) {
			if isFiber(r.Pkg) && r.MinMajor != nil && *r.MinMajor == 3 {
				v3[key{sec, r.Pkg, str(r.Recv), r.Name}] = true
			}
		}
	}
	for _, sec := range sections {
		for _, r := range rowsOf(tb, sec) {
			if !isFiber(r.Pkg) || r.MaxMajor == nil || *r.MaxMajor != 2 {
				continue
			}
			if r.Pkg == fiber && (r.Recv == nil && root[r.Name] || r.Recv != nil && missingInV3[r.Name]) {
				continue
			}
			if !v3[key{sec, r.Pkg, str(r.Recv), r.Name}] {
				t.Errorf("version-less fiber row hidden from v3 without a min_major 3 row: %s %s.%s", sec, str(r.Recv), r.Name)
			}
		}
	}
}
