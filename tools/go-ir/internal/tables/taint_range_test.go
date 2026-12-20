package tables

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
)

// Version ranges (T3-q), fiber's later majors and client (T3-r), exact positions (T3-s) and pgx (T3-t).

const fiber = "github.com/gofiber/fiber"

// The mongo options package has different type names in v1 (FindOptions) and v2 (FindOptionsBuilder): its alloc rows
// carry max_major 1 or min_major 2 so that each stub only sees the rows that name a real type.
const mongoOptions = "go.mongodb.org/mongo-driver/mongo/options"

func isFiber(pkg string) bool { return pkg == fiber || strings.HasPrefix(pkg, fiber+"/") }

// callPath is an import path a caller would use to reach a row: a row with min_major N is reached through /vN.
func callPath(r Row) string {
	if r.MinMajor == nil {
		return r.Pkg
	}
	if r.Pkg == mongoOptions {
		return "go.mongodb.org/mongo-driver/v2/mongo/options"
	}
	if !isFiber(r.Pkg) {
		panic("min_major outside fiber: " + r.Pkg)
	}
	return fmt.Sprintf("%s/v%d%s", fiber, *r.MinMajor, strings.TrimPrefix(r.Pkg, fiber))
}

// rangesOverlap reports whether two rows can match the same major version.
func rangesOverlap(a, b Row) bool {
	lo, hi := 1, 1<<30
	for _, r := range []Row{a, b} {
		if r.MinMajor != nil && *r.MinMajor > lo {
			lo = *r.MinMajor
		}
		if r.MaxMajor != nil && *r.MaxMajor < hi {
			hi = *r.MaxMajor
		}
	}
	return lo <= hi
}

func ip(n int) *int { return &n }

func TestTaintDuplicateCheckAllowsOnlyDisjointVersionRanges(t *testing.T) {
	base := Row{Pkg: "p", Name: "F", Class: "sql", When: "always", Args: []int{0}}
	with := func(min, max *int) Row { r := base; r.MinMajor, r.MaxMajor = min, max; return r }
	for _, c := range []struct {
		a, b Row
		want bool
	}{
		{with(nil, ip(2)), with(ip(3), nil), false},
		{with(ip(3), nil), with(nil, ip(2)), false},
		{with(nil, ip(2)), with(ip(3), ip(4)), false},
		{with(ip(3), ip(4)), with(ip(5), nil), false},
		{with(nil, ip(2)), with(nil, nil), true},
		{with(nil, ip(2)), with(nil, ip(2)), true},
		{with(ip(3), nil), with(ip(4), nil), true},
		{with(nil, ip(3)), with(ip(3), nil), true},
	} {
		if got := rangesOverlap(c.a, c.b); got != c.want {
			t.Errorf("rangesOverlap(%v, %v) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

// the same rule as TestTaintVersionRowKeepsEveryClass, for rows of one path with version ranges
func TestTaintLaterVersionRangeKeepsEveryClass(t *testing.T) {
	tb := readTaint(t)
	early, late := map[[3]string]map[string]bool{}, map[[3]string]map[string]bool{}
	add := func(m map[[3]string]map[string]bool, r Row) {
		k := [3]string{r.Pkg, str(r.Recv), r.Name}
		if m[k] == nil {
			m[k] = map[string]bool{}
		}
		m[k][r.Class] = true
	}
	for _, r := range tb.Taint.Sinks {
		if r.MaxMajor != nil {
			add(early, r)
		}
		if r.MinMajor != nil {
			add(late, r)
		}
	}
	for k, cs := range early {
		if later, ok := late[k]; ok {
			for c := range cs {
				if !later[c] {
					t.Errorf("%v: the min_major rows lose class %s of the max_major rows", k, c)
				}
			}
		}
	}
}

// T3-q: every fiber row (root or subpackage) is version-less with exactly one limit, max_major 2 (v1 and v2) or
// min_major 3 (v3 and later); no row has a /vN path; no other library has a limit.
func TestTaintVersionLimitsInTheCatalogAreOnlyOnFiberRows(t *testing.T) {
	tb := readTaint(t)
	for _, sec := range sections {
		for _, r := range rowsOf(tb, sec) {
			if r.MinMajor != nil && (*r.MinMajor < 1 || sec == "propagators") || r.MaxMajor != nil && (*r.MaxMajor < 1 || sec == "propagators") {
				t.Errorf("bad version limit on %s %+v", sec, r)
			}
			if r.MinMajor != nil && r.MaxMajor != nil && *r.MinMajor > *r.MaxMajor {
				t.Errorf("min_major above max_major on %s %+v", sec, r)
			}
			if r.Pkg == mongoOptions && sec == "sinks" && r.Class == "alloc" {
				if (r.MinMajor == nil) == (r.MaxMajor == nil) ||
					r.MinMajor != nil && *r.MinMajor != 2 || r.MaxMajor != nil && *r.MaxMajor != 1 {
					t.Errorf("mongo options limits are max_major 1 or min_major 2: %s %+v", sec, r)
				}
				continue
			}
			if !isFiber(r.Pkg) {
				if r.MinMajor != nil || r.MaxMajor != nil {
					t.Errorf("version limit outside the fiber rows: %s %+v", sec, r)
				}
				continue
			}
			if (r.MinMajor == nil) == (r.MaxMajor == nil) {
				t.Errorf("fiber row needs exactly one of min_major and max_major: %s %+v", sec, r)
			}
			if r.MinMajor != nil && *r.MinMajor != 3 || r.MaxMajor != nil && *r.MaxMajor != 2 {
				t.Errorf("fiber limits are max_major 2 or min_major 3: %s %+v", sec, r)
			}
			for _, p := range strings.Split(r.Pkg, "/") {
				if IsVersionElement(p) {
					t.Errorf("fiber row with a /vN path: %s %+v", sec, r)
				}
			}
		}
	}
}

func TestTaintLoaderRejectsABadVersionRange(t *testing.T) {
	bad := map[string]Row{
		"min above max": {Pkg: "p", Name: "F", MinMajor: ip(3), MaxMajor: ip(2)},
		"min zero":      {Pkg: "p", Name: "F", MinMajor: ip(0)},
		"max zero":      {Pkg: "p", Name: "F", MaxMajor: ip(0)},
		"min negative":  {Pkg: "p", Name: "F", MinMajor: ip(-1)},
	}
	good := map[string]Row{
		"min equals max": {Pkg: "p", Name: "F", MinMajor: ip(3), MaxMajor: ip(3)},
		"min only":       {Pkg: "p", Name: "F", MinMajor: ip(2)},
		"max one":        {Pkg: "p", Name: "F", MaxMajor: ip(1)},
		"none":           {Pkg: "p", Name: "F"},
	}
	// every section is checked, not only the sinks
	for _, sec := range sections {
		for name, r := range bad {
			tt := withRow(sec, r)
			if err := tt.Validate(); err == nil {
				t.Errorf("%s in %s: no error", name, sec)
			}
		}
		for name, r := range good {
			tt := withRow(sec, r)
			if err := tt.Validate(); err != nil {
				t.Errorf("%s in %s: %v", name, sec, err)
			}
		}
	}
	// Read applies the check
	dir := t.TempDir()
	path := dir + "/tables.json"
	body := `{"frameworks": {}, "taint": {"sinks": [{"pkg": "p", "recv": null, "name": "F", "class": "sql", "args": [0], "when": "always", "min_major": 3, "max_major": 2}]}}`
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(path); err == nil || !strings.Contains(err.Error(), "min_major") {
		t.Errorf("Read accepted min_major above max_major: %v", err)
	}
}

func withRow(sec string, r Row) *Taint {
	tt := &Taint{}
	switch sec {
	case "sources":
		tt.Sources = []Row{r}
	case "sinks":
		tt.Sinks = []Row{r}
	case "conversions":
		tt.Conversions = []Row{r}
	case "sanitizers":
		tt.Sanitizers = []Row{r}
	case "propagators":
		tt.Propagators = []Row{r}
	case "identity":
		tt.Identity = []Row{r}
	case "data_access":
		tt.DataAccess.Matchers = []Row{r}
	case "persist":
		tt.Persist = []Row{r}
	case "serializers":
		tt.Serializers = []Row{r}
	}
	return tt
}

// fiber/v4 and fiber/v10 give exactly what /v3 gives, in every section, with and without the index.
func TestTaintLaterFiberMajorsGiveTheV3Result(t *testing.T) {
	tb := readTaint(t)
	type pair struct{ sec, recv, name string }
	pairs := map[pair]bool{}
	for _, sec := range sections {
		pairs[pair{sec, "Ctx", "NoSuchName"}] = true
		for _, r := range rowsOf(tb, sec) {
			if isFiber(r.Pkg) {
				pairs[pair{sec, str(r.Recv), r.Name}] = true
			}
		}
	}
	if len(pairs) < 250 {
		t.Fatalf("only %d fiber lookups", len(pairs))
	}
	for _, indexed := range []bool{true, false} {
		tt := tb.Taint
		if !indexed {
			tt.index = nil
		}
		for p := range pairs {
			want := tt.MatchAll(p.sec, fiber+"/v3", p.recv, p.name)
			for _, later := range []string{"v4", "v10"} {
				if got := tt.MatchAll(p.sec, fiber+"/"+later, p.recv, p.name); !reflect.DeepEqual(got, want) {
					t.Errorf("indexed=%v %v %s: %+v, want the /v3 result %+v", indexed, p, later, got, want)
				}
			}
			wantClient := tt.MatchAll(p.sec, fiber+"/v3/client", p.recv, p.name)
			if got := tt.MatchAll(p.sec, fiber+"/v10/client", p.recv, p.name); !reflect.DeepEqual(got, wantClient) {
				t.Errorf("indexed=%v %v client: %+v, want %+v", indexed, p, got, wantClient)
			}
		}
		for _, c := range []struct{ sec, recv, name string }{{"sources", "Ctx", "Request"}, {"sinks", "Ctx", "Writef"},
			{"identity", "Ctx", "Locals"}, {"serializers", "Ctx", "JSON"}} {
			for _, v := range []string{"v3", "v4", "v10"} {
				if len(tt.MatchAll(c.sec, fiber+"/"+v, c.recv, c.name)) == 0 {
					t.Errorf("indexed=%v %v %s: no row", indexed, c, v)
				}
			}
			if rows := tt.MatchAll(c.sec, fiber+"/v1", c.recv, c.name); len(rows) != 0 {
				t.Errorf("indexed=%v %v /v1 matched %+v", indexed, c, rows)
			}
		}
	}
}

func TestTaintTheSameFiberLookupForV1V2AndV3(t *testing.T) {
	tb := readTaint(t)
	for _, c := range []struct{ sec, recv, name string }{{"sources", "Ctx", "Params"}, {"sinks", "Ctx", "SendFile"}, {"sinks", "Ctx", "Redirect"}} {
		a := tb.Taint.MatchAll(c.sec, fiber, c.recv, c.name)
		if len(a) == 0 || !reflect.DeepEqual(a, tb.Taint.MatchAll(c.sec, fiber+"/v2", c.recv, c.name)) {
			t.Errorf("%v: unversioned %+v, /v2 %+v", c, a, tb.Taint.MatchAll(c.sec, fiber+"/v2", c.recv, c.name))
		}
	}
	for _, v := range []string{"v3", "v10"} {
		if _, ok := tb.Taint.Match("sinks", fiber+"/"+v, "Ctx", "Redirect"); ok {
			t.Errorf("Ctx.Redirect matched at %s", v)
		}
	}
	if r, ok := tb.Taint.Match("sinks", fiber+"/v3", "Redirect", "To"); !ok || !reflect.DeepEqual(r.Args, []int{0}) {
		t.Errorf("Redirect.To at /v3: %+v %v", r, ok)
	}
	if _, ok := tb.Taint.Match("sinks", fiber, "Redirect", "To"); ok {
		t.Errorf("Redirect.To matched an unversioned path")
	}
}

// T3-r: the v3 client package; the root functions stay v1 and v2 only
func TestTaintFiberV3ClientAndRootClient(t *testing.T) {
	tb := readTaint(t)
	names := []string{"Get", "Post", "Put", "Patch", "Delete", "Head"}
	for _, recv := range []string{"", "Client"} {
		for _, name := range names {
			for _, pkg := range []string{fiber + "/v3/client", fiber + "/v4/client", fiber + "/v10/client"} {
				rows := tb.Taint.MatchAll("sinks", pkg, recv, name)
				if len(rows) != 1 || rows[0].Class != "ssrf" || !reflect.DeepEqual(rows[0].Args, []int{0}) || rows[0].When != "always" ||
					rows[0].Pkg != fiber+"/client" || rows[0].MinMajor == nil || *rows[0].MinMajor != 3 {
					t.Errorf("%s %s.%s: %+v", pkg, recv, name, rows)
				}
			}
			for _, pkg := range []string{fiber + "/client", fiber + "/v2/client"} {
				if rows := tb.Taint.MatchAll("sinks", pkg, recv, name); len(rows) != 0 {
					t.Errorf("%s %s.%s matched %+v", pkg, recv, name, rows)
				}
			}
		}
	}
	for _, name := range names {
		for _, pkg := range []string{fiber, fiber + "/v2"} {
			r, ok := tb.Taint.Match("sinks", pkg, "", name)
			if !ok || r.MaxMajor == nil || *r.MaxMajor != 2 || !reflect.DeepEqual(r.Args, []int{0}) || r.Class != "ssrf" {
				t.Errorf("%s %s: %+v %v", pkg, name, r, ok)
			}
		}
		for _, pkg := range []string{fiber + "/v3", fiber + "/v4"} {
			if rows := tb.Taint.MatchAll("sinks", pkg, "", name); len(rows) != 0 {
				t.Errorf("%s %s matched %+v", pkg, name, rows)
			}
		}
	}
	// the absence is evidence [V]: labelled docs, with its source in the comment
	data, err := os.ReadFile(repoSignatures)
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Entries []struct {
			sigEntry
			Comment string `json:"$comment"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, e := range f.Entries {
		if e.Pkg == fiber+"/v3" && e.Recv == nil && contains(names, e.Name) {
			seen[e.Name] = true
			if e.Evidence != "docs" || !strings.Contains(e.Comment, "api-signatures.md") || !strings.Contains(e.Comment, "no Get, Post") {
				t.Errorf("%s: evidence %q, comment %q", e.Name, e.Evidence, e.Comment)
			}
		}
	}
	if len(seen) != len(names) {
		t.Errorf("negative entries for %v", seen)
	}
}

// T3-t: the version-less pgx Prepare rows keep both positions (v3 has no context argument)
func TestTaintVersionLessPgxPrepareKeepsBothPositions(t *testing.T) {
	tb := readTaint(t)
	for _, c := range []struct{ pkg, recv string }{{"github.com/jackc/pgx", "Conn"}, {"github.com/jackc/pgx", "Tx"},
		{"github.com/jackc/pgx", "ConnPool"}, {"github.com/jackc/pgxpool", "Tx"}} {
		if r, ok := tb.Taint.Match("sinks", c.pkg, c.recv, "Prepare"); !ok || !reflect.DeepEqual(r.Args, []int{1, 2}) {
			t.Errorf("%s %s.Prepare: %+v %v, want [1 2]", c.pkg, c.recv, r, ok)
		}
	}
	for _, pkg := range []string{"github.com/jackc/pgx/v4", "github.com/jackc/pgx/v5", "github.com/jackc/pgx/v4/pgxpool", "github.com/jackc/pgx/v5/pgxpool"} {
		recv := "Conn"
		if strings.Contains(pkg, "pgxpool") {
			recv = "Tx"
		}
		if r, ok := tb.Taint.Match("sinks", pkg, recv, "Prepare"); !ok || !reflect.DeepEqual(r.Args, []int{2}) {
			t.Errorf("%s %s.Prepare: %+v %v, want [2]", pkg, recv, r, ok)
		}
	}
}

// pinnedRows returns the numbers of the catalog sink rows that a fixture entry with exact positions reaches by lookup.
func pinnedRows(t *testing.T, tb *Tables) map[int]bool {
	t.Helper()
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
	pinned := map[int]bool{}
	for _, e := range f.Entries {
		for _, x := range e.Expect {
			if x["section"] != "sinks" || x["absent"] != nil || x["pos"] == nil {
				continue
			}
			for _, r := range tb.Taint.MatchAll("sinks", e.Pkg, str(e.Recv), e.Name) {
				if r.Class != x["class"] || r.When != x["when"] {
					continue
				}
				for i := range tb.Taint.Sinks {
					if reflect.DeepEqual(tb.Taint.Sinks[i], r) {
						pinned[i] = true
					}
				}
			}
		}
	}
	return pinned
}

// T3-s: every fiber sink row has a fixture entry that pins its positions.
func TestTaintEveryFiberSinkRowHasAFixtureEntryWithExactPositions(t *testing.T) {
	tb := readTaint(t)
	pinned := pinnedRows(t, tb)
	for i, r := range tb.Taint.Sinks {
		if isFiber(r.Pkg) && !pinned[i] {
			t.Errorf("fiber sink row without a fixture entry that pins positions: %s min=%v max=%v %s.%s %s/%s %v",
				r.Pkg, r.MinMajor, r.MaxMajor, str(r.Recv), r.Name, r.Class, r.When, r.Args)
		}
	}
}

// outsideStdlib is the one rule in both languages: the first path element of a standard library package has no dot.
func outsideStdlib(pkg string) bool {
	first, _, _ := strings.Cut(pkg, "/")
	return strings.Contains(first, ".")
}

// T3-s: so does every sink row outside the standard library, single-position rows included (matched by API, class,
// when and version range through the lookup). checkExpect compares args, key_arg, writer_arg and target_arg, an absent
// field must be absent in the row too. No list of APIs or libraries, no allow-list.
func TestTaintEveryThirdPartySinkRowHasAFixtureEntryWithExactPositions(t *testing.T) {
	tb := readTaint(t)
	pinned := pinnedRows(t, tb)
	missing := 0
	for i, r := range tb.Taint.Sinks {
		if outsideStdlib(r.Pkg) && !pinned[i] {
			missing++
			t.Errorf("sink row without a fixture entry that pins it: %s min=%v max=%v %s.%s %s/%s %v",
				r.Pkg, r.MinMajor, r.MaxMajor, str(r.Recv), r.Name, r.Class, r.When, r.Args)
		}
	}
	if missing > 0 {
		t.Errorf("%d rows are not pinned", missing)
	}
}

// Header.Set and Header.Add (key, value): the key is parameter 0, the value at position 1 is the tainted one.
func TestTaintNetHTTPHeaderSetAndAddPinTheLocationKeyArgument(t *testing.T) {
	tb := readTaint(t)
	for _, name := range []string{"Set", "Add"} {
		rows := tb.Taint.MatchAll("sinks", "net/http", "Header", name)
		if len(rows) != 1 {
			t.Errorf("Header.%s: %d rows, want 1", name, len(rows))
			continue
		}
		r := rows[0]
		if r.Class != "redirect" || r.When != "location_header" || !reflect.DeepEqual(r.Args, []int{1}) ||
			r.KeyArg == nil || *r.KeyArg != 0 || r.TargetArg != nil || r.WriterArg != nil {
			t.Errorf("Header.%s: %+v", name, r)
		}
	}
}
