package object

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/appsec-review/go-ir/internal/facts"
	"github.com/appsec-review/go-ir/internal/load"
	"github.com/appsec-review/go-ir/internal/ssair"
	"github.com/appsec-review/go-ir/internal/tables"
	"github.com/appsec-review/go-ir/internal/taint"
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

func appRoot(t *testing.T, app string) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", "..", "..", "..", "tests", "fixtures", "go", "apps", app))
	if err != nil {
		t.Fatal(err)
	}
	return root
}

// run is the whole pipeline of one module: load, SSA, taint, object facts.
type run struct {
	r   *ssair.Result
	out taint.Output
	res Result
}

func runDir(t *testing.T, root string) *run {
	t.Helper()
	hermetic(t)
	prog, err := load.Load(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := ssair.Build(prog)
	tb := loadTables(t)
	out := taint.Analyze(r, tb, taint.Options{})
	return &run{r: r, out: out, res: Run(r, out.Result, tb)}
}

// short names the function of a fact: the part after the last dot of its id.
func short(id *string) string {
	if id == nil {
		return "<package>"
	}
	return (*id)[strings.LastIndex(*id, ".")+1:]
}

func orNil(p *string) string {
	if p == nil {
		return "-"
	}
	return *p
}

// line describes an object flow for the exact comparison.
func line(f facts.Flow) string {
	id := "-"
	if f.Identity != nil {
		id = *f.Identity
	}
	return fmt.Sprintf("%s | %s | %s | id=%s type=%s via=%v | %s", short(f.Sink.Function), f.Class, f.Sink.API, id, orNil(f.Type), f.ViaUnknown, f.Source.API)
}

func lines(fl []facts.Flow) []string {
	var out []string
	for _, f := range fl {
		out = append(out, line(f))
	}
	sort.Strings(out)
	return out
}

func diff(got, want []string) string {
	var sb strings.Builder
	count := func(x []string) map[string]int {
		m := map[string]int{}
		for _, s := range x {
			m[s]++
		}
		return m
	}
	g, w := count(got), count(want)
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

// The object flows of the fixture, one line each. The handler names say what each case is.
func wantFixtureFlows() []string {
	g := "(*gin.Context).Param"
	return []string{
		// identity query
		"QueryOwner | object_id | (*gorm.DB).Where | id=unknown type=- via=false | " + g,
		"QueryChainForward | object_id | (*gorm.DB).Where | id=unknown type=- via=false | " + g,
		"QueryChainBack | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		// the identity is only in an Or: nothing proven
		"QueryOr | object_id | (*gorm.DB).Or | id=none type=- via=false | " + g,
		// identity compare, proven
		"CompareRead | object_id | (*gorm.DB).First | id=compare type=- via=false | " + g,
		"CompareDelete | object_id | (*gorm.DB).First | id=compare type=- via=false | " + g,
		"CompareDelete | object_id | (*gorm.DB).Delete | id=compare type=- via=false | " + g,
		// near misses
		"LogOnly | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"AfterResponse | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"DeleteThenCompare | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"DeleteThenCompare | object_id | (*gorm.DB).Delete | id=unknown type=- via=false | " + g,
		"AbortNoReturn | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"CheckViaCall | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"NoCheck | object_id | (*gorm.DB).First | id=none type=- via=false | " + g,
		// a check in one of two callers
		"show | object_id | (*gorm.DB).First | id=compare type=- via=false | " + g,
		"show | object_id | (*gorm.DB).First | id=none type=- via=false | " + g,
		// an integer id still flows
		"AtoiID | object_id | (*gorm.DB).First | id=none type=- via=false | " + g,
		// names
		"NotIDs | object_id | (*gorm.DB).Where | id=none type=- via=false | (*gin.Context).Query",
		"BoundFields | object_id | (*gorm.DB).Where | id=none type=- via=false | (*gin.Context).ShouldBindJSON",
		// tokens
		"JWTVerified | object_id | (*gorm.DB).First | id=compare type=- via=false | " + g,
		"JWTNoCheck | object_id | (*gorm.DB).First | id=none type=- via=false | " + g,
		"JWTUnverified | object_id | (*gorm.DB).First | id=none type=- via=false | " + g,
		// repository calls
		"ShowByName | object_id | (nethttp.Store).GetUser | id=none type=- via=true | (*http.Request).PathValue",
		"GetOrder | object_id | (*sql.DB).QueryRow | id=none type=- via=false | (*http.Request).PathValue",
		// model writes
		"BindSave | model_write | (*gorm.DB).Save | id=- type=example.test/taint_objects/models.User via=false | (*gin.Context).ShouldBindJSON",
		"BindMapUpdates | model_write | (*gorm.DB).Updates | id=- type=map via=false | (*gin.Context).ShouldBindJSON",
		"BindSelect | model_write | (*gorm.DB).Save | id=- type=example.test/taint_objects/models.User via=true | (*gin.Context).ShouldBindJSON",
		"BindOmit | model_write | (*gorm.DB).Create | id=- type=example.test/taint_objects/models.User via=true | (*gin.Context).ShouldBindJSON",
		"BindSlice | model_write | (*gorm.DB).Create | id=- type=example.test/taint_objects/models.User via=false | (*gin.Context).ShouldBindJSON",
		"BindAccount | model_write | (*gorm.DB).Create | id=- type=example.test/taint_objects/models.Account via=false | (*gin.Context).ShouldBindJSON",
		"FormMapUpdates | model_write | (*gorm.DB).Updates | id=- type=map via=false | (*gin.Context).PostFormMap",
		"LoadSave | object_id | (*gorm.DB).First | id=none type=- via=false | " + g,
		"DecodeSave | model_write | (*gorm.DB).Save | id=- type=example.test/taint_objects/models.User via=false | (*http.Request).Body",
		// a compare whose mismatch side does not leave, or whose object is released by a value made from it
		"ElseLog | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"ElseNoRelease | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"DTOOut | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"PtrDTO | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"SprintfOut | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"loadDTO | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"IDCompareDTO | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"DTOFall | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"LeakOnMismatch | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		// guards of the compare rule
		"NestedGuard | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"NonDomDelete | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"NonDomDelete | object_id | (*gorm.DB).Delete | id=unknown type=- via=false | " + g,
		"showAfter | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"CompareBeforeLoad | object_id | (*gorm.DB).First | id=none type=- via=false | " + g,
		"PhiPick | object_id | (*gorm.DB).First | id=none type=- via=false | " + g,
		"loadChecked | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"NetEarly | object_id | (*gorm.DB).First | id=unknown type=- via=false | (*http.Request).PathValue",
		"OrderCompare | object_id | (*gorm.DB).First | id=none type=- via=false | " + g,
		// the least safe of several paths
		"fetchTwo | object_id | (*gorm.DB).First | id=none type=- via=false | " + g,
		"deepSink | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		// query: only an identity proven in a filter
		"EditorOnly | object_id | (*gorm.DB).Where | id=unknown type=- via=false | " + g,
		"ExecEditor | object_id | (*sql.DB).Exec | id=unknown type=- via=false | (*http.Request).PathValue",
		"CtxRide | object_id | (*sql.DB).QueryRowContext | id=unknown type=- via=false | (*http.Request).PathValue",
		"SQLQuery | object_id | (*sql.DB).QueryRow | id=query type=- via=false | (*http.Request).PathValue",
		"SQLOr | object_id | (*sql.DB).QueryRow | id=unknown type=- via=false | (*http.Request).PathValue",
		// an identity in an OR, a NOT or an inequality is not a filter
		"GormOrString | object_id | (*gorm.DB).Where | id=unknown type=- via=false | " + g,
		"OrChain | object_id | (*gorm.DB).Where | id=unknown type=- via=false | " + g,
		"NotChain | object_id | (*gorm.DB).Where | id=none type=- via=false | " + g,
		"GormNotEqual | object_id | (*gorm.DB).Where | id=unknown type=- via=false | " + g,
		"DTOEarly | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"WrongSide | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"GormGreater | object_id | (*gorm.DB).Where | id=unknown type=- via=false | " + g,
		"SplitChain | object_id | (*gorm.DB).Where | id=unknown type=- via=false | " + g,
		"GormExtraArg | object_id | (*gorm.DB).Where | id=unknown type=- via=false | " + g,
		// gorm chains never prove a filter: every case is unknown, whatever the root
		"RootGlobal | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"RootGlobalChain | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"ownedByParam | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"ownedByParam | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"RootLocalAlias | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"RootLater | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"ownedByOrParam | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"ownedByMixed | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"ownedByMixed | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"ownedByValue | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"RootParamUnknownCaller | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"RootClosureParam | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"RootRange | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"RootTypeSwitch | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"RootAddr | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"RootPhi | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"RootLocalField | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"RootScopes | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"RootSideOr | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"RootCallResult | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"RootPointeeWrite | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"ownedByWritten | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"ownedBySide | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"load | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"load | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		// gorm shapes that widen a statement (live side call, NewDB session, Table join, Select comment, newline OR, Callback)
		"sideOnLive | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"ShapeSessionNewDB | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"ShapeTableJoin | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"ShapeSelectComment | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"ShapeWhereNewlineOr | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"ShapeCallback | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		// raw SQL: the whole statement is plain
		"SQLCommaJoinTight | object_id | (*sql.DB).QueryRow | id=unknown type=- via=false | (*http.Request).PathValue",
		"SQLUnionLead | object_id | (*sql.DB).QueryRow | id=unknown type=- via=false | (*http.Request).PathValue",
		"SQLDollar | object_id | (*sql.DB).QueryRow | id=query type=- via=false | (*http.Request).PathValue",
		"SQLAlias | object_id | (*sql.DB).QueryRow | id=query type=- via=false | (*http.Request).PathValue",
		"SQLUpdateOwned | object_id | (*sql.DB).Exec | id=query type=- via=false | (*http.Request).PathValue",
		"SQLDeleteOwned | object_id | (*sql.DB).Exec | id=query type=- via=false | (*http.Request).PathValue",
		"SQLUnionHead | object_id | (*sql.DB).QueryRow | id=unknown type=- via=false | (*http.Request).PathValue",
		"SQLIntersectHead | object_id | (*sql.DB).QueryRow | id=unknown type=- via=false | (*http.Request).PathValue",
		"SQLExceptHead | object_id | (*sql.DB).QueryRow | id=unknown type=- via=false | (*http.Request).PathValue",
		"SQLUpdateFrom | object_id | (*sql.DB).Exec | id=unknown type=- via=false | (*http.Request).PathValue",
		"SQLDeleteUsing | object_id | (*sql.DB).Exec | id=unknown type=- via=false | (*http.Request).PathValue",
		"SQLCommaJoin | object_id | (*sql.DB).QueryRow | id=unknown type=- via=false | (*http.Request).PathValue",
		"SQLLeftJoin | object_id | (*sql.DB).QueryRow | id=unknown type=- via=false | (*http.Request).PathValue",
		"SQLSubHead | object_id | (*sql.DB).QueryRow | id=unknown type=- via=false | (*http.Request).PathValue",
		"SQLSubColumn | object_id | (*sql.DB).QueryRow | id=unknown type=- via=false | (*http.Request).PathValue",
		"SQLSemicolon | object_id | (*sql.DB).Exec | id=unknown type=- via=false | (*http.Request).PathValue",
		"SQLWithHead | object_id | (*sql.DB).QueryRow | id=unknown type=- via=false | (*http.Request).PathValue",
		"SQLHashComment | object_id | (*sql.DB).QueryRow | id=unknown type=- via=false | (*http.Request).PathValue",
		"SQLBackslashDash | object_id | (*sql.DB).QueryRow | id=unknown type=- via=false | (*http.Request).PathValue",
		"SQLBracket | object_id | (*sql.DB).QueryRow | id=unknown type=- via=false | (*http.Request).PathValue",
		"RootPhiWrite | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"RootFieldWrite | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"RootDeepWrite | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"RootUnsafeWrite | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"RootReflectWrite | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"RootGoWrite | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"helperDeepW | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"helperPhi | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"RootClosureCapture | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"RootDeferWrite | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"RootIfaceUse | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"plainDeepB | object_id | (*gorm.DB).First | id=unknown type=- via=false | " + g,
		"SQLSetAndWhere | object_id | (*sql.DB).Exec | id=unknown type=- via=false | (*http.Request).PathValue",
		// id words: uid, uuid, ownerGuid and post_ids flow; fluid and guidance do not
		"IDWords | object_id | (*gorm.DB).Where | id=none type=- via=false | (*gin.Context).Query",
		"IDWords | object_id | (*gorm.DB).Where | id=none type=- via=false | (*gin.Context).Query",
		"IDWords | object_id | (*gorm.DB).Where | id=none type=- via=false | (*gin.Context).Query",
		"IDWords | object_id | (*gorm.DB).Where | id=none type=- via=false | (*gin.Context).Query",
	}
}

func TestFixtureObjectFlowsAreExact(t *testing.T) {
	rn := runDir(t, appRoot(t, "taint_objects"))
	if len(rn.out.Limited) != 0 {
		t.Fatalf("limited functions: %v", rn.out.Limited)
	}
	got := lines(rn.res.Flows)
	want := wantFixtureFlows()
	sort.Strings(want)
	if d := diff(got, want); d != "" {
		t.Errorf("object flows differ (got %d, want %d):\n%s", len(got), len(want), d)
	}
}

// expected_flows.json pins every flow of the fixture (all classes) with its identity and type.
func TestFixtureMatchesExpectedFlowsJSON(t *testing.T) {
	rn := runDir(t, appRoot(t, "taint_objects"))
	all := append(append([]facts.Flow(nil), rn.out.Flows...), rn.res.Flows...)
	taint.SortFlows(all)
	type pin struct {
		Class  string `json:"class"`
		Source struct {
			Kind string  `json:"kind"`
			API  string  `json:"api"`
			Name *string `json:"name"`
			File string  `json:"file"`
			Line int     `json:"line"`
		} `json:"source"`
		Sink struct {
			API      string  `json:"api"`
			File     string  `json:"file"`
			Line     int     `json:"line"`
			Arg      *int    `json:"arg"`
			Function *string `json:"function"`
		} `json:"sink"`
		ViaUnknown bool    `json:"via_unknown"`
		Detail     *string `json:"detail"`
		Resolution string  `json:"resolution"`
		Identity   *string `json:"identity"`
		Type       *string `json:"type"`
	}
	b, err := json.Marshal(all)
	if err != nil {
		t.Fatal(err)
	}
	var got []pin
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(appRoot(t, "taint_objects"), "expected_flows.json")
	if os.Getenv("GO_IR_WRITE_EXPECTED") == "1" {
		out, _ := json.MarshalIndent(got, "", "  ")
		if err := os.WriteFile(path, append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var want []pin
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	gj, _ := json.MarshalIndent(got, "", " ")
	wj, _ := json.MarshalIndent(want, "", " ")
	if string(gj) != string(wj) {
		t.Errorf("flows differ from expected_flows.json (got %d, want %d)", len(got), len(want))
	}
}

func TestFixtureOutputIsDeterministic(t *testing.T) {
	a := runDir(t, appRoot(t, "taint_objects"))
	b := runDir(t, appRoot(t, "taint_objects"))
	aj, _ := json.Marshal(a.res)
	bj, _ := json.Marshal(b.res)
	if string(aj) != string(bj) {
		t.Error("two runs differ")
	}
}

func TestIDWords(t *testing.T) {
	yes := []string{"id", "ids", "uid", "uuid", "guid", "ownerGuid", "post_ids", "user-id", "ownerUUID", "UserID"}
	no := []string{"width", "valid", "fluid", "guidance", "grid", "uidx", "identity", "", "paid"}
	for _, n := range yes {
		if !isIDName(n) {
			t.Errorf("%q should be an id name", n)
		}
	}
	for _, n := range no {
		if isIDName(n) {
			t.Errorf("%q should not be an id name", n)
		}
	}
}

// A gorm chain is unknown with or without a package that fails to type-check.
func TestLimitedPackageMakesRootsUnknown(t *testing.T) {
	const handler = `package main

import (
	"net/http"

	"gorm.io/gorm"

	"example.test/lim/q"
)

type User struct{ ID uint }

func H(w http.ResponseWriter, r *http.Request) {
	var u User
	uid, _ := r.Context().Value("uid").(string)
	q.DB.Where("owner_id = ?", uid).First(&u, r.PathValue("id"))
	_, _ = w.Write(nil)
}

var _ *gorm.DB

func main() { http.HandleFunc("/a/{id}", H); _ = http.ListenAndServe(":8080", nil) }
`
	build := func(withBad bool) string {
		dir := t.TempDir()
		w := func(name, body string) {
			if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		w("go.mod", "module example.test/lim\n\ngo 1.26\n\nrequire gorm.io/gorm v1.25.12\n")
		w("main.go", handler)
		w("q/q.go", "package q\n\nimport \"gorm.io/gorm\"\n\nvar DB, _ = gorm.Open(nil)\n")
		if withBad {
			w("bad/bad.go", "package bad\n\nimport \"example.test/lim/q\"\n\nfunc Widen() {\n\tq.DB = q.DB.Or(\"public = 1\")\n\tvar x int = \"s\"\n\t_ = x\n}\n")
		}
		return dir
	}
	idOf := func(dir string) string {
		rn := runDir(t, dir)
		for _, f := range rn.res.Flows {
			if f.Class == "object_id" && f.Identity != nil {
				return *f.Identity
			}
		}
		return "<no flow>"
	}
	if got := idOf(build(false)); got != "unknown" {
		t.Fatalf("control: identity = %s, want unknown (a gorm chain never proves a filter)", got)
	}
	if got := idOf(build(true)); got != "unknown" {
		t.Errorf("with a limited package: identity = %s, want unknown", got)
	}
}

// A gorm chain is unknown with or without a build-excluded file.
func TestBuildTagExcludedFileMakesRootsUnknown(t *testing.T) {
	const handler = `package main

import (
	"net/http"

	"example.test/bt/q"
)

type User struct{ ID uint }

func H(w http.ResponseWriter, r *http.Request) {
	var u User
	uid, _ := r.Context().Value("uid").(string)
	q.DB.Where("owner_id = ?", uid).First(&u, r.PathValue("id"))
	_, _ = w.Write(nil)
}

func main() { http.HandleFunc("/a/{id}", H); _ = http.ListenAndServe(":8080", nil) }
`
	build := func(extra string, body string) string {
		dir := t.TempDir()
		w := func(name, body string) {
			if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		w("go.mod", "module example.test/bt\n\ngo 1.26\n\nrequire gorm.io/gorm v1.25.12\n")
		w("main.go", handler)
		w("q/q.go", "package q\n\nimport \"gorm.io/gorm\"\n\nvar DB, _ = gorm.Open(nil)\n")
		if extra != "" {
			w(extra, body)
		}
		return dir
	}
	idOf := func(dir string) string {
		rn := runDir(t, dir)
		for _, f := range rn.res.Flows {
			if f.Class == "object_id" && f.Identity != nil {
				return *f.Identity
			}
		}
		return "<no flow>"
	}
	const widen = "package q\n\nfunc init() { DB = DB.Or(\"public = 1\") }\n"
	if got := idOf(build("", "")); got != "unknown" {
		t.Fatalf("control: identity = %s, want unknown (a gorm chain never proves a filter)", got)
	}
	if got := idOf(build("q/widen.go", "//go:build windows\n\n"+widen)); got != "unknown" {
		t.Errorf("tag-excluded file: identity = %s, want unknown", got)
	}
	if got := idOf(build("q/widen_windows.go", widen)); got != "unknown" {
		t.Errorf("suffix-excluded file: identity = %s, want unknown", got)
	}
}
