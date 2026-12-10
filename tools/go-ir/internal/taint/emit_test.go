package taint

import (
	"fmt"
	"sort"
	"strings"
	"testing"
)

// ew is one expected fact flow after Emit: markers name lines (`// @name`) of the case.
type ew struct {
	class, src, sink string
	via              bool
	detail           string // "" is null
	res              string // "" is "type"
}

type ecase struct {
	name string
	src  string
	want []ew
}

const emitGoMod = "module example.test/conds\n\ngo 1.26\n"

var emitShared struct{ l *loaded }

func emitModule(t *testing.T) *loaded {
	t.Helper()
	if emitShared.l == nil {
		files := map[string]string{"go.mod": emitGoMod}
		for _, c := range emitCases() {
			files["cases/"+c.name+"/x.go"] = c.src
		}
		emitShared.l = buildModule(t, "conds", files, Budget{})
	}
	return emitShared.l
}

func emitKey(class, src, sink string, via bool, detail, res string) string {
	if res == "" {
		res = "type"
	}
	return fmt.Sprintf("%s | %s -> %s | via=%v | detail=%s | %s", class, src, sink, via, detail, res)
}

func TestEmitConditions(t *testing.T) {
	l := emitModule(t)
	if len(l.r.Limited) != 0 || l.res.Panic != "" || len(l.res.Limited) != 0 {
		t.Fatalf("module not fully built: %v / %v / %q / %v diag=%v", l.r.Limited, l.r.Notes, l.res.Panic, l.res.Limited, l.prog.Diagnostics)
	}
	flows := Emit(l.r, l.res, l.tb)
	for _, c := range emitCases() {
		c := c
		t.Run(c.name, func(t *testing.T) {
			prefix := "cases/" + c.name + "/"
			var got, want []string
			for _, f := range flows {
				if !strings.HasPrefix(f.Sink.File, prefix) {
					continue
				}
				d := ""
				if f.Detail != nil {
					d = *f.Detail
				}
				got = append(got, emitKey(f.Class, fmt.Sprintf("%s:%d", f.Source.File, f.Source.Line),
					fmt.Sprintf("%s:%d", f.Sink.File, f.Sink.Line), f.ViaUnknown, d, f.Resolution))
			}
			m := l.marker[c.name]
			for _, w := range c.want {
				s, ok1 := m[w.src]
				k, ok2 := m[w.sink]
				if !ok1 || !ok2 {
					t.Fatalf("unknown marker in %+v", w)
				}
				want = append(want, emitKey(w.class, s, k, w.via, w.detail, w.res))
			}
			sort.Strings(got)
			sort.Strings(want)
			if d := diff(got, want); d != "" {
				t.Errorf("flows differ:\n%s", d)
			}
		})
	}
}

// Without the conditions every case that expects no flow would show one: the engine reports the flows and Emit
// is what removes them. This pins that the engine side is unchanged (a test that passes with Emit doing nothing
// would be empty).
func TestEngineReportsWhatConditionsRemove(t *testing.T) {
	l := emitModule(t)
	kept := len(Emit(l.r, l.res, l.tb))
	if kept >= len(l.res.Flows) {
		t.Fatalf("Emit kept %d of %d engine flows: no condition removed anything", kept, len(l.res.Flows))
	}
}

func emitCases() []ecase {
	return []ecase{
		{"gormstr", `package gormstr

import (
	"net/http"

	"gorm.io/gorm"
)

var db *gorm.DB

type User struct{ Name string }

func Str(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a1
	db.Where("name = '" + q + "'") // @s1
}

func Struct(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	db.Where(&User{Name: q})
}

func Mp(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	db.Where(map[string]interface{}{"name": q})
}

func find(q interface{}) {
	db.Where(q) // @s4
}

func Dyn(w http.ResponseWriter, r *http.Request) {
	find(r.FormValue("q")) // @a4
}

func FirstStr(w http.ResponseWriter, r *http.Request) {
	var u User
	q := r.FormValue("q") // @a5
	db.First(&u, q) // @s5
}

func FirstStruct(w http.ResponseWriter, r *http.Request) {
	var u User
	q := r.FormValue("q")
	db.First(&u, User{Name: q})
}

func Named(w http.ResponseWriter, r *http.Request) {
	db.Order(r.FormValue("sort")) // @a6
}
`, []ew{{"sql", "a1", "s1", false, "", "name"}, {"sql", "a4", "s4", false, "", "name"},
			{"sql", "a5", "s5", false, "", "name"}, {"sql", "a6", "a6", false, "", "name"}}},

		{"gormsel", `package gormsel

import (
	"net/http"

	"gorm.io/gorm"
)

var db *gorm.DB

func SelOK(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	db.Select("name, ?", q)
}

func SelNamed(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	db.Select("name = @n", q)
}

func SelBad(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a1
	db.Select("name", q) // @s1
}

func SelCount(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a2
	db.Select("?, ?", q) // @s2
}

func SelText(w http.ResponseWriter, r *http.Request) {
	db.Select(r.FormValue("q")) // @a3
}

func SelDyn(w http.ResponseWriter, r *http.Request, fmtq string) {
	q := r.FormValue("q") // @a4
	db.Select(fmtq, q) // @s4
}

func SelSpread(w http.ResponseWriter, r *http.Request, extra []interface{}) {
	args := append(extra, r.FormValue("q")) // @a5
	db.Select("name, ?", args...) // @s5
}

func SelSpreadLit(w http.ResponseWriter, r *http.Request) {
	args := []interface{}{r.FormValue("q")}
	db.Select("name, ?", args...)
}
`, []ew{{"sql", "a1", "s1", false, "", "name"}, {"sql", "a2", "s2", false, "", "name"},
			{"sql", "a3", "a3", false, "", "name"}, {"sql", "a4", "s4", false, "", "name"},
			{"sql", "a5", "s5", false, "", "name"}}},

		{"squirrel", `package squirrel

import (
	"net/http"

	sq "github.com/Masterminds/squirrel"
)

func Vals(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	sq.Update("t").SetMap(map[string]interface{}{"name": q})
}

func DynKey(w http.ResponseWriter, r *http.Request, k string) {
	q := r.FormValue("q") // @a1
	m := map[string]interface{}{}
	m[k] = q
	sq.Update("t").SetMap(m) // @s1
}

func put(m map[string]interface{}, q string) { m["name"] = q }

func Escapes(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a2
	m := map[string]interface{}{"a": 1}
	put(m, q)
	sq.Update("t").SetMap(m) // @s2
}

func Where(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a3
	sq.Update("t").Where("a = " + q) // @s3
}

func WhereMap(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	sq.Update("t").Where(map[string]interface{}{"a": q})
}
`, []ew{{"sql", "a1", "s1", false, "", "name"}, {"sql", "a2", "s2", false, "", "name"},
			{"sql", "a3", "s3", false, "", "name"}}},

		{"shell", `package shell

import (
	"context"
	"net/http"
	"os/exec"
)

func Sh(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a1
	exec.Command("sh", "-c", q) // @s1
}

func Bash(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a2
	exec.Command("/bin/bash", "-c", "echo "+q) // @s2
}

func Cmd(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a3
	exec.Command("C:\\Windows\\System32\\CMD.EXE", "/C", q) // @s3
}

func Ps(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a4
	exec.CommandContext(context.Background(), "pwsh", "-Command", q) // @s4
}

func Plain(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a5
	exec.Command("ls", q) // @s5
}

func NoFlag(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a6
	exec.Command("sh", q) // @s6
}

func Prog(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a7
	exec.Command(q) // @s7
}

func FlagAfter(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a8
	exec.Command("sh", q, "-c") // @s8
}

func Later(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a9
	exec.Command("sh", "-c", "x", q) // @s9
}
`, []ew{{"command", "a1", "s1", false, "shell", "type"}, {"command", "a2", "s2", false, "shell", "type"},
			{"command", "a3", "s3", false, "shell", "type"}, {"command", "a4", "s4", false, "shell", "type"},
			{"command", "a5", "s5", false, "", "type"}, {"command", "a6", "s6", false, "", "type"},
			{"command", "a7", "s7", false, "", "type"}, {"command", "a8", "s8", false, "", "type"},
			{"command", "a9", "s9", false, "shell", "type"}}},

		{"htmlstd", `package htmlstd

import (
	"fmt"
	"net/http"
)

func Plain(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	fmt.Fprint(w, r.FormValue("q"))
}

func JSON(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	fmt.Fprintf(w, "%s", r.FormValue("q"))
}

func HTML(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html")
	fmt.Fprint(w, r.FormValue("q")) // @s1
}

func SVG(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "image/svg+xml")
	fmt.Fprint(w, r.FormValue("q")) // @s2
}

func None(w http.ResponseWriter, r *http.Request) {
	fmt.Fprint(w, r.FormValue("q")) // @s3
}

func setHTML(w http.ResponseWriter) { w.Header().Set("Content-Type", "text/html") }

func Other(w http.ResponseWriter, r *http.Request) {
	setHTML(w)
	fmt.Fprint(w, r.FormValue("q")) // @s4
}

func OtherAfterSet(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	setHTML(w)
	fmt.Fprint(w, r.FormValue("q")) // @s5
}

func Cond(w http.ResponseWriter, r *http.Request, ok bool) {
	if ok {
		w.Header().Set("Content-Type", "text/plain")
	}
	fmt.Fprint(w, r.FormValue("q")) // @s6
}

func BothBranches(w http.ResponseWriter, r *http.Request, ok bool) {
	if ok {
		w.Header().Set("Content-Type", "text/plain")
	} else {
		w.Header().Set("Content-Type", "application/json")
	}
	fmt.Fprint(w, r.FormValue("q"))
}

func Mixed(w http.ResponseWriter, r *http.Request, ok bool) {
	w.Header().Set("Content-Type", "text/plain")
	if ok {
		w.Header().Set("Content-Type", "text/html")
	}
	fmt.Fprint(w, r.FormValue("q")) // @s7
}

func WroteFirst(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(200)
	w.Header().Set("Content-Type", "text/plain")
	fmt.Fprint(w, r.FormValue("q")) // @s8
}

func SetAfter(w http.ResponseWriter, r *http.Request) {
	fmt.Fprint(w, r.FormValue("q")) // @s9
	w.Header().Set("Content-Type", "text/plain")
}

func Add(w http.ResponseWriter, r *http.Request) {
	w.Header().Add("Content-Type", "text/plain")
	fmt.Fprint(w, r.FormValue("q")) // @s10
}

func Dynamic(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", r.Header.Get("Accept"))
	fmt.Fprint(w, r.FormValue("q")) // @s11
}

func Custom(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/x-custom")
	fmt.Fprint(w, r.FormValue("q")) // @s12
}

func Loop(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	for i := 0; i < 3; i++ {
		fmt.Fprint(w, r.FormValue("q"))
	}
}

func Defer(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	defer fmt.Fprint(w, r.FormValue("q")) // @s13
}

func Redirect(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	http.Redirect(w, r, "/x", 302)
	fmt.Fprint(w, r.FormValue("q")) // @s14
}

func XML(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	fmt.Fprint(w, r.FormValue("q")) // @s16
}

func Write(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	w.Write([]byte(r.FormValue("q"))) // @s15
}
`, []ew{{"xss_write", "s1", "s1", false, "", "type"}, {"xss_write", "s2", "s2", false, "", "type"},
			{"xss_write", "s3", "s3", false, "content_type_unknown", "type"},
			{"xss_write", "s4", "s4", false, "content_type_unknown", "type"},
			{"xss_write", "s5", "s5", false, "content_type_unknown", "type"},
			{"xss_write", "s6", "s6", false, "content_type_unknown", "type"},
			{"xss_write", "s7", "s7", false, "", "type"},
			{"xss_write", "s8", "s8", false, "content_type_unknown", "type"},
			{"xss_write", "s9", "s9", false, "content_type_unknown", "type"},
			{"xss_write", "s10", "s10", false, "content_type_unknown", "type"},
			{"xss_write", "s11", "s11", false, "content_type_unknown", "type"},
			{"xss_write", "s12", "s12", false, "content_type_unknown", "type"},
			{"xss_write", "s13", "s13", false, "content_type_unknown", "type"},
			{"xss_write", "s14", "s14", false, "content_type_unknown", "type"},
			{"xss_write", "s15", "s15", false, "", "type"},
			{"xss_write", "s16", "s16", false, "", "type"}}},

		{"writers", `package writers

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"text/template"
)

var tpl = template.Must(template.New("x").Parse("{{.}}"))

func Stdout(w http.ResponseWriter, r *http.Request) {
	fmt.Fprint(os.Stdout, r.FormValue("q"))
}

func Buf(w http.ResponseWriter, r *http.Request) {
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s", r.FormValue("q"))
}

func SB(w http.ResponseWriter, r *http.Request) {
	var sb strings.Builder
	io.WriteString(&sb, r.FormValue("q"))
}

func File(w http.ResponseWriter, r *http.Request) {
	f, _ := os.Create("out.txt")
	fmt.Fprintln(f, r.FormValue("q"))
}

func Discard(w http.ResponseWriter, r *http.Request) {
	fmt.Fprint(io.Discard, r.FormValue("q"))
}

func ToW(w http.ResponseWriter, r *http.Request) {
	fmt.Fprint(w, r.FormValue("q")) // @s1
}

func Buffered(w http.ResponseWriter, r *http.Request) {
	bw := bufio.NewWriter(w)
	fmt.Fprint(bw, r.FormValue("q")) // @s3
}

func WriteString(w http.ResponseWriter, r *http.Request) {
	io.WriteString(w, r.FormValue("q")) // @s4
}

func TplOut(w http.ResponseWriter, r *http.Request) {
	tpl.Execute(os.Stdout, r.FormValue("q"))
}

func TplW(w http.ResponseWriter, r *http.Request) {
	tpl.Execute(w, r.FormValue("q")) // @s5
}

func TplDyn(wr io.Writer, r *http.Request) {
	tpl.Execute(wr, r.FormValue("q")) // @s6
}

func WriteMethod(w http.ResponseWriter, r *http.Request) {
	w.Write([]byte(r.FormValue("q"))) // @s7
}
`, []ew{{"xss_write", "s1", "s1", false, "content_type_unknown", "type"},
			{"xss_write", "s3", "s3", false, "content_type_unknown", "type"},
			{"xss_write", "s4", "s4", false, "content_type_unknown", "type"},
			{"xss_text_template", "s5", "s5", false, "", "type"},
			{"xss_text_template", "s6", "s6", false, "", "type"},
			{"xss_write", "s7", "s7", false, "", "type"}}},

		{"gobyaml", `package gobyaml

import (
	"encoding/gob"
	"net/http"
	"strings"

	yaml "gopkg.in/yaml.v2"
)

type safeT struct {
	Name string
	N    int
	Tags []string
}

type unsafeT struct {
	Name string
	V    interface{}
}

type deepT struct {
	A []map[string]*unsafeT
}

func GobSafe(w http.ResponseWriter, r *http.Request) {
	var t safeT
	gob.NewDecoder(strings.NewReader(r.FormValue("q"))).Decode(&t)
}

func GobIface(w http.ResponseWriter, r *http.Request) {
	var t unsafeT
	q := r.FormValue("q") // @a1
	gob.NewDecoder(strings.NewReader(q)).Decode(&t) // @s1
}

func GobDeep(w http.ResponseWriter, r *http.Request) {
	var t deepT
	q := r.FormValue("q") // @a2
	gob.NewDecoder(strings.NewReader(q)).Decode(&t) // @s2
}

func GobAny(w http.ResponseWriter, r *http.Request) {
	var v interface{}
	q := r.FormValue("q") // @a3
	gob.NewDecoder(strings.NewReader(q)).Decode(&v) // @s3
}

func into(d *gob.Decoder, out interface{}) {
	d.Decode(out) // @s4
}

func GobParam(w http.ResponseWriter, r *http.Request) {
	var t safeT
	q := r.FormValue("q") // @a4
	into(gob.NewDecoder(strings.NewReader(q)), &t)
}

func YamlSafe(w http.ResponseWriter, r *http.Request) {
	var t safeT
	yaml.Unmarshal([]byte(r.FormValue("q")), &t)
}

func YamlMap(w http.ResponseWriter, r *http.Request) {
	var m map[string]interface{}
	q := r.FormValue("q") // @a5
	yaml.Unmarshal([]byte(q), &m) // @s5
}

func YamlAny(w http.ResponseWriter, r *http.Request) {
	var v interface{}
	q := r.FormValue("q") // @a6
	yaml.Unmarshal([]byte(q), &v) // @s6
}

func YamlField(w http.ResponseWriter, r *http.Request) {
	var t unsafeT
	q := r.FormValue("q") // @a7
	yaml.Unmarshal([]byte(q), &t) // @s7
}

func decodeYaml(data []byte, out interface{}) {
	yaml.Unmarshal(data, out) // @s8
}

func YamlParam(w http.ResponseWriter, r *http.Request) {
	var t safeT
	decodeYaml([]byte(r.FormValue("q")), &t) // @a8
}

func YamlDecoder(w http.ResponseWriter, r *http.Request) {
	var m []interface{}
	q := r.FormValue("q") // @a9
	yaml.NewDecoder(strings.NewReader(q)).Decode(&m) // @s9
}
`, []ew{{"deser", "a1", "s1", false, "", "type"}, {"deser", "a2", "s2", false, "", "type"},
			{"deser", "a3", "s3", false, "", "type"}, {"deser", "a4", "s4", true, "", "type"},
			{"deser", "a5", "s5", true, "", "name"}, {"deser", "a6", "s6", true, "", "name"},
			{"deser", "a7", "s7", true, "", "name"}, {"deser", "a8", "s8", true, "", "name"},
			{"deser", "a9", "s9", true, "", "name"}}},

		{"mongo", `package mongo

import (
	"context"
	"encoding/json"
	"net/http"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
)

var coll *mongo.Collection

type U struct {
	Name string ` + "`bson:\"name\"`" + `
	Age  int
}

func Lit(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	coll.Find(context.Background(), bson.M{"name": q})
}

func Nested(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	coll.Find(context.Background(), bson.M{"name": bson.M{"$eq": q}, "age": map[string]interface{}{"$gt": 3}})
}

func Where(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a1
	coll.Find(context.Background(), bson.M{"$where": q}) // @s1
}

func Key(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a2
	coll.Find(context.Background(), bson.M{q: 1}) // @s2
}

func Decoded(w http.ResponseWriter, r *http.Request) {
	var f bson.M
	q := r.FormValue("q") // @a3
	json.Unmarshal([]byte(q), &f)
	coll.Find(context.Background(), f) // @s3
}

func Raw(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a4
	var v interface{} = q
	coll.Find(context.Background(), bson.M{"name": v, "x": json.RawMessage(q)}) // @s4
}

func Doc(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	coll.Find(context.Background(), bson.D{{"name", q}})
}

func DocKey(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a5
	coll.Find(context.Background(), bson.D{{q, 1}}) // @s5
}

func Struct(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	coll.Find(context.Background(), U{Name: q})
}

func Update(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	coll.UpdateOne(context.Background(), bson.M{"_id": 1}, bson.M{"$set": bson.M{"name": q}})
}

func UpdateExpr(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a6
	coll.UpdateOne(context.Background(), bson.M{"_id": 1}, bson.M{"$set": bson.M{"$function": q}}) // @s6
}

func Added(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	f := bson.M{"a": 1}
	f["b"] = q
	coll.Find(context.Background(), f)
}

func AddedKey(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a7
	f := bson.M{"a": 1}
	f[q] = 1
	coll.Find(context.Background(), f) // @s7
}

func fill(f bson.M, q string) { f["z"] = q }

func Escapes(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a8
	f := bson.M{"a": 1}
	fill(f, q)
	coll.Find(context.Background(), f) // @s8
}

func Pipeline(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	coll.Find(context.Background(), []bson.M{{"$match": bson.M{"n": q}}})
}

func Param(w http.ResponseWriter, r *http.Request, f bson.M) {
	q := r.FormValue("q") // @a9
	f["n"] = q
	coll.Find(context.Background(), f) // @s9
}

func byValue(v interface{}) {
	coll.Find(context.Background(), bson.M{"name": v}) // @s11
}

func IfaceVal(w http.ResponseWriter, r *http.Request) {
	byValue(r.FormValue("q")) // @a11
}

func Whole(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a10
	coll.Find(context.Background(), q) // @s10
}
`, []ew{{"nosql", "a1", "s1", false, "", "name"}, {"nosql", "a2", "s2", false, "", "name"},
			{"nosql", "a3", "s3", false, "", "name"}, {"nosql", "a4", "s4", false, "", "name"},
			{"nosql", "a5", "s5", false, "", "name"}, {"nosql", "a6", "s6", false, "", "name"},
			{"nosql", "a7", "s7", false, "", "name"}, {"nosql", "a8", "s8", false, "", "name"},
			{"nosql", "a9", "s9", false, "", "name"}, {"nosql", "a10", "s10", false, "", "name"},
			{"nosql", "a11", "s11", false, "", "name"}}},

		{"location", `package location

import (
	"net/http"
)

func Loc(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("u") // @a1
	w.Header().Set("Location", q) // @s1
}

func Lower(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("u") // @a2
	w.Header().Add("location", q) // @s2
}

func Other(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Request-Id", r.FormValue("u"))
}

func Dyn(w http.ResponseWriter, r *http.Request, name string) {
	q := r.FormValue("u") // @a3
	w.Header().Set("X-"+name, q) // @s3
}
`, []ew{{"redirect", "a1", "s1", false, "", "type"}, {"redirect", "a2", "s2", false, "", "type"},
			{"redirect", "a3", "s3", true, "", "type"}}},

		{"ginhtml", `package ginhtml

import "github.com/gin-gonic/gin"

func Plain(c *gin.Context) {
	c.Header("Content-Type", "text/plain")
	c.String(200, "%s", c.Query("q"))
}

func None(c *gin.Context) {
	q := c.Query("q") // @a1
	c.String(200, "%s", q) // @s1
}

func HTMLData(c *gin.Context) {
	q := c.Query("q") // @a2
	c.Data(200, "text/html", []byte(q)) // @s2
}

func JSONData(c *gin.Context) {
	q := c.Query("q") // @a3
	c.Data(200, "application/json", []byte(q)) // @s3
}

func JSONDataSet(c *gin.Context) {
	c.Header("Content-Type", "application/json")
	c.Data(200, "application/json", []byte(c.Query("q")))
}

func SetOther(c *gin.Context) {
	q := c.Query("q") // @a4
	c.Header("Content-Type", "text/html")
	c.String(200, q) // @s4
}

func Other(c *gin.Context) {
	q := c.Query("q") // @a5
	c.Header("X-A", "b")
	c.String(200, q) // @s5
}

func Loc(c *gin.Context) {
	c.Header("Location", c.Query("q")) // @a6
}

func LocOther(c *gin.Context) {
	c.Header("X-A", c.Query("q"))
}
`, []ew{{"xss_write", "a1", "s1", false, "content_type_unknown", "name"}, {"xss_write", "a2", "s2", false, "", "name"},
			{"xss_write", "a3", "s3", false, "content_type_unknown", "name"},
			{"xss_write", "a4", "s4", false, "", "name"},
			{"xss_write", "a5", "s5", false, "content_type_unknown", "name"},
			{"redirect", "a6", "a6", false, "", "name"}}},

		{"echohtml", `package echohtml

import "github.com/labstack/echo/v4"

func Plain(c echo.Context) error {
	c.Response().Header().Set("Content-Type", "text/plain")
	return c.String(200, c.QueryParam("q"))
}

func None(c echo.Context) error {
	q := c.QueryParam("q") // @a1
	return c.String(200, q) // @s1
}

func HTML(c echo.Context) error {
	q := c.QueryParam("q") // @a2
	return c.HTML(200, q) // @s2
}

func Blob(c echo.Context) error {
	q := c.QueryParam("q") // @a3
	return c.Blob(200, "text/plain", []byte(q)) // @s3
}

func BlobSet(c echo.Context) error {
	c.Response().Header().Set("Content-Type", "application/json")
	return c.Blob(200, "application/json", []byte(c.QueryParam("q")))
}

func Passed(c echo.Context) error {
	q := c.QueryParam("q") // @a4
	prepare(c)
	return c.String(200, q) // @s4
}

func prepare(c echo.Context) { c.Response().Header().Set("Content-Type", "text/html") }
`, []ew{{"xss_write", "a1", "s1", false, "content_type_unknown", "name"}, {"xss_write", "a2", "s2", false, "", "name"},
			{"xss_write", "a3", "s3", false, "content_type_unknown", "name"},
			{"xss_write", "a4", "s4", false, "content_type_unknown", "name"}}},

		{"fiberhtml", `package fiberhtml

import "github.com/gofiber/fiber/v2"

func Plain(c *fiber.Ctx) error {
	c.Set("Content-Type", "text/plain")
	return c.SendString(c.Query("q"))
}

func None(c *fiber.Ctx) error {
	q := c.Query("q") // @a1
	return c.SendString(q) // @s1
}

func HTML(c *fiber.Ctx) error {
	q := c.Query("q") // @a2
	c.Set("Content-Type", "text/html")
	return c.Send([]byte(q)) // @s2
}

func Fluent(c *fiber.Ctx) error {
	c.Set("Content-Type", "application/json")
	return c.Status(200).SendString(c.Query("q"))
}

func Loc(c *fiber.Ctx) error {
	c.Set("Location", c.Query("q")) // @a3
	return nil
}

func LocOther(c *fiber.Ctx) error {
	c.Set("X-A", c.Query("q"))
	return nil
}
`, []ew{{"xss_write", "a1", "s1", false, "content_type_unknown", "name"}, {"xss_write", "a2", "s2", false, "", "name"},
			{"redirect", "a3", "a3", false, "", "name"}}},

		{"always", `package always

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

func Q(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a1
	db.Query(q) // @s1
}
`, []ew{{"sql", "a1", "s1", false, "", "type"}}},
	}
}
