package taint

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// ---- A1 (fix round 2): no widening; a function whose label sets grow past the bound is limited ----

func fixcStruct(sb *strings.Builder, n int) {
	sb.WriteString("type Big struct {\n")
	for i := 0; i < n; i++ {
		fmt.Fprintf(sb, "\tF%d string\n", i)
	}
	sb.WriteString("}\n\n")
}

// A callee that copies more fields than the bound allows is named as limited ("taint budget reached"), and only
// it: the caller sees an unknown call, so the flow is found, as unknown, wherever it ends up.
func TestFixCBigCalleeIsLimitedCallersSeeUnknown(t *testing.T) {
	for _, field := range []int{7, 300} {
		n := maxLabelSet + 40
		var sb strings.Builder
		sb.WriteString("package big\n\nimport (\n\t\"database/sql\"\n\t\"net/http\"\n)\n\nvar db *sql.DB\n\n")
		fixcStruct(&sb, n)
		sb.WriteString("func fill(src *Big, dst *Big) {\n")
		for i := 0; i < n; i++ {
			fmt.Fprintf(&sb, "\tdst.F%d = src.F%d\n", i, i)
		}
		sb.WriteString("}\n\nfunc H(w http.ResponseWriter, r *http.Request) {\n\tvar a, b Big\n\ta.F7 = r.FormValue(\"q\") // @src\n\tfill(&a, &b)\n")
		fmt.Fprintf(&sb, "\tdb.Query(b.F%d) // @sink\n}\n", field)
		l := buildModule(t, "big", map[string]string{"go.mod": fix1GoMod, "cases/big/x.go": sb.String()}, Budget{})
		if len(l.res.Limited) != 1 || !strings.HasSuffix(l.res.Limited[0].Function, "fill") || l.res.Limited[0].Reason != "taint budget reached" {
			t.Fatalf("field %d: limited = %+v, want only fill", field, l.res.Limited)
		}
		m := l.marker["big"]
		found := false
		for _, k := range gotKeys(l.res, "cases/big/") {
			if strings.Contains(k, m["src"]) && strings.Contains(k, m["sink"]) && strings.HasPrefix(k, "sql") {
				found = true
				if !strings.Contains(k, "unknown=true") {
					t.Errorf("field %d: flow through a limited callee is firm: %s", field, k)
				}
			}
		}
		if !found {
			t.Errorf("field %d: flow lost, got %v", field, gotKeys(l.res, "cases/big/"))
		}
	}
}

const fixcFields = 600 // above the old widening bound of 512, far below the new one

// Cleaning, unescaping and by-value structs through a callee with many fields are exact, not widened.
func TestFixCManyFieldsUnescapeStillFlows(t *testing.T) {
	var sb strings.Builder
	sb.WriteString("package many\n\nimport (\n\t\"fmt\"\n\t\"html\"\n\t\"net/http\"\n)\n\n")
	fixcStruct(&sb, fixcFields)
	sb.WriteString("func merge(p *Big) *Big {\n\tr := &Big{}\n\tr.F0 = html.UnescapeString(p.F0)\n")
	for i := 1; i < fixcFields; i++ {
		fmt.Fprintf(&sb, "\tr.F%d = p.F%d\n", i, i)
	}
	sb.WriteString("\treturn r\n}\n\nfunc H(w http.ResponseWriter, r *http.Request) {\n")
	sb.WriteString("\tq := html.EscapeString(r.FormValue(\"q\")) // @src\n\tres := merge(&Big{F0: q})\n\tfmt.Fprint(w, res.F0) // @sink\n}\n")
	l := buildModule(t, "many", map[string]string{"go.mod": fix1GoMod, "cases/many/x.go": sb.String()}, Budget{})
	if len(l.res.Limited) != 0 {
		t.Fatalf("limited: %+v", l.res.Limited)
	}
	m := l.marker["many"]
	for _, k := range gotKeys(l.res, "cases/many/") {
		if strings.HasPrefix(k, "xss_write") && strings.Contains(k, m["src"]) && strings.Contains(k, m["sink"]) {
			return
		}
	}
	t.Errorf("unescaped data written to the response: flow lost, got %v", gotKeys(l.res, "cases/many/"))
}

func TestFixCManyFieldsByValueStructStillWritesBack(t *testing.T) {
	var sb strings.Builder
	sb.WriteString("package many\n\nimport (\n\t\"database/sql\"\n\t\"net/http\"\n)\n\nvar db *sql.DB\n\n")
	fixcStruct(&sb, fixcFields)
	sb.WriteString("type Box struct{ M *Big }\n\nfunc fill(src *Big, dst Box) {\n")
	for i := 0; i < fixcFields; i++ {
		fmt.Fprintf(&sb, "\tdst.M.F%d = src.F%d\n", i, i)
	}
	sb.WriteString("}\n\nfunc H(w http.ResponseWriter, r *http.Request) {\n\tvar a Big\n\ta.F3 = r.FormValue(\"q\") // @src\n\tout := &Big{}\n\tfill(&a, Box{M: out})\n\tdb.Query(out.F3) // @sink\n}\n")
	l := buildModule(t, "many", map[string]string{"go.mod": fix1GoMod, "cases/many/x.go": sb.String()}, Budget{})
	m := l.marker["many"]
	for _, k := range gotKeys(l.res, "cases/many/") {
		if strings.HasPrefix(k, "sql") && strings.Contains(k, m["src"]) && strings.Contains(k, m["sink"]) {
			return
		}
	}
	t.Errorf("copy into a struct passed by value: flow lost, got %v", gotKeys(l.res, "cases/many/"))
}

// ---- A2 (fix round 2): the request of an http.Response is outbound only if the program never stores one ----

const fixcRespHead = `package a2

import (
	"bufio"
	"database/sql"
	"net/http"
)

var db *sql.DB

var _ *bufio.Reader

func Out(w http.ResponseWriter, r *http.Request) {
	resp, _ := http.Get("https://example.test/x")
	db.Query(resp.Request.FormValue("a")) // line 12: read from a response of a client call
}

`

// Any store of a request into the Request field of an http.Response (a literal, an assignment, through an
// embedded struct) makes the program keep the request kind for every read of that field.
func TestFixCResponseRequestStoredStaysRequest(t *testing.T) {
	cases := map[string]string{
		"literal": `func Build(w http.ResponseWriter, r *http.Request) {
	resp := &http.Response{Request: r}
	db.Query(resp.Request.FormValue("q")) // line 17
}
`,
		"assign": `func Build(w http.ResponseWriter, r *http.Request) {
	var resp http.Response
	resp.Request = r
	db.Query(resp.Request.FormValue("q")) // line 18
}
`,
		"embedded": `type wrap struct{ *http.Response }

func Build(w http.ResponseWriter, r *http.Request) {
	x := wrap{&http.Response{Request: r}}
	db.Query(x.Request.FormValue("q")) // line 19
}
`,
		"ptrstore": `func set(p **http.Request, r *http.Request) { *p = r }

func Build(w http.ResponseWriter, r *http.Request) {
	var resp http.Response
	set(&resp.Request, r)
	db.Query(resp.Request.FormValue("q"))
}
`,
		"readresponse": `func Build(w http.ResponseWriter, r *http.Request) {
	resp, _ := http.ReadResponse(bufio.NewReader(r.Body), r)
	db.Query(resp.Request.FormValue("q"))
}
`,
		"convert": `type R http.Response

func Build(w http.ResponseWriter, r *http.Request) {
	var resp http.Response
	(*R)(&resp).Request = r
	db.Query(resp.Request.FormValue("q"))
}
`,
	}
	for name, body := range cases {
		l := fixaModule(t, "a2", fixcRespHead+body)
		got := strings.Join(fixaFlows(l, "a2"), " ")
		if strings.Contains(got, "sql:outbound:") {
			t.Errorf("%s: an outbound flow although the program stores a request into a response: %s", name, got)
		}
		if !strings.Contains(got, "sql:request:15:") {
			t.Errorf("%s: the client response is not a request flow (whole program rule): %s", name, got)
		}
		if n := strings.Count(got, "sql:request:"); n != 2 {
			t.Errorf("%s: %d request flows, want 2: %s", name, n, got)
		}
	}
}

// ---- A3 (fix round 2): the names of keyed reads ----

const fixcNamesSrc = `package names

import (
	"database/sql"
	"net/http"
	"net/url"
)

var db *sql.DB

func key(r *http.Request, k string) string { return r.URL.Query().Get(k) }

func key2(r *http.Request, k string) string { return key(r, k) }

func first(v url.Values, k string) string { return v.Get(k) }

func QGet(w http.ResponseWriter, r *http.Request) {
	db.Query(r.URL.Query().Get("id")) // @qget
}

func QIdx(w http.ResponseWriter, r *http.Request) {
	db.Query(r.URL.Query()["id"][0]) // @qidx
}

func FormGet(w http.ResponseWriter, r *http.Request) {
	db.Query(r.Form.Get("fid")) // @formget
}

func FormIdx(w http.ResponseWriter, r *http.Request) {
	db.Query(r.Form["fidx"][0]) // @formidx
}

func PostFormGet(w http.ResponseWriter, r *http.Request) {
	db.Query(r.PostForm.Get("pid")) // @postget
}

func HeaderGet(w http.ResponseWriter, r *http.Request) {
	db.Query(r.Header.Get("X-Account-Id")) // @hdr
}

func Helper(w http.ResponseWriter, r *http.Request) {
	db.Query(key(r, "order_id")) // @helper
}

func Helper2(w http.ResponseWriter, r *http.Request) {
	db.Query(first(r.URL.Query(), "oid2")) // @helper2
}

func Deep(w http.ResponseWriter, r *http.Request) {
	db.Query(key2(r, "deep_id")) // @deep
}

func Variable(w http.ResponseWriter, r *http.Request) {
	k := r.FormValue("k")
	db.Query(r.URL.Query().Get(k)) // @variable
}

func Both(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	db.Query(q.Get("a") + q.Get("b")) // @both
}

func Mixed(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	k := r.FormValue("k")
	db.Query(q.Get("a") + q.Get(k)) // @mixed
}

func Whole(w http.ResponseWriter, r *http.Request) {
	db.Query(r.URL.Query().Encode()) // @whole
}

func Filter(w http.ResponseWriter, r *http.Request) {
	db.Query(r.URL.Query().Get("filter")) // @filter
}

func Rekey(w http.ResponseWriter, r *http.Request) {
	v := url.Values{}
	v.Set("ref", r.URL.Path)
	db.Query(v.Get("ref")) // @rekey
}
`

func TestFixCKeyedReadsAreNamed(t *testing.T) {
	l := buildModule(t, "names", map[string]string{"go.mod": fix1GoMod, "cases/names/x.go": fixcNamesSrc}, Budget{})
	line := func(marker string) int {
		n, err := strconv.Atoi(strings.Split(l.marker["names"][marker], ":")[1])
		if err != nil {
			t.Fatalf("marker %s: %v", marker, err)
		}
		return n
	}
	names := map[int][]string{}
	for _, f := range l.res.Flows {
		if f.Class != "sql" || !strings.HasPrefix(f.Sink.File, "cases/names/") || f.Source.Kind != "request" {
			continue
		}
		n := "<nil>"
		if f.Source.Name != nil {
			n = *f.Source.Name
		}
		names[f.Sink.Line] = append(names[f.Sink.Line], n)
	}
	want := map[string][]string{
		"qget": {"id"}, "qidx": {"id"}, "formget": {"<nil>"}, "formidx": {"<nil>"}, "postget": {"<nil>"}, "filter": {"<nil>"}, "rekey": {"<nil>"}, "hdr": {"X-Account-Id"},
		"helper": {"order_id"}, "helper2": {"<nil>"}, "deep": {"deep_id"},
		"variable": {"<nil>", "k"}, "both": {"<nil>"}, "mixed": {"<nil>", "k"}, "whole": {"<nil>"},
	}
	for m, w := range want {
		got := append([]string(nil), names[line(m)]...)
		sort.Strings(got)
		if strings.Join(got, ",") != strings.Join(w, ",") {
			t.Errorf("%s: source names %v, want %v", m, got, w)
		}
	}
}

// ---- A4 (fix round 2): writes that reach a response writer through other shapes ----

const fixcWritersSrc = `package a4w

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"text/tabwriter"
)

type logW struct{ n int }

func (l *logW) Write(p []byte) (int, error) { l.n += len(p); return len(p), nil }

func bufWriteTo(w http.ResponseWriter, r *http.Request) {
	var b bytes.Buffer
	b.WriteString(r.FormValue("a"))
	b.WriteTo(w) // @s1
}

func readerWriteTo(w http.ResponseWriter, r *http.Request) {
	rd := strings.NewReader(r.FormValue("b"))
	rd.WriteTo(w) // @s2
}

func ifaceWriterTo(w http.ResponseWriter, r *http.Request) {
	var wt io.WriterTo = strings.NewReader(r.FormValue("c"))
	wt.WriteTo(w) // @s3
}

func tabWrite(w http.ResponseWriter, r *http.Request) {
	tw := tabwriter.NewWriter(w, 0, 8, 1, ' ', 0)
	tw.Write([]byte(r.FormValue("d"))) // @s4
	tw.Flush()
}

func tabFprint(w http.ResponseWriter, r *http.Request) {
	tw := tabwriter.NewWriter(w, 0, 8, 1, ' ', 0)
	fmt.Fprint(tw, r.FormValue("e")) // @s5
	tw.Flush()
}

func multi(w http.ResponseWriter, r *http.Request) {
	mw := io.MultiWriter(w, &logW{})
	mw.Write([]byte(r.FormValue("f"))) // @s6
}

func fileBuf(w http.ResponseWriter, r *http.Request) {
	f, _ := os.Create("/tmp/x")
	bw := bufio.NewWriter(f)
	bw.WriteString(r.FormValue("g")) // @c1
	bw.Flush()
}

func fileTab(w http.ResponseWriter, r *http.Request) {
	f, _ := os.Create("/tmp/y")
	tw := tabwriter.NewWriter(f, 0, 8, 1, ' ', 0)
	fmt.Fprint(tw, r.FormValue("h")) // @c2
	tw.Flush()
}

func wrapReset(w http.ResponseWriter, r *http.Request) {
	f, _ := os.Create("/tmp/x")
	bw := bufio.NewWriter(f)
	bw.Reset(w)
	fmt.Fprint(bw, r.FormValue("j")) // @r1
	bw.Flush()
}

func wrapBuf(w http.ResponseWriter, r *http.Request) {
	var b bytes.Buffer
	bw := bufio.NewWriter(&b)
	fmt.Fprint(bw, r.FormValue("k")) // @r2
	bw.Flush()
	w.Write(b.Bytes())
}

func bufToFile(w http.ResponseWriter, r *http.Request) {
	var b bytes.Buffer
	b.WriteString(r.FormValue("i"))
	f, _ := os.Create("/tmp/z")
	b.WriteTo(f) // @c3
}

func main() {
	http.HandleFunc("/1", bufWriteTo)
	http.HandleFunc("/2", readerWriteTo)
	http.HandleFunc("/3", ifaceWriterTo)
	http.HandleFunc("/4", tabWrite)
	http.HandleFunc("/5", tabFprint)
	http.HandleFunc("/6", multi)
	http.HandleFunc("/7", fileBuf)
	http.HandleFunc("/8", fileTab)
	http.HandleFunc("/9", bufToFile)
	http.HandleFunc("/10", wrapReset)
	http.HandleFunc("/11", wrapBuf)
	http.ListenAndServe(":8080", nil)
}
`

func TestFixCMoreWriterSinks(t *testing.T) {
	l := buildModule(t, "a4w", map[string]string{"go.mod": fix1GoMod, "cases/a4w/x.go": fixcWritersSrc}, Budget{})
	byLine := map[int][]string{}
	for _, f := range Emit(l.r, l.res, l.tb) {
		if f.Class == "xss_write" && strings.HasPrefix(f.Sink.File, "cases/a4w/") {
			byLine[f.Sink.Line] = append(byLine[f.Sink.Line], fmt.Sprintf("unknown=%v", f.ViaUnknown))
		}
	}
	line := func(m string) int {
		n, err := strconv.Atoi(strings.Split(l.marker["a4w"][m], ":")[1])
		if err != nil {
			t.Fatalf("marker %s: %v", m, err)
		}
		return n
	}
	for m, want := range map[string]string{"s1": "unknown=false", "s2": "unknown=false", "s3": "unknown=false", "s4": "unknown=false",
		"s5": "unknown=false", "s6": "unknown=true", "r1": "unknown=false", "r2": "unknown=false", "c1": "unknown=true", "c2": "unknown=false"} {
		if got := strings.Join(byLine[line(m)], ","); got != want {
			t.Errorf("%s: flows %q, want %q", m, got, want)
		}
	}
	for _, m := range []string{"c3"} {
		if got := byLine[line(m)]; len(got) != 0 {
			t.Errorf("%s writes to a file but has flows %v", m, got)
		}
	}
}

// A stopped function loses its stores into package variables made after the stop (here Conf.ID, written after
// the copy that stops it). Whatever reads such a variable is listed as limited or keeps a flow.
func TestFixCStoppedWriterOfGlobalMakesReadersLimited(t *testing.T) {
	n := maxLabelSet + 40
	var sb strings.Builder
	sb.WriteString("package big\n\nimport (\n\t\"database/sql\"\n\t\"net/http\"\n)\n\nvar db *sql.DB\n\nvar Conf struct{ ID, H string }\n\n")
	fixcStruct(&sb, n)
	sb.WriteString("func setR(src *Big, dst *Big, r *http.Request) {\n")
	for i := 0; i < n; i++ {
		fmt.Fprintf(&sb, "\tdst.F%d = src.F%d\n", i, i)
	}
	sb.WriteString("\tConf.ID = r.FormValue(\"id\")\n}\n\nfunc Set(w http.ResponseWriter, r *http.Request) {\n\tvar a, b Big\n\tsetR(&a, &b, r)\n}\n\n")
	sb.WriteString("func Read(w http.ResponseWriter, r *http.Request) {\n\tdb.Exec(\"DELETE FROM t WHERE id = ?\", Conf.ID) // @sink\n}\n")
	l := buildModule(t, "big", map[string]string{"go.mod": fix1GoMod, "cases/big/x.go": sb.String()}, Budget{})
	listed := false
	for _, lf := range l.res.Limited {
		if strings.HasSuffix(lf.Function, "Read") {
			listed = true
		}
	}
	m := l.marker["big"]
	found := false
	for _, k := range gotKeys(l.res, "cases/big/") {
		if strings.HasPrefix(k, "sql") && strings.Contains(k, m["sink"]) {
			found = true
		}
	}
	if !listed && !found {
		t.Errorf("reader of a variable a stopped function writes is neither limited nor a flow: limited %+v", l.res.Limited)
	}
}
