package taint

import (
	"fmt"
	"sort"
	"strings"
	"testing"
)

const fixaGoMod = "module example.test/fixa\n\ngo 1.26\n"

func fixaModule(t *testing.T, name, src string) *loaded {
	t.Helper()
	return buildModule(t, name, map[string]string{"go.mod": fixaGoMod, "cases/" + name + "/x.go": src}, Budget{})
}

// kinds lists "class:kind:sinkLine" of the flows of a case, sorted.
func fixaFlows(l *loaded, name string) []string {
	var out []string
	for _, f := range l.res.Flows {
		if strings.HasPrefix(f.Sink.File, "cases/"+name+"/") {
			out = append(out, fmt.Sprintf("%s:%s:%d:%v", f.Class, f.Source.Kind, f.Sink.Line, f.ViaUnknown))
		}
	}
	sort.Strings(out)
	return out
}

const a3Src = `package a3out

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

func Sent(w http.ResponseWriter, r *http.Request) {
	resp, err := http.Get("https://example.test/x")
	if err != nil {
		return
	}
	db.Query(resp.Request.URL.String()) // outgoing
	db.Query(resp.Request.FormValue("a")) // outgoing, a method
	req := resp.Request
	db.Query(req.Host) // outgoing, through a variable
}

func Got(w http.ResponseWriter, r *http.Request) {
	db.Query(r.URL.String()) // incoming
	db.Query(r.FormValue("a")) // incoming, a method
}
`

// A3: the Request of an http.Response is the one this program sent. What is read from it is outbound data.
func TestFixAResponseRequestIsOutbound(t *testing.T) {
	l := fixaModule(t, "a3out", a3Src)
	got := strings.Join(fixaFlows(l, "a3out"), " ")
	for _, line := range []int{15, 16, 18} {
		if !strings.Contains(got, fmt.Sprintf("sql:outbound:%d:", line)) {
			t.Errorf("line %d: no outbound flow in %s", line, got)
		}
		if strings.Contains(got, fmt.Sprintf("sql:request:%d:", line)) {
			t.Errorf("line %d: a request flow in %s", line, got)
		}
	}
	for _, line := range []int{22, 23} {
		if !strings.Contains(got, fmt.Sprintf("sql:request:%d:", line)) {
			t.Errorf("line %d: no request flow in %s", line, got)
		}
	}
}

const a4Src = `package a4ext

import (
	"net/http"
	"os"
	"path"
	"path/filepath"
)

func Handler(w http.ResponseWriter, r *http.Request) {
	os.Open(filepath.Ext(r.FormValue("a"))) // only an extension
	os.Open(path.Ext(r.FormValue("b")))
	os.Open(r.FormValue("c")) // the whole path
	os.Open(filepath.Join("/srv", filepath.Ext(r.FormValue("d"))))
}
`

// A4: filepath.Ext and path.Ext return the part after the last dot of the last element: no separator.
func TestFixAExtCleansPath(t *testing.T) {
	l := fixaModule(t, "a4ext", a4Src)
	got := strings.Join(fixaFlows(l, "a4ext"), " ")
	if !strings.Contains(got, "path:request:13:") {
		t.Fatalf("the unclean control flow is missing: %s", got)
	}
	for _, line := range []int{11, 12, 14} {
		if strings.Contains(got, fmt.Sprintf(":%d:", line)) {
			t.Errorf("line %d: flow after Ext in %s", line, got)
		}
	}
}
