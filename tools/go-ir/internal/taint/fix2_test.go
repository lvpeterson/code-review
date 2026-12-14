package taint

import (
	"fmt"
	"sort"
	"strings"
	"testing"
)

// Fix round 1 of task 7: the conditions drop a flow only when they prove it does not apply.

// runEmitCases builds one module out of the cases and checks the exact flow set of each, after Emit.
func runEmitCases(t *testing.T, goMod string, cases []ecase) {
	t.Helper()
	files := map[string]string{"go.mod": goMod}
	for _, c := range cases {
		files["cases/"+c.name+"/x.go"] = c.src
	}
	l := buildModule(t, "fix2", files, Budget{})
	if len(l.r.Limited) != 0 || l.res.Panic != "" || len(l.res.Limited) != 0 {
		t.Fatalf("module not fully built: %v / %q / %v diag=%v", l.r.Limited, l.res.Panic, l.res.Limited, l.prog.Diagnostics)
	}
	flows := Emit(l.r, l.res, l.tb)
	for _, c := range cases {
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
				t.Errorf("flow set differs:\n%s", d)
			}
		})
	}
}

// I-1: a module path without a dot is not the standard library.
func TestFix2DotlessModule(t *testing.T) {
	runEmitCases(t, "module myapp\n\ngo 1.26\n", []ecase{
		{"i1user", `package i1user

import (
	"fmt"
	"net/http"
)

func setHTML(w http.ResponseWriter) { w.Header().Set("Content-Type", "text/html") }

func Handler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	setHTML(w)
	fmt.Fprint(w, r.FormValue("q")) // @s1
}
`, []ew{{"xss_write", "s1", "s1", false, "content_type_unknown", "type"}}},
		{"i1json", `package i1json

import (
	"fmt"
	"net/http"
)

func Handler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprint(w, r.FormValue("q"))
}
`, nil},
	})
}

// I-2: a standard-library call that receives the response or its header map is unknown unless it is known to
// leave the headers alone.
func TestFix2StdCallsWithHeaders(t *testing.T) {
	runEmitCases(t, emitGoMod, []ecase{
		{"i2copy", `package i2copy

import (
	"fmt"
	"maps"
	"net/http"
)

func Handler(w http.ResponseWriter, r *http.Request, src http.Header) {
	w.Header().Set("Content-Type", "application/json")
	maps.Copy(w.Header(), src)
	fmt.Fprint(w, r.FormValue("q")) // @s1
}
`, []ew{{"xss_write", "s1", "s1", false, "content_type_unknown", "type"}}},
		{"i2mime", `package i2mime

import (
	"fmt"
	"net/http"
	"net/textproto"
)

func Handler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	textproto.MIMEHeader(w.Header()).Set("Content-Type", "text/html")
	fmt.Fprint(w, r.FormValue("q")) // @s1
}
`, []ew{{"xss_write", "s1", "s1", false, "content_type_unknown", "type"}}},
		{"i2handoff", `package i2handoff

import (
	"fmt"
	"net/http"
	"net/http/httputil"
)

func Handler(w http.ResponseWriter, r *http.Request, p *httputil.ReverseProxy) {
	w.Header().Set("Content-Type", "application/json")
	p.ServeHTTP(w, r)
	fmt.Fprint(w, r.FormValue("q")) // @s1
}
`, []ew{{"xss_write", "s1", "s1", false, "content_type_unknown", "type"}}},
		{"i2known", `package i2known

import (
	"fmt"
	"io"
	"net/http"
	"strconv"
)

func Handler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprint(w, strconv.Itoa(1))
	io.WriteString(w, "{}")
	fmt.Fprint(w, r.FormValue("q"))
}
`, nil},
	})
}

// I-4: the Content-Type key is matched without regard to case.
func TestFix2LowercaseContentType(t *testing.T) {
	runEmitCases(t, emitGoMod, []ecase{
		{"i4json", `package i4json

import (
	"fmt"
	"net/http"
)

func Handler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("content-type", "application/json")
	fmt.Fprint(w, r.FormValue("q"))
}
`, nil},
		{"i4html", `package i4html

import (
	"fmt"
	"net/http"
)

func Handler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("content-type", "text/html")
	fmt.Fprint(w, r.FormValue("q")) // @s1
}
`, []ew{{"xss_write", "s1", "s1", false, "", "type"}}},
		{"i4mixed", `package i4mixed

import (
	"fmt"
	"net/http"
)

func Handler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("CONTENT-TYPE", "application/json")
	w.Header().Set("content-Type", "text/html")
	fmt.Fprint(w, r.FormValue("q")) // @s1
}
`, []ew{{"xss_write", "s1", "s1", false, "", "type"}}},
	})
}

// I-3: a gorm clause value carries SQL text in a string field.
func TestFix2GormClause(t *testing.T) {
	runEmitCases(t, emitGoMod, []ecase{
		{"gormclause", `package gormclause

import (
	"net/http"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var db *gorm.DB

func Expr(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a1
	db.Where(clause.Expr{SQL: q}) // @s1
}

func ExprPtr(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a2
	db.Where(&clause.Expr{SQL: q}) // @s2
}

func Bound(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a4
	db.Where(clause.Expr{SQL: "name = ?", Vars: []interface{}{q}}) // @s4 kept: the engine is not field-sensitive, noise
}
`, []ew{{"sql", "a1", "s1", false, "", "name"}, {"sql", "a2", "s2", false, "", "name"}, {"sql", "a4", "s4", false, "", "name"}}},
	})
}
