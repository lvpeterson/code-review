package taint

import "testing"

// Fix round 2 of task 7 (I-5): an allowlisted std call commits only when no argument other than the writer
// can run user code.
func TestFix3ArgTypes(t *testing.T) {
	runEmitCases(t, "module myapp\n\ngo 1.26\n", []ecase{
		{"j1stringer", `package j1stringer

import (
	"fmt"
	"net/http"
)

type pretty struct {
	w http.ResponseWriter
	q string
}

func (p *pretty) String() string {
	p.w.Header().Set("Content-Type", "text/html")
	return p.q
}

type ctx struct {
	w http.ResponseWriter
	p *pretty
}

func write(c *ctx, r *http.Request) {
	c.w.Header().Set("Content-Type", "application/json")
	c.p.q = r.FormValue("q") // @a1
	fmt.Fprint(c.w, c.p)     // @s1
}

func Handler(w http.ResponseWriter, r *http.Request) {
	write(&ctx{w: w, p: &pretty{w: w}}, r)
}
`, []ew{{"xss_write", "a1", "s1", false, "content_type_unknown", "type"}}},
		{"j2marshal", `package j2marshal

import (
	"fmt"
	"net/http"
)

type item struct{ w http.ResponseWriter }

func (i item) String() string {
	i.w.Header().Set("Content-Type", "text/html")
	return "1"
}

func write(w http.ResponseWriter, r *http.Request, it item) {
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprint(w, it)               // @w1 earlier write reached by the tainted writer: kept, noise
	fmt.Fprint(w, r.FormValue("q")) // @s1
}

func Handler(w http.ResponseWriter, r *http.Request) {
	write(w, r, item{w: w})
}
`, []ew{{"xss_write", "s1", "s1", false, "content_type_unknown", "type"}, {"xss_write", "s1", "w1", false, "content_type_unknown", "type"}}},
		{"j3error", `package j3error

import (
	"fmt"
	"net/http"
)

type bad struct{ w http.ResponseWriter }

func (b bad) Error() string {
	b.w.Header().Set("Content-Type", "text/html")
	return "x"
}

func write(w http.ResponseWriter, r *http.Request, err error) {
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintf(w, "%v", err)       // @w1 earlier write reached by the tainted writer: kept, noise
	fmt.Fprint(w, r.FormValue("q")) // @s1
}

func Handler(w http.ResponseWriter, r *http.Request) {
	write(w, r, bad{w: w})
}
`, []ew{{"xss_write", "s1", "s1", false, "content_type_unknown", "type"}, {"xss_write", "s1", "w1", false, "content_type_unknown", "type"}}},
		{"j4copy", `package j4copy

import (
	"fmt"
	"io"
	"net/http"
)

type rd struct{ w http.ResponseWriter }

func (x rd) Read(p []byte) (int, error) {
	x.w.Header().Set("Content-Type", "text/html")
	return 0, io.EOF
}

func write(w http.ResponseWriter, r *http.Request, src io.Reader) {
	w.Header().Set("Content-Type", "application/json")
	io.Copy(w, src) // @c1
	fmt.Fprint(w, r.FormValue("q")) // @s1
}

func Handler(w http.ResponseWriter, r *http.Request) {
	write(w, r, rd{w: w})
}
`, []ew{{"xss_write", "s1", "s1", false, "content_type_unknown", "type"},
			// io.Copy is a write of its source reader now. The reader holds the response, and the engine does not
			// order statements: the data written by the Fprint below reaches it.
			{"xss_write", "s1", "c1", false, "content_type_unknown", "type"}}},
		{"j5string", `package j5string

import (
	"fmt"
	"net/http"
)

func Handler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	q := "abc"
	fmt.Fprint(w, q)
	fmt.Fprintf(w, "%s %d", q, 3)
	fmt.Fprint(w, r.FormValue("q"))
}
`, nil},
		{"j6int", `package j6int

import (
	"fmt"
	"net/http"
)

func Handler(w http.ResponseWriter, r *http.Request, n int, b []byte) {
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprint(w, n)
	fmt.Fprintln(w, n, b)
	fmt.Fprint(w, r.FormValue("q"))
}
`, nil},
	})
}
