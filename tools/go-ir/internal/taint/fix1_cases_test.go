package taint

// Cases of fix round 1 (I-1 .. I-9a). They live in their own module so the first round's cases stay as they were.

func fix1Cases() []tcase {
	return []tcase{
		// I-1: a byte or rune rebuilt through a wider integer keeps its taint; a parsed or counted number does not.
		one("i1rebuild", `package i1rebuild

import (
	"database/sql"
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

var db *sql.DB

func narrow(n int) byte { return byte(n) }

func show(n int) string { return fmt.Sprint(n) }

func ViaAppend(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a1
	var b []byte
	for i := 0; i < len(q); i++ {
		n := int(q[i])
		b = append(b, byte(n))
	}
	db.Query(string(b)) // @s1
}

func ViaBuilder(w http.ResponseWriter, r *http.Request) {
	var sb strings.Builder
	for _, c := range r.FormValue("q") { // @a2
		sb.WriteByte(byte(int(c)))
	}
	db.Query(sb.String()) // @s2
}

func ViaRune(w http.ResponseWriter, r *http.Request) {
	out := ""
	for _, c := range r.FormValue("q") { // @a3
		out += string(rune(int(c)))
	}
	db.Query(out) // @s3
}

func ViaU16(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a4
	var b []byte
	for i := 0; i < len(q); i++ {
		u := uint16(q[i])
		b = append(b, byte(u))
	}
	db.Query(string(b)) // @s4
}

func ViaParam(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a5
	var b []byte
	for i := 0; i < len(q); i++ {
		b = append(b, narrow(int(q[i])))
	}
	db.Query(string(b)) // @s5
}

func AtoiStaysClean(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.FormValue("n"))
	db.Query(fmt.Sprint(n))
	db.Query(show(n))
}

func LenStaysClean(w http.ResponseWriter, r *http.Request) {
	db.Query(strconv.Itoa(len(r.FormValue("q"))))
}
`,
			flowWant{class: "sql", src: "a1", sink: "s1"}, flowWant{class: "sql", src: "a2", sink: "s2"},
			flowWant{class: "sql", src: "a3", sink: "s3"}, flowWant{class: "sql", src: "a4", sink: "s4"},
			flowWant{class: "sql", src: "a5", sink: "s5"}),

		// I-2: a sink reached through a synthetic wrapper is reported at the user call that entered it.
		one("i2wrapper", `package i2wrapper

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

type S struct{ *sql.DB }

type querier interface {
	Query(q string, args ...any) (*sql.Rows, error)
}

func Bound(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a1
	f := db.Query
	f(q) // @s1
}

func Expr(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a2
	(*sql.DB).Query(db, q) // @s2
}

func Iface(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a3
	var i querier = S{db}
	i.Query(q) // @s3
}
`,
			flowWant{class: "sql", src: "a1", sink: "s1"}, flowWant{class: "sql", src: "a2", sink: "s2"},
			flowWant{class: "sql", src: "a3", sink: "s3"}),

		// I-3: four sources on one sink line.
		one("i3order", `package i3order

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

func H(w http.ResponseWriter, r *http.Request) {
	db.Query(r.FormValue("a") + r.FormValue("b") + r.FormValue("c") + r.FormValue("d")) // @s
}
`,
			flowWant{class: "sql", src: "s", sink: "s"}, flowWant{class: "sql", src: "s", sink: "s"},
			flowWant{class: "sql", src: "s", sink: "s"}, flowWant{class: "sql", src: "s", sink: "s"}),

		// I-5: a callee writes through a pointer inside a struct it got by value.
		one("i5ptrfield", `package i5ptrfield

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

type Req struct {
	Params map[string]string
	Items  []string
	Out    *string
	N      int
}

func parse(rq Req, r *http.Request) {
	rq.Params["k"] = r.FormValue("a") // @a1
	rq.Items[0] = r.FormValue("b")    // @a2
	*rq.Out = r.FormValue("c")        // @a3
}

func clean(rq Req) {
	rq.Params["k"] = "const"
	rq.Items[0] = "const"
}

func H(w http.ResponseWriter, r *http.Request) {
	rq := Req{Params: map[string]string{}, Items: make([]string, 1), Out: new(string)}
	parse(rq, r)
	db.Query(rq.Params["k"]) // @s1
	db.Query(rq.Items[0])    // @s2
	db.Query(*rq.Out)        // @s3
}

func Safe(w http.ResponseWriter, r *http.Request) {
	rq := Req{Params: map[string]string{}, Items: make([]string, 1), Out: new(string)}
	clean(rq)
	db.Query(rq.Params["k"])
	db.Query(rq.Items[0])
	db.Query(*rq.Out)
}
`,
			flowWant{class: "sql", src: "a1", sink: "s1"}, flowWant{class: "sql", src: "a2", sink: "s2"},
			flowWant{class: "sql", src: "a3", sink: "s3"}),

		// I-6: an unescape undoes what its paired escape cleaned.
		one("i6unescape", `package i6unescape

import (
	"html"
	"net/http"
	"net/url"
)

func HTMLRoundTrip(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a1
	w.Write([]byte(html.UnescapeString(html.EscapeString(q)))) // @s1
}

func HTMLEscaped(w http.ResponseWriter, r *http.Request) {
	w.Write([]byte(html.EscapeString(r.FormValue("q"))))
}

func QueryRoundTrip(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a2
	u, _ := url.QueryUnescape(url.QueryEscape(q))
	http.Get(u) // @s2
}

func PathRoundTrip(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a3
	u, _ := url.PathUnescape(url.PathEscape(q))
	http.Get(u) // @s3
}

func URLEscaped(w http.ResponseWriter, r *http.Request) {
	http.Get(url.QueryEscape(r.FormValue("q")))
}
`,
			flowWant{class: "xss_write", src: "a1", sink: "s1"}, flowWant{class: "ssrf", src: "a2", sink: "s2"},
			flowWant{class: "ssrf", src: "a3", sink: "s3"}),

		// I-7: reflect.Value setters write into what the value points at.
		one("i7reflect", `package i7reflect

import (
	"database/sql"
	"net/http"
	"reflect"
)

var db *sql.DB

func SetString(w http.ResponseWriter, r *http.Request) {
	var x string
	reflect.ValueOf(&x).Elem().SetString(r.FormValue("q")) // @a1
	db.Query(x) // @s1
}

func SetValue(w http.ResponseWriter, r *http.Request) {
	var y string
	reflect.ValueOf(&y).Elem().Set(reflect.ValueOf(r.FormValue("q"))) // @a2
	db.Query(y) // @s2
}

type T struct{ Name string }

func SetField(w http.ResponseWriter, r *http.Request) {
	var t T
	reflect.ValueOf(&t).Elem().FieldByName("Name").SetString(r.FormValue("q")) // @a3
	db.Query(t.Name) // @s3
}

func Const(w http.ResponseWriter, r *http.Request) {
	var z string
	reflect.ValueOf(&z).Elem().SetString("const")
	db.Query(z)
}
`,
			flowWant{class: "sql", src: "a1", sink: "s1"}, flowWant{class: "sql", src: "a2", sink: "s2"},
			flowWant{class: "sql", src: "a3", sink: "s3"}),

		// I-9a: a mutual recursion whose summaries need the fixpoint: f has no sink of its own and reaches the
		// one in g only once g is summarised; the result flows through both as well.
		one("i9mutual", `package i9mutual

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

func f(s string, n int) {
	if n > 0 {
		g(s, n-1)
	}
}

func g(s string, n int) {
	if n == 0 {
		db.Query(s) // @sg
		return
	}
	f(s, n-1)
}

func f2(s string, n int) string {
	if n > 0 {
		return g2(s, n-1)
	}
	return "const"
}

func g2(s string, n int) string {
	if n == 0 {
		return s
	}
	return f2(s, n-1)
}

func H1(w http.ResponseWriter, r *http.Request) {
	f(r.FormValue("a"), 3) // @a1
}

func H2(w http.ResponseWriter, r *http.Request) {
	g(r.FormValue("c"), 2) // @a3
}

func H3(w http.ResponseWriter, r *http.Request) {
	b := r.FormValue("b") // @a2
	db.Query(f2(b, 3)) // @s2
}
`,
			flowWant{class: "sql", src: "a1", sink: "sg"}, flowWant{class: "sql", src: "a3", sink: "sg"},
			flowWant{class: "sql", src: "a2", sink: "s2"}),
	}
}
