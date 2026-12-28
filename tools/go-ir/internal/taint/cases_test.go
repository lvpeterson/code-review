package taint

// The case modules are Go sources kept as strings so each case sits next to its expected flows.
// A `// @name` comment marks a line; flows are expected between marked lines.

func one(name, src string, want ...flowWant) tcase {
	return tcase{name: name, files: map[string]string{"x.go": src}, want: want}
}

func cases() []tcase {
	return []tcase{
		one("direct", `package direct

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

func H(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @src
	db.Query("select " + q) // @sink
}
`, flowWant{class: "sql", src: "src", sink: "sink"}),

		{name: "layers", files: map[string]string{
			"handler/h.go": `package handler

import (
	"database/sql"
	"net/http"

	"example.test/flows/cases/layers/service"
)

var DB *sql.DB

func H(w http.ResponseWriter, r *http.Request) {
	n := r.FormValue("n") // @src
	service.Lookup(DB, n) // @h1
}
`,
			"service/s.go": `package service

import (
	"database/sql"

	"example.test/flows/cases/layers/repo"
)

func Lookup(db *sql.DB, name string) {
	repo.Find(db, name) // @h2
}
`,
			"repo/r.go": `package repo

import "database/sql"

func Find(db *sql.DB, name string) {
	db.Query("select id from t where n='" + name + "'") // @sink
}
`},
			want: []flowWant{{class: "sql", src: "src", sink: "sink", hops: []string{"h1", "h2"}}}},

		one("fieldset", `package fieldset

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

type Req struct {
	Name  string
	Other string
}

func fill(r *http.Request, q *Req) {
	q.Name = r.FormValue("n") // @src
}

func H(w http.ResponseWriter, r *http.Request) {
	var q Req
	fill(r, &q)
	db.Query(q.Name) // @sink
	db.Query(q.Other)
}
`, flowWant{class: "sql", src: "src", sink: "sink"}),

		one("deep", `package deep

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

type D struct {
	A struct {
		B struct {
			C struct {
				E string
			}
		}
	}
}

func H(w http.ResponseWriter, r *http.Request) {
	var d D
	d.A.B.C.E = r.FormValue("x") // @src
	db.Query(d.A.B.C.E) // @sink
}
`, flowWant{class: "sql", src: "src", sink: "sink"}),

		one("containers", `package containers

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

func H(w http.ResponseWriter, r *http.Request) {
	m := map[string]string{}
	m["k"] = r.FormValue("a") // @src1
	db.Query(m["k"]) // @sink1
	s := []string{}
	s = append(s, r.FormValue("b")) // @src2
	db.Query(s[0]) // @sink2
	ch := make(chan string, 1)
	ch <- r.FormValue("c") // @src3
	db.Query(<-ch) // @sink3
	clean := []string{"x"}
	db.Query(clean[0])
}
`, flowWant{class: "sql", src: "src1", sink: "sink1"}, flowWant{class: "sql", src: "src2", sink: "sink2"},
			flowWant{class: "sql", src: "src3", sink: "sink3"}),

		one("closure", `package closure

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

type bound struct{ db *sql.DB }

func (b bound) run(q string) {
	b.db.Query(q) // @sink2
}

func H(w http.ResponseWriter, r *http.Request) {
	v := r.FormValue("a") // @src1
	f := func() {
		db.Query(v) // @sink1
	}
	f()
	g := bound{db}.run
	g(r.FormValue("b")) // @src2
}
`, flowWant{class: "sql", src: "src1", sink: "sink1"}, flowWant{class: "sql", src: "src2", sink: "sink2"}),

		one("closure_param", `package closureparam

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

func run(f func()) { f() }

func H(w http.ResponseWriter, r *http.Request) {
	x := r.FormValue("q") // @src
	run(func() {
		db.Query(x) // @sink
	})
}
`, flowWant{class: "sql", src: "src", sink: "sink"}),

		one("iface", `package iface

import (
	"database/sql"
	"net/http"
	"os"
)

var db *sql.DB

type store interface{ Save(q string) }

type sqlStore struct{ db *sql.DB }

func (s sqlStore) Save(q string) {
	s.db.Query(q) // @sink1
}

type fileStore struct{}

func (fileStore) Save(q string) {
	os.Open(q) // @sink2
}

func H1(w http.ResponseWriter, r *http.Request) {
	var s store = sqlStore{db}
	s.Save(r.FormValue("a")) // @src1
}

func H2(w http.ResponseWriter, r *http.Request) {
	var s store = fileStore{}
	s.Save(r.FormValue("b")) // @src2
}
`, flowWant{class: "sql", src: "src1", sink: "sink1"}, flowWant{class: "path", src: "src2", sink: "sink2"}),

		one("exported_iface", `package exportediface

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

// Store is exported, so code outside the module may implement it.
type Store interface{ Get(k string) string }

type impl struct{}

func (impl) Get(k string) string { return "const" }

type local interface{ Get(k string) string }

func Exported(w http.ResponseWriter, r *http.Request) {
	var s Store = impl{}
	db.Query(s.Get(r.FormValue("k"))) // @both
}

func Unexported(w http.ResponseWriter, r *http.Request) {
	var s local = impl{}
	db.Query(s.Get(r.FormValue("k")))
}
`, flowWant{class: "sql", src: "both", sink: "both", unknown: true}),

		one("funcvalue", `package funcvalue

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

func run(f func(string), v string) { f(v) }

func sink(q string) {
	db.Query(q) // @sink
}

func H(w http.ResponseWriter, r *http.Request) {
	run(sink, r.FormValue("q")) // @src
}
`, flowWant{class: "sql", src: "src", sink: "sink"}),

		one("multiret", `package multiret

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

func split(s string) (string, string) { return s, "const" }

func H(w http.ResponseWriter, r *http.Request) {
	a, b := split(r.FormValue("q")) // @src
	db.Query(a) // @sink
	db.Query(b)
}
`, flowWant{class: "sql", src: "src", sink: "sink"}),

		one("recursion", `package recursion

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

func rec(s string, n int) string {
	if n == 0 {
		return s
	}
	return rec(s, n-1)
}

func ping(s string, n int) string {
	if n == 0 {
		return s
	}
	return pong(s, n-1)
}

func pong(s string, n int) string { return ping(s, n) }

func H(w http.ResponseWriter, r *http.Request) {
	a := r.FormValue("a") // @src1
	db.Query(rec(a, 3)) // @sink1
	b := r.FormValue("b") // @src2
	db.Query(ping(b, 3)) // @sink2
	db.Query(rec("const", 3))
}
`, flowWant{class: "sql", src: "src1", sink: "sink1"}, flowWant{class: "sql", src: "src2", sink: "sink2"}),

		one("globalvar", `package globalvar

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

var stash string

func use() {
	db.Query(stash) // @sink
}

func set(r *http.Request) {
	stash = r.FormValue("q") // @src
}

func H(w http.ResponseWriter, r *http.Request) {
	use()
	set(r)
}
`, flowWant{class: "sql", src: "src", sink: "sink"}),

		one("unknown", `package unknown

import (
	"database/sql"
	"net/http"
	"os"
)

var db *sql.DB

func H(w http.ResponseWriter, r *http.Request) {
	q := os.ExpandEnv(r.FormValue("q")) // @src
	db.Query(q) // @sink
}
`, flowWant{class: "sql", src: "src", sink: "sink", unknown: true}),

		one("sprintf_builder", `package sprintfbuilder

import (
	"database/sql"
	"fmt"
	"net/http"
	"strings"
)

var db *sql.DB

func H(w http.ResponseWriter, r *http.Request) {
	q := fmt.Sprintf("select %s", r.FormValue("q")) // @src1
	db.Query(q) // @sink1
	var sb strings.Builder
	sb.WriteString(r.FormValue("w")) // @src2
	db.Query(sb.String()) // @sink2
}
`, flowWant{class: "sql", src: "src1", sink: "sink1"}, flowWant{class: "sql", src: "src2", sink: "sink2"}),

		one("jsondecode", `package jsondecode

import (
	"database/sql"
	"encoding/json"
	"net/http"
)

var db *sql.DB

func H(w http.ResponseWriter, r *http.Request) {
	var v struct{ Name string }
	json.NewDecoder(r.Body).Decode(&v) // @src
	db.Query(v.Name) // @sink
}
`, flowWant{class: "sql", src: "src", sink: "sink"}),

		one("bindtarget", `package bindtarget

import (
	"database/sql"

	"github.com/gin-gonic/gin"
)

var db *sql.DB

type form struct {
	Name  string
	Other string
}

func H(c *gin.Context) {
	var f form
	c.ShouldBindJSON(&f) // @src
	db.Query(f.Name) // @sink
}
`, flowWant{class: "sql", src: "src", sink: "sink", res: "name"}),

		one("atoi", `package atoi

import (
	"database/sql"
	"fmt"
	"net/http"
	"strconv"
)

var db *sql.DB

func Num(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.FormValue("n"))
	db.Query(fmt.Sprint(n))
}

func Str(w http.ResponseWriter, r *http.Request) {
	db.Query(r.FormValue("s")) // @both
}
`, flowWant{class: "sql", src: "both", sink: "both"}),

		one("byterune", `package byterune

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

func H(w http.ResponseWriter, r *http.Request) {
	s := r.FormValue("q") // @src1
	var buf []byte
	for i := 0; i < len(s); i++ {
		buf = append(buf, s[i])
	}
	db.Query(string(buf)) // @sink1
	var rs []rune
	for _, c := range r.FormValue("w") { // @src2
		rs = append(rs, c)
	}
	db.Query(string(rs)) // @sink2
}
`, flowWant{class: "sql", src: "src1", sink: "sink1"}, flowWant{class: "sql", src: "src2", sink: "sink2"}),

		one("wrongsanitizer", `package wrongsanitizer

import (
	"database/sql"
	"html"
	"html/template"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
)

var db *sql.DB

var jsSink template.JS

func H(w http.ResponseWriter, r *http.Request) {
	a := html.EscapeString(r.FormValue("a")) // @src1
	jsSink = template.JS(a) // @sink1
	b := filepath.Clean(r.FormValue("b")) // @src2
	os.Open(b) // @sink2
	c := url.QueryEscape(r.FormValue("c")) // @src3
	db.Query(c) // @sink3
}
`, flowWant{class: "xss_context", src: "src1", sink: "sink1"}, flowWant{class: "path", src: "src2", sink: "sink2"},
			flowWant{class: "sql", src: "src3", sink: "sink3"}),

		one("base_one_branch", `package baseonebranch

import (
	"net/http"
	"os"
	"path/filepath"
)

func H(w http.ResponseWriter, r *http.Request) {
	p := r.FormValue("p") // @src
	if r.FormValue("x") == "1" {
		p = filepath.Base(p)
	}
	os.Open(p) // @sink
	q := filepath.Base(r.FormValue("q"))
	os.Open(q)
}
`, flowWant{class: "path", src: "src", sink: "sink"}),

		one("helpers", `package helpers

import (
	"database/sql"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
)

var db *sql.DB

func run(q string) {
	db.Query(q) // @sink
}

func Safe(w http.ResponseWriter, r *http.Request) {
	run("select 1")
	id, _ := strconv.Atoi(r.FormValue("id"))
	run(strconv.Itoa(id))
}

func Unsafe(w http.ResponseWriter, r *http.Request) {
	run(r.FormValue("q")) // @src
}

func pass(s string) string { return s }

func CleanCaller(w http.ResponseWriter, r *http.Request) {
	x := pass(filepath.Base(r.FormValue("a")))
	os.Open(x)
}

func RawCaller(w http.ResponseWriter, r *http.Request) {
	y := pass(r.FormValue("b")) // @src2
	os.Open(y) // @sink2
}
`, flowWant{class: "sql", src: "src", sink: "sink"}, flowWant{class: "path", src: "src2", sink: "sink2"}),

		one("outbound", `package outbound

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

func H(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("GET", "http://example.test/x", nil)
	req.Header.Set("X", "1")
	db.Query(req.Header.Get("X"))
	db.Query(req.URL.Path)
	db.Query(r.FormValue("z")) // @both
}
`, flowWant{class: "sql", src: "both", sink: "both"}),

		one("sibling", `package sibling

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

type pair struct{ A, B string }

func useA(p *pair) {
	db.Query(p.A) // @sink
}

func OnlyB(w http.ResponseWriter, r *http.Request) {
	var p pair
	p.B = r.FormValue("b")
	useA(&p)
}

func OnlyA(w http.ResponseWriter, r *http.Request) {
	var p pair
	p.A = r.FormValue("a") // @src
	useA(&p)
}
`, flowWant{class: "sql", src: "src", sink: "sink"}),

		one("closure_write", `package closurewrite

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

func H(w http.ResponseWriter, r *http.Request) {
	x := ""
	set := func() {
		x = r.FormValue("q") // @src
	}
	set()
	db.Query(x) // @sink
}
`, flowWant{class: "sql", src: "src", sink: "sink"}),

		one("iface_set", `package ifaceset

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

type setter interface{ Set(v string) }

type box struct{ v string }

func (b *box) Set(v string) { b.v = v }

func H(w http.ResponseWriter, r *http.Request) {
	b := &box{}
	var s setter = b
	s.Set(r.FormValue("q")) // @src
	db.Query(b.v) // @sink
}
`, flowWant{class: "sql", src: "src", sink: "sink"}),

		one("structs_ctor", `package structsctor

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

type Repo struct{ db *sql.DB }

func (r *Repo) Find(q string) {
	r.db.Query(q) // @sink
}

type Service struct{ repo *Repo }

func NewService(repo *Repo) *Service { return &Service{repo: repo} }

func (s *Service) Search(q string) { s.repo.Find(q) }

func H(w http.ResponseWriter, r *http.Request) {
	svc := NewService(&Repo{db})
	svc.Search(r.FormValue("q")) // @src
}
`, flowWant{class: "sql", src: "src", sink: "sink"}),

		one("ctor_taint", `package ctortaint

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

type job struct{ name string }

func newJob(r *http.Request) *job {
	return &job{name: r.FormValue("n")} // @src
}

func (j *job) run() {
	db.Query(j.name) // @sink
}

func H(w http.ResponseWriter, r *http.Request) { newJob(r).run() }
`, flowWant{class: "sql", src: "src", sink: "sink"}),

		one("fn_param_unknown", `package fnparamunknown

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

func Exported(f func(string) string, w http.ResponseWriter, r *http.Request) {
	db.Query(f(r.FormValue("q"))) // @both
}
`, flowWant{class: "sql", src: "both", sink: "both", unknown: true}),

		one("defer_go", `package defergo

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

func H(w http.ResponseWriter, r *http.Request) {
	v := r.FormValue("a") // @src1
	defer func() { db.Query(v) }() // @sink1
	done := make(chan bool)
	go func(q string) { db.Query(q); done <- true }(r.FormValue("b")) // @both2
	<-done
}
`, flowWant{class: "sql", src: "src1", sink: "sink1"}, flowWant{class: "sql", src: "both2", sink: "both2"}),

		one("typeswitch", `package typeswitch

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

func sinkAny(v any) {
	switch x := v.(type) {
	case string:
		db.Query(x) // @sink
	}
}

func H(w http.ResponseWriter, r *http.Request) {
	sinkAny(r.FormValue("a")) // @src
}
`, flowWant{class: "sql", src: "src", sink: "sink"}),

		one("range_items", `package rangeitems

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

type item struct{ name string }

func H(w http.ResponseWriter, r *http.Request) {
	items := []item{{name: r.FormValue("a")}} // @src1
	for _, it := range items {
		db.Query(it.name) // @sink1
	}
	m := map[string]string{r.FormValue("k"): "x"} // @src2
	for k := range m {
		db.Query(k) // @sink2
	}
}
`, flowWant{class: "sql", src: "src1", sink: "sink1"}, flowWant{class: "sql", src: "src2", sink: "sink2"}),

		one("embedded", `package embedded

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

type base struct{ q string }

func (b *base) Q() string { return b.q }

type derived struct{ base }

func H(w http.ResponseWriter, r *http.Request) {
	d := &derived{}
	d.q = r.FormValue("a") // @src
	db.Query(d.Q()) // @sink
}
`, flowWant{class: "sql", src: "src", sink: "sink"}),

		one("ext_iface", `package extiface

import (
	"database/sql"
	"fmt"
	"net/http"
)

var db *sql.DB

type name string

func (name) String() string { return "const" }

func H(w http.ResponseWriter, r *http.Request) {
	var s fmt.Stringer = name(r.FormValue("q")) // @src
	db.Query(s.String()) // @sink
}
`, flowWant{class: "sql", src: "src", sink: "sink", unknown: true}),

		one("generic", `package generic

import (
	"database/sql"
	"net/http"
	"slices"
)

var db *sql.DB

func Id[T any](x T) T { return x }

func H(w http.ResponseWriter, r *http.Request) {
	parts := slices.Clone([]string{r.FormValue("a")}) // @src1
	db.Query(parts[0]) // @sink1
	db.Query(Id(r.FormValue("b"))) // @both2
}
`, flowWant{class: "sql", src: "src1", sink: "sink1"}, flowWant{class: "sql", src: "both2", sink: "both2"}),

		one("osroot", `package osroot

import (
	"net/http"
	"os"
)

func H(w http.ResponseWriter, r *http.Request) {
	root, err := os.OpenRoot("/srv/data")
	if err != nil {
		return
	}
	root.Open(r.FormValue("p"))
	os.Open(r.FormValue("q")) // @both
}
`, flowWant{class: "path", src: "both", sink: "both"}),

		one("guards", guardsSrc,
			flowWant{class: "sql", src: "eq_src", sink: "eq_post"},
			flowWant{class: "sql", src: "ee_src", sink: "ee_else"},
			flowWant{class: "sql", src: "ec_src2", sink: "ec_sink"},
			flowWant{class: "sql", src: "ev_src", sink: "ev_sink"},
			flowWant{class: "sql", src: "sw_src", sink: "sw_def"},
			flowWant{class: "sql", src: "sc_src2", sink: "sc_sink"},
			flowWant{class: "sql", src: "mp_src", sink: "mp_else"},
			flowWant{class: "sql", src: "mc_src2", sink: "mc_sink"},
			flowWant{class: "sql", src: "mt_src2", sink: "mt_sink"},
			flowWant{class: "sql", src: "lc_src", sink: "lc_sql"},
			flowWant{class: "path", src: "lc_src", sink: "lc_else"},
			flowWant{class: "path", src: "lx_src2", sink: "lx_sink"},
			flowWant{class: "path", src: "re_src", sink: "re_path"},
			flowWant{class: "sql", src: "re_src", sink: "re_else"},
			flowWant{class: "sql", src: "rl_src", sink: "rl_sink"},
			flowWant{class: "sql", src: "ra_src", sink: "ra_sink"},
			flowWant{class: "sql", src: "rv_src", sink: "rv_else"},
			flowWant{class: "sql", src: "rx_src2", sink: "rx_sink"},
			flowWant{class: "redirect", src: "rh_src", sink: "rh_post"},
			flowWant{class: "redirect", src: "rhc_src2", sink: "rhc_sink"},
			flowWant{class: "redirect", src: "rw_src", sink: "rw_sink"},
			flowWant{class: "redirect", src: "rpc_src2", sink: "rpc_sink"},
		),
	}
}

const guardsSrc = `package guards

import (
	"database/sql"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var db *sql.DB

var allowed = map[string]bool{"a": true, "b": true}

var wordRe = regexp.MustCompile("^[a-z]+$")

func EqPost(w http.ResponseWriter, r *http.Request) {
	v := r.FormValue("v") // @eq_src
	if v == "admin" {
		db.Query(v)
	}
	db.Query(v) // @eq_post
}

func EqElse(w http.ResponseWriter, r *http.Request) {
	v := r.FormValue("v") // @ee_src
	if v != "admin" {
		db.Query(v) // @ee_else
	}
}

func EqChanged(w http.ResponseWriter, r *http.Request) {
	v := r.FormValue("v") // @ec_src1
	if v == "admin" {
		v += r.FormValue("w") // @ec_src2
		db.Query(v) // @ec_sink
	}
}

func EqVar(w http.ResponseWriter, r *http.Request) {
	v := r.FormValue("v") // @ev_src
	o := r.FormValue("o")
	if v == o {
		db.Query(v) // @ev_sink
	}
}

func SwitchOK(w http.ResponseWriter, r *http.Request) {
	v := r.FormValue("v") // @sw_src
	switch v {
	case "a", "b":
		db.Query(v)
	default:
		db.Query(v) // @sw_def
	}
}

func SwitchChanged(w http.ResponseWriter, r *http.Request) {
	v := r.FormValue("v") // @sc_src1
	switch v {
	case "a":
		v = v + r.FormValue("w") // @sc_src2
		db.Query(v) // @sc_sink
	}
}

func MapOK(w http.ResponseWriter, r *http.Request) {
	v := r.FormValue("v") // @mp_src
	if _, ok := allowed[v]; ok {
		db.Query(v)
	} else {
		db.Query(v) // @mp_else
	}
}

func MapChanged(w http.ResponseWriter, r *http.Request) {
	v := r.FormValue("v") // @mc_src1
	if _, ok := allowed[v]; ok {
		v = v + r.FormValue("w") // @mc_src2
		db.Query(v) // @mc_sink
	}
}

func MapTainted(w http.ResponseWriter, r *http.Request) {
	m := map[string]bool{}
	m[r.FormValue("k")] = true // @mt_src1
	v := r.FormValue("v") // @mt_src2
	if _, ok := m[v]; ok {
		db.Query(v) // @mt_sink
	}
}

func LocalOK(w http.ResponseWriter, r *http.Request) {
	p := r.FormValue("p") // @lc_src
	if filepath.IsLocal(p) {
		os.Open(p)
		db.Query(p) // @lc_sql
	} else {
		os.Open(p) // @lc_else
	}
}

func LocalChanged(w http.ResponseWriter, r *http.Request) {
	p := r.FormValue("p") // @lx_src1
	if filepath.IsLocal(p) {
		p = p + r.FormValue("s") // @lx_src2
		os.Open(p) // @lx_sink
	}
}

func ReOK(w http.ResponseWriter, r *http.Request) {
	v := r.FormValue("v") // @re_src
	ok, _ := regexp.MatchString("^[a-z]+$", v)
	if ok {
		db.Query(v)
		os.Open(v) // @re_path
	} else {
		db.Query(v) // @re_else
	}
}

func ReLoose(w http.ResponseWriter, r *http.Request) {
	v := r.FormValue("v") // @rl_src
	if ok, _ := regexp.MatchString("[a-z]+", v); ok {
		db.Query(v) // @rl_sink
	}
}

func ReAlt(w http.ResponseWriter, r *http.Request) {
	v := r.FormValue("v") // @ra_src
	if ok, _ := regexp.MatchString("^a|b$", v); ok {
		db.Query(v) // @ra_sink
	}
}

func ReVar(w http.ResponseWriter, r *http.Request) {
	v := r.FormValue("v") // @rv_src
	if wordRe.MatchString(v) {
		db.Query(v)
	} else {
		db.Query(v) // @rv_else
	}
}

func ReChanged(w http.ResponseWriter, r *http.Request) {
	v := r.FormValue("v") // @rx_src1
	if ok, _ := regexp.MatchString("^[a-z]+$", v); ok {
		v = v + r.FormValue("w") // @rx_src2
		db.Query(v) // @rx_sink
	}
}

func RedirHost(w http.ResponseWriter, r *http.Request) {
	s := r.FormValue("u") // @rh_src
	u, err := url.Parse(s)
	if err == nil && u.Host == "example.test" {
		http.Redirect(w, r, s, 302)
	}
	http.Redirect(w, r, s, 302) // @rh_post
}

func RedirHostChanged(w http.ResponseWriter, r *http.Request) {
	s := r.FormValue("u") // @rhc_src1
	u, err := url.Parse(s)
	if err == nil && u.Host == "example.test" {
		s = s + r.FormValue("t") // @rhc_src2
		http.Redirect(w, r, s, 302) // @rhc_sink
	}
}

func RedirPrefixOK(w http.ResponseWriter, r *http.Request) {
	s := r.FormValue("u")
	if !strings.HasPrefix(s, "/") || strings.HasPrefix(s, "//") || strings.HasPrefix(s, "/\\") {
		return
	}
	http.Redirect(w, r, s, 302)
}

func RedirPrefixWeak(w http.ResponseWriter, r *http.Request) {
	s := r.FormValue("u") // @rw_src
	if !strings.HasPrefix(s, "/") || strings.HasPrefix(s, "//") {
		return
	}
	http.Redirect(w, r, s, 302) // @rw_sink
}

func RedirPrefixChanged(w http.ResponseWriter, r *http.Request) {
	s := r.FormValue("u")
	if !strings.HasPrefix(s, "/") || strings.HasPrefix(s, "//") || strings.HasPrefix(s, "/\\") {
		return
	}
	s = s + r.FormValue("t") // @rpc_src2
	http.Redirect(w, r, s, 302) // @rpc_sink
}
`
