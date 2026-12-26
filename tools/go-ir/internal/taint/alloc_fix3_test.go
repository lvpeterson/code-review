package taint

// Fix round 3 of GO-RES-004: the proof no longer trusts a loop that is already open (a phi reached again through
// a call or a conversion), a converted constant, a call through a method expression, or two LIMIT clauses that
// share one sink point; a bound tag is seen through an interface call, and a comparison inside a helper function
// is seen. Every change only removes or narrows a clearing condition; L1 and L10 only turn NONE into SEEN.

func allocFix3Cases() []ecase {
	return []ecase{
		// ---- C-1: a phi that is open is not a proof when the way back goes through a call or a conversion ----
		{"fx3_phi", `package fx3_phi

import (
	"database/sql"
	"net/http"
	"strconv"
)

var sink any
var db *sql.DB

func at(r *http.Request, k string) int {
	n, _ := strconv.Atoi(r.FormValue(k)) // @a1
	return n
}

func orDefault(n, d int) int {
	if n == 0 {
		n = d
	}
	return n
}

func listP(n int) { sink = make([]byte, orDefault(n, 20)) } // @s1

func TwoLayer(w http.ResponseWriter, r *http.Request) { listP(orDefault(at(r, "m"), 50)) }

func listQ(n int) { sink = make([]byte, orDefault(n, 20)) } // @s2

func OneLayerCtl(w http.ResponseWriter, r *http.Request) { listQ(at(r, "m")) }

func Nested(w http.ResponseWriter, r *http.Request) {
	sink = make([]byte, orDefault(orDefault(at(r, "m"), 5), 20)) // @s3
}

func capTo(n, hi int) int {
	if n > hi {
		n = hi
	}
	return n
}

func CapOuter(w http.ResponseWriter, r *http.Request) {
	db.Query("SELECT a FROM t LIMIT ?", capTo(capTo(at(r, "n"), 100), 50)) // @s4
}

func LoopUint(w http.ResponseWriter, r *http.Request) {
	n := at(r, "n")
	if n > 100 {
		return
	}
	for i := 0; i < len(r.URL.Path); i++ {
		n = int(uint32(n))
	}
	sink = make([]byte, n) // @s5
}

func OnceCtl(w http.ResponseWriter, r *http.Request) {
	n := at(r, "n")
	if n > 100 {
		return
	}
	if r.Method == "GET" {
		n = int(uint32(n))
	}
	sink = make([]byte, n) // @s6
}

func OkOneCap(w http.ResponseWriter, r *http.Request) {
	n := at(r, "n")
	if n < 1 || n > 100 {
		n = 20
	}
	sink = make([]byte, n)
}
`, []ew{al("a1", "s1"), al("a1", "s2"), al("a1", "s3"), alNeg("a1", "s4"), alSeen("a1", "s5"), alSeen("a1", "s6")}},

		// ---- I-4: a call through a method expression counts as a caller ----
		{"fx3_mexpr", `package fx3_mexpr

import (
	"net/http"
	"strconv"
)

var sink any

func at(r *http.Request, k string) int {
	n, _ := strconv.Atoi(r.FormValue(k)) // @a1
	return n
}

type svc struct{}

func (s *svc) list(n int) { sink = make([]byte, n) } // @s1

func Expr(w http.ResponseWriter, r *http.Request) {
	s := &svc{}
	s.list(10)
	(*svc).list(s, at(r, "n"))
}

type svc2 struct{}

func (s *svc2) list2(n int) { sink = make([]byte, n) } // @s2

func ExprValue(w http.ResponseWriter, r *http.Request) {
	s := &svc2{}
	s.list2(10)
	f := (*svc2).list2
	f(s, at(r, "n"))
}

type svc3 struct{}

func (s *svc3) list3(n int) { sink = make([]byte, n) } // @s3

func ExprOnlyCtl(w http.ResponseWriter, r *http.Request) {
	s := &svc3{}
	(*svc3).list3(s, at(r, "n"))
}

type svc4 struct{}

func (s *svc4) list4(n int) { sink = make([]byte, n) }

func OkDirect(w http.ResponseWriter, r *http.Request) {
	s := &svc4{}
	s.list4(10)
}
`, []ew{al("a1", "s1"), al("a1", "s2"), al("a1", "s3")}},

		// ---- I-5: a converted constant is not read with its value from before the conversion ----
		{"fx3_constconv", `package fx3_constconv

import (
	"net/http"
	"strconv"
)

var sink any

func at(r *http.Request, k string) int {
	n, _ := strconv.Atoi(r.FormValue(k)) // @a1
	return n
}

func ConstConv(w http.ResponseWriter, r *http.Request) {
	lim := -1
	u := uint(at(r, "n"))
	if u > uint(lim) {
		return
	}
	sink = make([]byte, u) // @s1
}

func OkConst(w http.ResponseWriter, r *http.Request) {
	lim := 100
	u := uint(at(r, "n"))
	if u > uint(lim) {
		return
	}
	sink = make([]byte, u)
}
`, []ew{alSeen("a1", "s1")}},

		// ---- I-6: two LIMIT clauses do not share one proof ----
		{"fx3_limits", `package fx3_limits

import (
	"database/sql"
	"net/http"
	"strconv"
)

var db *sql.DB

func at(r *http.Request, k string) int {
	n, _ := strconv.Atoi(r.FormValue(k)) // @a1
	return n
}

func TwoLimits(w http.ResponseWriter, r *http.Request) {
	n, m := at(r, "n"), at(r, "m")
	if n > 100 || n < 0 {
		return
	}
	db.Query("(SELECT a FROM t WHERE x = ? LIMIT ?) UNION (SELECT a FROM u LIMIT (?))", 1, n, m) // @s1
}

func OneLimitCtl(w http.ResponseWriter, r *http.Request) {
	n := at(r, "n")
	if n > 100 || n < 0 {
		return
	}
	db.Query("SELECT a FROM t WHERE x = ? LIMIT ?", 1, n)
}
`, []ew{alSeen("a1", "s1")}},

		// ---- L1: a bound tag is seen across an interface call, a callback and arithmetic ----
		{"fx3_tag", `package fx3_tag

import (
	"encoding/json"
	"net/http"

	"gorm.io/gorm"
)

type paging struct {
	Limit int ` + "`form:\"limit\" binding:\"min=1,max=200\"`" + `
}

type plain struct {
	Limit int ` + "`form:\"limit\"`" + `
}

type store interface{ List(uid string, limit int) error }

type impl struct{ g *gorm.DB }

func (s *impl) List(uid string, limit int) error { return s.g.Limit(limit).Error } // @s1

type api struct{ DB store }

func newAPI(g *gorm.DB) *api { return &api{DB: &impl{g}} }

func Setup(g *gorm.DB) { http.HandleFunc("/a", newAPI(g).Handle) }

func run(p *paging, f func(p *paging) error) error { return f(p) }

func (a *api) Handle(w http.ResponseWriter, r *http.Request) {
	params := &paging{}
	if err := json.NewDecoder(r.Body).Decode(params); err != nil { // @a1
		return
	}
	_ = run(params, func(p *paging) error { return a.DB.List("u", p.Limit+1) })
}

type store2 interface{ List2(uid string, limit int) error }

type impl2 struct{ g *gorm.DB }

func (s *impl2) List2(uid string, limit int) error { return s.g.Limit(limit).Error } // @s2

type api2 struct{ DB store2 }

func newAPI2(g *gorm.DB) *api2 { return &api2{DB: &impl2{g}} }

func Setup2(g *gorm.DB) { http.HandleFunc("/b", newAPI2(g).HandleCtl) }

func run2(p *plain, f func(p *plain) error) error { return f(p) }

func (a *api2) HandleCtl(w http.ResponseWriter, r *http.Request) {
	params := &plain{}
	if err := json.NewDecoder(r.Body).Decode(params); err != nil { // @a2
		return
	}
	_ = run2(params, func(p *plain) error { return a.DB.List2("u", p.Limit+1) })
}
`, []ew{alNameSeen("a1", "s1"), alName("a2", "s2")}},

		// ---- L10: a comparison inside a helper function is a check that was seen ----
		{"fx3_pred", `package fx3_pred

import (
	"net/http"
	"strconv"

	"gorm.io/gorm"
)

var gdb *gorm.DB

type page struct{ Limit int }

func at(r *http.Request, k string) int {
	n, _ := strconv.Atoi(r.FormValue(k)) // @a1
	return n
}

func inRange(n int) bool { return n > 0 && n <= 100 }

func limitErr(n int) error {
	if n < 1 || n > 100 {
		return strconv.ErrRange
	}
	return nil
}

func pageOk(p page) bool { return p.Limit <= 100 }

func logOnly(n int) bool {
	println(n)
	return n != 0
}

func parses(n int) bool {
	_, err := strconv.Atoi(strconv.Itoa(n))
	return err == nil
}

func PredBool(w http.ResponseWriter, r *http.Request) {
	n := at(r, "n")
	if !inRange(n) {
		return
	}
	gdb.Limit(n) // @s1
}

func PredErr(w http.ResponseWriter, r *http.Request) {
	n := at(r, "n")
	if err := limitErr(n); err != nil {
		return
	}
	gdb.Limit(n) // @s2
}

func PredStruct(w http.ResponseWriter, r *http.Request) {
	p := page{Limit: at(r, "n")}
	if !pageOk(p) {
		return
	}
	gdb.Limit(p.Limit) // @s3
}

func CtlLog(w http.ResponseWriter, r *http.Request) {
	n := at(r, "n")
	if !logOnly(n) {
		return
	}
	gdb.Limit(n) // @s4
}

func CtlParse(w http.ResponseWriter, r *http.Request) {
	n := at(r, "n")
	if !parses(n) {
		return
	}
	gdb.Limit(n) // @s5
}

func CtlIgnored(w http.ResponseWriter, r *http.Request) {
	n := at(r, "n")
	_ = inRange(n)
	gdb.Limit(n) // @s6
}

func CtlDeferGo(w http.ResponseWriter, r *http.Request) {
	n := at(r, "n")
	defer inRange(n)
	go inRange(n)
	gdb.Limit(n) // @s7
}
`, []ew{alNameSeen("a1", "s1"), alNameSeen("a1", "s2"), alNameSeen("a1", "s3"), alName("a1", "s4"), alName("a1", "s5"), alName("a1", "s6"), alName("a1", "s7")}},
	}
}
