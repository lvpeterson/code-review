package taint

// Fix round 2 of GO-RES-004: the bound is proven at the sink from the SSA value (alloc_prove.go). Every case lists
// shapes that the earlier machinery got wrong (a flow that must be there, SEEN or NONE as fits), shapes that it
// reported with noise (low REVIEW now), and the plain shapes that stay silent.

func allocK0Cases() []ecase {
	return []ecase{
		{"k0_plain", `package k0_plain

import (
	"database/sql"
	"net/http"
	"strconv"
)

var db *sql.DB
var sink any

func at(r *http.Request, k string) int {
	n, _ := strconv.Atoi(r.FormValue(k)) // @a1
	return n
}

func clampTo(n, hi int) int {
	if n > hi {
		return hi
	}
	return n
}

func fill(n int) { sink = make([]byte, n) }

func OkTwoSided(w http.ResponseWriter, r *http.Request) {
	n := at(r, "n")
	if n > 100 || n < 0 {
		return
	}
	sink = make([]byte, n)
	db.Query("SELECT id FROM t LIMIT ?", n)
}

func OkClampBoth(w http.ResponseWriter, r *http.Request) {
	n := at(r, "n")
	if n < 0 {
		n = 0
	}
	if n > 100 {
		n = 100
	}
	sink = make([]byte, n)
	db.Query("SELECT id FROM t LIMIT ?", n)
}

func OkGuardBranch(w http.ResponseWriter, r *http.Request) {
	n := at(r, "n")
	if n >= 0 && n <= 100 {
		db.Query("SELECT id FROM t LIMIT ?", n)
	}
}

func OkMinMax(w http.ResponseWriter, r *http.Request) {
	n := min(max(at(r, "n"), 0), 100)
	sink = make([]byte, n)
	db.Query("SELECT id FROM t LIMIT ?", n)
}

func OkHelper(w http.ResponseWriter, r *http.Request) {
	sink = make([]byte, clampTo(at(r, "n"), 100))
}

func OkParam(w http.ResponseWriter, r *http.Request) {
	fill(min(at(r, "n"), 100))
}

func OkConvertWide(w http.ResponseWriter, r *http.Request) {
	n := at(r, "n")
	if n < 0 || n > 100 {
		return
	}
	sink = make([]byte, uint32(n))
}
`, nil},
		// ---- a false safe the old machinery had: it must be reported ----
		{"k0_bad", `package k0_bad

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"strconv"
)

var db *sql.DB
var sink any

type Page struct{ Limit, Offset int }

func at(r *http.Request, k string) int {
	n, _ := strconv.Atoi(r.FormValue(k)) // @a1
	return n
}

func setN(p *int, r *http.Request) { *p, _ = strconv.Atoi(r.FormValue("v")) } // @a3

// C-A: a closure keeps a bound that a later write through a pointer ends
func ClDecodeAfter(w http.ResponseWriter, r *http.Request) {
	q := Page{Limit: 20}
	if q.Limit > 100 {
		return
	}
	f := func() { sink = make([]byte, q.Limit) } // @s1
	json.NewDecoder(r.Body).Decode(&q) // @a2
	f()
}

func ClIntSet(w http.ResponseWriter, r *http.Request) {
	n := 5
	if n > 100 {
		return
	}
	f := func() { sink = make([]byte, n) } // @s2
	setN(&n, r)
	f()
}

// C-B: "bounded by parameter k" does not survive what the helper does with the value
func u32To(n, hi int) uint32 {
	if n > hi {
		n = hi
	}
	return uint32(n)
}

func negTo(n, hi int) int {
	if n > hi {
		n = hi
	}
	return -n
}

func PNeg(w http.ResponseWriter, r *http.Request) {
	sink = make([]byte, u32To(at(r, "n"), 100)) // @s3
}

func PNegate(w http.ResponseWriter, r *http.Request) {
	sink = make([]byte, negTo(at(r, "n"), 100)) // @s4
}

// C-C: products and narrowing conversions of a value that may be negative
func NarrowConv(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.ParseInt(r.FormValue("n"), 10, 64) // @a4
	if n > 100 {
		n = 100
	}
	sink = make([]byte, int32(n)) // @s5
}

func Square(w http.ResponseWriter, r *http.Request) {
	n := at(r, "n")
	if n > 100 {
		n = 100
	}
	sink = make([]byte, n*n) // @s6
}

// I-C: a large factor after the check
func MulHuge(w http.ResponseWriter, r *http.Request) {
	n := at(r, "n")
	if n < 0 || n > 1000 {
		return
	}
	sink = make([]byte, n*1000000000) // @s7
}

// I-A: a struct that another call may write
type holder struct{ p Page }

func (h *holder) get() *Page { return &h.p }
func (h *holder) load(r *http.Request) { h.p.Limit = at(r, "again") }

func GetShared(w http.ResponseWriter, r *http.Request) {
	h := &holder{}
	p := h.get()
	if p.Limit > 100 {
		return
	}
	h.load(r)
	sink = make([]byte, p.Limit) // @s8
}

// I-B: growth through a function in a loop
func dbl(n int) int { return n * 2 }

func LoopCall(w http.ResponseWriter, r *http.Request, k int) {
	n := at(r, "n")
	if n > 100 {
		return
	}
	for i := 0; i < k; i++ {
		n = dbl(n)
	}
	sink = make([]byte, n) // @s9
}
`, []ew{alSeen("a3", "s2"), alSeen("a2", "s1"), alSeen("a1", "s3"), alSeen("a1", "s4"), alSeen("a4", "s5"), alSeen("a1", "s6"),
			alSeen("a1", "s7"), alSeen("a1", "s8"), alSeen("a1", "s9")}},
		// ---- noise the old machinery cleared and this one reports at low severity: a bound kept in a field ----
		{"k0_noise", `package k0_noise

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"strconv"
)

var db *sql.DB

type Page struct{ Limit, Offset int }
type Outer struct{ PP Page }

func at(r *http.Request, k string) int {
	n, _ := strconv.Atoi(r.FormValue(k)) // @a1
	return n
}

// I-G: a struct filled by Decode, clamped, then passed on
func listV(p Page) { db.Query("SELECT id FROM t LIMIT ?", p.Limit) } // @s1

func DecodeClamp(w http.ResponseWriter, r *http.Request) {
	var p Page
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil { // @a2
		return
	}
	if p.Limit < 1 {
		p.Limit = 1
	}
	if p.Limit > 100 {
		p.Limit = 100
	}
	listV(p)
}

// I-H: a clamp on a field behind a pointer that is loaded again for each use
func InnerPtr(w http.ResponseWriter, r *http.Request) {
	q := &Outer{}
	q.PP.Limit = at(r, "n")
	if q.PP.Limit < 1 || q.PP.Limit > 100 {
		q.PP.Limit = 20
	}
	db.Query("SELECT id FROM t LIMIT ?", q.PP.Limit) // @s2
}

// I-I: a check inside the closure on a captured variable
func tx(f func() error) error { return f() }

func ClInner(w http.ResponseWriter, r *http.Request) {
	n := at(r, "n")
	tx(func() error {
		if n < 1 || n > 100 {
			n = 20
		}
		db.Query("SELECT id FROM t LIMIT ?", n) // @s3
		return nil
	})
}

// I-J: a clamped struct returned by pointer
func newPage(r *http.Request) *Page {
	p := &Page{Limit: at(r, "n")}
	if p.Limit < 1 || p.Limit > 100 {
		p.Limit = 20
	}
	return p
}

func RetPtr(w http.ResponseWriter, r *http.Request) {
	p := newPage(r)
	db.Query("SELECT id FROM t LIMIT ?", p.Limit) // @s4
}
`, []ew{alSeen("a2", "s1"), alSeen("a1", "s2"), alSeen("a1", "s3"), alSeen("a1", "s4")}},
		// ---- K5: a closure given to a function without a body is called there, with what it captured ----
		{"k0_closure", `package k0_closure

import (
	"net/http"
	"strconv"
	"sync"

	"gorm.io/gorm"
)

var db *gorm.DB

func GormTx(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.FormValue("n")) // @a1
	db.Transaction(func(t *gorm.DB) error {
		return t.Limit(n).Error // @s1
	})
}

func GormTxMake(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.FormValue("n")) // @a2
	db.Transaction(func(t *gorm.DB) error {
		_ = make([]byte, n) // @s2
		return nil
	})
}

var once sync.Once

func OnceDo(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.FormValue("n")) // @a3
	once.Do(func() {
		_ = make([]byte, n) // @s3
	})
}

// a local receiver: the closure is solved before the function that makes it
func OnceLocal(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.FormValue("n")) // @a4
	var o sync.Once
	o.Do(func() {
		_ = make([]byte, n) // @s4
	})
}
`, []ew{alNameVia("a1", "s1"), alVia("a2", "s2"), alVia("a3", "s3"), alVia("a4", "s4"),
			// the two closures share the receiver of an unknown call: what one captured may reach the other
			alNameVia("a1", "s2"), alNameVia("a2", "s1")}},
	}
}
