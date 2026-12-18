package taint

// Fix round 1 of GO-RES-004: every sink value is graded CLEAR (the bound is proven), SEEN (a limit check was seen
// but is not proven: a flow at review level with its own text) or NONE (a definite flow). Each case lists the
// shape that used to be silent (SEEN or NONE now) beside the nearest correct shape (CLEAR, no flow).

func allocCases() []ecase { return append(allocBaseCases(), allocFix1Cases()...) }

func allocFix1Cases() []ecase {
	return []ecase{
		// ---- C2: an upper bound is lost by an operation that turns a negative number into a large one ----
		{"fx_conv", `package fx_conv

import (
	"net/http"
	"strconv"
)

var sink any

func at(r *http.Request, k string) int {
	n, _ := strconv.Atoi(r.FormValue(k)) // @a1
	return n
}

func BadUint(w http.ResponseWriter, r *http.Request) {
	n := at(r, "n")
	if n > 100 {
		n = 100
	}
	sink = make([]byte, uint32(n)) // @s1
}

func BadUintMin(w http.ResponseWriter, r *http.Request) {
	n := at(r, "n")
	sink = make([]byte, uint64(min(n, 100))) // @s2
}

func BadSubRight(w http.ResponseWriter, r *http.Request) {
	n := at(r, "n")
	if n > 100 {
		return
	}
	sink = make([]byte, 100-n) // @s3
}

func BadSubVars(w http.ResponseWriter, r *http.Request) {
	start, end := at(r, "s"), at(r, "e")
	if start > 1000 || end > 1000 {
		return
	}
	sink = make([]byte, end-start) // @s4
}

func BadNeg(w http.ResponseWriter, r *http.Request) {
	n := at(r, "n")
	if n > 100 {
		return
	}
	sink = make([]byte, -n) // @s5
}

func BadXor(w http.ResponseWriter, r *http.Request) {
	n := at(r, "n")
	if n > 100 {
		return
	}
	sink = make([]byte, ^n) // @s6
}

func OkUintBothSides(w http.ResponseWriter, r *http.Request) {
	n := at(r, "n")
	if n < 1 || n > 100 {
		n = 20
	}
	sink = make([]byte, uint32(n))
}

func OkUintClamp(w http.ResponseWriter, r *http.Request) {
	n := at(r, "n")
	n = max(1, min(n, 100))
	sink = make([]byte, uint64(n))
}

func OkSubConst(w http.ResponseWriter, r *http.Request) {
	n := at(r, "n")
	if n > 100 {
		n = 100
	}
	sink = make([]byte, n-1)
}

func BadUintParam(w http.ResponseWriter, r *http.Request) {
	n := at(r, "n")
	if n > 100 {
		n = 100
	}
	sink = size(n)
}

func size(n int) []byte { return make([]byte, uint32(n)) } // @s7
`, []ew{alSeen("a1", "s1"), alSeen("a1", "s2"), alSeen("a1", "s3"), alSeen("a1", "s4"), alSeen("a1", "s5"),
			alSeen("a1", "s6"), alSeen("a1", "s7")}},

		// ---- I1: a constant is a bound only up to the table value ----
		{"fx_const", `package fx_const

import (
	"math"
	"net/http"
	"strconv"
)

var sink any

func at(r *http.Request) int {
	n, _ := strconv.Atoi(r.FormValue("n")) // @a1
	return n
}

func BadMaxInt32(w http.ResponseWriter, r *http.Request) {
	n := at(r)
	if n > math.MaxInt32 {
		return
	}
	sink = make([]byte, n) // @s1
}

func BadMinMax(w http.ResponseWriter, r *http.Request) {
	n := at(r)
	sink = make([]byte, min(n, math.MaxInt32)) // @s2
}

func BadBig(w http.ResponseWriter, r *http.Request) {
	n := at(r)
	if n > 1000001 {
		return
	}
	sink = make([]byte, n) // @s3
}

func BadUint(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.ParseUint(r.FormValue("n"), 10, 64) // @a4
	if n > math.MaxInt64 {
		return
	}
	sink = make([]byte, n) // @s4
}

func BadClampBig(w http.ResponseWriter, r *http.Request) {
	n := at(r)
	const maxPage = 1 << 40
	if n > maxPage {
		n = maxPage
	}
	sink = make([]byte, n) // @s5
}

func OkMillion(w http.ResponseWriter, r *http.Request) {
	n := at(r)
	if n > 1000000 {
		return
	}
	sink = make([]byte, n)
}
`, []ew{alSeen("a1", "s1"), alSeen("a1", "s2"), alSeen("a1", "s3"), alSeen("a4", "s4"), alSeen("a1", "s5")}},

		// ---- I2: a bounded value that grows in a loop ----
		{"fx_loop", `package fx_loop

import (
	"net/http"
	"strconv"
)

var sink any

func BadGrow(w http.ResponseWriter, r *http.Request, m int) {
	n, _ := strconv.Atoi(r.FormValue("n")) // @a1
	if n > 100 {
		return
	}
	for i := 0; i < m; i++ {
		sink = make([]byte, n) // @s1
		n *= 2
	}
}

func OkLoop(w http.ResponseWriter, r *http.Request, m int) {
	n, _ := strconv.Atoi(r.FormValue("n"))
	if n > 100 {
		return
	}
	for i := 0; i < m; i++ {
		sink = make([]byte, n)
	}
}
`, []ew{alSeen("a1", "s1")}},

		// ---- C1, I4: a pointer to the field or to its struct that reaches a call after the bound ----
		{"fx_ptr", `package fx_ptr

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
)

var sink any

type Page struct{ Limit, Offset int }
type Req struct {
	Page Page
	Name string
}

func at(r *http.Request, k string) int {
	n, _ := strconv.Atoi(r.FormValue(k)) // @a1
	return n
}

func setInt(p *int, r *http.Request) { *p = at(r, "n") }

func BadDecodeField(w http.ResponseWriter, r *http.Request) {
	var q Page
	q.Limit = at(r, "n")
	if q.Limit > 100 {
		q.Limit = 100
	}
	json.NewDecoder(r.Body).Decode(&q.Limit) // @a2
	sink = make([]byte, q.Limit)             // @s1
}

func BadHelper(w http.ResponseWriter, r *http.Request) {
	q := Page{Limit: 20}
	if q.Limit > 100 {
		q.Limit = 100
	}
	setInt(&q.Limit, r)
	sink = make([]byte, q.Limit) // @s2
}

func BadWhole(w http.ResponseWriter, r *http.Request) {
	var q Page
	q.Limit = at(r, "n")
	if q.Limit > 100 {
		q.Limit = 100
	}
	json.NewDecoder(r.Body).Decode(&q) // @a3
	sink = make([]byte, q.Limit)       // @s3
}

func BadNested(w http.ResponseWriter, r *http.Request) {
	var q Req
	q.Page.Limit = at(r, "n")
	if q.Page.Limit > 100 {
		q.Page.Limit = 100
	}
	json.NewDecoder(r.Body).Decode(&q.Page) // @a4
	sink = make([]byte, q.Page.Limit)       // @s4
}

func BadIface(w http.ResponseWriter, r *http.Request) {
	var q Page
	q.Limit = at(r, "n")
	if q.Limit > 100 {
		q.Limit = 100
	}
	var x any = &q
	json.NewDecoder(r.Body).Decode(x) // @a5
	sink = make([]byte, q.Limit)      // @s5
}

func BadPhiPtr(w http.ResponseWriter, r *http.Request) {
	q := Page{Limit: at(r, "n")}
	p := &q.Limit
	if q.Offset > 0 {
		p = &q.Offset
	}
	if q.Limit > 100 {
		q.Limit = 100
	}
	*p = at(r, "m")
	sink = make([]byte, q.Limit) // @s6
}

func OkSibling(w http.ResponseWriter, r *http.Request) {
	var q Page
	q.Limit = at(r, "n")
	if q.Limit > 100 {
		q.Limit = 100
	}
	fmt.Sscan(r.FormValue("o"), &q.Offset)
	sink = make([]byte, q.Limit)
}

func OkPrint(w http.ResponseWriter, r *http.Request) {
	var q Page
	q.Limit = at(r, "n")
	if q.Limit > 100 {
		q.Limit = 100
	}
	fmt.Println(&q)
	sink = make([]byte, q.Limit)
}

func OkReader(w http.ResponseWriter, r *http.Request) {
	var q Page
	q.Limit = at(r, "n")
	if q.Limit > 100 {
		q.Limit = 100
	}
	show(&q)
	sink = make([]byte, q.Limit)
}

func show(p *Page) { sink = p.Offset }
`, []ew{alSeen("a1", "s1"), alSeen("a2", "s1"), alSeen("a1", "s2"), alSeen("a1", "s3"), alSeen("a3", "s3"),
			alSeen("a1", "s4"), alSeen("a4", "s4"), alSeen("a1", "s5"), alSeen("a5", "s5"), alSeen("a1", "s6")}},

		// ---- I4: a struct that is not a plain local ----
		{"fx_shared", `package fx_shared

import (
	"net/http"
	"strconv"
)

var sink any

type Page struct{ Limit int }

type H struct{ p *Page }

var glob Page

func at(r *http.Request, k string) int {
	n, _ := strconv.Atoi(r.FormValue(k)) // @a1
	return n
}

func (h *H) load(r *http.Request)  { h.p.Limit = at(r, "n") }
func (h *H) touch()                { sink = h }
func loadg(r *http.Request)        { glob.Limit = at(r, "n") }
func (h *H) BadRecv(r *http.Request) {
	p := h.p
	p.Limit = 20
	h.load(r)
	if p.Limit < 1 {
		p.Limit = 1
	}
	sink = make([]byte, p.Limit) // @s1
}

func BadGlobal(r *http.Request) {
	glob.Limit = 20
	loadg(r)
	if glob.Limit < 1 {
		glob.Limit = 1
	}
	sink = make([]byte, glob.Limit) // @s2
}

func (h *H) OkRecv(r *http.Request) {
	p := h.p
	p.Limit = 20
	h.touch()
	if p.Limit < 1 {
		p.Limit = 1
	}
	sink = make([]byte, p.Limit)
}

func (h *H) OkCheck(r *http.Request) {
	if h.p.Limit > 100 {
		return
	}
	sink = make([]byte, h.p.Limit)
}
`, []ew{alSeen("a1", "s1"), alSeen("a1", "s2")}},

		// ---- I3: the field analysis reaches its fixpoint however long the chain of blocks ----
		{"fx_chain", fxChainSrc(), []ew{al("a1", "s1")}},

		// ---- I10: a variable that a closure captures ----
		{"fx_closure", `package fx_closure

import (
	"database/sql"
	"net/http"
	"strconv"
)

var db *sql.DB

func tx(f func() error) error { return f() }

func at(r *http.Request, k string) int {
	n, _ := strconv.Atoi(r.FormValue(k)) // @a1
	return n
}

func OkRead(w http.ResponseWriter, r *http.Request) {
	n := at(r, "n")
	if n < 1 || n > 100 {
		n = 20
	}
	tx(func() error {
		_, err := db.Query("SELECT id FROM t LIMIT ?", n)
		return err
	})
}

func OkReadGo(w http.ResponseWriter, r *http.Request) {
	n := at(r, "n")
	if n < 1 || n > 100 {
		n = 20
	}
	go func() { db.Query("SELECT id FROM t LIMIT ?", n) }()
}

func OkUnrelated(w http.ResponseWriter, r *http.Request, xs []int) {
	n := at(r, "n")
	if n < 1 || n > 100 {
		n = 20
	}
	_ = len(xs) > n
	db.Query("SELECT id FROM t LIMIT ?", n)
}

func BadWrite(w http.ResponseWriter, r *http.Request) {
	n := at(r, "n")
	if n < 1 || n > 100 {
		n = 20
	}
	set := func() { n = at(r, "m") }
	set()
	db.Query("SELECT id FROM t LIMIT ?", n) // @s1
}

func BadAfter(w http.ResponseWriter, r *http.Request) {
	n := at(r, "n")
	if n < 1 || n > 100 {
		n = 20
	}
	f := func() { db.Query("SELECT id FROM t LIMIT ?", n) } // @s2
	n = at(r, "m")
	f()
}
`, []ew{alSeen("a1", "s1"), alSeen("a1", "s2")}},

		// ---- I11: a bounded struct field passed on, returned, or given to a read-only method ----
		{"fx_struct", `package fx_struct

import (
	"database/sql"
	"net/http"
	"strconv"
)

var db *sql.DB

type Page struct{ Limit, Offset int }

func at(r *http.Request, k string) int {
	n, _ := strconv.Atoi(r.FormValue(k)) // @a1
	return n
}

func parse(r *http.Request) Page {
	return Page{Limit: at(r, "limit"), Offset: at(r, "offset")}
}

func parseClamped(r *http.Request) Page {
	p := Page{Limit: at(r, "limit")}
	if p.Limit < 1 || p.Limit > 100 {
		p.Limit = 20
	}
	return p
}

func (p *Page) Off() int { return p.Offset }

func list(p Page) { db.Query("SELECT id FROM t LIMIT ?", p.Limit) }       // @s3
func listPtr(p *Page) { db.Query("SELECT id FROM t LIMIT ?", p.Limit) }   // @s4

func OkPassValue(w http.ResponseWriter, r *http.Request) {
	p := parse(r)
	if p.Limit < 1 || p.Limit > 100 {
		p.Limit = 20
	}
	list(p)
}

func OkPassPtr(w http.ResponseWriter, r *http.Request) {
	p := parse(r)
	if p.Limit < 1 || p.Limit > 100 {
		p.Limit = 20
	}
	listPtr(&p)
}

func OkReturned(w http.ResponseWriter, r *http.Request) {
	p := parseClamped(r)
	db.Query("SELECT id FROM t LIMIT ? OFFSET ?", p.Limit, p.Off())
}

func OkMethod(w http.ResponseWriter, r *http.Request) {
	p := parse(r)
	if p.Limit < 1 || p.Limit > 100 {
		p.Limit = 20
	}
	db.Query("SELECT id FROM t LIMIT ? OFFSET ?", p.Limit, p.Off())
}

func BadPass(w http.ResponseWriter, r *http.Request) {
	p := parse(r)
	list(p)
}

func BadPassPtr(w http.ResponseWriter, r *http.Request) {
	p := parse(r)
	listPtr(&p)
}
`, []ew{al("a1", "s3"), al("a1", "s4")}},

		// ---- I12: a limit that is a parameter counts as a constant when the caller passes one ----
		{"fx_param", `package fx_param

import (
	"net/http"
	"strconv"
)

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

func clamp3(n, lo, hi int) int {
	if n < lo {
		return lo
	}
	if n > hi {
		return hi
	}
	return n
}

type B struct{ limit int }

func (b *B) WithMax(limit, maximum int) {
	if limit <= 0 || limit > maximum {
		limit = maximum
	}
	b.limit = limit
}

func OkConst(w http.ResponseWriter, r *http.Request) {
	sink = make([]byte, clampTo(at(r, "n"), 100))
}

func OkThree(w http.ResponseWriter, r *http.Request) {
	sink = make([]byte, clamp3(at(r, "n"), 1, 100))
}

func OkBuilder(w http.ResponseWriter, r *http.Request) {
	var b B
	b.WithMax(at(r, "n"), 100)
	sink = make([]byte, b.limit)
}

func BadParam(w http.ResponseWriter, r *http.Request, hi int) {
	sink = make([]byte, clampTo(at(r, "n"), hi)) // @s1
}

func BadRequest(w http.ResponseWriter, r *http.Request) {
	sink = make([]byte, clampTo(at(r, "n"), at(r, "m"))) // @s2
}

func BadBig(w http.ResponseWriter, r *http.Request) {
	sink = make([]byte, clampTo(at(r, "n"), 1<<40)) // @s3
}
`, []ew{alSeen("a1", "s1"), al("a1", "s2"), alSeen("a1", "s3")}},

		// ---- R25: a negative query limit means no limit ----
		{"fx_neg", `package fx_neg

import (
	"database/sql"
	"net/http"
	"strconv"
)

var db *sql.DB

type Q struct{ Limit int }

func at(r *http.Request, k string) int {
	n, _ := strconv.Atoi(r.FormValue(k)) // @a1
	return n
}

func BadUpperOnly(w http.ResponseWriter, r *http.Request) {
	n := at(r, "n")
	if n > 100 {
		n = 100
	}
	db.Query("SELECT id FROM t LIMIT ?", n) // @s1
}

func BadMin(w http.ResponseWriter, r *http.Request) {
	db.Query("SELECT id FROM t LIMIT ?", min(at(r, "n"), 100)) // @s2
}

func BadField(w http.ResponseWriter, r *http.Request) {
	q := Q{Limit: at(r, "n")}
	if q.Limit > 100 {
		q.Limit = 100
	}
	db.Query("SELECT id FROM t LIMIT ?", q.Limit) // @s3
}

func BadLowerOnlyWrongDirection(w http.ResponseWriter, r *http.Request) {
	n := at(r, "n")
	if n > 100 {
		n = 100
	}
	if n == 0 {
		n = 10
	}
	db.Query("SELECT id FROM t LIMIT ?", n) // @s4
}

func OkBoth(w http.ResponseWriter, r *http.Request) {
	n := at(r, "n")
	if n < 1 || n > 100 {
		n = 20
	}
	db.Query("SELECT id FROM t LIMIT ?", n)
}

func OkBothGuard(w http.ResponseWriter, r *http.Request) {
	n := at(r, "n")
	if n >= 1 && n <= 100 {
		db.Query("SELECT id FROM t LIMIT ?", n)
	}
}

func OkMaxMin(w http.ResponseWriter, r *http.Request) {
	db.Query("SELECT id FROM t LIMIT ?", max(0, min(at(r, "n"), 100)))
}

func OkUnsigned(w http.ResponseWriter, r *http.Request) {
	u, _ := strconv.ParseUint(r.FormValue("n"), 10, 32)
	if u > 100 {
		u = 100
	}
	db.Query("SELECT id FROM t LIMIT ?", u)
}

func OkFieldBoth(w http.ResponseWriter, r *http.Request) {
	q := Q{Limit: at(r, "n")}
	if q.Limit < 1 || q.Limit > 100 {
		q.Limit = 20
	}
	db.Query("SELECT id FROM t LIMIT ?", q.Limit)
}

func OkExit(w http.ResponseWriter, r *http.Request) {
	n := at(r, "n")
	if n < 1 {
		n = 1
	}
	if n > 100 {
		n = 100
	}
	db.Query("SELECT id FROM t LIMIT ?", n)
}
`, []ew{alNeg("a1", "s1"), alNeg("a1", "s2"), alNeg("a1", "s3"), alNeg("a1", "s4")}},

		// ---- controller C1: a binding or validate tag with an upper limit is a bound that was seen ----
		{"fx_tag", `package fx_tag

import (
	"net/http"
	"strconv"
)

type Tagged struct {
	Size  int ` + "`binding:\"max=100\"`" + `
	Other int
}

func at(r *http.Request, k string) int {
	n, _ := strconv.Atoi(r.FormValue(k)) // @a1
	return n
}

func BadTagged(w http.ResponseWriter, r *http.Request) {
	t := Tagged{Size: at(r, "n")}
	_ = make([]byte, t.Size) // @s1
}

func BadUntagged(w http.ResponseWriter, r *http.Request) {
	t := Tagged{Other: at(r, "n")}
	_ = make([]byte, t.Other) // @s2
}

func OkTaggedChecked(w http.ResponseWriter, r *http.Request) {
	t := Tagged{Size: at(r, "n")}
	if t.Size > 100 {
		return
	}
	_ = make([]byte, t.Size)
}
`, []ew{alSeen("a1", "s1"), al("a1", "s2")}},
	}
}

// fxChainSrc is a function with a long chain of goto jumps to labels in reverse order: the field analysis needs
// as many sweeps as there are blocks, and must not stop early with an optimistic state.
func fxChainSrc() string {
	src := `package fx_chain

import (
	"net/http"
	"strconv"
)

var sink any

type Q struct{ Limit int }

func Chain(w http.ResponseWriter, r *http.Request) {
	var q Q
	q.Limit, _ = strconv.Atoi(r.FormValue("n")) // @a1
	if q.Limit < 1 {
		q.Limit = 1
	}
	goto L90
L1:
	sink = make([]byte, q.Limit) // @s1
	return
`
	for i := 2; i <= 90; i++ {
		src += "L" + itoa(i) + ":\n\tgoto L" + itoa(i-1) + "\n"
	}
	src += "}\n"
	return src
}
