package taint

import (
	"sort"
	"strings"
	"testing"
)

// GO-RES-004: the `alloc` class. A request number reaches make, gorm Limit, mongo SetLimit or a SQL LIMIT
// placeholder with no proven upper bound. Every case is a package; `// @aN` marks a source, `// @sN` a sink.

const allocGoMod = "module example.test/alloc\n\ngo 1.26\n"

var allocShared struct{ l *loaded }

func allocModule(t *testing.T) *loaded {
	t.Helper()
	if allocShared.l == nil {
		files := map[string]string{"go.mod": allocGoMod}
		for _, c := range allocCases() {
			files["cases/"+c.name+"/x.go"] = c.src
		}
		allocShared.l = buildModule(t, "alloc", files, Budget{})
	}
	return allocShared.l
}

func TestAllocCases(t *testing.T) {
	l := allocModule(t)
	if len(l.r.Limited) != 0 || l.res.Panic != "" || len(l.res.Limited) != 0 {
		t.Fatalf("module not fully built: %v / %v / %q / %v diag=%v", l.r.Limited, l.r.Notes, l.res.Panic, l.res.Limited, l.prog.Diagnostics)
	}
	flows := Emit(l.r, l.res, l.tb)
	for _, c := range allocCases() {
		c := c
		t.Run(c.name, func(t *testing.T) {
			prefix := "cases/" + c.name + "/"
			var got, want []string
			for _, f := range flows {
				if f.Class != "alloc" || !strings.HasPrefix(f.Sink.File, prefix) {
					continue
				}
				d := ""
				if f.Detail != nil {
					d = *f.Detail
				}
				got = append(got, emitKey(f.Class, fmtAt(f.Source.File, f.Source.Line), fmtAt(f.Sink.File, f.Sink.Line),
					f.ViaUnknown, d, f.Resolution))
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

func fmtAt(file string, line int) string {
	return file + ":" + itoa(line)
}

func al(src, sink string) ew     { return ew{class: "alloc", src: src, sink: sink} }
func alVia(src, sink string) ew  { return ew{class: "alloc", src: src, sink: sink, via: true} }
func alName(src, sink string) ew { return ew{class: "alloc", src: src, sink: sink, res: "name"} }

// alSeen: a limit check was seen but not proven. alNeg: the upper bound holds, a lower bound of a query limit does not.
func alSeen(src, sink string) ew {
	return ew{class: "alloc", src: src, sink: sink, via: true, detail: "alloc_bound_seen"}
}
func alNeg(src, sink string) ew {
	return ew{class: "alloc", src: src, sink: sink, via: true, detail: "alloc_negative_limit"}
}
func alNameNeg(src, sink string) ew {
	return ew{class: "alloc", src: src, sink: sink, via: true, detail: "alloc_negative_limit", res: "name"}
}
func alNameVia(src, sink string) ew {
	return ew{class: "alloc", src: src, sink: sink, res: "name", via: true}
}
func alNameSeen(src, sink string) ew {
	return ew{class: "alloc", src: src, sink: sink, via: true, detail: "alloc_bound_seen", res: "name"}
}

// alLarge: a check was seen, but its constant is larger than alloc_max_bound; the text names it.
func alLarge(src, sink, c string) ew {
	return ew{class: "alloc", src: src, sink: sink, via: true, detail: "alloc_bound_large:" + c}
}

func allocBaseCases() []ecase {
	return []ecase{
		// ---- make: the sink forms and the values that keep the taint ----
		{"mk", `package mk

import (
	"net/http"
	"strconv"
)

func Len(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.FormValue("n")) // @a1
	buf := make([]byte, n) // @s1
	_ = buf
}

func Cap(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.URL.Query().Get("n")) // @a2
	s := make([]int, 0, n) // @s2
	_ = s
}

func Map(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.FormValue("n")) // @a3
	m := make(map[string]int, n) // @s3
	_ = m
}

func Chan(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.FormValue("n")) // @a4
	ch := make(chan int, n) // @s4
	_ = ch
}

func Arith(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.FormValue("n")) // @a5
	a := make([]byte, n*8) // @s5
	b := make([]byte, n+1) // @s6
	_, _ = a, b
}

func Paging(w http.ResponseWriter, r *http.Request) {
	page, _ := strconv.Atoi(r.FormValue("page")) // @a7
	limit := 20
	rows := make([]int, (page-1)*limit) // @s7
	_ = rows
}

func Conv(w http.ResponseWriter, r *http.Request) {
	n64, _ := strconv.ParseInt(r.FormValue("n"), 10, 64) // @a8
	a := make([]byte, n64) // @s8
	u := uint32(n64)
	b := make([]byte, u) // @s9
	c := make([]byte, int(n64)) // @s10
	_, _, _ = a, b, c
}

func Parsed(w http.ResponseWriter, r *http.Request) {
	u, _ := strconv.ParseUint(r.FormValue("n"), 10, 32) // @a11
	a := make([]byte, u) // @s11
	_ = a
}

func Flows(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.FormValue("n")) // @a12
	alloc(n)
}

func alloc(n int) []byte {
	return make([]byte, n) // @s12
}
`, []ew{al("a1", "s1"), al("a2", "s2"), al("a3", "s3"), al("a4", "s4"), al("a5", "s5"), al("a5", "s6"),
			al("a7", "s7"), al("a8", "s8"), al("a8", "s9"), al("a8", "s10"), al("a11", "s11"), al("a12", "s12")}},

		// ---- values that are not a request-controlled size ----
		{"mknone", `package mknone

import (
	"net/http"
	"strconv"
	"unicode/utf8"
)

func Const(w http.ResponseWriter, r *http.Request) {
	_ = r.FormValue("n")
	_ = make([]byte, 10)
}

func LenOfRequestData(w http.ResponseWriter, r *http.Request) {
	items := r.URL.Query()["id"]
	out := make([]string, len(items))
	_ = out
	body := []byte(r.FormValue("q"))
	cp := make([]byte, len(body), cap(body))
	_ = cp
}

func Measures(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	a := make([]rune, utf8.RuneCountInString(q))
	b := make([]int, 0, len(q)*2)
	_, _ = a, b
}

func Printed(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.FormValue("n"))
	_ = strconv.Itoa(n)
}
`, nil},

		// ---- upper bounds that remove the finding ----
		{"clamp", `package clamp

import (
	"errors"
	"math"
	"net/http"
	"strconv"
)

const maxLimit = 100

func read(r *http.Request) int {
	n, _ := strconv.Atoi(r.FormValue("n")) // @u13
	return n
}

func EarlyReturn(w http.ResponseWriter, r *http.Request) {
	n := read(r)
	if n > 100 {
		http.Error(w, "too big", 400)
		return
	}
	_ = make([]byte, n)
}

func EarlyReturnGe(w http.ResponseWriter, r *http.Request) {
	n := read(r)
	if n >= 100 {
		return
	}
	_ = make([]byte, n)
}

func ReversedOperands(w http.ResponseWriter, r *http.Request) {
	n := read(r)
	if 100 < n {
		return
	}
	_ = make([]byte, n)
}

func NamedConst(w http.ResponseWriter, r *http.Request) {
	n := read(r)
	if n > maxLimit {
		return
	}
	_ = make([]byte, n)
}

func ClampAssign(w http.ResponseWriter, r *http.Request) {
	n := read(r)
	if n > 100 {
		n = 100
	}
	_ = make([]byte, n)
}

func ClampBothEnds(w http.ResponseWriter, r *http.Request) {
	n := read(r)
	if n < 1 {
		n = 1
	} else if n > 100 {
		n = 100
	}
	_ = make([]byte, n)
}

func ClampCopy(w http.ResponseWriter, r *http.Request) {
	n := read(r)
	limit := n
	if limit > 100 {
		limit = 100
	}
	_ = make([]byte, limit)
}

func UseInside(w http.ResponseWriter, r *http.Request) {
	n := read(r)
	if n <= 100 {
		_ = make([]byte, n)
	}
}

func UseInsideLt(w http.ResponseWriter, r *http.Request) {
	n := read(r)
	if n < 100 {
		_ = make([]byte, n)
	}
}

func Range(w http.ResponseWriter, r *http.Request) {
	n := read(r)
	if n >= 1 && n <= 100 {
		_ = make([]byte, n)
	}
}

func RangeExit(w http.ResponseWriter, r *http.Request) {
	n := read(r)
	if n < 1 || n > 100 {
		return
	}
	_ = make([]byte, n)
}

func AfterParse(w http.ResponseWriter, r *http.Request) {
	n, err := strconv.Atoi(r.FormValue("n"))
	if err != nil || n > 100 {
		http.Error(w, "bad", 400)
		return
	}
	_ = make([]byte, n)
}

func AfterParseInit(w http.ResponseWriter, r *http.Request) {
	if n, err := strconv.Atoi(r.FormValue("n")); err == nil && n <= 100 {
		_ = make([]byte, n)
	}
}

func Negated(w http.ResponseWriter, r *http.Request) {
	n := read(r)
	if !(n <= 100) {
		return
	}
	_ = make([]byte, n)
}

func PanicExit(w http.ResponseWriter, r *http.Request) {
	n := read(r)
	if n > 100 {
		panic(errors.New("too big"))
	}
	_ = make([]byte, n)
}

func MinBuiltin(w http.ResponseWriter, r *http.Request) {
	n := read(r)
	_ = make([]byte, min(n, 100))
	m := min(100, n)
	_ = make([]byte, m)
}

func MinThenMax(w http.ResponseWriter, r *http.Request) {
	n := read(r)
	n = max(1, min(n, 100))
	_ = make([]byte, n)
}

func MathMin(w http.ResponseWriter, r *http.Request) {
	n := read(r)
	lim := int(math.Min(float64(n), 100))
	_ = make([]byte, lim) // @u153
}

func Widened(w http.ResponseWriter, r *http.Request) {
	n := read(r)
	if int64(n) > 100 {
		return
	}
	_ = make([]byte, n) // @u161
}

func ClampHelper(w http.ResponseWriter, r *http.Request) {
	n := read(r)
	_ = make([]byte, clampTo(n, 100))
	_ = make([]byte, pageSize(n))
}

func clampTo(n, hi int) int {
	if n > hi {
		return hi
	}
	return n
}

func pageSize(n int) int {
	if n <= 0 {
		return 10
	}
	if n > 50 {
		return 50
	}
	return n
}

func ClampedElsewhere(w http.ResponseWriter, r *http.Request) {
	n := read(r)
	n = safeSize(n)
	_ = make([]byte, n)
}

func safeSize(n int) int {
	return min(n, 1000)
}
`, []ew{alSeen("u13", "u153"), alSeen("u13", "u161")}},

		// ---- a bound kept on a struct field or a method of the request struct ----
		{"fieldbound", `package fieldbound

import (
	"net/http"
	"strconv"
)

type Page struct {
	Limit  int
	Offset int
}

func parse(r *http.Request) Page {
	var p Page
	p.Limit, _ = strconv.Atoi(r.FormValue("limit")) // @a1
	p.Offset, _ = strconv.Atoi(r.FormValue("offset"))
	return p
}

func (p *Page) Size() int {
	if p.Limit > 100 {
		return 100
	}
	return p.Limit
}

func (p Page) SizeByValue() int {
	if p.Limit > 100 {
		return 100
	}
	return p.Limit
}

func (p *Page) Normalize() {
	if p.Limit > 100 {
		p.Limit = 100
	}
}

func (p *Page) NormalizeAll() {
	if p.Limit < 1 || p.Limit > 100 {
		p.Limit = 20
	}
}

func Method(w http.ResponseWriter, r *http.Request) {
	p := parse(r)
	_ = make([]byte, p.Size()) // @u48
	_ = make([]byte, p.SizeByValue()) // @u49
}

func InPlace(w http.ResponseWriter, r *http.Request) {
	p := parse(r)
	if p.Limit > 100 {
		p.Limit = 100
	}
	_ = make([]byte, p.Limit) // @u57
}

func InPlaceExit(w http.ResponseWriter, r *http.Request) {
	p := parse(r)
	if p.Limit > 100 {
		return
	}
	_ = make([]byte, p.Limit) // @u65
}

func Mutator(w http.ResponseWriter, r *http.Request) {
	p := parse(r)
	p.Normalize()
	_ = make([]byte, p.Limit) // @u71
}

func MutatorAll(w http.ResponseWriter, r *http.Request) {
	p := parse(r)
	p.NormalizeAll()
	_ = make([]byte, p.Limit) // @u77
}

func Local(w http.ResponseWriter, r *http.Request) {
	var p Page
	p.Limit, _ = strconv.Atoi(r.FormValue("limit")) // @u82
	if p.Limit > 100 {
		p.Limit = 100
	}
	_ = make([]byte, p.Limit) // @u86
}

func Unclamped(w http.ResponseWriter, r *http.Request) {
	p := parse(r)
	_ = make([]byte, p.Limit) // @s1
}

func OtherField(w http.ResponseWriter, r *http.Request) {
	p := parse(r)
	if p.Offset > 100 {
		return
	}
	_ = make([]byte, p.Limit) // @s2
}

func Reassigned(w http.ResponseWriter, r *http.Request) {
	p := parse(r)
	if p.Limit > 100 {
		return
	}
	p.Limit, _ = strconv.Atoi(r.FormValue("again")) // @a5
	_ = make([]byte, p.Limit) // @s3
}

func NotNormalized(w http.ResponseWriter, r *http.Request) {
	p := parse(r)
	p.Offset = 0
	_ = make([]byte, p.Limit) // @s4
}
`, []ew{al("a1", "s1"), al("a1", "s4"), alSeen("a5", "s3"), alSeen("a1", "s3"), alSeen("a1", "u48"), alSeen("a1", "u49"), alSeen("a1", "u57"), alSeen("a1", "u65"), alSeen("a1", "u71"), alSeen("a1", "u77"), alSeen("a1", "s2"), alSeen("u82", "u86")}},

		// ---- checks that do not prove an upper bound ----
		{"noclean", `package noclean

import (
	"log"
	"net/http"
	"strconv"
)

func atoi(r *http.Request, k string) int {
	n, _ := strconv.Atoi(r.FormValue(k)) // @a12
	return n
}

func LowerOnly(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.FormValue("n")) // @a1
	if n < 1 {
		n = 1
	}
	_ = make([]byte, n) // @s1
}

func LowerExit(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.FormValue("n")) // @a2
	if n <= 0 {
		return
	}
	_ = make([]byte, n) // @s2
}

func Equality(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.FormValue("n")) // @a3
	if n != 100 {
		return
	}
	_ = make([]byte, n) // @s3
}

func LogOnly(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.FormValue("n")) // @a4
	if n > 100 {
		log.Println("big request")
	}
	_ = make([]byte, n) // @s4
}

func OtherVariable(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.FormValue("n")) // @a5
	m, _ := strconv.Atoi(r.FormValue("m"))
	if m > 100 {
		return
	}
	_ = make([]byte, n) // @s5
}

func AfterSink(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.FormValue("n")) // @a6
	buf := make([]byte, n) // @s6
	if n > 100 {
		return
	}
	_ = buf
}

func MaxBuiltin(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.FormValue("n")) // @a7
	n = max(n, 100)
	_ = make([]byte, n) // @s7
}

func BoundIsRequest(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.FormValue("n")) // @a8
	hi, _ := strconv.Atoi(r.FormValue("max"))
	if n > hi {
		return
	}
	_ = make([]byte, n) // @s8
}

func OnePathBounded(w http.ResponseWriter, r *http.Request, strict bool) {
	n, _ := strconv.Atoi(r.FormValue("n")) // @a9
	if strict {
		if n > 100 {
			return
		}
	}
	_ = make([]byte, n) // @s9
}

func PartialBound(w http.ResponseWriter, r *http.Request, ok bool) {
	n, _ := strconv.Atoi(r.FormValue("n")) // @a10
	if n > 100 && ok {
		return
	}
	_ = make([]byte, n) // @s10
}

func ClampOnOneBranch(w http.ResponseWriter, r *http.Request, strict bool) {
	n, _ := strconv.Atoi(r.FormValue("n")) // @a11
	if strict {
		n = min(n, 100)
	}
	_ = make([]byte, n) // @s11
}

func CheckedThenChanged(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.FormValue("n"))
	if n > 100 {
		return
	}
	n = atoi(r, "other")
	_ = make([]byte, n) // @s12
}

func ClampToRequest(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.FormValue("n")) // @a13
	hi, _ := strconv.Atoi(r.FormValue("hi")) // @a14
	_ = make([]byte, min(n, hi)) // @s13
}
`, []ew{al("a3", "s3"), alSeen("a12", "s12"), alSeen("a13", "s13"), alSeen("a14", "s13"), alSeen("a1", "s1"), alSeen("a2", "s2"), alSeen("a4", "s4"), alSeen("a5", "s5"), alSeen("a6", "s6"), alSeen("a7", "s7"), alSeen("a8", "s8"), alSeen("a9", "s9"), alSeen("a10", "s10"), alSeen("a11", "s11")}},

		// ---- a bound that is not a constant and not request data: the finding stays, at REVIEW ----
		{"weak", `package weak

import (
	"net/http"
	"strconv"
)

type Config struct{ MaxLimit int }

var cfg = Config{MaxLimit: 100}
var maxRows = 500

func ByField(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.FormValue("n")) // @a1
	if n > cfg.MaxLimit {
		return
	}
	_ = make([]byte, n) // @s1
}

func ByVar(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.FormValue("n")) // @a2
	if n > maxRows {
		n = maxRows
	}
	_ = make([]byte, n) // @s2
}

func ByMin(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.FormValue("n")) // @a3
	_ = make([]byte, min(n, cfg.MaxLimit)) // @s3
}

func ByParam(w http.ResponseWriter, r *http.Request, hi int) {
	n, _ := strconv.Atoi(r.FormValue("n")) // @a4
	if n > hi {
		return
	}
	_ = make([]byte, n) // @s4
}
`, []ew{alSeen("a1", "s1"), alSeen("a2", "s2"), alSeen("a3", "s3"), alSeen("a4", "s4")}},

		// ---- database/sql: the argument that lines up with LIMIT ----
		{"sqllimit", `package sqllimit

import (
	"context"
	"database/sql"
	"net/http"
	"strconv"
)

var db *sql.DB

func Question(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.FormValue("n")) // @a1
	db.Query("SELECT id FROM t LIMIT ?", n) // @s1
}

func Dollar(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("name")
	n, _ := strconv.Atoi(r.FormValue("n")) // @a2
	db.Query("SELECT id FROM t WHERE name = $1 LIMIT $2", name, n) // @s2
}

func DollarReordered(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("name")
	n, _ := strconv.Atoi(r.FormValue("n")) // @a3
	db.Query("SELECT id FROM t WHERE name = $2 LIMIT $1", n, name) // @s3
}

func SecondPlaceholder(w http.ResponseWriter, r *http.Request) {
	a := r.FormValue("a")
	b := r.FormValue("b")
	n, _ := strconv.Atoi(r.FormValue("n")) // @a4
	db.Query("SELECT id FROM t WHERE a = ? AND b = ? LIMIT ?", a, b, n) // @s4
}

func OtherPlaceholder(w http.ResponseWriter, r *http.Request) {
	n := r.FormValue("n")
	db.Query("SELECT id FROM t WHERE a = ? LIMIT ?", n, 10)
}

func Constant(w http.ResponseWriter, r *http.Request) {
	_, _ = strconv.Atoi(r.FormValue("n"))
	db.Query("SELECT id FROM t LIMIT 10")
	db.Query("SELECT id FROM t LIMIT 10 OFFSET 5")
}

func Offset(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.FormValue("n"))
	db.Query("SELECT id FROM t LIMIT 10 OFFSET ?", n)
}

func MySQLForm(w http.ResponseWriter, r *http.Request) {
	off, _ := strconv.Atoi(r.FormValue("off"))
	n, _ := strconv.Atoi(r.FormValue("n")) // @a5
	db.Query("SELECT id FROM t LIMIT ?, ?", off, n) // @s5
}

func NoLimit(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.FormValue("n"))
	db.Query("SELECT id FROM t WHERE age > ?", n)
}

func LimitWord(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.FormValue("n"))
	db.Query("SELECT 'LIMIT ?' FROM t WHERE age > ?", n)
}

func Dynamic(w http.ResponseWriter, r *http.Request, q string) {
	n, _ := strconv.Atoi(r.FormValue("n"))
	db.Query(q, n)
}

func Methods(w http.ResponseWriter, r *http.Request, tx *sql.Tx, conn *sql.Conn) {
	n, _ := strconv.Atoi(r.FormValue("n")) // @a6
	db.QueryContext(context.Background(), "SELECT id FROM t LIMIT ?", n) // @s6
	db.QueryRow("SELECT id FROM t LIMIT ?", n) // @s7
	tx.Query("SELECT id FROM t LIMIT ?", n) // @s8
	conn.QueryContext(context.Background(), "SELECT id FROM t LIMIT ?", n) // @s9
	db.Exec("DELETE FROM t LIMIT ?", n) // @s10
}

func Clamped(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.FormValue("n"))
	if n < 1 || n > 100 {
		n = 100
	}
	db.Query("SELECT id FROM t LIMIT ?", n)
}

func Spread(w http.ResponseWriter, r *http.Request, extra []any) {
	n, _ := strconv.Atoi(r.FormValue("n")) // @a7
	args := append(extra, n)
	db.Query("SELECT id FROM t LIMIT ?", args...) // @s11
}

func Named(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.FormValue("n")) // @a8
	db.Query("SELECT id FROM t LIMIT @lim", sql.Named("lim", n)) // @s12
}
`, []ew{al("a1", "s1"), al("a2", "s2"), al("a3", "s3"), al("a4", "s4"), al("a5", "s5"),
			al("a6", "s6"), al("a6", "s7"), al("a6", "s8"), al("a6", "s9"), al("a6", "s10"),
			alVia("a7", "s11"), alVia("a8", "s12")}},

		// ---- third-party sinks (stubs: matched by name) and the framework query reads ----
		{"thirdparty", `package thirdparty

import (
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/gofiber/fiber/v2"
	"github.com/labstack/echo/v4"
	"go.mongodb.org/mongo-driver/mongo/options"
	"gorm.io/gorm"
)

var db *gorm.DB

func Gorm(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.FormValue("n")) // @a1
	db.Limit(n) // @s1
}

func GormClamped(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.FormValue("n"))
	db.Limit(max(1, min(n, 100)))
}

func GormRaw(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.FormValue("n")) // @a2
	db.Raw("SELECT id FROM t LIMIT ?", n) // @s2
}

func Mongo(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.FormValue("n")) // @a3
	options.Find().SetLimit(int64(n)) // @s3
}

func Gin(c *gin.Context) {
	n, _ := strconv.Atoi(c.Query("limit")) // @a4
	db.Limit(n) // @s4
}

func GinDefault(c *gin.Context) {
	n, _ := strconv.Atoi(c.DefaultQuery("limit", "10")) // @a5
	db.Limit(n) // @s5
}

func GinClamped(c *gin.Context) {
	n, err := strconv.Atoi(c.DefaultQuery("limit", "10"))
	if err != nil || n < 1 || n > 100 {
		c.AbortWithStatus(400)
		return
	}
	db.Limit(n)
}

func GinBind(c *gin.Context) {
	var q struct {
		Limit int ` + "`form:\"limit\"`" + `
	}
	c.ShouldBindQuery(&q) // @a6
	db.Limit(q.Limit) // @s6
}

func GinBindClamped(c *gin.Context) {
	var q struct {
		Limit int ` + "`form:\"limit\"`" + `
	}
	c.ShouldBindQuery(&q) // @u67
	if q.Limit < 1 || q.Limit > 100 {
		q.Limit = 100
	}
	db.Limit(q.Limit) // @u71
}

func Echo(c echo.Context) error {
	n, _ := strconv.Atoi(c.QueryParam("limit")) // @a7
	db.Limit(n) // @s7
	return nil
}

func EchoClamped(c echo.Context) error {
	n, _ := strconv.Atoi(c.QueryParam("limit"))
	if n < 1 || n > 100 {
		n = 100
	}
	db.Limit(n)
	return nil
}

func Fiber(c *fiber.Ctx) error {
	n := c.QueryInt("limit", 10) // @a8
	db.Limit(n) // @s8
	return nil
}

func FiberStr(c *fiber.Ctx) error {
	n, _ := strconv.Atoi(c.Query("limit")) // @a9
	_ = make([]byte, n) // @s9
	return nil
}

func FiberClamped(c *fiber.Ctx) error {
	n := max(1, min(c.QueryInt("limit", 10), 100))
	db.Limit(n)
	return nil
}
`, []ew{alName("a1", "s1"), alName("a2", "s2"), alName("a3", "s3"), alName("a4", "s4"), alName("a5", "s5"), alName("a6", "s6"), alName("a7", "s7"), alName("a8", "s8"), alName("a9", "s9"), alNameSeen("u67", "u71")}},
	}
}
