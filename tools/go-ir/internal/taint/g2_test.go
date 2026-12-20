package taint

import "testing"

// G2: request data captured by a closure (or a method value) that is given to a function without a body
// (sync.Once.Do, gorm Transaction) is followed in the main pass, with the normal confidence of a captured value.
// Every shape has a package of its own: the closures of one package share the receiver of an unknown call.

const g2GoMod = "module example.test/g2\n\ngo 1.26\n"

var g2Loaded struct{ l *loaded }

const g2Head = `
import (
	"database/sql"
	"net/http"
	"sync"

	"gorm.io/gorm"
)

var sdb *sql.DB
var gdb *gorm.DB
var once sync.Once

var _ = gorm.ErrRecordNotFound
`

// g2flow is one shape that must give one SQL flow a1 -> s1.
func g2flow(name, body string) tcase {
	res := ""
	if name == "g2tx" {
		res = "name" // a gorm sink is matched by name, as outside a closure
	}
	return one(name, "package "+name+"\n"+g2Head+body, flowWant{class: "sql", src: "a1", sink: "s1", res: res})
}

// g2quiet is one shape that must give no flow.
func g2quiet(name, body string) tcase { return one(name, "package "+name+"\n"+g2Head+body) }

func g2Cases() []tcase {
	return []tcase{
		g2flow("g2once", `
func H(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a1
	once.Do(func() {
		sdb.Query("SELECT " + q) // @s1
	})
}
`),
		g2flow("g2localonce", `
func H(w http.ResponseWriter, r *http.Request) {
	var o sync.Once
	q := r.FormValue("q") // @a1
	o.Do(func() {
		sdb.Query("SELECT " + q) // @s1
	})
}
`),
		g2flow("g2tx", `
func H(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a1
	gdb.Transaction(func(tx *gorm.DB) error {
		return tx.Where("name = '" + q + "'").Error // @s1
	})
}
`),
		g2flow("g2method", `
type holder struct{ q string }

func (h *holder) run() {
	sdb.Query("SELECT " + h.q) // @s1
}

func H(w http.ResponseWriter, r *http.Request) {
	h := &holder{q: r.FormValue("q")} // @a1
	once.Do(h.run)
}
`),
		g2flow("g2named", `
var shared string

func useShared() {
	sdb.Query("SELECT " + shared) // @s1
}

func H(w http.ResponseWriter, r *http.Request) {
	shared = r.FormValue("q") // @a1
	once.Do(useShared)
}
`),
		g2flow("g2nested", `
func H(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a1
	gdb.Transaction(func(tx *gorm.DB) error {
		once.Do(func() {
			sdb.Query("SELECT " + q) // @s1
		})
		return nil
	})
}
`),
		g2flow("g2nesteddirect", `
func H(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a1
	once.Do(func() {
		func() {
			sdb.Query("SELECT " + q) // @s1
		}()
	})
}
`),
		g2flow("g2writeafter", `
func H(w http.ResponseWriter, r *http.Request) {
	var res string
	once.Do(func() {
		res = r.FormValue("q") // @a1
	})
	sdb.Query("SELECT " + res) // @s1
}
`),
		g2flow("g2writeaftertx", `
func H(w http.ResponseWriter, r *http.Request) {
	var res string
	gdb.Transaction(func(tx *gorm.DB) error {
		res = r.FormValue("q") // @a1
		return nil
	})
	sdb.Query("SELECT " + res) // @s1
}
`),
		// two handlers share one sync.Once: what the safe one captures must not reach the sink of the other
		g2flow("g2shared", `
func Vuln(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a1
	once.Do(func() {
		sdb.Query("SELECT " + q) // @s1
	})
}

func Safe(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	once.Do(func() {
		sdb.Query("SELECT 1 WHERE a = ?", q)
	})
}
`),
		// a closure that is handed to an unknown call and called later still gets what the other arguments hold
		// (kept from before the closure was followed; via unknown)
		one("g2afterunknown", "package g2afterunknown\n"+g2Head+`
func reg(q string, f func())

func H(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a1
	var st struct{ v string }
	f := func() {
		sdb.Query(st.v) // @s1
	}
	reg(q, f)
	f()
}
`, flowWant{class: "sql", src: "a1", sink: "s1", unknown: true}),
		one("g2afterrecv", "package g2afterrecv\n"+g2Head+`
type reg struct{ items []string }

func (g *reg) Add(f func())

func H(w http.ResponseWriter, r *http.Request) {
	g := &reg{items: []string{r.FormValue("q")}} // @a1
	var st struct{ v string }
	f := func() {
		sdb.Query(st.v) // @s1
	}
	g.Add(f)
	f()
}
`, flowWant{class: "sql", src: "a1", sink: "s1", unknown: true}),
		// a global handed to the call as a plain argument keeps the data of every handler too
		g2flow("g2sharedpool", `
type pool struct{ items []string }

var gp = &pool{}

func reg(p *pool, f func())

func Vuln(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a1
	reg(gp, func() {
		sdb.Query("SELECT " + q) // @s1
	})
}

func Safe(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	reg(gp, func() {
		sdb.Query("SELECT 1 WHERE a = ?", q)
	})
}
`),
		// the closure is given to an unknown call together with request data and used again: pointers it captured
		// that other code owns (a handler's store) must not turn tainted
		g2quiet("g2bigstore", `
type store struct{ dsn string }

type handler struct{ st *store }

func reg(q string, f func())

func (h *handler) H(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	f := func() {
		sdb.Query("SELECT " + h.st.dsn)
	}
	reg(q, f)
	f()
}
`),
		// the same closure used only by the call: nothing else can run it
		g2quiet("g2bigstoreonce", `
type store struct{ dsn string }

type handler struct{ st *store }

func reg(q string, f func())

func (h *handler) H(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	reg(q, func() {
		sdb.Query("SELECT " + h.st.dsn)
	})
}
`),
		one("g2afterslice", "package g2afterslice\n"+g2Head+`
func reg(q []string, f func())

func H(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a1
	var st struct{ v string }
	f := func() {
		sdb.Query(st.v) // @s1
	}
	reg([]string{q}, f)
	f()
}
`, flowWant{class: "sql", src: "a1", sink: "s1", unknown: true}),
		one("g2afterptr", "package g2afterptr\n"+g2Head+`
func reg(q *string, f func())

func H(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a1
	var st struct{ v string }
	f := func() {
		sdb.Query(st.v) // @s1
	}
	reg(&q, f)
	f()
}
`, flowWant{class: "sql", src: "a1", sink: "s1", unknown: true}),
		// a captured variable the closure writes and the program reads after the call
		one("g2afterwrite", "package g2afterwrite\n"+g2Head+`
func reg(q string, f func())

func H(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // @a1
	var st struct{ v string }
	var out string
	f := func() {
		out = st.v
	}
	reg(q, f)
	f()
	sdb.Query(out) // @s1
}
`, flowWant{class: "sql", src: "a1", sink: "s1", unknown: true}),
		g2quiet("g2untainted", `
func H(w http.ResponseWriter, r *http.Request) {
	q := "fixed"
	once.Do(func() {
		sdb.Query("SELECT " + q)
	})
	gdb.Transaction(func(tx *gorm.DB) error {
		return tx.Where("name = '" + q + "'").Error
	})
}
`),
		g2quiet("g2param", `
func H(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	once.Do(func() {
		sdb.Query("SELECT 1 WHERE a = ?", q)
	})
	gdb.Transaction(func(tx *gorm.DB) error {
		return tx.Where("name = ?", q).Error
	})
}
`),
		g2quiet("g2libparam", `
func H(w http.ResponseWriter, r *http.Request) {
	_ = r.FormValue("q")
	gdb.Transaction(func(tx *gorm.DB) error {
		return tx.Where("id = 1").Error
	})
}
`),
		g2quiet("g2sanitised", `
func H(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	once.Do(func() {
		n := len(q)
		sdb.Query("SELECT " + string(rune('0'+n%10)))
	})
}
`),
	}
}

func g2Module(t *testing.T) *loaded {
	t.Helper()
	if g2Loaded.l == nil {
		files := map[string]string{"go.mod": g2GoMod}
		for _, c := range g2Cases() {
			for n, body := range c.files {
				files["cases/"+c.name+"/"+n] = body
			}
		}
		g2Loaded.l = buildModule(t, "g2", files, Budget{})
	}
	return g2Loaded.l
}

func TestG2Flows(t *testing.T) {
	l := g2Module(t)
	if l.res.Panic != "" || len(l.res.Limited) != 0 {
		t.Fatalf("panic %q limited %v", l.res.Panic, l.res.Limited)
	}
	for _, c := range g2Cases() {
		c := c
		t.Run(c.name, func(t *testing.T) {
			got := gotKeys(l.res, "cases/"+c.name+"/")
			want := wantKeys(t, l, c)
			if d := diff(got, want); d != "" {
				t.Errorf("flow set differs:\n%s", d)
			}
		})
	}
}
