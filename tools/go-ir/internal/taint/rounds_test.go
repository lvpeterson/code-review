package taint

import (
	"fmt"
	"sort"
	"strings"
	"testing"

	"golang.org/x/tools/go/ssa"
)

// A round after the first analyses only what can change (needsRound). That rests on the call graph: whatever
// summary a function uses must be an edge of it.

const roundsSrc = `package rounds

import (
	"database/sql"
	"net/http"
	"sync"
)

var sdb *sql.DB
var once sync.Once
var g1, g2, g3, g4 string

func Deferred(w http.ResponseWriter, r *http.Request) { defer once.Do(use) }

func Started(w http.ResponseWriter, r *http.Request) { go once.Do(use) }

func use() { sdb.Query("SELECT " + third()) }

func third() string { return g3 }

func Third() { g3 = second() }

func second() string { return g2 }

func Second() { g2 = first() }

func first() string { return g1 }

// g4 changes in the second round before BUse is analysed in it
func AForward() { g4 = g1 }

func BUse() { sdb.Query("SELECT " + g4) }

func First(w http.ResponseWriter, r *http.Request) { g1 = r.FormValue("q") }
`

func roundsModules(t *testing.T) map[string]*loaded {
	return map[string]*loaded{"flows": sharedModule(t), "g2": g2Module(t), "rounds": buildModule(t, "rounds",
		map[string]string{"go.mod": "module example.test/rounds\n\ngo 1.26\n", "rounds.go": roundsSrc}, Budget{})}
}

func TestEverySummaryUsedIsAnEdge(t *testing.T) {
	for name, l := range roundsModules(t) {
		for _, alloc := range []bool{false, true} {
			used := map[[2]*ssa.Function]bool{}
			w := newWorld(l.r, l.tb, Budget{}, hooks{onSummary: func(a, b *ssa.Function) { used[[2]*ssa.Function{a, b}] = true }})
			w.alloc = alloc
			w.solve()
			if len(used) == 0 {
				t.Fatalf("%s: no summary used", name)
			}
			for u := range used {
				found := false
				for _, to := range w.edges[w.nodeIdx[u[0]]] {
					found = found || w.nodes[to] == u[1]
				}
				if !found {
					t.Errorf("%s alloc=%v: %s uses the summary of %s without an edge", name, alloc, u[0], u[1])
				}
			}
		}
	}
}

// roundsState is everything a solve found, without the hops: of two chains of one length either may be kept.
func roundsState(w *world) string {
	var out []string
	for k := range w.flows {
		out = append(out, fmt.Sprint("flow ", k.o.key, " ", k.pt.Pos, k.pt.Bit, k.pt.Arg, k.pt.SSAArg))
	}
	for k := range w.objFlows {
		out = append(out, fmt.Sprint("obj ", k.o.key, " ", k.pt.Pos, k.pt.Bit, k.pt.Arg, k.pt.SSAArg))
	}
	for g, s := range w.gcells {
		out = append(out, "global "+g.String()+dumpSet(s))
	}
	for fn, s := range w.sums {
		out = append(out, "sinks "+fn.String()+dumpSinks(s))
		for i := range s.Results {
			out = append(out, fmt.Sprint("result ", fn, i, dumpSet(&s.Results[i])))
		}
		for i, ls := range s.Writes {
			out = append(out, fmt.Sprint("write ", fn, i, dumpSet(ls)))
		}
	}
	for _, l := range w.limited() {
		out = append(out, fmt.Sprintf("limited %+v", l))
	}
	sort.Strings(out)
	return strings.Join(out, "\n")
}

// A function is skipped only when nothing it uses has changed since it was analysed, also not earlier in the same
// round: a function that hits a limit keeps what it found so far, so seeing a change a round later could lose flows.
func TestSkippedFunctionsHaveNothingNew(t *testing.T) {
	for name, l := range roundsModules(t) {
		for _, alloc := range []bool{false, true} {
			n := 0
			w := newWorld(l.r, l.tb, Budget{}, hooks{everyRound: true, onSkippable: func(fn *ssa.Function, changed bool) {
				n++
				if changed {
					t.Errorf("%s alloc=%v: %s would be skipped but finds something new", name, alloc, fn)
				}
			}})
			w.alloc = alloc
			w.solve()
			if n == 0 && !alloc {
				t.Errorf("%s: nothing would be skipped", name)
			}
		}
	}
}

func TestSkippedRoundsLoseNothing(t *testing.T) {
	for name, l := range roundsModules(t) {
		for _, alloc := range []bool{false, true} {
			solve := func(every bool) (string, int) {
				w := newWorld(l.r, l.tb, Budget{}, hooks{everyRound: every})
				w.alloc = alloc
				w.solve()
				return roundsState(w), w.analyses
			}
			all, na := solve(true)
			some, ns := solve(false)
			if all != some {
				a, b := strings.Split(all, "\n"), strings.Split(some, "\n")
				t.Errorf("%s alloc=%v: %d and %d lines; differ:\n%s", name, alloc, len(a), len(b), diff(b, a))
			}
			if ns >= na && name == "rounds" && !alloc {
				t.Errorf("%s: %d analyses with skipping, %d without", name, ns, na)
			}
		}
	}
}

const byNameHead = `package byname

import (
	"net/http"

	"gopkg.in/yaml.v3"
)

type Repo interface{ FindByID(id string) }

var repo Repo
var g string
`

// A repository call is matched by name, so its flows are always via unknown. Which of two ways to it is kept must
// not depend on which comes last: the one that does not go through a package read from a stub wins.
func TestRepositoryFlowKeepsTheBetterWay(t *testing.T) {
	for name, body := range map[string]string{
		"oneCall": `
type T struct{ A, B, C string }

func use(t T) { repo.FindByID(t.A + t.B + t.C) }

func H(w http.ResponseWriter, r *http.Request) {
	s := r.FormValue("id")
	var t T
	t.A = s
	b, _ := yaml.Marshal(s)
	t.B = string(b)
	t.C = s
	use(t)
}
`,
		"rounds": `
func get(r *http.Request) string { return r.FormValue("id") }

func use(id string) {
	var local Repo
	local.FindByID(id)
}

func AStub(w http.ResponseWriter, r *http.Request) {
	println(g)
	b, _ := yaml.Marshal(get(r))
	use(string(b))
}

func BPlain(w http.ResponseWriter, r *http.Request) { use(get(r)) }

func Zset(w http.ResponseWriter, r *http.Request) { g = r.FormValue("x") }
`,
	} {
		l := buildModule(t, "byname", map[string]string{"go.mod": "module example.test/byname\n\ngo 1.26\n",
			"byname.go": byNameHead + body}, Budget{})
		if len(l.res.ObjectFlows) != 1 {
			t.Fatalf("%s: %d object flows", name, len(l.res.ObjectFlows))
		}
		if f := l.res.ObjectFlows[0]; f.Resolution != "type" || !f.ViaUnknown {
			t.Errorf("%s: resolution %s, via unknown %v, hops %v", name, f.Resolution, f.ViaUnknown, hopStrings(f))
		}
	}
}
