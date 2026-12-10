package taint

import (
	"fmt"
	"go/token"
	"go/types"
	"sort"
	"strings"
	"time"

	"golang.org/x/tools/go/callgraph"
	"golang.org/x/tools/go/callgraph/cha"
	"golang.org/x/tools/go/callgraph/vta"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"

	"github.com/appsec-review/go-ir/internal/facts"
	"github.com/appsec-review/go-ir/internal/ssair"
	"github.com/appsec-review/go-ir/internal/tables"
)

// Budget limits a run. Zero values mean unlimited.
type Budget struct {
	Steps    int
	Deadline time.Time
}

const (
	reasonBudget = "taint budget reached"
	reasonFailed = "analysis failed"
	maxPasses    = 4
)

// Flow is one source-to-sink path.
type Flow struct {
	Class      string
	Source     facts.FlowSource
	Sink       facts.FlowSink
	Hops       []facts.Hop
	Resolution string // "type" or "name"
	ViaUnknown bool

	// When is the sink condition of the catalog row (Task 7 applies it); Row is the row itself.
	When string
	Row  tables.Row
	// SinkFn is the function that contains the sink, Site the call or conversion, and SSAArg the index of the
	// sink argument among the call's arguments (receiver first for a method call).
	SinkFn *ssa.Function   `json:"-"`
	Site   ssa.Instruction `json:"-"`
	SSAArg int
}

// Result is the outcome of a run.
type Result struct {
	Flows []Flow
	// Limited lists the declared functions whose analysis did not finish (budget or failure), with the reason.
	Limited []facts.LimitedFunction
	Facts   *Values
	// Panic is the first line of a panic that stopped the run, if any.
	Panic string
}

// Values gives access to the labels of SSA values after a run.
type Values struct {
	m map[*ssa.Function]map[ssa.Value][]Label
}

// Labels returns the labels of a value (all paths), sorted.
func (v *Values) Labels(x ssa.Value) []Label {
	if v == nil || x == nil {
		return nil
	}
	var fn *ssa.Function
	switch y := x.(type) {
	case *ssa.Parameter:
		fn = y.Parent()
	case *ssa.FreeVar:
		fn = y.Parent()
	case ssa.Instruction:
		fn = y.Parent()
	}
	if fn == nil {
		return nil
	}
	return append([]Label(nil), v.m[fn][x]...)
}

type budgetPanic struct{}

type siteInfo struct {
	targets      []*ssa.Function
	ifaceUnknown bool
}

type flowKey struct {
	o  *Origin
	pt *SinkPoint
}

type sinkKey struct {
	fn    *ssa.Function
	pos   token.Pos
	class string
	arg   int
	api   string
}

type world struct {
	r *ssair.Result
	t *tables.Tables
	b Budget

	steps int

	origins      map[string]*Origin
	sinkPts      map[sinkKey]*SinkPoint
	flows        map[flowKey]*Flow
	sums         map[*ssa.Function]*Summary
	vals         map[*ssa.Function]map[ssa.Value][]Label
	ptrPathCache map[types.Type][]string
	anchored     map[string]bool
	globalInit   map[*ssa.Global]ssa.Value

	modPkgs map[*types.Package]bool
	nodes   []*ssa.Function
	nodeIdx map[*ssa.Function]int
	edges   [][]int
	sites   map[ssa.CallInstruction]*siteInfo
	vtaT    map[ssa.CallInstruction][]*ssa.Function
	chaT    map[ssa.CallInstruction][]*ssa.Function
	sccs    [][]*ssa.Function

	gcells   map[*ssa.Global]*LabelSet
	gdirty   map[*ssa.Global]bool
	greaders map[*ssa.Global]map[*ssa.Function]bool

	done      map[*ssa.Function]bool
	forced    map[*ssa.Function]bool
	stop      string
	panicText string
}

func newWorld(r *ssair.Result, t *tables.Tables, b Budget) *world {
	return &world{r: r, t: t, b: b, origins: map[string]*Origin{}, sinkPts: map[sinkKey]*SinkPoint{},
		flows: map[flowKey]*Flow{}, sums: map[*ssa.Function]*Summary{}, vals: map[*ssa.Function]map[ssa.Value][]Label{},
		ptrPathCache: map[types.Type][]string{}, anchored: map[string]bool{}, globalInit: map[*ssa.Global]ssa.Value{},
		modPkgs: map[*types.Package]bool{}, nodeIdx: map[*ssa.Function]int{}, sites: map[ssa.CallInstruction]*siteInfo{},
		gcells: map[*ssa.Global]*LabelSet{}, gdirty: map[*ssa.Global]bool{}, greaders: map[*ssa.Global]map[*ssa.Function]bool{},
		done: map[*ssa.Function]bool{}, forced: map[*ssa.Function]bool{}}
}

// Run analyses every function of r and returns the flows found. It never modifies r.
func Run(r *ssair.Result, t *tables.Tables, b Budget) *Result {
	w := newWorld(r, t, b)
	w.solve()
	res := &Result{Facts: &Values{m: w.vals}, Panic: w.panicText}
	res.Flows = w.sortedFlows()
	res.Limited = w.limited()
	return res
}

func firstLine(rec any) string { return strings.SplitN(fmt.Sprint(rec), "\n", 2)[0] }

func (w *world) solve() {
	defer func() {
		if rec := recover(); rec != nil {
			if _, ok := rec.(budgetPanic); ok {
				w.stop = reasonBudget
			} else {
				w.stop = reasonFailed
				w.panicText = firstLine(rec)
			}
		}
	}()
	w.checkBudget()
	w.buildGraph()
	for pass := 1; ; pass++ {
		w.gdirty = map[*ssa.Global]bool{}
		w.done = map[*ssa.Function]bool{}
		for _, comp := range w.sccs {
			w.solveComp(comp)
		}
		if len(w.gdirty) == 0 {
			return
		}
		if pass >= maxPasses {
			// Package-level cells that still change: the functions that read them are not finished.
			for _, g := range sortedGlobalKeys(w.gdirty) {
				for fn := range w.greaders[g] {
					w.forced[fn] = true
				}
			}
			return
		}
	}
}

func sortedGlobalKeys(m map[*ssa.Global]bool) []*ssa.Global {
	out := make([]*ssa.Global, 0, len(m))
	for g := range m {
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

func (w *world) tick() {
	w.steps++
	if w.b.Steps > 0 && w.steps > w.b.Steps {
		panic(budgetPanic{})
	}
	if w.steps&255 == 0 {
		w.checkDeadline()
	}
}

func (w *world) checkDeadline() {
	if !w.b.Deadline.IsZero() && time.Now().After(w.b.Deadline) {
		panic(budgetPanic{})
	}
}

func (w *world) checkBudget() {
	w.checkDeadline()
	if w.b.Steps > 0 && w.steps > w.b.Steps {
		panic(budgetPanic{})
	}
}

func (w *world) solveComp(comp []*ssa.Function) {
	w.checkBudget()
	recursive := len(comp) > 1
	if !recursive {
		for _, to := range w.edges[w.nodeIdx[comp[0]]] {
			if to == w.nodeIdx[comp[0]] {
				recursive = true
			}
		}
	}
	for iter := 0; iter < 100; iter++ {
		changed := false
		for _, fn := range comp {
			if w.analyze(fn) {
				changed = true
			}
		}
		if !recursive || !changed {
			break
		}
	}
	for _, fn := range comp {
		w.done[fn] = true
	}
}

func (w *world) analyze(fn *ssa.Function) bool {
	w.checkBudget()
	a := newFA(w, fn)
	ns := a.run()
	old := w.summary(fn)
	changed := old.merge(ns)
	w.vals[fn] = a.export()
	w.publishGlobals(ns)
	return changed
}

func (w *world) summary(fn *ssa.Function) *Summary {
	s := w.sums[fn]
	if s == nil {
		s = newSummary(fn.Signature.Results().Len())
		w.sums[fn] = s
	}
	return s
}

// publishGlobals makes the concrete taint a function stores into package-level variables visible to every
// function in the next round.
func (w *world) publishGlobals(s *Summary) {
	for _, g := range s.sortedGlobals() {
		s.Globals[g].each(func(p string, l *Label) {
			if l.Origin.Kind == OriginParam {
				return
			}
			gc := w.gcells[g]
			if gc == nil {
				gc = &LabelSet{}
				w.gcells[g] = gc
			}
			if gc.addNew(p, l) {
				w.gdirty[g] = true
			}
		})
	}
}

// addNew inserts a label only when its key is not there yet (no replacement by a shorter chain).
func (s *LabelSet) addNew(path string, l *Label) bool {
	path = trunc(path)
	if s.m == nil {
		s.m = map[string]map[lkey]*Label{}
	}
	b := s.m[path]
	if b == nil {
		b = map[lkey]*Label{}
		s.m[path] = b
	}
	k := keyOf(l)
	if _, ok := b[k]; ok {
		return false
	}
	b[k] = l
	return true
}

func (w *world) noteRead(g *ssa.Global, fn *ssa.Function) {
	m := w.greaders[g]
	if m == nil {
		m = map[*ssa.Function]bool{}
		w.greaders[g] = m
	}
	m[fn] = true
}

// ---- origins ----

func (w *world) intern(o *Origin) *Origin {
	if old, ok := w.origins[o.key]; ok {
		return old
	}
	w.origins[o.key] = o
	return o
}

func (w *world) paramOrigin(fn *ssa.Function, idx int, sub string) *Origin {
	sub = trunc(sub)
	return w.intern(&Origin{Kind: OriginParam, Fn: fn, Index: idx, Sub: sub,
		key: fmt.Sprintf("p|%s|%d|%d|%s", fn.String(), fn.Pos(), idx, sub)})
}

// specialize narrows a parameter label to a part of the parameter; other labels are unchanged.
func (w *world) specialize(l *Label, extra string) *Label {
	if l.Origin.Kind != OriginParam || extra == "" {
		return l
	}
	n := *l
	n.Origin = w.paramOrigin(l.Origin.Fn, l.Origin.Index, joinPath(l.Origin.Sub, extra))
	return &n
}

func (w *world) point(pos token.Pos) (file string, line, col int) {
	if !pos.IsValid() {
		return "", 0, 0
	}
	p := w.r.Prog.Fset.PositionFor(pos, false)
	return w.r.Rel(p.Filename), p.Line, p.Column
}

func (w *world) declPoint(fn *ssa.Function) (*string, *int) {
	id, cl := w.r.DeclID(fn)
	var idp *string
	var clp *int
	if id != "" {
		idp = &id
	}
	if cl != 0 {
		clp = &cl
	}
	return idp, clp
}

func (w *world) sourceLabel(kind, api string, in ssa.Instruction, fn *ssa.Function, name *string, stub bool) *Label {
	file, line, col := w.point(in.Pos())
	key := fmt.Sprintf("s|%s|%s|%s:%d:%d|", kind, api, file, line, col)
	if name != nil {
		key += *name
	}
	if o, ok := w.origins[key]; ok {
		return &Label{Origin: o, Stub: stub}
	}
	fid, cl := w.declPoint(fn)
	o := w.intern(&Origin{Kind: OriginSource, SourceKind: kind, API: api, Name: name, File: file, Line: line,
		Function: fid, ClosureLine: cl, key: key})
	return &Label{Origin: o, Stub: stub}
}

func (w *world) identityOrigin(row tables.Row, api string, in ssa.Instruction, fn *ssa.Function) *Origin {
	file, line, col := w.point(in.Pos())
	key := fmt.Sprintf("i|%s|%s|%s:%d:%d|%s", api, row.Yields, file, line, col, row.VerifiedBy)
	if o, ok := w.origins[key]; ok {
		return o
	}
	fid, cl := w.declPoint(fn)
	return w.intern(&Origin{Kind: OriginIdentity, API: api, File: file, Line: line, Function: fid, ClosureLine: cl,
		VerifiedBy: row.VerifiedBy, key: key})
}

func (w *world) sinkPoint(fn *ssa.Function, site ssa.Instruction, row tables.Row, bit ClassSet, api string, disp, ssaArg int, stub bool) *SinkPoint {
	k := sinkKey{fn, site.Pos(), row.Class, disp, api}
	if pt, ok := w.sinkPts[k]; ok {
		return pt
	}
	file, line, _ := w.point(site.Pos())
	pt := &SinkPoint{API: api, File: file, Line: line, Fn: fn, Pos: site.Pos(), Class: row.Class, Bit: bit, Arg: disp,
		When: row.When, Row: row, Stub: stub, Site: site, SSAArg: ssaArg}
	w.sinkPts[k] = pt
	return pt
}

// ---- flows ----

func (w *world) addFlow(l *Label, pt *SinkPoint) {
	if l.Origin.Kind != OriginSource {
		return
	}
	k := flowKey{l.Origin, pt}
	old := w.flows[k]
	if old != nil {
		better := false
		switch {
		case old.ViaUnknown != l.ViaUnknown:
			better = old.ViaUnknown
		case (old.Resolution == "name") != (l.Stub || pt.Stub):
			better = old.Resolution == "name"
		default:
			better = len(l.hops.forward()) < len(old.Hops)
		}
		if !better {
			return
		}
	}
	o := l.Origin
	fid, cl := w.declPoint(pt.Fn)
	var arg *int
	if pt.Arg != -2 {
		n := pt.Arg
		arg = &n
	}
	f := &Flow{
		Class: pt.Class,
		Source: facts.FlowSource{Kind: o.SourceKind, Name: o.Name, API: o.API, File: o.File, Line: o.Line,
			Function: o.Function, ClosureLine: o.ClosureLine},
		Sink:       facts.FlowSink{Arg: arg, API: pt.API, File: pt.File, Line: pt.Line, Function: fid, ClosureLine: cl},
		Resolution: "type", ViaUnknown: l.ViaUnknown, When: pt.When, Row: pt.Row, SinkFn: pt.Fn, Site: pt.Site, SSAArg: pt.SSAArg,
	}
	if l.Stub || pt.Stub {
		f.Resolution = "name"
	}
	for _, h := range l.hops.forward() {
		f.Hops = append(f.Hops, facts.Hop{File: h.file, Line: h.line, Note: h.note})
	}
	w.flows[k] = f
}

func (w *world) sortedFlows() []Flow {
	out := make([]Flow, 0, len(w.flows))
	for _, f := range w.flows {
		out = append(out, *f)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := &out[i], &out[j]
		switch {
		case a.Sink.File != b.Sink.File:
			return a.Sink.File < b.Sink.File
		case a.Sink.Line != b.Sink.Line:
			return a.Sink.Line < b.Sink.Line
		case a.Class != b.Class:
			return a.Class < b.Class
		case a.Source.File != b.Source.File:
			return a.Source.File < b.Source.File
		case a.Source.Line != b.Source.Line:
			return a.Source.Line < b.Source.Line
		case a.Sink.API != b.Sink.API:
			return a.Sink.API < b.Sink.API
		case a.Source.API != b.Source.API:
			return a.Source.API < b.Source.API
		case a.SSAArg != b.SSAArg:
			return a.SSAArg < b.SSAArg
		}
		return a.Sink.Arg != nil && b.Sink.Arg != nil && *a.Sink.Arg < *b.Sink.Arg
	})
	return out
}

// limited lists the declared functions that did not finish. A declaration is limited when any of its SSA
// functions (the body, closures, instances) did not finish.
func (w *world) limited() []facts.LimitedFunction {
	reason := w.stop
	if reason == "" {
		reason = reasonBudget
	}
	unfinished := map[string]bool{}
	universe := map[*ssa.Function]bool{}
	for _, fn := range w.r.Funcs {
		universe[fn] = true
	}
	for _, fn := range w.nodes {
		universe[fn] = true
	}
	fns := make([]*ssa.Function, 0, len(universe))
	for fn := range universe {
		fns = append(fns, fn)
	}
	sort.Slice(fns, func(i, j int) bool { return fns[i].String() < fns[j].String() })
	for _, fn := range fns {
		if w.done[fn] && !w.forced[fn] {
			continue
		}
		if w.stop == "" && !w.forced[fn] {
			continue
		}
		if id, _ := w.r.DeclID(fn); id != "" {
			unfinished[id] = true
		}
	}
	var out []facts.LimitedFunction
	for _, d := range w.r.Declarations() {
		if unfinished[d.ID] {
			out = append(out, facts.LimitedFunction{Function: d.ID, File: d.File, StartLine: d.StartLine, EndLine: d.EndLine, Reason: reason})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.StartLine != b.StartLine {
			return a.StartLine < b.StartLine
		}
		return a.Function < b.Function
	})
	return out
}

// ---- call graph ----

func fnLess(a, b *ssa.Function) bool {
	if sa, sb := a.String(), b.String(); sa != sb {
		return sa < sb
	}
	return a.Pos() < b.Pos()
}

// siteTargets collects the callees of the dynamic call sites of a call graph.
func siteTargets(g *callgraph.Graph) map[ssa.CallInstruction][]*ssa.Function {
	out := map[ssa.CallInstruction][]*ssa.Function{}
	if g == nil {
		return out
	}
	for fn, n := range g.Nodes {
		if fn == nil || len(fn.Blocks) == 0 {
			continue
		}
		for _, e := range n.Out {
			if e.Site == nil || e.Callee == nil || e.Callee.Func == nil || e.Site.Common().StaticCallee() != nil {
				continue
			}
			out[e.Site] = append(out[e.Site], e.Callee.Func)
		}
	}
	for s, fs := range out {
		sort.Slice(fs, func(i, j int) bool { return fnLess(fs[i], fs[j]) })
		u := fs[:0]
		for i, f := range fs {
			if i == 0 || f != fs[i-1] {
				u = append(u, f)
			}
		}
		out[s] = u
	}
	return out
}

func tryDo(f func()) (msg string, panicked bool) {
	defer func() {
		if rec := recover(); rec != nil {
			if _, ok := rec.(budgetPanic); ok {
				panic(rec)
			}
			msg, panicked = firstLine(rec), true
		}
	}()
	f()
	return "", false
}

func (w *world) buildGraph() {
	for _, sp := range w.r.Packages {
		w.modPkgs[sp.Pkg] = true
	}
	// A failed graph makes every dynamic call unknown: sound, less precise.
	var cg, vg *callgraph.Graph
	tryDo(func() { cg = cha.CallGraph(w.r.Prog) })
	if cg != nil {
		tryDo(func() { vg = vta.CallGraph(ssautil.AllFunctions(w.r.Prog), cg) })
	}
	w.chaT, w.vtaT = siteTargets(cg), siteTargets(vg)

	queue := append([]*ssa.Function(nil), w.r.Funcs...)
	for _, fn := range queue {
		w.nodeIdx[fn] = -1
	}
	var edgesOf [][]*ssa.Function
	for i := 0; i < len(queue); i++ {
		fn := queue[i]
		w.nodeIdx[fn] = len(w.nodes)
		w.nodes = append(w.nodes, fn)
		var out []*ssa.Function
		for _, b := range fn.Blocks {
			for _, in := range b.Instrs {
				if mc, ok := in.(*ssa.MakeClosure); ok {
					if f, ok := mc.Fn.(*ssa.Function); ok && len(f.Blocks) > 0 {
						if _, seen := w.nodeIdx[f]; !seen {
							w.nodeIdx[f] = -1
							queue = append(queue, f)
						}
					}
				}
				c, ok := in.(ssa.CallInstruction)
				if !ok {
					continue
				}
				for _, t := range w.siteOf(c).targets {
					if len(t.Blocks) == 0 {
						continue
					}
					if _, seen := w.nodeIdx[t]; !seen {
						w.nodeIdx[t] = -1
						queue = append(queue, t)
					}
					out = append(out, t)
				}
			}
		}
		edgesOf = append(edgesOf, out)
	}
	w.edges = make([][]int, len(w.nodes))
	for i, outs := range edgesOf {
		seen := map[int]bool{}
		for _, t := range outs {
			j := w.nodeIdx[t]
			if !seen[j] {
				seen[j] = true
				w.edges[i] = append(w.edges[i], j)
			}
		}
		sort.Ints(w.edges[i])
	}
	w.sccs = w.tarjan()
}

// tarjan returns the strongly connected components, callees before callers; members in node order.
func (w *world) tarjan() [][]*ssa.Function {
	n := len(w.nodes)
	index := make([]int, n)
	low := make([]int, n)
	on := make([]bool, n)
	for i := range index {
		index[i] = -1
	}
	var stack []int
	var out [][]*ssa.Function
	next := 0
	var strong func(v int)
	strong = func(v int) {
		index[v], low[v] = next, next
		next++
		stack = append(stack, v)
		on[v] = true
		for _, u := range w.edges[v] {
			if index[u] < 0 {
				strong(u)
				if low[u] < low[v] {
					low[v] = low[u]
				}
			} else if on[u] && index[u] < low[v] {
				low[v] = index[u]
			}
		}
		if low[v] == index[v] {
			var comp []int
			for {
				u := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				on[u] = false
				comp = append(comp, u)
				if u == v {
					break
				}
			}
			sort.Ints(comp)
			fns := make([]*ssa.Function, len(comp))
			for i, u := range comp {
				fns[i] = w.nodes[u]
			}
			out = append(out, fns)
		}
	}
	for v := 0; v < n; v++ {
		if index[v] < 0 {
			strong(v)
		}
	}
	return out
}

// siteOf resolves the possible callees of a call. A static callee is used directly; an interface call uses
// VTA, falling back to the CHA implementations that have a body; a function value uses VTA only.
func (w *world) siteOf(c ssa.CallInstruction) *siteInfo {
	if s := w.sites[c]; s != nil {
		return s
	}
	s := &siteInfo{}
	w.sites[c] = s
	common := c.Common()
	if _, ok := common.Value.(*ssa.Builtin); ok {
		return s
	}
	if sc := common.StaticCallee(); sc != nil {
		s.targets = []*ssa.Function{sc}
		return s
	}
	s.targets = w.vtaT[c]
	if common.IsInvoke() {
		if len(s.targets) == 0 {
			for _, f := range w.chaT[c] {
				if len(f.Blocks) > 0 {
					s.targets = append(s.targets, f)
				}
			}
		}
		s.ifaceUnknown = w.externalInterface(common)
	}
	return s
}

// externalInterface: an interface declared outside the module, or an exported one, may have implementations
// nobody can see.
func (w *world) externalInterface(common *ssa.CallCommon) bool {
	n, ok := types.Unalias(common.Value.Type()).(*types.Named)
	if !ok {
		return true
	}
	obj := n.Obj()
	if obj.Pkg() == nil || !w.modPkgs[obj.Pkg()] {
		return true
	}
	return obj.Exported()
}
