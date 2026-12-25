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
	// Passes is how many rounds the run may take over the whole program while package-level variables still
	// change; zero means the default of four. The command line asks for more: a cell that is fed through a long
	// chain of functions needs a round for each link.
	Passes int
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
	// Detail is a reason the engine itself gives (see detailAllocSeen); the sink condition may add its own.
	Detail string
	// pt is the sink point of an alloc flow, for the grade that is given after the solve.
	pt *SinkPoint

	// When is the sink condition of the catalog row (Task 7 applies it); Row is the row itself.
	When string
	Row  tables.Row
	// SinkFn is the function that contains the sink, Site the call or conversion, and SSAArg the index of the
	// sink argument among the call's arguments (receiver first for a method call).
	// Origin is the source label's origin (object flows use it to find the labels of the same data).
	Origin *Origin         `json:"-"`
	SinkFn *ssa.Function   `json:"-"`
	Site   ssa.Instruction `json:"-"`
	SSAArg int

	srcCol int // column of the source, for a total order
}

// Result is the outcome of a run.
type Result struct {
	// Flows holds the flows of every class except object_id and model_write.
	Flows []Flow
	// ObjectFlows holds the object_id and model_write flows (data-access and persist sinks): the object package
	// turns them into facts, so they never reach Emit.
	ObjectFlows []Flow
	// Limited lists the declared functions whose analysis did not finish (budget or failure), with the reason.
	Limited []facts.LimitedFunction
	Facts   *Values
	// Panic is the first line of a panic that stopped the run, if any.
	Panic string

	w       *world // only for the call graph accessors
	callers map[*ssa.Function][]ssa.CallInstruction
}

// Values gives access to the labels of SSA values after a run.
type Values struct {
	m map[*ssa.Function]map[ssa.Value][]Label
}

// Labels returns the labels of a value (all paths), sorted. The slice is shared: callers must not change it.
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
	return v.m[fn][x]
}

type budgetPanic struct{}

// hooks lets tests inject faults into one run; the zero value is the production run. It is a per-run value.
type hooks struct {
	// beforeAnalyze runs before each function is analysed (n counts from 1).
	beforeAnalyze func(fn *ssa.Function, n int)
	// beforeAnalyzeAlloc is the same for the alloc solve.
	beforeAnalyzeAlloc func(fn *ssa.Function, n int)
	// beforeGrade runs before the alloc flows are graded.
	beforeGrade func()
	// onSummary runs when a function uses the summary of another.
	onSummary func(caller, callee *ssa.Function)
	// everyRound analyses every function again in every round (see needsRound).
	everyRound bool
	// onSkippable runs, with everyRound, for a function that would have been skipped: changed says that it found
	// something new after all.
	onSkippable func(fn *ssa.Function, changed bool)
}

type paramKey struct {
	fn  *ssa.Function
	idx int
	sub string
}

type siteInfo struct {
	targets      []*ssa.Function
	ifaceUnknown bool
}

type flowKey struct {
	o  *Origin
	pt *SinkPoint
}

type relKey struct {
	pt   *SinkPoint
	site ssa.Instruction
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
	h hooks

	analyses int
	relPts   map[relKey]*SinkPoint

	steps int
	// pulses counts work inside a call substitution, which checks the deadline (not the step count) now and then.
	pulses int

	origins      map[string]*Origin
	params       map[paramKey]*Origin // the parameter origins of origins, without the text key
	sinkPts      map[sinkKey]*SinkPoint
	flows        map[flowKey]*Flow
	objFlows     map[flowKey]*Flow
	sums         map[*ssa.Function]*Summary
	vals         map[*ssa.Function]map[ssa.Value][]Label
	ptrPathCache map[types.Type][]string
	anchored     map[string]bool
	globalInit   map[*ssa.Global]ssa.Value
	// alloc is true in the solve of the alloc class (see Run): only alloc sinks, and a label is cleaned for every
	// other class at its source. In the main solve it is the other way round.
	alloc bool
	ix    *allocIndex
	evid  map[*ssa.Function]*allocEvidence
	// apaths holds the hops of every way an alloc flow was found (see recordPath).
	apaths map[flowKey][]allocPath
	spans  map[string][]fnSpan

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

	done map[*ssa.Function]bool
	// changed holds the functions whose summary changed in this round.
	changed map[*ssa.Function]bool
	forced  map[*ssa.Function]bool
	// respStored caches responseRequestStored: 0 not known yet, 1 yes, -1 no.
	respStored int8
	// newReqs caches returnsNewRequest.
	newReqs map[resultKey]newRequestResult
	// bailed holds the functions whose analysis stopped because a label set grew too big (see tooBig).
	bailed    map[*ssa.Function]bool
	stop      string
	panicText string
}

func newWorld(r *ssair.Result, t *tables.Tables, b Budget, h hooks) *world {
	return &world{r: r, t: t, b: b, h: h, relPts: map[relKey]*SinkPoint{}, origins: map[string]*Origin{}, params: map[paramKey]*Origin{}, sinkPts: map[sinkKey]*SinkPoint{},
		flows: map[flowKey]*Flow{}, objFlows: map[flowKey]*Flow{}, sums: map[*ssa.Function]*Summary{}, vals: map[*ssa.Function]map[ssa.Value][]Label{},
		ptrPathCache: map[types.Type][]string{}, anchored: map[string]bool{}, globalInit: map[*ssa.Global]ssa.Value{},
		modPkgs: map[*types.Package]bool{}, nodeIdx: map[*ssa.Function]int{}, sites: map[ssa.CallInstruction]*siteInfo{},
		gcells: map[*ssa.Global]*LabelSet{}, gdirty: map[*ssa.Global]bool{}, greaders: map[*ssa.Global]map[*ssa.Function]bool{},
		done: map[*ssa.Function]bool{}, forced: map[*ssa.Function]bool{}, bailed: map[*ssa.Function]bool{}}
}

// Run analyses every function of r and returns the flows found. It never modifies r.
func Run(r *ssair.Result, t *tables.Tables, b Budget) *Result { return run(r, t, b, hooks{}) }

func run(r *ssair.Result, t *tables.Tables, b Budget, h hooks) *Result {
	w := newWorld(r, t, b, h)
	w.solve()
	res := &Result{Facts: &Values{m: w.vals}, Panic: w.panicText, w: w}
	res.Flows = w.sortedFlows(w.flows)
	res.ObjectFlows = w.sortedFlows(w.objFlows)
	res.Limited = w.limited()
	// The alloc class has a solve of its own over the same SSA, so its labels never split the labels of the other
	// classes (see bitAlloc). What it stops on does not touch the flows of the main solve.
	aw := newWorld(r, t, b, hooks{beforeAnalyze: h.beforeAnalyzeAlloc})
	aw.alloc = true
	aw.solve()
	func() {
		defer func() {
			if rec := recover(); rec != nil { // grading failed: the flows stay, and every function is listed as limited
				aw.stop, aw.panicText, aw.done = reasonFailed, firstLine(rec), map[*ssa.Function]bool{}
			}
		}()
		if h.beforeGrade != nil {
			h.beforeGrade()
		}
		aw.finishAlloc()
	}()
	res.Flows = mergeFlows(res.Flows, aw.sortedFlows(aw.flows))
	res.Limited = mergeLimitedFns(res.Limited, aw.limited())
	if res.Panic == "" {
		res.Panic = aw.panicText
	}
	return res
}

// mergeFlows adds the flows of the alloc solve to those of the main solve in the order of cmpFlow.
func mergeFlows(main, alloc []Flow) []Flow {
	if len(alloc) == 0 {
		return main
	}
	out := append(append(make([]Flow, 0, len(main)+len(alloc)), main...), alloc...)
	sort.SliceStable(out, func(i, j int) bool { return cmpFlow(&out[i], &out[j]) < 0 })
	return out
}

// mergeLimitedFns is the union of the functions either solve could not finish; the main solve's reason wins.
func mergeLimitedFns(main, alloc []facts.LimitedFunction) []facts.LimitedFunction {
	seen := map[string]bool{}
	for _, l := range main {
		seen[l.Function+"|"+l.File] = true
	}
	var extra []facts.LimitedFunction
	for _, l := range alloc {
		if !seen[l.Function+"|"+l.File] {
			extra = append(extra, l)
		}
	}
	if len(extra) == 0 {
		return main
	}
	out := append(append([]facts.LimitedFunction{}, main...), extra...)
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
	// A function that was stopped lost the stores into package variables it makes after the stop: whatever reads
	// a variable it (or anything it passes one to) may write is not final, in every round, so it is listed.
	defer w.forceBailedReaders()
	w.checkBudget()
	w.buildGraph()
	for pass := 1; ; pass++ {
		stale := map[*ssa.Function]bool{} // reads a package variable that changed since it was analysed
		for g := range w.gdirty {
			for fn := range w.greaders[g] {
				stale[fn] = true
			}
		}
		w.gdirty = map[*ssa.Global]bool{}
		w.done = map[*ssa.Function]bool{}
		w.changed = map[*ssa.Function]bool{}
		for _, comp := range w.sccs {
			skip := pass > 1 && !w.needsRound(comp, stale)
			if skip && !w.h.everyRound {
				for _, fn := range comp {
					w.done[fn] = true
				}
				continue
			}
			found := len(w.flows) + len(w.objFlows)
			w.solveComp(comp)
			if skip && w.h.onSkippable != nil {
				for _, fn := range comp {
					w.h.onSkippable(fn, w.changed[fn] || len(w.flows)+len(w.objFlows) > found)
				}
			}
		}
		if len(w.gdirty) == 0 {
			return
		}
		if pass >= w.maxPasses() {
			// Package-level cells that still change: the functions that read them are not finished.
			for _, g := range sortedGlobalKeys(w.gdirty) {
				for fn := range w.greaders[g] {
					w.forced[fn] = true
				}
			}
			w.forceCallers()
			return
		}
	}
}

// needsRound reports whether a round after the first can find anything new in comp: a function of it reads a
// package variable that changed (in the round before or so far in this one), or the summary of something it calls
// changed in this round. A function that is skipped has the inputs of its last analysis, so the rounds go exactly
// as if it had been analysed again.
func (w *world) needsRound(comp []*ssa.Function, stale map[*ssa.Function]bool) bool {
	for _, fn := range comp {
		if stale[fn] {
			return true
		}
		for g := range w.gdirty { // changed earlier in this round
			if w.greaders[g][fn] {
				return true
			}
		}
		for _, to := range w.edges[w.nodeIdx[fn]] {
			if w.changed[w.nodes[to]] {
				return true
			}
		}
	}
	return false
}

// forceBailedReaders forces the readers of every package variable a stopped function may write (see
// writtenGlobals), and what depends on them, as forceCallers does for the pass limit.
func (w *world) forceBailedReaders() {
	if len(w.bailed) == 0 {
		return
	}
	for fn := range w.bailed {
		for _, g := range w.writtenGlobals(fn) {
			for rd := range w.greaders[g] {
				w.forced[rd] = true
			}
		}
	}
	w.forceCallers()
}

// forceCallers closes the forced set to a fixpoint over both dependencies: a function that calls a forced
// function depends on its summary, and a function that reads a package-level cell written by a forced function
// depends on a cell that is not final. Repeated until nothing new is added.
func (w *world) forceCallers() {
	rev := make([][]int, len(w.nodes))
	for i, outs := range w.edges {
		for _, j := range outs {
			rev[j] = append(rev[j], i)
		}
	}
	var work []*ssa.Function
	for fn := range w.forced {
		work = append(work, fn)
	}
	add := func(fn *ssa.Function) {
		if !w.forced[fn] {
			w.forced[fn] = true
			work = append(work, fn)
		}
	}
	for len(work) > 0 {
		fn := work[len(work)-1]
		work = work[:len(work)-1]
		// The callers of a stopped function see an unknown call, which stands for it: they are not unfinished.
		if i, ok := w.nodeIdx[fn]; ok && i >= 0 && !w.bailed[fn] {
			for _, c := range rev[i] {
				add(w.nodes[c])
			}
		}
		for _, g := range w.writtenGlobals(fn) {
			for rd := range w.greaders[g] {
				add(rd)
			}
		}
	}
}

// writtenGlobals lists the package-level variables fn may write: those its summary already carries, and every
// one it touches other than by a plain load (a store through it or a field or element of it, a call argument).
// A cell nothing has been stored into yet is not in the summary, but a reader of it still depends on fn.
func (w *world) writtenGlobals(fn *ssa.Function) []*ssa.Global {
	set := map[*ssa.Global]bool{}
	if s := w.sums[fn]; s != nil {
		for _, g := range s.sortedGlobals() {
			set[g] = true
		}
	}
	for _, b := range fn.Blocks {
		for _, in := range b.Instrs {
			var ops []*ssa.Value
			ops = in.Operands(ops)
			for _, op := range ops {
				if op == nil || *op == nil {
					continue
				}
				if g := globalRoot(*op); g != nil {
					if u, ok := in.(*ssa.UnOp); ok && u.Op == token.MUL && u.X == ssa.Value(g) {
						continue
					}
					set[g] = true
				}
			}
		}
	}
	return sortedGlobalKeys(set)
}

// globalRoot returns the package-level variable v is, or is a field or element of.
func globalRoot(v ssa.Value) *ssa.Global {
	for {
		switch x := v.(type) {
		case *ssa.Global:
			return x
		case *ssa.FieldAddr:
			v = x.X
		case *ssa.IndexAddr:
			v = x.X
		case *ssa.ChangeType:
			v = x.X
		case *ssa.Convert:
			v = x.X
		case *ssa.Slice:
			v = x.X
		default:
			return nil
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

func (w *world) maxPasses() int {
	if w.b.Passes > 0 {
		return w.b.Passes
	}
	return maxPasses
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

// pulse is called for every label a call substitution makes, so a huge substitution cannot run past the deadline.
func (w *world) pulse() {
	w.pulses++
	if w.pulses&1023 == 0 {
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
				w.changed[fn] = true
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
	if w.bailed[fn] {
		return false
	}
	w.analyses++
	if w.h.beforeAnalyze != nil {
		w.h.beforeAnalyze(fn, w.analyses)
	}
	a := newFA(w, fn)
	changed, big := w.runFA(a)
	if !big {
		return changed
	}
	// A label set of this function passed maxLabelSet: stop analysing it. It is listed as limited and its
	// callers treat a call to it as unknown. What it found before it stopped is real and stays: flows, the
	// parameter-to-sink effects (a caller still delivers its data to them), the package-level cells it filled.
	// Results, writes and stores into package-level variables are not kept: the unknown call stands for them.
	w.bailed[fn] = true
	w.forced[fn] = true
	delete(w.vals, fn)
	old := w.summary(fn)
	part := newSummary(len(old.Results))
	part.Sinks = a.sum.Sinks
	part.ord = nil
	atLimit(func() { old.merge(part) })
	old.Results, old.Writes, old.Globals = make([]LabelSet, len(old.Results)), map[int]*LabelSet{}, map[*ssa.Global]*LabelSet{}
	atLimit(func() { w.publishGlobals(a.partialGlobals()) })
	return true
}

// runFA analyses one function and folds the result into its summary, the values and the package-level cells; big
// is true when a label set of it grew past maxLabelSet on the way.
func (w *world) runFA(a *fa) (changed, big bool) {
	big = atLimit(func() {
		ns := a.run()
		old := w.summary(a.fn)
		changed = old.merge(ns)
		w.vals[a.fn] = a.export()
		w.publishGlobals(ns)
	})
	return changed, big
}

// atLimit runs f and reports whether a label set passed maxLabelSet in it (the tooBig panic). Other panics go on.
func atLimit(f func()) (big bool) {
	defer func() {
		if rec := recover(); rec != nil {
			if _, ok := rec.(tooBig); !ok {
				panic(rec)
			}
			big = true
		}
	}()
	f()
	return false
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
			if l.kp != 0 || l.kc != "" {
				n := *l // a key of this function means nothing in a cell every function reads
				n.kp, n.kc = 0, ""
				l = &n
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
	if s.n >= maxLabelSet {
		panic(tooBig{})
	}
	b[k] = l
	s.n++
	s.ord = nil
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
	pk := paramKey{fn, idx, sub}
	if o, ok := w.params[pk]; ok {
		return o
	}
	key := fmt.Sprintf("p|%s|%d|%d|%s", fn.String(), fn.Pos(), idx, sub)
	if o, ok := w.origins[key]; ok {
		w.params[pk] = o
		return o
	}
	o := &Origin{Kind: OriginParam, Fn: fn, Index: idx, Sub: sub, key: key}
	o.root = o
	if sub != "" {
		o.root = w.paramOrigin(fn, idx, "")
	}
	w.params[pk] = w.intern(o)
	return w.params[pk]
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

// baseClean is what a new label is cleaned for. The main solve has no alloc class; the alloc solve has only that
// class (a label never splits on the bits of the other solve, which keeps the label sets of each as small as the
// classes it follows).
func (w *world) baseClean() ClassSet {
	if w.alloc {
		return allClasses &^ bitAlloc
	}
	return bitAlloc
}

func (w *world) sourceLabel(kind, api string, in ssa.Instruction, fn *ssa.Function, name *string, stub bool, row tables.Row) *Label {
	file, line, col := w.point(in.Pos())
	key := fmt.Sprintf("s|%s|%s|%s:%d:%d|", kind, api, file, line, col)
	if name != nil {
		key += *name
	}
	if o, ok := w.origins[key]; ok {
		return &Label{Origin: o, Stub: stub, Cleaned: w.baseClean()}
	}
	fid, cl := w.declPoint(fn)
	o := w.intern(&Origin{Kind: OriginSource, SourceKind: kind, API: api, Name: name, File: file, Line: line, Col: col,
		Function: fid, ClosureLine: cl, key: key, At: in, ObjectID: row.ObjectID, Bind: strings.HasPrefix(row.Yields, "arg:")})
	return &Label{Origin: o, Stub: stub, Cleaned: w.baseClean()}
}

// namedOrigin returns the origin of a source read by a constant key: the same source, with the key as its name.
// An origin that has a name already is returned as it is.
func (w *world) namedOrigin(o *Origin, name string) *Origin {
	if o.Name != nil {
		return o
	}
	key := o.key + "|k=" + name
	if n, ok := w.origins[key]; ok {
		return n
	}
	c := *o
	c.Name = &name
	c.key = key
	c.root = &c
	return w.intern(&c)
}

func (w *world) identityOrigin(row tables.Row, api string, in ssa.Instruction, fn *ssa.Function) *Origin {
	file, line, col := w.point(in.Pos())
	key := fmt.Sprintf("i|%s|%s|%s:%d:%d|%s", api, row.Yields, file, line, col, row.VerifiedBy)
	if o, ok := w.origins[key]; ok {
		return o
	}
	fid, cl := w.declPoint(fn)
	return w.intern(&Origin{Kind: OriginIdentity, API: api, File: file, Line: line, Function: fid, ClosureLine: cl,
		VerifiedBy: row.VerifiedBy, key: key, At: in})
}

func (w *world) sinkPoint(fn *ssa.Function, site ssa.Instruction, row tables.Row, bit ClassSet, api string, disp, ssaArg int, stub bool) *SinkPoint {
	k := sinkKey{fn, site.Pos(), row.Class, disp, api}
	if pt, ok := w.sinkPts[k]; ok {
		return pt
	}
	file, line, _ := w.point(site.Pos())
	pt := &SinkPoint{API: api, File: file, Line: line, Fn: fn, Pos: site.Pos(), Class: row.Class, Bit: bit, Arg: disp,
		When: row.When, Row: row, Stub: stub, Site: site, SSAArg: ssaArg, NeedLow: bit == bitAlloc && api != "make"}
	w.sinkPts[k] = pt
	return pt
}

// relocate gives a sink point that sits in synthetic code (a bound method value, a method expression, a
// promoted method) the position of the user call that entered it. A call that has no position itself leaves
// the point as it is: the caller of that code relocates it.
func (w *world) relocate(pt *SinkPoint, c ssa.CallInstruction, fn *ssa.Function, ssaArg int) *SinkPoint {
	if pt.Pos.IsValid() || !c.Pos().IsValid() {
		return pt
	}
	site := c.(ssa.Instruction)
	k := relKey{pt, site}
	if n, ok := w.relPts[k]; ok {
		return n
	}
	n := *pt
	n.File, n.Line, _ = w.point(c.Pos())
	n.Fn, n.Pos, n.Site, n.SSAArg = fn, c.Pos(), site, ssaArg
	w.relPts[k] = &n
	return &n
}

// ---- flows ----

func (w *world) flowStore(pt *SinkPoint) map[flowKey]*Flow {
	if pt.Bit == bitObjectID || pt.Bit == bitModelWrite {
		return w.objFlows
	}
	return w.flows
}

// betterFlow reports whether a label with a chain of n hops replaces what is recorded for its origin and sink.
func (w *world) betterFlow(l *Label, n int, pt *SinkPoint) bool {
	old := w.flowStore(pt)[flowKey{l.Origin, pt}]
	switch {
	case old == nil:
		return true
	case old.ViaUnknown != (l.ViaUnknown || pt.ByName): // as addFlow records it
		return old.ViaUnknown
	case (old.Resolution == "name") != (l.Stub || pt.Stub):
		return old.Resolution == "name"
	}
	return n < len(old.Hops)
}

func (w *world) addFlow(l *Label, pt *SinkPoint) {
	if l.Origin.Kind != OriginSource {
		return
	}
	k := flowKey{l.Origin, pt}
	if pt.Bit == bitAlloc {
		w.recordPath(k, l)
	}
	store := w.flowStore(pt)
	if !w.betterFlow(l, l.hops.length(), pt) {
		return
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
		Resolution: "type", ViaUnknown: l.ViaUnknown || pt.ByName, Origin: o, srcCol: o.Col, When: pt.When, Row: pt.Row, SinkFn: pt.Fn, Site: pt.Site, SSAArg: pt.SSAArg,
	}
	if l.Stub || pt.Stub {
		f.Resolution = "name"
	}
	if pt.Bit == bitAlloc {
		f.pt = pt
	}
	for _, h := range l.hops.forward() {
		f.Hops = append(f.Hops, facts.Hop{File: h.file, Line: h.line, Note: h.note})
	}
	store[k] = f
}

func (w *world) sortedFlows(m map[flowKey]*Flow) []Flow {
	out := make([]Flow, 0, len(m))
	for _, f := range m {
		out = append(out, *f)
	}
	sort.SliceStable(out, func(i, j int) bool { return cmpFlow(&out[i], &out[j]) < 0 })
	return out
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func cmpStr(a, b string) int { return strings.Compare(a, b) }

func cmpStrPtr(a, b *string) int {
	switch {
	case a == nil && b == nil:
		return 0
	case a == nil:
		return -1
	case b == nil:
		return 1
	}
	return strings.Compare(*a, *b)
}

func cmpIntPtr(a, b *int) int {
	switch {
	case a == nil && b == nil:
		return 0
	case a == nil:
		return -1
	case b == nil:
		return 1
	}
	return cmpInt(*a, *b)
}

func cmpBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case !a:
		return -1
	}
	return 1
}

// cmpFlow is a total order over every field a flow emits, so the output never depends on map order.
func cmpFlow(a, b *Flow) int {
	cs := []int{
		cmpStr(a.Sink.File, b.Sink.File), cmpInt(a.Sink.Line, b.Sink.Line), cmpStr(a.Class, b.Class),
		cmpStr(a.Sink.API, b.Sink.API), cmpIntPtr(a.Sink.Arg, b.Sink.Arg), cmpInt(a.SSAArg, b.SSAArg),
		cmpStrPtr(a.Sink.Function, b.Sink.Function), cmpIntPtr(a.Sink.ClosureLine, b.Sink.ClosureLine),
		cmpStr(a.Source.File, b.Source.File), cmpInt(a.Source.Line, b.Source.Line), cmpInt(a.srcCol, b.srcCol),
		cmpStr(a.Source.Kind, b.Source.Kind), cmpStr(a.Source.API, b.Source.API), cmpStrPtr(a.Source.Name, b.Source.Name),
		cmpStrPtr(a.Source.Function, b.Source.Function), cmpIntPtr(a.Source.ClosureLine, b.Source.ClosureLine),
		cmpStr(a.Resolution, b.Resolution), cmpBool(a.ViaUnknown, b.ViaUnknown), cmpStr(a.When, b.When),
		cmpInt(len(a.Hops), len(b.Hops)),
	}
	for _, c := range cs {
		if c != 0 {
			return c
		}
	}
	for i := range a.Hops {
		x, y := a.Hops[i], b.Hops[i]
		if c := cmpStr(x.File, y.File); c != 0 {
			return c
		}
		if c := cmpInt(x.Line, y.Line); c != 0 {
			return c
		}
		if c := cmpStr(x.Note, y.Note); c != 0 {
			return c
		}
	}
	if a.Site != nil && b.Site != nil {
		return cmpInt(int(a.Site.Pos()), int(b.Site.Pos()))
	}
	return 0
}

// limited lists the declared functions that did not finish. A declaration is limited when any of its SSA
// functions (the body, closures, instances) did not finish. Code at package level has no declaration: a
// closure in a package-level variable is listed under that variable and the rest of the package initializer
// as <package>.init.
func (w *world) limited() []facts.LimitedFunction {
	reason := w.stop
	if reason == "" {
		reason = reasonBudget
	}
	unfinished := map[string]bool{}
	extra := map[string]facts.LimitedFunction{}
	inits := map[string]ssair.PackageInit{}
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
			continue
		}
		w.listPackageLevel(fn, reason, inits, extra)
	}
	var out []facts.LimitedFunction
	for _, d := range w.r.Declarations() {
		if unfinished[d.ID] {
			out = append(out, facts.LimitedFunction{Function: d.ID, File: d.File, StartLine: d.StartLine, EndLine: d.EndLine, Reason: reason})
		}
	}
	for _, lf := range extra {
		out = append(out, lf)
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

// listPackageLevel attributes an unfinished function that has no declaration (a package-level closure or the
// package initializer) to something a reader can find.
func (w *world) listPackageLevel(fn *ssa.Function, reason string, inits map[string]ssair.PackageInit, extra map[string]facts.LimitedFunction) {
	root := fn
	for {
		if o := root.Origin(); o != nil {
			root = o
		}
		if root.Parent() == nil {
			break
		}
		root = root.Parent()
	}
	if root.Pkg == nil || root.Synthetic != "package initializer" {
		return // a wrapper or thunk: it has no code of its own, and its callers are listed
	}
	path := root.Pkg.Pkg.Path()
	pi, ok := inits[path]
	if !ok {
		pi = w.r.PackageInit(path)
		inits[path] = pi
	}
	add := func(id, file string, start, end int) {
		extra[id+"@"+file] = facts.LimitedFunction{Function: id, File: file, StartLine: start, EndLine: end, Reason: reason}
	}
	if fn != root && fn.Pos().IsValid() {
		for _, sp := range pi.Specs {
			if sp.Pos <= fn.Pos() && fn.Pos() < sp.End {
				add(sp.ID, sp.File, sp.StartLine, sp.EndLine)
				return
			}
		}
	}
	id := path + ".init"
	switch {
	case len(pi.Specs) == 0:
		add(id, pi.File, 1, 1)
	default:
		// one entry per file that holds specs: the rerun of a file never covers another file's initialisers
		for i := 0; i < len(pi.Specs); {
			j := i
			for j+1 < len(pi.Specs) && pi.Specs[j+1].File == pi.Specs[i].File {
				j++
			}
			end := pi.Specs[i].EndLine
			for _, sp := range pi.Specs[i : j+1] {
				if sp.EndLine > end {
					end = sp.EndLine
				}
			}
			add(id, pi.Specs[i].File, pi.Specs[i].StartLine, end)
			i = j + 1
		}
	}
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
						// a closure given to a call without a body counts as called there (closureArgs): it is
						// solved before the function that makes it
						out = append(out, f)
					}
				}
				if f, ok := in.(ssa.CallInstruction); ok && !w.alloc {
					// a named function given to a call without a body (once.Do(named)) is solved before its caller
					for _, x := range f.Common().Args {
						if t, ok := x.(*ssa.Function); ok && len(t.Blocks) > 0 {
							if _, seen := w.nodeIdx[t]; !seen {
								w.nodeIdx[t] = -1
								queue = append(queue, t)
							}
							out = append(out, t)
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
