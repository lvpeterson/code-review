package taint

import (
	"go/types"
	"strconv"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/appsec-review/go-ir/internal/tables"
)

type hopRec struct {
	file string
	line int
	note string
}

func (a *fa) hopAt(c ssa.CallInstruction, callee *ssa.Function) hopRec {
	file, line := a.w.r.Position(c.Pos())
	return hopRec{file, line, "call " + funcName(callee)}
}

// refObject reports whether a call result of this type gets an object of its own (so stores through it have a
// target). Interfaces and function values keep their labels in the value itself.
func refObject(t types.Type) bool {
	switch types.Unalias(t).Underlying().(type) {
	case *types.Pointer, *types.Slice, *types.Map, *types.Chan:
		return true
	}
	return false
}

func (a *fa) evalCall(c ssa.CallInstruction, blk *ssa.BasicBlock) {
	common := c.Common()
	call, _ := c.(*ssa.Call)
	rt := common.Signature().Results()
	res := make([]*Fact, rt.Len())
	for i := range res {
		res[i] = &Fact{}
	}
	if b, ok := common.Value.(*ssa.Builtin); ok {
		a.builtin(call, b, common, blk, res)
		return
	}
	var args []*Fact
	var argTypes []types.Type
	valFact := a.get(common.Value, blk)
	if common.IsInvoke() {
		args = append(args, valFact)
		argTypes = append(argTypes, common.Value.Type())
	}
	for _, x := range common.Args {
		args = append(args, a.get(x, blk))
		argTypes = append(argTypes, x.Type())
	}
	site := a.w.siteOf(c)
	for _, t := range site.targets {
		if len(t.Blocks) > 0 {
			a.applyBody(c, t, args, argTypes, valFact, res)
		} else {
			a.noBody(c, a.w.identify(t), args, argTypes, res)
		}
	}
	if len(site.targets) == 0 {
		var id calleeID
		if common.IsInvoke() {
			id = a.w.identifyObj(common.Method)
		}
		a.noBody(c, id, args, argTypes, res)
	}
	if common.IsInvoke() && len(site.targets) > 0 {
		// A write through an interface that resolved to code of the program only: the writers of the standard
		// library behind it are not among the targets, so the interface method itself is the sink.
		bodies := true
		for _, t := range site.targets {
			bodies = bodies && len(t.Blocks) > 0
		}
		if id := a.w.identifyObj(common.Method); bodies && id.ok {
			for _, row := range writerSinks(id) {
				a.applySink(c, id, row, args, 1)
			}
		}
	}
	if site.ifaceUnknown {
		a.unknownEffect(c, false, args, argTypes, res)
	}
	if call == nil {
		return
	}
	switch rt.Len() {
	case 0:
	case 1:
		a.set(call, a.materialize(call, 0, res[0], rt.At(0).Type()))
		a.returnedRequest(call, 0, rt.At(0).Type(), site.targets, args)
	default:
		for i := range res {
			a.setTuple(call, i, a.materialize(call, i, res[i], rt.At(i).Type()))
			a.returnedRequest(call, i, rt.At(i).Type(), site.targets, args)
		}
	}
}

// materialize gives a pointer, slice, map or channel result an object of its own that holds its contents.
func (a *fa) materialize(call *ssa.Call, i int, f *Fact, t types.Type) *Fact {
	if !refObject(t) {
		return f
	}
	o := a.allocObj(call, i+1)
	a.storeFact(Loc{o, ""}, &Fact{L: f.L})
	out := ptrFact(o)
	out.join(&Fact{P: f.P})
	return out
}

func (a *fa) builtin(call *ssa.Call, b *ssa.Builtin, common *ssa.CallCommon, blk *ssa.BasicBlock, res []*Fact) {
	var args []*Fact
	for _, x := range common.Args {
		args = append(args, a.get(x, blk))
	}
	switch b.Name() {
	case "append":
		if len(args) == 0 || call == nil {
			return
		}
		out := &Fact{}
		out.join(args[0])
		o := a.allocObj(call, 0)
		out.addPtr("", Loc{o, ""})
		for k := 1; k < len(args); k++ {
			_, isSlice := types.Unalias(common.Args[k].Type()).Underlying().(*types.Slice)
			ef := a.elem(args[k], "[]", nil, isSlice)
			for _, loc := range out.P[""].sorted() {
				a.storeFact(Loc{loc.O, joinPath(loc.Path, "[]")}, ef)
			}
		}
		a.set(call, out)
	case "copy":
		if len(args) == 2 {
			_, isSlice := types.Unalias(common.Args[1].Type()).Underlying().(*types.Slice)
			ef := a.elem(args[1], "[]", nil, isSlice)
			for _, loc := range a.ptrsOf(args[0]) {
				a.storeFact(Loc{loc.O, joinPath(loc.Path, "[]")}, ef)
			}
		}
	case "min", "max":
		f := &Fact{}
		for _, x := range args {
			f.join(x)
		}
		if call != nil {
			a.set(call, f)
		}
	case "ssa:wrapnilchk":
		if len(args) > 0 && call != nil {
			a.set(call, args[0])
		}
	}
}

// ---- calls to functions with a body ----

// freeVarFact returns what closure value f holds in captured variable j.
func (a *fa) freeVarFact(f *Fact, j int) *Fact {
	step := "fv" + strconv.Itoa(j)
	out := a.strip(f, step)
	for _, loc := range f.P[""].sorted() {
		out.join(a.readLoc(Loc{loc.O, joinPath(loc.Path, step)}))
	}
	return out
}

type placed struct {
	path string
	l    *Label
}

func (a *fa) combine(m, l *Label, rec hopRec, keys []keySpec) *Label {
	nl := &Label{}
	a.combineInto(nl, m, l, keys)
	nl.hops = joinHops(m.hops, rec, l.hops)
	return nl
}

// combineInto sets nl to the label that combine makes, without its hops.
func (a *fa) combineInto(nl, m, l *Label, keys []keySpec) {
	// m is what the caller passes, l is what the callee does with it. Cleaning that only came from an integer
	// type in the caller does not count where the callee turned the value back into text, a byte or a rune.
	hardL := l.Cleaned &^ l.soft
	hard := ((m.Cleaned &^ m.soft) &^ l.unclean) | hardL
	soft := (((m.soft &^ l.drop) &^ l.unclean) | l.soft) &^ hard
	drop := ((m.drop &^ l.soft) | l.drop) &^ hard
	unclean := ((m.unclean &^ hardL) | l.unclean) &^ hard
	*nl = Label{Origin: m.Origin, Cleaned: hard | soft, soft: soft, drop: drop, unclean: unclean, ViaUnknown: m.ViaUnknown || l.ViaUnknown, Stub: m.Stub || l.Stub, kp: m.kp, kc: m.kc}
	a.w.applyKeyOf(nl, l, keys)
}

// joinHops is the chain of what the caller passed, the call and what the callee did.
func joinHops(m *hop, rec hopRec, l *hop) *hop { return push(m, rec.file, rec.line, rec.note).join(l) }

// joinedLen is the length of the chain that joinHops makes. A chain never holds the same hop twice in a row, so
// only the two places where the parts meet can lose one.
func joinedLen(m *hop, rec hopRec, l *hop) int {
	n := m.length() + l.length()
	if m == nil || !m.last.same(rec.file, rec.line, rec.note) {
		n++
	}
	if l != nil && l.first.same(rec.file, rec.line, rec.note) {
		n--
	}
	return min(n, maxHops)
}

// substCtx is the substitution of one call: the callee's labels are replaced by what the caller passed. What
// the caller passed is read once per (argument, part of it). Most pairs of labels give a label that its target
// holds already with a chain at least as short: those are recognised before the label and its chain are made
// (scratch), and only a label that is kept is made and cached. The results are the same as without either.
//
// The labels a caller passes are numbered (given.id): a callee that uses hundreds of fields of one argument mostly
// asks for the same few labels again, and offer answers that without combining anything.
type substCtx struct {
	a     *fa
	exp   []*LabelSet
	rec   hopRec
	reads map[readKey][]given
	paths [][]pathLabels
	spec  map[specKey]*Label
	ids   map[givenKey]int
	// best holds, per given label, what the group gen was offered (see offer).
	best []seenLen
	gen  int
	// pushed is the chain of each label of the caller with this call added.
	pushed map[*hop]*hop
	comb   map[[2]*Label]*Label
	// scratch is the label under test: it has no hops and is never stored.
	scratch Label
	// keys says, per argument, the constant string or the parameter of the caller it is (see keySpec).
	keys []keySpec
}

type readKey struct {
	idx   int
	sub   string
	depth int
}

// given is a label the caller passes at a path. id numbers the pair of path and label key within one call, and n is
// the length of its chain with the call added.
type given struct {
	placed
	id, n int
}

type givenKey struct {
	path string
	k    lkey
}

// pathLabels holds the labels of one path of a set.
type pathLabels struct {
	path  string
	slots []slot
}

type specKey struct {
	l     *Label
	extra string
}

func (a *fa) newSubst(exp []*LabelSet, rec hopRec) *substCtx {
	return &substCtx{a: a, exp: exp, rec: rec, reads: map[readKey][]given{}, pushed: map[*hop]*hop{}, comb: map[[2]*Label]*Label{},
		ids: map[givenKey]int{}, spec: map[specKey]*Label{}, paths: make([][]pathLabels, len(exp))}
}

// at gives the labels of argument idx at path sub, positioned relative to it. A label above sub covers it.
func (c *substCtx) at(idx int, sub string, f func(path string, l *Label)) {
	if c.paths[idx] == nil && c.exp[idx] != nil {
		all := c.exp[idx].sorted()
		for i := 0; i < len(all); {
			j := i
			for j < len(all) && all[j].path == all[i].path {
				j++
			}
			c.paths[idx] = append(c.paths[idx], pathLabels{all[i].path, all[i:j]})
			i = j
		}
	}
	for _, p := range c.paths[idx] {
		switch {
		case pathUnder(p.path, sub):
			rel := relTo(p.path, sub)
			for _, s := range p.slots {
				f(rel, s.l)
			}
		case pathUnder(sub, p.path):
			extra := relTo(sub, p.path)
			for _, s := range p.slots {
				if s.l.Origin.Kind != OriginParam {
					f("", s.l)
					continue
				}
				k := specKey{s.l, extra}
				l, ok := c.spec[k]
				if !ok {
					l = c.a.w.specialize(s.l, extra)
					c.spec[k] = l
				}
				f("", l)
			}
		}
	}
}

// everyChain is a depth for read that keeps labels which differ only in their chain.
const everyChain = maxDepth + 1

// read returns what the caller passed at sub of argument idx, at paths cut to depth steps. Where the callee puts it
// keeps no more than that, so what lands on one path there with one key is one label here (the shortest chain).
func (c *substCtx) read(idx int, sub string, depth int) []given {
	k := readKey{idx, sub, depth}
	r, ok := c.reads[k]
	if ok {
		return r
	}
	seen := map[int]int{}
	c.at(idx, sub, func(path string, l *Label) {
		g := given{placed: placed{cut(path, depth), l}, n: joinedLen(l.hops, c.rec, nil)}
		gk := givenKey{g.path, keyOf(l)}
		id, ok := c.ids[gk]
		if !ok {
			id = len(c.ids)
			c.ids[gk] = id
		}
		g.id = id
		if i, ok := seen[id]; !ok || depth == everyChain {
			seen[id] = len(r)
			r = append(r, g)
		} else if g.n < r[i].n {
			r[i] = g
		}
	})
	c.reads[k] = r
	return r
}

// group is one call of offer's memory: a set of callee labels that differ only in which part of the arguments they
// stand for, so that a label of the caller gives the same label with each of them.
func (c *substCtx) group() { c.gen++ }

// offer reports whether label g of the caller, with a callee label whose chain adds n hops, can give the group
// something it has not been given yet: a new label or a shorter chain.
func (c *substCtx) offer(g given, n int) bool {
	c.a.w.pulse()
	for len(c.best) <= g.id {
		c.best = append(c.best, seenLen{})
	}
	b, n := &c.best[g.id], min(g.n+n, maxHops)
	if b.gen == c.gen && b.n <= n {
		return false
	}
	b.gen, b.n = c.gen, n
	return true
}

type seenLen struct{ gen, n int }

// added is how many hops a callee's chain adds after the hop of the call.
func (c *substCtx) added(l *Label) int {
	if l.hops != nil && l.hops.first.same(c.rec.file, c.rec.line, c.rec.note) {
		return l.hops.n - 1
	}
	return l.hops.length()
}

// add adds the combined label to a set, unless the set holds as good a label already.
func (c *substCtx) add(out *LabelSet, path string, m, l *Label) {
	c.a.combineInto(&c.scratch, m, l, c.keys)
	if old := out.m[trunc(path)][keyOf(&c.scratch)]; old != nil && old.hops.length() <= joinedLen(m.hops, c.rec, l.hops) {
		return
	}
	out.Add(path, c.combine(m, l))
}

// deliver records that the combined label reaches a sink, unless what is recorded is as good already.
func (c *substCtx) deliver(pm given, l *Label, pt *SinkPoint) {
	a := c.a
	c.a.combineInto(&c.scratch, pm.l, l, c.keys)
	if c.scratch.Cleaned&pt.Bit != 0 {
		return
	}
	// The other cases change the label on the way or keep every chain.
	if !a.forceVia && pt.Request == nil && pt.Bit != bitAlloc {
		n := joinedLen(pm.l.hops, c.rec, l.hops)
		switch c.scratch.Origin.Kind {
		case OriginSource:
			if !a.w.betterFlow(&c.scratch, n, pt) {
				return
			}
		case OriginParam:
			if old, ok := a.sum.Sinks[seKey{keyOf(&c.scratch), pt}]; ok && old.L.hops.length() <= n {
				return
			}
		}
	}
	a.deliver(c.combine(pm.l, l), pt, pm.path)
}

func (c *substCtx) combine(m, l *Label) *Label {
	k := [2]*Label{m, l}
	n, ok := c.comb[k]
	if !ok {
		n = &Label{}
		c.a.combineInto(n, m, l, c.keys)
		h, ok := c.pushed[m.hops]
		if !ok {
			h = push(m.hops, c.rec.file, c.rec.line, c.rec.note)
			c.pushed[m.hops] = h
		}
		n.hops = h.join(l.hops)
		c.comb[k] = n
	}
	return n
}

type labelGroup struct {
	path string
	k    lkey // without the origin
}

// subst replaces the parameter labels of a callee's label set by what the caller passed.
func (c *substCtx) subst(ls *LabelSet) *LabelSet {
	out := &LabelSet{}
	var order []labelGroup
	groups := map[labelGroup][]*Label{}
	ls.each(func(vp string, l *Label) {
		if l.Origin.Kind != OriginParam {
			n := *l
			n.hops = push(l.hops, c.rec.file, c.rec.line, c.rec.note)
			if l.kp != 0 {
				c.a.w.applyKey(&n, keyOfLabel(l, c.keys))
			}
			out.Add(vp, &n)
			return
		}
		g := labelGroup{vp, keyOf(l)}
		g.k.o = nil
		if _, ok := groups[g]; !ok {
			order = append(order, g)
		}
		groups[g] = append(groups[g], l)
	})
	for _, g := range order {
		c.group()
		depth := maxDepth - steps(g.path)
		for _, l := range groups[g] {
			if l.Origin.Index >= len(c.exp) {
				continue
			}
			n := c.added(l)
			for _, pm := range c.read(l.Origin.Index, l.Origin.Sub, depth) {
				if c.offer(pm, n) {
					c.add(out, joinPath(g.path, pm.path), pm.l, l)
				}
			}
		}
	}
	return out
}

type sinkGroup struct {
	pt *SinkPoint
	k  lkey // without the origin
}

// sinks delivers what the caller passed to the sinks the callee's parameters reach.
func (c *substCtx) sinks(sum *Summary, call ssa.CallInstruction, nargs int) {
	a := c.a
	var order []sinkGroup
	groups := map[sinkGroup][]*SinkEffect{}
	for _, e := range sum.sortedSinks() {
		g := sinkGroup{e.Pt, keyOf(e.L)}
		g.k.o = nil
		if _, ok := groups[g]; !ok {
			order = append(order, g)
		}
		groups[g] = append(groups[g], e)
	}
	for _, g := range order {
		c.group()
		for _, e := range groups[g] {
			idx := e.L.Origin.Index
			if idx >= len(c.exp) {
				continue
			}
			ssaArg := e.Pt.SSAArg
			if idx < nargs {
				ssaArg = idx
			}
			pt := a.w.relocate(e.Pt, call, a.fn, ssaArg)
			depth := 0 // where in the argument the data is counts only for these two (see fa.deliver)
			switch {
			case pt.Bit == bitAlloc: // its grade looks at every way to it, not only at the shortest
				depth = everyChain
			case pt.Request != nil || pt.Bit == bitModelWrite:
				depth = maxDepth
			}
			n := c.added(e.L)
			for _, pm := range c.read(idx, e.L.Origin.Sub, depth) {
				if depth == everyChain || c.offer(pm, n) {
					c.deliver(pm, e.L, pt)
				}
			}
		}
	}
}

func (a *fa) applyBody(c ssa.CallInstruction, t *ssa.Function, args []*Fact, argTypes []types.Type, valFact *Fact, res []*Fact) {
	if len(args) != len(t.Params) {
		a.unknownEffect(c, false, args, argTypes, res)
		return
	}
	// A callee whose analysis was stopped (tooBig) is an unknown call; only the sink effects it had found stay.
	bailed := a.w.bailed[t]
	if bailed {
		a.unknownEffect(c, false, args, argTypes, res)
	}
	if a.w.h.onSummary != nil {
		a.w.h.onSummary(a.fn, t)
	}
	sum := a.w.summary(t)
	all := make([]*Fact, len(args), len(args)+len(t.FreeVars))
	copy(all, args)
	for j := range t.FreeVars {
		all = append(all, a.freeVarFact(valFact, j))
	}
	exp := make([]*LabelSet, len(all))
	for i, f := range all {
		exp[i] = a.expand(f)
	}
	rec := a.hopAt(c, t)
	sc := a.newSubst(exp, rec)
	sc.keys = a.argKeys(c, len(all))
	for i := range sum.Results {
		if i < len(res) && !bailed {
			res[i].L.join(sc.subst(&sum.Results[i]))
		}
	}
	for _, p := range sum.sortedWrites() {
		if p >= len(all) {
			continue
		}
		ls := sc.subst(sum.Writes[p])
		var pt types.Type
		if p < len(t.Params) {
			pt = t.Params[p].Type()
		} else {
			pt = t.FreeVars[p-len(t.Params)].Type()
		}
		a.writeBack(all[p], pt, ls)
	}
	for _, g := range sum.sortedGlobals() {
		a.storeLabels(Loc{a.globalObj(g), ""}, sc.subst(sum.Globals[g]))
	}
	sc.sinks(sum, c, len(args))
}

// writeBack stores what a callee wrote below a parameter into what the caller passed. A pointer-like argument
// is written at its targets. A struct passed by value cannot be written itself, but the pointers inside it
// (a map, a slice, a *string field) can: the labels under each such path go to that path's targets.
func (a *fa) writeBack(f *Fact, t types.Type, ls *LabelSet) {
	if pointerish(t) {
		for _, loc := range a.ptrsOf(f) {
			a.storeLabels(loc, ls)
		}
		return
	}
	for _, q := range f.ptrPaths() {
		if q == "" {
			continue
		}
		sub := &LabelSet{}
		ls.each(func(p string, l *Label) {
			if pathUnder(p, q) {
				sub.Add(relTo(p, q), l)
			}
		})
		if sub.empty() {
			continue
		}
		for _, loc := range f.P[q].sorted() {
			a.storeLabels(loc, sub)
		}
	}
}

// deliver records that a label reaches a sink.
func (a *fa) deliver(l *Label, pt *SinkPoint, path string) {
	if a.forceVia {
		l = l.withFlags(true, false)
	}
	if l.Cleaned&pt.Bit != 0 {
		return
	}
	if pt.Request != nil {
		if l = requestLabel(pt, l, path); l == nil {
			return
		}
	}
	if pt.Bit == bitAlloc && a.w.allocClear(pt) {
		return // CLEAR: the value that reaches the sink is proven small (see alloc_prove.go)
	}
	if pt.Bit == bitModelWrite && path != "" {
		return // only the whole object counts: copying selected fields into another value is not a write of the request
	}
	switch l.Origin.Kind {
	case OriginSource:
		a.w.addFlow(l, pt)
	case OriginParam:
		a.sum.addSink(l, pt)
	}
}

func (a *fa) checkSink(pt *SinkPoint, f *Fact) {
	if f.empty() {
		return
	}
	a.expand(f).each(func(p string, l *Label) { a.deliver(l, pt, p) })
}

// closureArgs: a closure, method value or named function of the program that is given to a call without a body
// (gorm Transaction, sync.Once.Do) counts as called there, with what it captured. The parameters the library
// would supply carry nothing. In the alloc solve what it finds is at review level; in the main solve a flow keeps
// the confidence of a captured value. A closure kept in a struct, a map or a channel is not followed.
func (a *fa) closureArgs(c ssa.CallInstruction, args []*Fact) {
	a.followed = nil
	cc := c.Common()
	off := 0
	if cc.IsInvoke() {
		off = 1
	}
	for i, x := range cc.Args {
		if i+off >= len(args) {
			continue
		}
		var t *ssa.Function
		var slots []int // captured variables the other arguments' data is written to: none for a closure only this call uses
		switch v := x.(type) {
		case *ssa.MakeClosure:
			t, _ = v.Fn.(*ssa.Function)
			slots = sharedSlots(v, c)
		case *ssa.Function:
			if !a.w.alloc { // the alloc solve keeps to closures, as before
				t = v
			}
		}
		if t == nil || len(t.Blocks) == 0 {
			continue
		}
		if !a.w.alloc {
			if a.followed == nil {
				a.followed = map[int][]int{}
			}
			a.followed[i+off] = slots
		}
		cargs := make([]*Fact, len(t.Params))
		ctypes := make([]types.Type, len(t.Params))
		for j, p := range t.Params {
			cargs[j], ctypes[j] = &Fact{}, p.Type()
		}
		res := make([]*Fact, t.Signature.Results().Len())
		for j := range res {
			res[j] = &Fact{}
		}
		old := a.forceVia
		a.forceVia = a.w.alloc
		a.applyBody(c, t, cargs, ctypes, args[i+off], res)
		a.forceVia = old
	}
}

// sharedSlots: a closure that something else uses too (it is called on, stored or handed on) may be run by code that
// holds the data of the call's other arguments, so that data is written to what it captured -- but only to what the
// call's code could have written: a variable that holds a plain value (a string, a number, a struct of those). A
// variable that holds a pointer, map or slice (a handler's store, a config) is left alone, or everything read
// through it would turn tainted. A closure that only
// this call uses is run by the callee alone, which can hand it nothing but what the library supplies as parameters.
func sharedSlots(mc *ssa.MakeClosure, c ssa.CallInstruction) []int {
	shared := false
	if refs := mc.Referrers(); refs != nil {
		for _, r := range *refs {
			if r != ssa.Instruction(c) {
				shared = true
			}
		}
	}
	if !shared {
		return nil
	}
	var slots []int
	for j, b := range mc.Bindings {
		t := b.Type()
		switch b.(type) {
		case *ssa.Alloc, *ssa.FreeVar: // a captured variable is a cell: what matters is what the variable holds
			if pt, ok := types.Unalias(t).Underlying().(*types.Pointer); ok {
				t = pt.Elem()
			}
		}
		if !pointerish(t) {
			slots = append(slots, j)
		}
	}
	return slots
}

// ---- calls to functions without a body: the catalog ----

// noBody applies a call without a body. The numeric results of a call the catalog knows are cleaned for good
// (an integer parsed or counted from text); those of any other call are only cleaned as integer-typed values.
func (a *fa) noBody(c ssa.CallInstruction, id calleeID, args []*Fact, argTypes []types.Type, res []*Fact) {
	a.closureArgs(c, args)
	tmp := make([]*Fact, len(res))
	for i := range tmp {
		tmp[i] = &Fact{}
	}
	matched := a.applyNoBody(c, id, args, argTypes, tmp)
	a.followed = nil
	rt := a.resTypes(c)
	bound := a.resultBound(id)
	for i, f := range tmp {
		if matched && i < len(rt) && isNumericClean(rt[i]) {
			f = f.cleaned(numericClean)
		}
		if bound != 0 && i < len(rt) && isNumericClean(rt[i]) {
			f = f.cleaned(bound)
		}
		res[i].join(f)
	}
}

func (a *fa) applyNoBody(c ssa.CallInstruction, id calleeID, args []*Fact, argTypes []types.Type, res []*Fact) bool {
	matched := false
	if id.ok {
		off := 0
		if id.hasRecv {
			off = 1
		}
		t := &a.w.t.Taint
		for _, row := range t.MatchAll("sources", id.pkg, id.recv, id.name) {
			if row.Yields == "field" {
				continue
			}
			matched = true
			a.applySource(c, id, row, args, off, res)
		}
		for _, row := range t.MatchAll("sinks", id.pkg, id.recv, id.name) {
			matched = true
			a.applySink(c, id, row, args, off)
		}
		// Writes through a writer that may wrap a response writer. Unlike a catalog row these do not count as a
		// match: the call still has its effect on the writer (the unknown call), as before.
		for _, row := range writerSinks(id) {
			a.applySink(c, id, row, args, off)
		}
		if a.applyObjectSinks(c, id, args, off) {
			matched = true
		}
		sanitized := false
		for _, row := range t.MatchAll("sanitizers", id.pkg, id.recv, id.name) {
			matched, sanitized = true, true
			a.applySanitizer(id, row, args, res)
		}
		// A sanitizer decides what reaches the result: a package-wide propagator must not add the data back
		// uncleaned.
		if props := t.MatchAll("propagators", id.pkg, id.recv, id.name); len(props) > 0 && !sanitized && a.requestBuilder(c, id, args, argTypes, res) {
			matched = true
		} else if len(props) > 0 && !sanitized {
			matched = true
			a.propagate(c, id, args, argTypes, res)
			a.nameKeyedCall(c, id, res)
		}
		for _, row := range t.MatchAll("identity", id.pkg, id.recv, id.name) {
			matched = true
			a.applyIdentity(c, id, row, args, off, res)
		}
		if !matched && id.hasRecv && strings.HasPrefix(id.pkg, "github.com/valyala/fasthttp") {
			// Whatever is read through a request object of fasthttp is as tainted as the object.
			matched = true
			if len(args) > 0 {
				all := a.collapse(args[0])
				for _, r := range res {
					r.join(all.cleaned(0))
				}
			}
		}
	}
	if !matched {
		a.unknownEffect(c, id.stub, args, argTypes, res)
	}
	return matched
}

// nameKeyedCall names what Values.Get and Header.Get read: the constant key (or the key parameter a caller may
// make constant) is the name of the source. The key is the argument after the receiver.
func (a *fa) nameKeyedCall(c ssa.CallInstruction, id calleeID, res []*Fact) {
	if !id.hasRecv {
		return
	}
	switch id.pkg + "." + id.recv + "." + id.name {
	case "net/url.Values.Get", "net/http.Header.Get", "net/http.Header.Values", "net/textproto.MIMEHeader.Get", "net/textproto.MIMEHeader.Values":
	default:
		return
	}
	cc := c.Common()
	if cc.IsInvoke() || len(cc.Args) < 2 {
		return
	}
	for _, r := range res {
		*r = *a.keyed(r, cc.Args[1])
	}
}

func (a *fa) resTypes(c ssa.CallInstruction) []types.Type {
	rt := c.Common().Signature().Results()
	out := make([]types.Type, rt.Len())
	for i := range out {
		out[i] = rt.At(i).Type()
	}
	return out
}

func (a *fa) keyName(row tables.Row, args []*Fact, off int, c ssa.CallInstruction) *string {
	if row.KeyArg == nil {
		return nil
	}
	common := c.Common()
	i := *row.KeyArg
	if !common.IsInvoke() {
		i += off // a static method call lists the receiver among its arguments
	}
	if i < 0 || i >= len(common.Args) {
		return nil
	}
	if s, ok := constString(common.Args[i]); ok {
		return &s
	}
	return nil
}

func (a *fa) applySource(c ssa.CallInstruction, id calleeID, row tables.Row, args []*Fact, off int, res []*Fact) {
	if cc := c.Common(); id.hasRecv && id.pkg == "net/http" && id.recv == "Request" && !cc.IsInvoke() && len(cc.Args) > 0 &&
		a.fromResponseRequest(cc.Args[0], 0) {
		row.Kind = "outbound" // read from the request a client sent, see fromResponseRequest
	}
	l := a.w.sourceLabel(row.Kind, id.api, c, a.fn, a.keyName(row, args, off, c), id.stub, row)
	switch {
	case row.Yields == "result" || row.Yields == "":
		for i, t := range a.resTypes(c) {
			if !isErrorType(t) {
				res[i].L.Add("", l)
			}
		}
	case strings.HasPrefix(row.Yields, "arg:"):
		n, err := strconv.Atoi(row.Yields[4:])
		if err != nil || n+off >= len(args) {
			return
		}
		ls := &LabelSet{}
		ls.Add("", l)
		for _, loc := range a.ptrsOf(args[n+off]) {
			a.storeLabels(loc, ls)
		}
	}
}

func (a *fa) applyIdentity(c ssa.CallInstruction, id calleeID, row tables.Row, args []*Fact, off int, res []*Fact) {
	l := &Label{Origin: a.w.identityOrigin(row, id.api, c, a.fn), Stub: id.stub, Cleaned: a.w.baseClean()}
	switch {
	case row.Yields == "result" || row.Yields == "":
		for i, t := range a.resTypes(c) {
			if !isErrorType(t) {
				res[i].L.Add("", l)
			}
		}
	case strings.HasPrefix(row.Yields, "arg:"):
		n, err := strconv.Atoi(row.Yields[4:])
		if err != nil || n+off >= len(args) {
			return
		}
		ls := &LabelSet{}
		ls.Add("", l)
		for _, loc := range a.ptrsOf(args[n+off]) {
			a.storeLabels(loc, ls)
		}
	}
}

func (a *fa) applySink(c ssa.CallInstruction, id calleeID, row tables.Row, args []*Fact, off int) {
	bit := classBit(row.Class)
	if bit == 0 || a.w.alloc != (bit == bitAlloc) {
		return // the main solve has no alloc sinks, the alloc solve has nothing else
	}
	if row.When == whenLimitArg {
		a.applyLimitArg(c, id, row, args, off)
		return
	}
	check := func(pos, disp int) {
		if pos < 0 || pos >= len(args) {
			return
		}
		pt := a.w.sinkPoint(a.fn, c, row, bit, id.api, disp, pos, id.stub)
		if bit == bitAlloc && pt.Val == nil {
			pt.Val, _ = operandOf(c.Common(), pos)
		}
		if row.Class == "ssrf" {
			pt.Request = requestPkg(c, pos)
		}
		a.checkSink(pt, args[pos])
	}
	for _, ai := range row.Args {
		switch {
		case ai >= 0:
			check(off+ai, ai)
		case id.variadic:
			check(off+id.nparams-1, id.nparams-1)
		default:
			for k := 0; off+k < len(args); k++ {
				check(off+k, k)
			}
		}
	}
	if row.RecvTainted && id.hasRecv {
		check(0, -2)
	}
}

func (a *fa) applySanitizer(id calleeID, row tables.Row, args []*Fact, res []*Fact) {
	all := &Fact{}
	for _, f := range args {
		all.join(a.collapse(f))
	}
	cleans := classesOf(row.Cleans)
	idx := 0
	if row.Result != nil {
		idx = *row.Result
	}
	for i, r := range res {
		f := all.withFlags(false, id.stub)
		if i == idx {
			f = f.cleaned(cleans)
		}
		r.join(f)
	}
}

// withFlags returns a copy of a root-level fact whose labels carry the flags.
func (f *Fact) withFlags(unknown, stub bool) *Fact {
	if f.empty() || (!unknown && !stub) {
		return f
	}
	out := &Fact{P: f.P}
	f.L.each(func(p string, l *Label) { out.L.Add(p, l.withFlags(unknown, stub)) })
	return out
}

// propagate: every argument and the receiver flow into the results and into the targets of pointer arguments.
func (a *fa) propagate(c ssa.CallInstruction, id calleeID, args []*Fact, argTypes []types.Type, res []*Fact) {
	all := &Fact{}
	for _, f := range args {
		all.join(a.collapse(f))
	}
	fin := func(x *Fact) *Fact {
		x = a.restoreFor(x, argTypes).withFlags(false, id.stub)
		// An unescape or decode gives back what its paired escape cleaned.
		switch id.pkg {
		case "html":
			x = x.uncleaned(classesOf([]string{"xss_html", "xss_text_template", "xss_write"}))
		case "net/url":
			x = x.uncleaned(classesOf([]string{"ssrf", "redirect"}))
		}
		return x
	}
	a.flowInto(c, fin(all), args, argTypes, res, fin)
}

// followedAll is what a call without a body hands a closure that closureArgs applied as called: the data of the
// call's other arguments, except what a global object holds. A global shared by handlers (a sync.Once, a mux)
// keeps the data of every handler that used it, and that must not reach the variables this closure captured.
func (a *fa) followedAll(args []*Fact, fin func(*Fact) *Fact) *Fact {
	all := &Fact{}
	for _, f := range args {
		if pointsToGlobal(f) {
			continue
		}
		all.join(a.collapse(f))
	}
	return fin(all)
}

func pointsToGlobal(f *Fact) bool {
	for _, s := range f.P {
		for loc := range s {
			if loc.O.kind == objGlobal {
				return true
			}
		}
	}
	return false
}

func (a *fa) flowInto(c ssa.CallInstruction, all *Fact, args []*Fact, argTypes []types.Type, res []*Fact, fin func(*Fact) *Fact) {
	rts := a.resTypes(c)
	for i, r := range res {
		r.join(all)
		if i < len(rts) {
			a.valueResult(c, i, r, rts[i], args, argTypes)
		}
	}
	if all.empty() {
		return
	}
	for i, f := range args {
		if i >= len(argTypes) {
			continue
		}
		put := all
		if slots, ok := a.followed[i]; ok {
			// a closure that was applied as called (closureArgs) gets what the other arguments hold, but not
			// what a global object holds (a shared sync.Once keeps the data of every handler), and only in the
			// captured variables sharedSlots names
			if len(slots) == 0 {
				continue
			}
			put = a.followedAll(args, fin)
			if put.empty() {
				continue
			}
			for _, loc := range f.P[""].sorted() {
				for _, j := range slots {
					a.storeFact(Loc{loc.O, joinPath(loc.Path, "fv"+strconv.Itoa(j))}, put)
				}
			}
			continue
		}
		if pointerish(argTypes[i]) {
			// A pointer whose target is unknown is skipped: nothing could read the store back.
			for _, loc := range f.P[""].sorted() {
				if a.readsBuiltURL(c, loc) {
					continue
				}
				a.storeFact(loc, put)
			}
			continue
		}
		// A struct passed by value shares what its pointer fields point at.
		for _, q := range f.ptrPaths() {
			for _, loc := range f.P[q].sorted() {
				a.storeFact(loc, put)
			}
		}
	}
}

// valueResult keeps a reflect.Value tied to what it was made from: a result that is a reflect.Value, or made
// from one, points where the arguments point; a Value with no origin (reflect.New) gets an object of its own.
func (a *fa) valueResult(c ssa.CallInstruction, i int, r *Fact, rt types.Type, args []*Fact, argTypes []types.Type) {
	resValue := isReflectValue(rt)
	hasPtr := false
	for j, f := range args {
		if j >= len(argTypes) || !pointerish(rt) || !pointerish(argTypes[j]) || !(resValue || isReflectValue(argTypes[j])) {
			continue
		}
		for _, loc := range f.P[""].sorted() {
			r.addPtr("", loc)
			hasPtr = true
		}
	}
	if call, ok := c.(*ssa.Call); ok && resValue && !hasPtr && len(r.P[""]) == 0 {
		r.addPtr("", Loc{a.allocObj(call, i+1), ""})
	}
}

// unknownEffect: a call nothing is known about passes its arguments and receiver to its results and to what
// its pointer arguments point to, marked via_unknown.
func (a *fa) unknownEffect(c ssa.CallInstruction, stub bool, args []*Fact, argTypes []types.Type, res []*Fact) {
	all := &Fact{}
	for _, f := range args {
		all.join(a.collapse(f))
	}
	a.flowInto(c, a.restoreFor(all, argTypes).withFlags(true, stub), args, argTypes, res, func(x *Fact) *Fact { return a.restoreFor(x, argTypes).withFlags(true, stub) })
}

// restoreFor undoes the soft cleaning of integer-typed data that goes through a call that could turn it back
// into text (fmt.Sprintf("%c", n)). Calls that only take strings cannot.
func (a *fa) restoreFor(all *Fact, argTypes []types.Type) *Fact {
	for _, t := range argTypes {
		if !isStringType(t) {
			return all.restored()
		}
	}
	return all
}
