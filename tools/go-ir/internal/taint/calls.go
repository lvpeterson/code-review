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
			a.applyNoBody(c, a.w.identify(t), args, argTypes, res)
		}
	}
	if len(site.targets) == 0 {
		var id calleeID
		if common.IsInvoke() {
			id = a.w.identifyObj(common.Method)
		}
		a.applyNoBody(c, id, args, argTypes, res)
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
	default:
		for i := range res {
			a.setTuple(call, i, a.materialize(call, i, res[i], rt.At(i).Type()))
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

// readAtSub returns the labels of a parameter's contents at path sub, positioned relative to it.
func (a *fa) readAtSub(ls *LabelSet, sub string) []placed {
	var out []placed
	ls.each(func(q string, m *Label) {
		switch {
		case pathUnder(q, sub):
			out = append(out, placed{relTo(q, sub), m})
		case pathUnder(sub, q):
			out = append(out, placed{"", a.w.specialize(m, relTo(sub, q))})
		}
	})
	return out
}

func (a *fa) combine(m, l *Label, rec hopRec) *Label {
	nl := &Label{Origin: m.Origin, Cleaned: m.Cleaned | l.Cleaned, ViaUnknown: m.ViaUnknown || l.ViaUnknown, Stub: m.Stub || l.Stub, hops: m.hops}
	nl.hops = push(nl.hops, rec.file, rec.line, rec.note)
	for _, h := range l.hops.forward() {
		nl.hops = push(nl.hops, h.file, h.line, h.note)
	}
	return nl
}

// subst replaces the parameter labels of a callee's label set by what the caller passed.
func (a *fa) subst(ls *LabelSet, exp []*LabelSet, rec hopRec) *LabelSet {
	out := &LabelSet{}
	ls.each(func(vp string, l *Label) {
		if l.Origin.Kind != OriginParam {
			n := *l
			n.hops = push(l.hops, rec.file, rec.line, rec.note)
			out.Add(vp, &n)
			return
		}
		if l.Origin.Index >= len(exp) {
			return
		}
		for _, pm := range a.readAtSub(exp[l.Origin.Index], l.Origin.Sub) {
			out.Add(joinPath(vp, pm.path), a.combine(pm.l, l, rec))
		}
	})
	return out
}

func (a *fa) applyBody(c ssa.CallInstruction, t *ssa.Function, args []*Fact, argTypes []types.Type, valFact *Fact, res []*Fact) {
	if len(args) != len(t.Params) {
		a.unknownEffect(c, false, args, argTypes, res)
		return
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
	for i := range sum.Results {
		if i < len(res) {
			res[i].L.join(a.subst(&sum.Results[i], exp, rec))
		}
	}
	for _, p := range sum.sortedWrites() {
		if p >= len(all) {
			continue
		}
		ls := a.subst(sum.Writes[p], exp, rec)
		for _, loc := range a.ptrsOf(all[p]) {
			a.storeLabels(loc, ls)
		}
	}
	for _, g := range sum.sortedGlobals() {
		a.storeLabels(Loc{a.globalObj(g), ""}, a.subst(sum.Globals[g], exp, rec))
	}
	for _, e := range sum.sortedSinks() {
		idx := e.L.Origin.Index
		if idx >= len(exp) {
			continue
		}
		for _, pm := range a.readAtSub(exp[idx], e.L.Origin.Sub) {
			a.deliver(a.combine(pm.l, e.L, rec), e.Pt)
		}
	}
}

// deliver records that a label reaches a sink.
func (a *fa) deliver(l *Label, pt *SinkPoint) {
	if l.Cleaned&pt.Bit != 0 {
		return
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
	a.expand(f).each(func(_ string, l *Label) { a.deliver(l, pt) })
}

// ---- calls to functions without a body: the catalog ----

func (a *fa) applyNoBody(c ssa.CallInstruction, id calleeID, args []*Fact, argTypes []types.Type, res []*Fact) {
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
		sanitized := false
		for _, row := range t.MatchAll("sanitizers", id.pkg, id.recv, id.name) {
			matched, sanitized = true, true
			a.applySanitizer(id, row, args, res)
		}
		// A sanitizer decides what reaches the result: a package-wide propagator must not add the data back
		// uncleaned.
		if props := t.MatchAll("propagators", id.pkg, id.recv, id.name); len(props) > 0 && !sanitized {
			matched = true
			a.propagate(id.stub, args, argTypes, res)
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
	l := a.w.sourceLabel(row.Kind, id.api, c, a.fn, a.keyName(row, args, off, c), id.stub)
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
	l := &Label{Origin: a.w.identityOrigin(row, id.api, c, a.fn), Stub: id.stub}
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
	if bit == 0 {
		return
	}
	check := func(pos, disp int) {
		if pos < 0 || pos >= len(args) {
			return
		}
		pt := a.w.sinkPoint(a.fn, c, row, bit, id.api, disp, pos, id.stub)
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
func (a *fa) propagate(stub bool, args []*Fact, argTypes []types.Type, res []*Fact) {
	all := &Fact{}
	for _, f := range args {
		all.join(a.collapse(f))
	}
	all = all.withFlags(false, stub)
	a.flowInto(all, args, argTypes, res)
}

func (a *fa) flowInto(all *Fact, args []*Fact, argTypes []types.Type, res []*Fact) {
	if all.empty() {
		return
	}
	for _, r := range res {
		r.join(all)
	}
	for i, f := range args {
		if i < len(argTypes) && pointerish(argTypes[i]) {
			// A pointer whose target is unknown is skipped: nothing could read the store back.
			for _, loc := range f.P[""].sorted() {
				a.storeFact(loc, all)
			}
		}
	}
}

// unknownEffect: a call nothing is known about passes its arguments and receiver to its results and to what
// its pointer arguments point to, marked via_unknown.
func (a *fa) unknownEffect(c ssa.CallInstruction, stub bool, args []*Fact, argTypes []types.Type, res []*Fact) {
	all := &Fact{}
	for _, f := range args {
		all.join(a.collapse(f))
	}
	a.flowInto(all.withFlags(true, stub), args, argTypes, res)
}
