package taint

import (
	"fmt"
	"sort"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/appsec-review/go-ir/internal/facts"
	"github.com/appsec-review/go-ir/internal/ssair"
	"github.com/appsec-review/go-ir/internal/tables"
)

// emitter holds what the sink conditions need.
type emitter struct {
	r *ssair.Result
	t *tables.Tables
	w *world // only to name callees (the world of the run is gone)
}

func newEmitter(r *ssair.Result, t *tables.Tables) *emitter {
	return &emitter{r: r, t: t, w: &world{r: r, t: t}}
}

// undecided is what a flow gets when its condition cannot be read: the flow stays, with the field that says
// why.
func undecided(f *Flow) decision {
	switch f.When {
	case whenHTMLResp:
		return decision{detail: detailCTUnk}
	case whenLocation, whenIface:
		return decision{via: true}
	case whenWriter:
		if htmlChecked(f) {
			return decision{detail: detailCTUnk}
		}
	}
	return decision{}
}

// htmlChecked reports whether a response_writer row also has to pass html_response: the writes through an
// io.Writer argument (fmt.Fprint*, io.WriteString), not the template executions.
func htmlChecked(f *Flow) bool {
	return f.Row.When == whenWriter && f.Row.WriterArg != nil && f.Class == "xss_write"
}

// decide applies the sink condition of a flow. It never panics: a failure keeps the flow.
func (e *emitter) decide(f *Flow) (d decision) {
	defer func() {
		if rec := recover(); rec != nil {
			d = undecided(f)
		}
	}()
	switch f.When {
	case "", whenAlways:
		return decision{}
	}
	c, ok := e.site(f)
	if !ok {
		return undecided(f)
	}
	switch f.When {
	case whenString:
		return c.stringOnly()
	case whenMapKeys:
		return c.mapKeys()
	case whenSelectCol:
		return c.selectColumns()
	case whenShell:
		return c.shellAware()
	case whenLocation:
		return c.locationHeader()
	case whenNoSQL:
		return c.nosqlFilter()
	case whenIface:
		return c.interfaceTarget()
	case whenHTMLResp:
		return c.htmlResponse()
	case whenWriter:
		wd := c.writerDecision()
		if wd.drop {
			return wd
		}
		if htmlChecked(f) {
			d := c.htmlResponse()
			d.via = d.via || wd.via
			return d
		}
		return wd
	}
	return decision{}
}

// Emit turns the flows of a run into fact flows: it applies the sink condition of every flow, drops those whose
// condition is proven not to hold, and sorts the rest by sink file, sink line, class, source file and source
// line (ties keep the engine's total order).
func Emit(r *ssair.Result, res *Result, t *tables.Tables) []facts.Flow {
	e := newEmitter(r, t)
	out := make([]facts.Flow, 0, len(res.Flows))
	for i := range res.Flows {
		f := &res.Flows[i]
		d := e.decide(f)
		if d.drop {
			continue
		}
		hops := make([]facts.Hop, len(f.Hops))
		copy(hops, f.Hops)
		ff := facts.Flow{
			Class: f.Class, Source: f.Source, Sink: f.Sink, Hops: hops, Resolution: f.Resolution,
			ViaUnknown: f.ViaUnknown || d.via,
		}
		if d.detail == "" {
			d.detail = f.Detail
		}
		if d.detail != "" {
			s := d.detail
			ff.Detail = &s
		}
		out = append(out, ff)
	}
	SortFlows(out)
	return out
}

// SortFlows orders fact flows by sink file, sink line, class, source file and source line. The sort is stable,
// so flows that tie keep their order.
func SortFlows(out []facts.Flow) {
	sort.SliceStable(out, func(i, j int) bool {
		a, b := &out[i], &out[j]
		if a.Sink.File != b.Sink.File {
			return a.Sink.File < b.Sink.File
		}
		if a.Sink.Line != b.Sink.Line {
			return a.Sink.Line < b.Sink.Line
		}
		if a.Class != b.Class {
			return a.Class < b.Class
		}
		if a.Source.File != b.Source.File {
			return a.Source.File < b.Source.File
		}
		return a.Source.Line < b.Source.Line
	})
}

// LimitAll adds every declared function to the limited list with the reason and adds one note. It is for a
// failure of a later stage (the object facts) that cannot say which functions it covered.
func LimitAll(r *ssair.Result, out Output, reason, text string) Output {
	var lim []facts.LimitedFunction
	for _, d := range r.Declarations() {
		lim = append(lim, facts.LimitedFunction{Function: d.ID, File: d.File, StartLine: d.StartLine, EndLine: d.EndLine, Reason: reason})
	}
	lim = append(lim, ssair.PackageInitLimited(r, reason)...)
	out.Limited = mergeLimited(out.Limited, lim)
	out.Notes = append(out.Notes, limitNote(r, reason, lim, text))
	return out
}

// Options configures Analyze.
type Options struct {
	Budget Budget
	// BeforeAnalyze, when set, runs before each function is analysed (n counts from 1). Tests use it to
	// inject a fault; it is a per-call value, never shared.
	BeforeAnalyze func(fn *ssa.Function, n int)
}

// Output is what Analyze adds to the fact document.
type Output struct {
	Flows   []facts.Flow
	Limited []facts.LimitedFunction
	Notes   []string
	// Result is the engine's own result (nil when the run failed outside the engine): the object package reads
	// the object flows and the labels of values from it.
	Result *Result
}

// Analyze runs the taint engine and Emit under a guard. A budget that runs out or a panic keeps the flows
// already found, lists every unfinished function and its callers as limited, and adds one note; it never
// fails the caller.
func Analyze(r *ssair.Result, t *tables.Tables, o Options) (out Output) {
	var res *Result
	defer func() {
		if rec := recover(); rec != nil {
			// A failure outside the engine's own guard: nothing is trusted, every declaration is limited.
			out = failedAll(r, "analysis failed", firstLine(rec))
		}
	}()
	res = run(r, t, o.Budget, hooks{beforeAnalyze: o.BeforeAnalyze})
	out.Result = res
	out.Flows = Emit(r, res, t)
	out.Limited = mergeLimited(r.Limited, res.Limited)
	if len(res.Limited) > 0 {
		reason := res.Limited[0].Reason
		out.Notes = append(out.Notes, limitNote(r, reason, res.Limited, res.Panic))
	}
	return out
}

func failedAll(r *ssair.Result, reason, text string) Output {
	var lim []facts.LimitedFunction
	for _, d := range r.Declarations() {
		lim = append(lim, facts.LimitedFunction{Function: d.ID, File: d.File, StartLine: d.StartLine, EndLine: d.EndLine, Reason: reason})
	}
	lim = append(lim, ssair.PackageInitLimited(r, reason)...)
	lim = mergeLimited(r.Limited, lim)
	return Output{Limited: lim, Notes: []string{limitNote(r, reason, lim, text)}}
}

// limitNote names the packages of the limited functions.
func limitNote(r *ssair.Result, reason string, lim []facts.LimitedFunction, text string) string {
	pkgs := map[string]bool{}
	var paths []string
	for _, sp := range r.Packages {
		paths = append(paths, sp.Pkg.Path())
	}
	for _, lf := range lim {
		if lf.Reason != reason {
			continue
		}
		best := ""
		id := strings.TrimPrefix(lf.Function, "(")
		for _, p := range paths {
			if strings.HasPrefix(id, p+".") && len(p) > len(best) {
				best = p
			}
		}
		if best == "" {
			best = "(unknown package)"
		}
		pkgs[best] = true
	}
	names := make([]string, 0, len(pkgs))
	for p := range pkgs {
		names = append(names, p)
	}
	sort.Strings(names)
	note := fmt.Sprintf("taint %s in: %s", strings.TrimPrefix(reason, "taint "), strings.Join(names, ", "))
	if text != "" {
		note += " (" + text + ")"
	}
	return note
}

// mergeLimited joins two lists of limited functions, sorted, one entry per function and file.
func mergeLimited(a, b []facts.LimitedFunction) []facts.LimitedFunction {
	seen := map[string]bool{}
	var out []facts.LimitedFunction
	for _, l := range [][]facts.LimitedFunction{a, b} {
		for _, f := range l {
			k := f.Function + "@" + f.File
			if seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, f)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		x, y := out[i], out[j]
		if x.File != y.File {
			return x.File < y.File
		}
		if x.StartLine != y.StartLine {
			return x.StartLine < y.StartLine
		}
		return x.Function < y.Function
	})
	return out
}
