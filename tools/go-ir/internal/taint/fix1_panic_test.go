package taint

import (
	"testing"

	"golang.org/x/tools/go/ssa"
)

// I-9b: a panic in the middle of the solve (injected through a per-run hook) is contained: the run reports
// it, every function that did not finish is listed as "analysis failed", no function is clean by omission,
// and the flows found before it are among those of the full run.
func TestFix1PanicMidSolve(t *testing.T) {
	l := fix1Module(t)
	total := 0
	run(l.r, l.tb, Budget{}, hooks{beforeAnalyze: func(_ *ssa.Function, n int) { total = n }})
	if total < 20 {
		t.Fatalf("only %d analyses: the test would be trivial", total)
	}
	full := map[string]bool{}
	for _, k := range gotKeys(l.res, "") {
		full[k] = true
	}
	sawFlows, sawPartial := false, false
	for _, k := range []int{1, 2, total / 4, total / 2, 3 * total / 4, total - 1, total} {
		var victim *ssa.Function
		res := run(l.r, l.tb, Budget{}, hooks{beforeAnalyze: func(fn *ssa.Function, n int) {
			if n == k {
				victim = fn
				panic("injected fault")
			}
		}})
		if victim == nil {
			t.Fatalf("k=%d: the hook never fired", k)
		}
		if res.Panic != "injected fault" {
			t.Errorf("k=%d: Panic = %q", k, res.Panic)
		}
		lim := map[string]bool{}
		for _, lf := range res.Limited {
			if lf.Reason != "analysis failed" {
				t.Errorf("k=%d: %s has reason %q", k, lf.Function, lf.Reason)
			}
			lim[lf.Function] = true
		}
		if id, _ := l.r.DeclID(victim); id != "" && !lim[id] {
			t.Errorf("k=%d: the function that panicked (%s) is not listed", k, id)
		}
		for _, fn := range l.r.Funcs {
			id, _ := l.r.DeclID(fn)
			if id == "" || lim[id] {
				continue
			}
			if fn == victim || res.Facts.m[fn] == nil {
				t.Errorf("k=%d: %s is neither analysed nor listed", k, fn)
			}
		}
		for _, key := range gotKeys(res, "") {
			if !full[key] {
				t.Errorf("k=%d: flow not in the full run: %s", k, key)
			}
		}
		if len(res.Flows) > 0 {
			sawFlows = true
			if len(lim) > 0 {
				sawPartial = true
			}
		}
		if k == 1 && len(res.Flows) != 0 {
			t.Errorf("k=1: %d flows before anything was analysed", len(res.Flows))
		}
	}
	if !sawFlows || !sawPartial {
		t.Errorf("no panic point gave both flows and limited functions (flows %v, partial %v)", sawFlows, sawPartial)
	}
}
