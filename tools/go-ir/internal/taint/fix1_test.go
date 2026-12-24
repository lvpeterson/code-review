package taint

import (
	"encoding/json"
	"sort"
	"strings"
	"testing"
)

const fix1GoMod = "module example.test/fix1\n\ngo 1.26\n"

// fix1Loaded builds the fix round 1 module once for the test binary (tests run one after another).
var fix1Loaded struct{ l *loaded }

func fix1Module(t *testing.T) *loaded {
	t.Helper()
	if fix1Loaded.l == nil {
		files := map[string]string{"go.mod": fix1GoMod}
		for _, c := range fix1Cases() {
			for n, body := range c.files {
				files["cases/"+c.name+"/"+n] = body
			}
		}
		fix1Loaded.l = buildModule(t, "fix1", files, Budget{})
	}
	return fix1Loaded.l
}

func TestFix1Flows(t *testing.T) {
	l := fix1Module(t)
	if len(l.r.Limited) != 0 {
		t.Fatalf("limited by the build: %v %v", l.r.Limited, l.prog.Diagnostics)
	}
	if l.res.Panic != "" || len(l.res.Limited) != 0 {
		t.Fatalf("panic %q limited %v", l.res.Panic, l.res.Limited)
	}
	for _, c := range fix1Cases() {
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

// I-2: the sink of a flow through a wrapper has a file, a line and the user's function.
func TestFix1WrapperSinkPosition(t *testing.T) {
	l := fix1Module(t)
	n := 0
	for _, f := range l.res.Flows {
		if !strings.HasPrefix(f.Source.File, "cases/i2wrapper/") {
			continue
		}
		n++
		if f.Sink.File == "" || f.Sink.Line == 0 {
			t.Errorf("sink without a position: %+v", f.Sink)
		}
		if f.Sink.Function == nil || !strings.HasPrefix(*f.Sink.Function, "example.test/fix1/cases/i2wrapper.") {
			t.Errorf("sink function = %v", f.Sink.Function)
		}
		if f.SinkFn == nil || f.SinkFn.Synthetic != "" {
			t.Errorf("SinkFn is not the user's function: %v", f.SinkFn)
		}
		if f.Site == nil || !f.Site.Pos().IsValid() {
			t.Errorf("flow site has no position")
		}
	}
	if n != 3 {
		t.Errorf("flows from the wrapper cases = %d, want 3", n)
	}
}

func flowDump(t *testing.T, r *Result) string {
	t.Helper()
	b, err := json.Marshal(r.Flows)
	if err != nil {
		t.Fatal(err)
	}
	lim, _ := json.Marshal(r.Limited)
	return string(b) + string(lim)
}

// I-3: flows come out in one fixed order, also when four sources sit on one sink line.
func TestFix1FlowOrderIsTotal(t *testing.T) {
	l := fix1Module(t)
	var names []string
	for _, f := range l.res.Flows {
		if strings.HasPrefix(f.Sink.File, "cases/i3order/") {
			if f.Source.Name == nil {
				t.Fatalf("source without a name")
			}
			names = append(names, *f.Source.Name)
		}
	}
	if strings.Join(names, ",") != "a,b,c,d" {
		t.Errorf("order of the four sources = %v, want a,b,c,d", names)
	}
	first := flowDump(t, l.res)
	for i := 0; i < 40; i++ {
		if got := flowDump(t, Run(l.r, l.tb, Budget{})); got != first {
			t.Fatalf("run %d differs from the first run", i+1)
		}
	}
}

func idsOf(res *Result) []string {
	var out []string
	for _, lf := range res.Limited {
		out = append(out, lf.Function)
	}
	sort.Strings(out)
	return out
}
