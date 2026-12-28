package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/tools/go/ssa"
)

func hermeticEnv(t *testing.T) {
	t.Helper()
	t.Setenv("GOPROXY", "off")
	t.Setenv("GOTOOLCHAIN", "local")
	t.Setenv("GOFLAGS", "")
	t.Setenv("GOENV", "off")
	t.Setenv("GOMODCACHE", t.TempDir())
}

func factsFor(t *testing.T, app string, extra []string, fault func(*ssa.Function, int)) (int, map[string]json.RawMessage) {
	t.Helper()
	hermeticEnv(t)
	root, err := filepath.Abs(filepath.Join("..", "..", "tests", "fixtures", "go", "apps", app))
	if err != nil {
		t.Fatal(err)
	}
	tables, err := filepath.Abs(filepath.Join("..", "..", "languages", "go", "data", "go_tables.json"))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	args := append([]string{"--root", root, "--tables", tables}, extra...)
	code := runFactsTo(&buf, args, fault)
	if code != 0 {
		return code, nil
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("output is not JSON: %v", err)
	}
	return code, doc
}

func arr(t *testing.T, doc map[string]json.RawMessage, key string) []json.RawMessage {
	t.Helper()
	var out []json.RawMessage
	if err := json.Unmarshal(doc[key], &out); err != nil || doc[key] == nil || strings.TrimSpace(string(doc[key])) == "null" {
		t.Fatalf("%s is not an array: %s", key, doc[key])
	}
	return out
}

func notesStartingWith(t *testing.T, doc map[string]json.RawMessage, prefix string) int {
	var notes []string
	if err := json.Unmarshal(doc["notes"], &notes); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, s := range notes {
		if strings.HasPrefix(s, prefix) {
			n++
		}
	}
	return n
}

// The same routes, routers, middleware and root wrappers whatever happens to the taint analysis.
func sameRouteFacts(t *testing.T, a, b map[string]json.RawMessage) {
	t.Helper()
	for _, k := range []string{"routers", "routes", "middleware_uses", "root_wrappers", "functions", "modules"} {
		if string(a[k]) != string(b[k]) {
			t.Errorf("%s differ", k)
		}
	}
}

func TestFlowsAreEmittedAndOutputIsStable(t *testing.T) {
	code, doc := factsFor(t, "taint_sinks", nil, nil)
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	flows := arr(t, doc, "flows")
	raw, err := os.ReadFile(filepath.Join("..", "..", "tests", "fixtures", "go", "apps", "taint_sinks", "expected_flows.json"))
	if err != nil {
		t.Fatal(err)
	}
	var want []json.RawMessage
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	if len(flows) != len(want) || len(flows) < 20 {
		t.Errorf("%d flows, expected_flows.json has %d", len(flows), len(want))
	}
	if len(arr(t, doc, "limited_functions")) != 0 {
		t.Errorf("limited: %s", doc["limited_functions"])
	}
	_, again := factsFor(t, "taint_sinks", nil, nil)
	if string(doc["flows"]) != string(again["flows"]) {
		t.Error("flows differ between two runs")
	}
}

func TestStepBudgetKeepsRoutesAndExitsZero(t *testing.T) {
	_, full := factsFor(t, "taint_sinks", nil, nil)
	code, doc := factsFor(t, "taint_sinks", []string{"--taint-steps", "1"}, nil)
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	sameRouteFacts(t, full, doc)
	if len(arr(t, doc, "routes")) == 0 {
		t.Error("no routes")
	}
	if len(arr(t, doc, "limited_functions")) == 0 {
		t.Error("nothing limited")
	}
	if n := notesStartingWith(t, doc, "taint budget reached in: "); n != 1 {
		t.Errorf("budget notes: %d (%s)", n, doc["notes"])
	}
	var lim []struct{ Reason string }
	json.Unmarshal(doc["limited_functions"], &lim)
	for _, l := range lim {
		if l.Reason != "taint budget reached" {
			t.Errorf("reason %q", l.Reason)
		}
	}
}

func TestSolverPanicKeepsRoutesAndExitsZero(t *testing.T) {
	_, full := factsFor(t, "taint_sinks", nil, nil)
	code, doc := factsFor(t, "taint_sinks", nil, func(fn *ssa.Function, n int) { panic("injected") })
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	sameRouteFacts(t, full, doc)
	if len(arr(t, doc, "flows")) != 0 {
		t.Error("flows after a first-step panic")
	}
	var lim []struct{ Reason string }
	json.Unmarshal(doc["limited_functions"], &lim)
	if len(lim) < 40 {
		t.Errorf("only %d limited", len(lim))
	}
	for _, l := range lim {
		if l.Reason != "analysis failed" {
			t.Errorf("reason %q", l.Reason)
		}
	}
	if n := notesStartingWith(t, doc, "taint analysis failed in: "); n != 1 {
		t.Errorf("failure notes: %d", n)
	}
}

func TestTaintSecondsFlag(t *testing.T) {
	for _, v := range []string{"0", "60", "300"} {
		if code, _ := factsFor(t, "nodeps", []string{"--taint-seconds", v}, nil); code != 0 {
			t.Errorf("--taint-seconds %s: exit %d", v, code)
		}
	}
	for _, v := range []string{"-1", "x"} {
		if code, _ := factsFor(t, "nodeps", []string{"--taint-seconds", v}, nil); code != 64 {
			t.Errorf("--taint-seconds %s: exit %d, want 64", v, code)
		}
	}
	// a deadline that has passed is a budget, not an error
	code, doc := factsFor(t, "taint_sinks", []string{"--taint-seconds", "1"}, nil)
	if code != 0 || doc == nil {
		t.Fatalf("exit %d", code)
	}
}
