package facts

import (
	"encoding/json"
	"strings"
	"testing"
)

func encode(t *testing.T, d Document) string {
	t.Helper()
	d.Normalize()
	b, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestNormalizeModuleRequiresNilBecomesEmptyArray(t *testing.T) {
	got := encode(t, Document{Modules: []Module{{Dir: ".", Path: "example.test/m"}}})
	if !strings.Contains(got, `"requires":[]`) || strings.Contains(got, `"requires":null`) {
		t.Fatalf("requires not encoded as []: %s", got)
	}
	kept := encode(t, Document{Modules: []Module{{Requires: [][2]string{{"a/b", "v1.0.0"}}}}})
	if !strings.Contains(kept, `"requires":[["a/b","v1.0.0"]]`) {
		t.Fatalf("existing requires changed: %s", kept)
	}
}

func TestNormalizeKeepsRouteMethodsNullAndEncodesMiddlewareAsArray(t *testing.T) {
	got := encode(t, Document{
		Routes:  []Route{{Path: "/x"}},
		Routers: []Router{{ID: "r"}},
	})
	// Methods unset means "any method" and must stay an explicit null.
	if !strings.Contains(got, `"methods":null`) {
		t.Fatalf("Route.Methods must stay null when unset: %s", got)
	}
	if strings.Contains(got, `"methods":[]`) {
		t.Fatalf("Route.Methods became an empty array: %s", got)
	}
	// Middleware, extra_params and every other array are never null.
	if strings.Count(got, `"middleware":[]`) != 2 || !strings.Contains(got, `"extra_params":[]`) {
		t.Fatalf("route and router middleware must encode as []: %s", got)
	}
	if strings.Contains(got, `"middleware":null`) {
		t.Fatalf("middleware encoded as null: %s", got)
	}
}

func TestFlowEntriesAreOmittedUnlessKnown(t *testing.T) {
	got := encode(t, Document{Flows: []Flow{{Class: "object_id"}}})
	if strings.Contains(got, `"entries"`) {
		t.Fatalf("a flow without entries must not carry the key: %s", got)
	}
	got = encode(t, Document{Flows: []Flow{{Class: "object_id", Entries: []FlowEntry{{Function: "a.H", Called: false}}}}})
	if !strings.Contains(got, `"entries":[{"function":"a.H","called":false}]`) {
		t.Fatalf("entries missing: %s", got)
	}
}

func TestNormalizeEncodesTheWatchArraysAndValueSlicesAsArrays(t *testing.T) {
	got := encode(t, Document{})
	for _, k := range []string{`"calls":[]`, `"composites":[]`, `"compares":[]`, `"assigns":[]`} {
		if !strings.Contains(got, k) {
			t.Fatalf("%s missing: %s", k, got)
		}
	}
	v := Value{Kind: "composite", Items: []Value{{Kind: "other"}}}
	got = encode(t, Document{Assigns: []Assign{{Target: "k", Value: v}}})
	if strings.Contains(got, `"items":null`) || strings.Contains(got, `"names":null`) {
		t.Fatalf("value slices not encoded as []: %s", got)
	}
	if !strings.Contains(got, `"const":null`) || !strings.Contains(got, `"span":null`) {
		t.Fatalf("const and span must be explicit null: %s", got)
	}
}
