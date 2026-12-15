package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/appsec-review/go-ir/internal/facts"
)

// arrayKeys are the document keys the schema requires to be arrays.
var arrayKeys = []string{
	"modules", "unresolved_modules", "diagnostics", "functions", "routers", "routes",
	"middleware_uses", "root_wrappers", "notes", "flows", "structs", "responses",
	"limited_functions", "calls", "composites", "compares", "assigns",
}

func TestZeroDocumentEncodesEveryArrayAsEmpty(t *testing.T) {
	var buf bytes.Buffer
	if err := writeDocument(&buf, facts.Document{}); err != nil {
		t.Fatal(err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(buf.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	for _, k := range arrayKeys {
		if got := strings.TrimSpace(string(raw[k])); got != "[]" {
			t.Errorf("%s = %s, want []", k, got)
		}
	}
}

func TestNestedSlicesEncodeAsEmptyArrays(t *testing.T) {
	doc := facts.Document{
		Flows:   []facts.Flow{{}},
		Structs: []facts.Struct{{}},
	}
	var buf bytes.Buffer
	if err := writeDocument(&buf, doc); err != nil {
		t.Fatal(err)
	}
	var out struct {
		Flows   []map[string]json.RawMessage `json:"flows"`
		Structs []map[string]json.RawMessage `json:"structs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if got := string(out.Flows[0]["hops"]); got != "[]" {
		t.Errorf("hops = %s, want []", got)
	}
	if got := string(out.Structs[0]["fields"]); got != "[]" {
		t.Errorf("fields = %s, want []", got)
	}
	// Nullable fields stay explicit nulls, never absent.
	for _, k := range []string{"detail", "identity", "type"} {
		if got := string(out.Flows[0][k]); got != "null" {
			t.Errorf("flow %s = %s, want null", k, got)
		}
	}
}

func TestProbeDocumentCarriesSchemaVersion3(t *testing.T) {
	if facts.SchemaVersion != 3 {
		t.Fatalf("SchemaVersion = %d, want 3", facts.SchemaVersion)
	}
}
