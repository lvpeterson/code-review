// Command go-ir is the Go front end of the appsec-review scanner. It prints
// facts about a Go module as JSON for the Python package to consume.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/appsec-review/go-ir/internal/facts"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: go-ir probe")
		os.Exit(64)
	}
	switch os.Args[1] {
	case "probe":
		os.Exit(probe())
	default:
		fmt.Fprintf(os.Stderr, "go-ir: unknown command %q\n", os.Args[1])
		os.Exit(64)
	}
}

func probe() int {
	out, err := exec.Command("go", "env", "GOVERSION").Output()
	if err != nil {
		fmt.Fprintf(os.Stderr, "go-ir: `go env GOVERSION` failed: %v\n", err)
		return 3
	}
	doc := facts.Probe{
		SchemaVersion: facts.SchemaVersion,
		GoVersion:     strings.TrimSpace(string(out)),
		OK:            true,
	}
	if err := json.NewEncoder(os.Stdout).Encode(doc); err != nil {
		fmt.Fprintf(os.Stderr, "go-ir: %v\n", err)
		return 1
	}
	return 0
}
