package ssair

import (
	"go/token"

	"github.com/appsec-review/go-ir/internal/facts"
)

// Rel returns an absolute file name relative to the scan root with forward slashes, as facts show files.
func (r *Result) Rel(path string) string { return r.src.Rel(path) }

// Position returns the file (relative to the scan root) and line of a position of this program.
func (r *Result) Position(pos token.Pos) (file string, line int) {
	if !pos.IsValid() {
		return "", 0
	}
	p := r.Prog.Fset.PositionFor(pos, false)
	return r.src.Rel(p.Filename), p.Line
}

// Declarations returns the declared functions of the loaded program (id, file and line range).
func (r *Result) Declarations() []facts.Function { return r.src.Functions() }
