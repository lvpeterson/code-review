package taint

import (
	"unicode"
	"unicode/utf8"

	"golang.org/x/tools/go/ssa"

	"github.com/appsec-review/go-ir/internal/tables"
)

// Object-level sinks. A data-access call is a sink of class object_id, a persist call one of class model_write.
// Neither changes how the call's results are computed: the call is still handled by the rows of the other
// sections (or as an unknown call), so the existing flows stay as they were.

// applyObjectSinks registers the object sinks of one call to a function without a body.
// It reports whether the call is a persist call: it only stores what it is given, so it is known and must not
// be treated as an unknown call (which would mix the stored object into the database handle and back).
// A persist call's results therefore no longer carry taint from its arguments or receiver; its own model_write
// flow is still emitted at the call.
func (a *fa) applyObjectSinks(c ssa.CallInstruction, id calleeID, args []*Fact, off int) (persist bool) {
	t := &a.w.t.Taint
	byRow := false
	for _, row := range t.MatchAll("data_access", id.pkg, id.recv, id.name) {
		byRow = true
		row.Class, row.When = "object_id", ""
		a.applySink(c, id, row, args, off)
	}
	for _, row := range t.MatchAll("persist", id.pkg, id.recv, id.name) {
		byRow, persist = true, true
		row.Class, row.When = "model_write", ""
		a.applySink(c, id, row, args, off)
	}
	if byRow || !a.isRepositoryCall(id) {
		return persist
	}
	// A repository call known only by its name: every argument is an object key, undecided.
	row := tables.Row{Class: "object_id"}
	for k := 0; k < id.nparams; k++ {
		pos := off + k
		if pos >= len(args) {
			break
		}
		pt := a.w.sinkPoint(a.fn, c, row, bitObjectID, id.api, k, pos, id.stub)
		pt.ByName = true
		a.checkSink(pt, args[pos])
	}
	return false
}

// isRepositoryCall reports whether a call to a function without a body is a repository call by name: the name is
// a repository prefix followed by an upper-case letter or the end of the name. Standard library functions and
// every API the catalog knows for another purpose are not.
func (a *fa) isRepositoryCall(id calleeID) bool {
	if !id.ok || id.tpkg == nil || !isRepoName(id.name, a.w.t.Taint.DataAccess.RepositoryPrefixes) {
		return false
	}
	if !a.w.modPkgs[id.tpkg] && isStdPath(id.pkg) {
		return false
	}
	t := &a.w.t.Taint
	for _, sec := range []string{"sources", "sinks", "conversions", "sanitizers", "propagators", "identity", "serializers"} {
		if len(t.MatchAll(sec, id.pkg, id.recv, id.name)) > 0 {
			return false
		}
	}
	return true
}

// isRepoName reports whether name is one of the prefixes followed by an upper-case letter or nothing.
func isRepoName(name string, prefixes []string) bool {
	for _, p := range prefixes {
		if len(name) < len(p) || name[:len(p)] != p {
			continue
		}
		rest := name[len(p):]
		if rest == "" {
			return true
		}
		if r, _ := utf8.DecodeRuneInString(rest); unicode.IsUpper(r) {
			return true
		}
	}
	return false
}

// isStdPath reports whether an import path looks like a standard library package (no dot in its first element).
func isStdPath(p string) bool {
	for i := 0; i < len(p); i++ {
		switch p[i] {
		case '/':
			return true
		case '.':
			return false
		}
	}
	return true
}
