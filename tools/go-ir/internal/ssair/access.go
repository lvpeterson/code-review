package ssair

import (
	"go/ast"
	"go/token"
	"sort"
	"strconv"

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

// IsStandard reports whether an import path is a standard library package, by the loader (module information and
// GOROOT), never by the look of the path.
func (r *Result) IsStandard(path string) bool { return r.src != nil && r.src.IsStandard(path) }

// Declarations returns the declared functions of the loaded program (id, file and line range).
func (r *Result) Declarations() []facts.Function { return r.src.Functions() }

// PackageInitLimited lists the package-level initialisers of every loaded package as limited functions, one
// "<package>.init" entry per file, for a failure that cannot say which code it covered.
func PackageInitLimited(r *Result, reason string) []facts.LimitedFunction {
	var out []facts.LimitedFunction
	for _, f := range r.src.PackageInitDecls() {
		out = append(out, facts.LimitedFunction{Function: f.ID, File: f.File, StartLine: f.StartLine, EndLine: f.EndLine, Reason: reason})
	}
	return out
}

// VarInit is a package-level variable declaration with an initialiser: the code the package initializer runs.
type VarInit struct {
	// ID is "<package path>.<first name>" (a blank name carries its file and line).
	ID        string
	File      string
	StartLine int
	EndLine   int
	Pos, End  token.Pos
}

// PackageInit describes the package-level initialisers of one package.
type PackageInit struct {
	// Specs lists the variable declarations with initialisers, in source order.
	Specs []VarInit
	// File is the first source file of the package (for a package without initialisers).
	File string
}

// PackageInit returns the package-level initialisers of the module package with the import path.
func (r *Result) PackageInit(pkgPath string) PackageInit {
	var out PackageInit
	for _, pkg := range r.src.Packages {
		if pkg.PkgPath != pkgPath {
			continue
		}
		for _, file := range pkg.Syntax {
			tf := r.Prog.Fset.File(file.Pos())
			if tf == nil || r.src.TestFiles[tf.Name()] {
				continue
			}
			rel := r.src.Rel(tf.Name())
			if out.File == "" || rel < out.File {
				out.File = rel
			}
			for _, decl := range file.Decls {
				gd, ok := decl.(*ast.GenDecl)
				if !ok || gd.Tok != token.VAR {
					continue
				}
				for _, sp := range gd.Specs {
					vs, ok := sp.(*ast.ValueSpec)
					if !ok || len(vs.Values) == 0 {
						continue
					}
					start := r.Prog.Fset.PositionFor(vs.Pos(), false)
					end := r.Prog.Fset.PositionFor(vs.End(), false)
					id := pkgPath + "." + vs.Names[0].Name
					if vs.Names[0].Name == "_" {
						id += "#" + rel + ":" + strconv.Itoa(start.Line)
					}
					out.Specs = append(out.Specs, VarInit{ID: id, File: rel, StartLine: start.Line, EndLine: end.Line, Pos: vs.Pos(), End: vs.End()})
				}
			}
		}
		break
	}
	sort.SliceStable(out.Specs, func(i, j int) bool {
		a, b := out.Specs[i], out.Specs[j]
		if a.File != b.File {
			return a.File < b.File
		}
		return a.StartLine < b.StartLine
	})
	return out
}
