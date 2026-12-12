package load

import (
	"fmt"
	"go/ast"
	"go/token"
	"os"
	"sort"
	"strconv"

	"golang.org/x/tools/go/packages"

	"github.com/appsec-review/go-ir/internal/facts"
)

// Functions lists every function and method declaration with a body in the
// loaded module packages, sorted by file and line. Declarations in _test.go
// files are left out; test and plain package variants never duplicate a
// declaration.
func (p *Program) Functions() []facts.Function {
	return p.functionsOf(p.Packages)
}

// FunctionsOf lists the declarations of the given packages the way Functions
// does for the loaded ones.
func (p *Program) FunctionsOf(pkgs ...*packages.Package) []facts.Function {
	return p.functionsOf(pkgs)
}

// DeclID returns the function id of a declaration in package pkgPath: the
// Plan 1 id used by Functions. A package may declare many init functions and
// blank functions, so those carry their file and line.
func (p *Program) DeclID(pkgPath string, fd *ast.FuncDecl) string {
	id := pkgPath + "." + fd.Name.Name
	hasRecv := false
	if fd.Recv != nil && len(fd.Recv.List) > 0 {
		if name := receiverName(fd.Recv.List[0].Type); name != "" {
			hasRecv = true
			id = "(" + pkgPath + "." + name + ")." + fd.Name.Name
		}
	}
	if !hasRecv && (fd.Name.Name == "init" || fd.Name.Name == "_") {
		start := p.Fset.PositionFor(fd.Pos(), false)
		id += "#" + p.Rel(start.Filename) + ":" + strconv.Itoa(start.Line)
	}
	return id
}

func (p *Program) functionsOf(pkgs []*packages.Package) []facts.Function {
	out := []facts.Function{}
	seen := map[string]bool{}
	sources := map[string][]byte{}
	for _, pkg := range pkgs {
		for _, file := range pkg.Syntax {
			tf := p.Fset.File(file.Pos())
			if tf == nil || p.TestFiles[tf.Name()] {
				continue
			}
			src, ok := sources[tf.Name()]
			if !ok {
				var rerr error
				src, rerr = os.ReadFile(tf.Name())
				if rerr != nil {
					p.Diagnostics = append(p.Diagnostics,
						fmt.Sprintf("%s:1: cannot read source: %v", p.Rel(tf.Name()), rerr))
				}
				sources[tf.Name()] = src
			}
			for _, decl := range file.Decls {
				fd, ok := decl.(*ast.FuncDecl)
				if !ok || fd.Body == nil {
					continue
				}
				id := p.DeclID(pkg.PkgPath, fd)
				var recv *string
				if fd.Recv != nil && len(fd.Recv.List) > 0 {
					if name := receiverName(fd.Recv.List[0].Type); name != "" {
						recv = &name
					}
				}
				start := p.Fset.PositionFor(fd.Pos(), false)
				end := p.Fset.PositionFor(fd.End(), false)
				key := id + "@" + tf.Name() + ":" + strconv.Itoa(start.Line)
				if seen[key] {
					continue
				}
				seen[key] = true
				body := ""
				if so, eo := tf.Offset(fd.Pos()), tf.Offset(fd.End()); so >= 0 && eo <= len(src) && so <= eo {
					body = string(src[so:eo])
				}
				out = append(out, facts.Function{
					ID:        id,
					Name:      fd.Name.Name,
					Receiver:  recv,
					File:      p.Rel(tf.Name()),
					StartLine: start.Line,
					EndLine:   end.Line,
					Body:      body,
				})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		if out[i].StartLine != out[j].StartLine {
			return out[i].StartLine < out[j].StartLine
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// receiverName returns the receiver type name without pointer or type
// parameters, or "" when it is not a plain named type.
func receiverName(expr ast.Expr) string {
	for {
		switch t := expr.(type) {
		case *ast.StarExpr:
			expr = t.X
		case *ast.ParenExpr:
			expr = t.X
		case *ast.IndexExpr:
			expr = t.X
		case *ast.IndexListExpr:
			expr = t.X
		case *ast.Ident:
			return t.Name
		default:
			return ""
		}
	}
}


// PackageInitDecls lists the package-level variable initialisers of the packages (the loaded ones when none
// are given): one entry per package and file that holds a variable with an initialiser, named "<package
// path>.init" and spanning that file's first to last such declaration. Package-level code has no declaration
// of its own in Functions, so a failure path that lists every function lists these too, and nothing at
// package level is left unnamed. Test files are left out.
func (p *Program) PackageInitDecls(pkgs ...*packages.Package) []facts.Function {
	if len(pkgs) == 0 {
		pkgs = p.Packages
	}
	var out []facts.Function
	seen := map[string]bool{}
	for _, pkg := range pkgs {
		for _, file := range pkg.Syntax {
			tf := p.Fset.File(file.Pos())
			if tf == nil || p.TestFiles[tf.Name()] {
				continue
			}
			first, last := 0, 0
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
					s := p.Fset.PositionFor(vs.Pos(), false).Line
					e := p.Fset.PositionFor(vs.End(), false).Line
					if first == 0 || s < first {
						first = s
					}
					if e > last {
						last = e
					}
				}
			}
			if first == 0 {
				continue
			}
			rel := p.Rel(tf.Name())
			id := pkg.PkgPath + ".init"
			if seen[id+"@"+rel] {
				continue
			}
			seen[id+"@"+rel] = true
			out = append(out, facts.Function{ID: id, Name: "init", File: rel, StartLine: first, EndLine: last})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		return out[i].ID < out[j].ID
	})
	return out
}
