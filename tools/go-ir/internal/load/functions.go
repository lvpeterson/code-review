package load

import (
	"fmt"
	"go/ast"
	"os"
	"sort"
	"strconv"

	"github.com/appsec-review/go-ir/internal/facts"
)

// Functions lists every function and method declaration with a body in the
// loaded module packages, sorted by file and line. Declarations in _test.go
// files are left out; test and plain package variants never duplicate a
// declaration.
func (p *Program) Functions() []facts.Function {
	out := []facts.Function{}
	seen := map[string]bool{}
	sources := map[string][]byte{}
	for _, pkg := range p.Packages {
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
				id := pkg.PkgPath + "." + fd.Name.Name
				var recv *string
				if fd.Recv != nil && len(fd.Recv.List) > 0 {
					if name := receiverName(fd.Recv.List[0].Type); name != "" {
						recv = &name
						id = "(" + pkg.PkgPath + "." + name + ")." + fd.Name.Name
					}
				}
				start := p.Fset.PositionFor(fd.Pos(), false)
				if recv == nil && (fd.Name.Name == "init" || fd.Name.Name == "_") {
					// A package may declare many of these; ids must stay unique.
					id += "#" + p.Rel(tf.Name()) + ":" + strconv.Itoa(start.Line)
				}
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

